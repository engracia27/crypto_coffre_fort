import json

import pytest

from coffre import crypto as c
from coffre import keystore
from coffre import vault
from coffre.vault import IntegrityError


@pytest.fixture
def env(tmp_path):
    keys, shared = tmp_path / "keys", tmp_path / "shared"
    for m in ("alice", "bob", "eve"):
        keystore.create_member(keys, shared, m, b"pw", protect="pem")
    return shared, keys


def creds(keys, member):
    return keystore.load_member_keys(keys, member, b"pw")


def entry_path(shared, name, version):
    return shared / "files" / name / f"v{version}.json"


def test_roundtrip(env):
    shared, keys = env
    _, a_sig = creds(keys, "alice")
    b_enc, _ = creds(keys, "bob")
    vault.add_file(shared, "alice", a_sig, "doc.txt", b"secret", ["bob"])
    assert vault.read_file(shared, "bob", b_enc, "doc.txt") == b"secret"


def test_acces_refuse(env):
    shared, keys = env
    _, a_sig = creds(keys, "alice")
    e_enc, _ = creds(keys, "eve")
    vault.add_file(shared, "alice", a_sig, "doc.txt", b"secret", [])
    with pytest.raises(PermissionError):
        vault.read_file(shared, "eve", e_enc, "doc.txt")


def test_versions_et_lecture_ancienne(env):
    shared, keys = env
    a_enc, a_sig = creds(keys, "alice")
    assert vault.add_file(shared, "alice", a_sig, "doc.txt", b"v1", []) == 1
    assert vault.add_file(shared, "alice", a_sig, "doc.txt", b"v2", []) == 2
    assert vault.read_file(shared, "alice", a_enc, "doc.txt") == b"v2"
    assert vault.read_file(shared, "alice", a_enc, "doc.txt", version=1) == b"v1"


def test_elagage(env):
    shared, keys = env
    _, a_sig = creds(keys, "alice")
    for i in range(3):
        vault.add_file(shared, "alice", a_sig, "doc.txt", b"x", [], max_versions=2)
    assert vault._versions(shared, "doc.txt") == [2, 3]


def test_nom_modifie_echoue(env):
    shared, keys = env
    a_enc, a_sig = creds(keys, "alice")
    vault.add_file(shared, "alice", a_sig, "doc.txt", b"secret", [])
    (shared / "files" / "doc.txt").rename(shared / "files" / "autre.txt")
    with pytest.raises(IntegrityError):
        vault.read_file(shared, "alice", a_enc, "autre.txt")


def test_chiffre_modifie_detecte(env):
    shared, keys = env
    a_enc, a_sig = creds(keys, "alice")
    vault.add_file(shared, "alice", a_sig, "doc.txt", b"secret", [])
    p = entry_path(shared, "doc.txt", 1)
    rec = json.loads(p.read_text(encoding="utf-8"))
    octets = c.b64d(rec["ciphertext"])
    rec["ciphertext"] = c.b64e(bytes([octets[0] ^ 1]) + octets[1:])
    p.write_text(json.dumps(rec), encoding="utf-8")
    with pytest.raises(IntegrityError):
        vault.read_file(shared, "alice", a_enc, "doc.txt")


def test_cle_injectee_detectee(env):
    shared, keys = env
    a_enc, a_sig = creds(keys, "alice")
    vault.add_file(shared, "alice", a_sig, "doc.txt", b"secret", [])
    p = entry_path(shared, "doc.txt", 1)
    rec = json.loads(p.read_text(encoding="utf-8"))
    # Un attaquant ajoute Eve sans signer
    eve_pub, _ = keystore.load_public_keys(shared, "eve")
    rec["keys"]["eve"] = c.b64e(c.oaep_wrap(eve_pub, b"0" * 32))
    p.write_text(json.dumps(rec), encoding="utf-8")
    with pytest.raises(IntegrityError):
        vault.read_file(shared, "alice", a_enc, "doc.txt")


def test_grant_access(env):
    shared, keys = env
    a_enc, a_sig = creds(keys, "alice")
    e_enc, _ = creds(keys, "eve")
    vault.add_file(shared, "alice", a_sig, "doc.txt", b"v1", [])
    vault.grant_access(shared, "doc.txt", "alice", a_enc, a_sig, "eve")
    assert vault.read_file(shared, "eve", e_enc, "doc.txt") == b"v1"


def test_revocation(env):
    shared, keys = env
    a_enc, a_sig = creds(keys, "alice")
    b_enc, _ = creds(keys, "bob")
    vault.add_file(shared, "alice", a_sig, "doc.txt", b"v1", ["bob"])
    new = vault.revoke_member(shared, "doc.txt", "alice", a_enc, a_sig, "bob")
    assert new == 2
    assert vault.read_file(shared, "alice", a_enc, "doc.txt") == b"v1"
    with pytest.raises(PermissionError):
        vault.read_file(shared, "bob", b_enc, "doc.txt")


def test_revocation_supprime_anciennes_versions_lisibles(env):
    shared, keys = env
    a_enc, a_sig = creds(keys, "alice")
    vault.add_file(shared, "alice", a_sig, "doc.txt", b"v1", ["bob"])
    vault.revoke_member(shared, "doc.txt", "alice", a_enc, a_sig, "bob")
    with pytest.raises(FileNotFoundError):
        vault.read_file(shared, "alice", a_enc, "doc.txt", version=1)


def test_admin_ne_peut_pas_se_revoquer(env):
    shared, keys = env
    a_enc, a_sig = creds(keys, "alice")
    vault.add_file(shared, "alice", a_sig, "doc.txt", b"v1", ["bob"])
    with pytest.raises(ValueError):
        vault.revoke_member(shared, "doc.txt", "alice", a_enc, a_sig, "alice")


def test_nom_invalide(env):
    shared, keys = env
    _, a_sig = creds(keys, "alice")
    with pytest.raises(ValueError):
        vault.add_file(shared, "alice", a_sig, "../x", b"x", [])


def test_list_files_filtre_par_membre(env):
    shared, keys = env
    _, a_sig = creds(keys, "alice")
    vault.add_file(shared, "alice", a_sig, "a.txt", b"x", ["bob"])
    vault.add_file(shared, "alice", a_sig, "b.txt", b"y", [])
    assert vault.list_files(shared, "bob") == ["a.txt"]