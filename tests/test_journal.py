import pytest

from coffre import keystore
from coffre.journal import Journal, create_hmac_key, grant_hmac_access, load_hmac_key
from coffre.vault import IntegrityError


@pytest.fixture
def env(tmp_path):
    keys, shared = tmp_path / "keys", tmp_path / "shared"
    for m in ("alice", "bob", "eve"):
        keystore.create_member(keys, shared, m, b"pw", protect="pem")
    key = create_hmac_key(shared, ["alice", "bob"])
    a_enc, _ = keystore.load_member_keys(keys, "alice", b"pw")
    return shared, keys, key, a_enc


def journal_lines(shared):
    return (shared / "journal.jsonl").read_text(encoding="utf-8").splitlines()


def write_lines(shared, lines):
    (shared / "journal.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")


def test_cle_partagee_et_acces_refuse(env):
    shared, keys, key, _ = env
    b_enc, _ = keystore.load_member_keys(keys, "bob", b"pw")
    e_enc, _ = keystore.load_member_keys(keys, "eve", b"pw")
    assert load_hmac_key(shared, "bob", b_enc) == key
    with pytest.raises(PermissionError):
        load_hmac_key(shared, "eve", e_enc)


def test_grant_hmac_access(env):
    shared, keys, key, a_enc = env
    grant_hmac_access(shared, "alice", a_enc, "eve")
    e_enc, _ = keystore.load_member_keys(keys, "eve", b"pw")
    assert load_hmac_key(shared, "eve", e_enc) == key


def test_journal_vide(env):
    shared, _, key, _ = env
    assert Journal(shared, key).verify() == 0


def test_chaine_valide(env):
    shared, _, key, _ = env
    j = Journal(shared, key)
    j.append("alice", "ajout", "doc.txt", version=1)
    j.append("alice", "ajout", "doc.txt", version=2)
    j.append("bob", "lecture", "doc.txt")
    assert j.verify() == 3


def test_modification_detectee(env):
    shared, _, key, _ = env
    j = Journal(shared, key)
    j.append("alice", "ajout", "doc.txt", version=1)
    j.append("alice", "ajout", "doc.txt", version=2)
    lines = journal_lines(shared)
    lines[0] = lines[0].replace('"alice"', '"eve"')
    write_lines(shared, lines)
    with pytest.raises(IntegrityError):
        j.verify()


def test_echange_de_lignes_detecte(env):
    shared, _, key, _ = env
    j = Journal(shared, key)
    j.append("alice", "ajout", "a.txt", version=1)
    j.append("alice", "ajout", "b.txt", version=1)
    lines = journal_lines(shared)
    write_lines(shared, [lines[1], lines[0]])
    with pytest.raises(IntegrityError):
        j.verify()


def test_mauvaise_cle_detectee(env):
    shared, _, key, _ = env
    Journal(shared, key).append("alice", "ajout", "doc.txt", version=1)
    autre_cle = bytes(32)
    with pytest.raises(IntegrityError):
        Journal(shared, autre_cle).verify()


def test_suppression_de_queue_non_detectee(env):
    """Limite connue, documentée : sans ancrage externe, la queue peut être tronquée."""
    shared, _, key, _ = env
    j = Journal(shared, key)
    j.append("alice", "ajout", "a.txt", version=1)
    j.append("alice", "ajout", "b.txt", version=1)
    lines = journal_lines(shared)
    write_lines(shared, lines[:1])
    assert j.verify() == 1