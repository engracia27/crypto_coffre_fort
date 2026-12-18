"""Tests du coffre : création, lecture, versions, droits, révocation, historique."""

import base64
import json
from types import SimpleNamespace

import pytest

from coffre import keystore, roles, vault

PASSWORD = b"pw"


@pytest.fixture
def env(tmp_path):
    shared = tmp_path / "shared"
    keys = tmp_path / "keys"
    for m in ("alice", "bob", "eve"):
        keystore.create_member(keys, shared, m, PASSWORD, protect="pem")
    _, alice_sig = keystore.load_member_keys(keys, "alice", PASSWORD)
    roles.create_roles(shared, "alice", alice_sig)
    return SimpleNamespace(shared=shared, keys=keys)


def k(env, member):
    """Renvoie (clé RSA de chiffrement, clé RSA de signature) privées du membre."""
    return keystore.load_member_keys(env.keys, member, PASSWORD)


# ---------- création ----------

def test_creation_fichier_structure(env):
    _, a_sig = k(env, "alice")
    n = vault.add_file(env.shared, "alice", a_sig, "rapport.txt", b"secret", ["bob"])
    assert n == 1
    path = env.shared / "files" / "rapport.txt" / "v1.json"
    assert path.exists()
    entry = json.loads(path.read_text(encoding="utf-8"))
    assert entry["format"] == vault.FORMAT
    assert entry["proprietaire"] == "alice"
    assert entry["auteur_origine"] == "alice"
    assert entry["author"] == "alice"
    assert set(entry["keys"]) == {"alice", "bob"}
    assert b"secret" not in path.read_bytes()


def test_creation_fichier_vide(env):
    alice_enc, a_sig = k(env, "alice")
    vault.add_file(env.shared, "alice", a_sig, "vide.txt", b"", [])
    assert vault.read_file(env.shared, "alice", alice_enc, "vide.txt") == b""


def test_creation_versions_successives(env):
    alice_enc, a_sig = k(env, "alice")
    bob_enc, _ = k(env, "bob")
    vault.add_file(env.shared, "alice", a_sig, "doc.txt", b"premier", ["bob"])
    vault.add_file(env.shared, "alice", a_sig, "doc.txt", b"second", ["bob"])
    assert vault.read_file(env.shared, "bob", bob_enc, "doc.txt") == b"second"
    assert vault.read_file(env.shared, "bob", bob_enc, "doc.txt", version=1) == b"premier"


@pytest.mark.parametrize("nom", ["../x", "", ".cache", "a/b", "a" * 101])
def test_nom_invalide_refuse(env, nom):
    _, a_sig = k(env, "alice")
    with pytest.raises(ValueError):
        vault.add_file(env.shared, "alice", a_sig, nom, b"x", [])


def test_toutes_les_versions_restent_lisibles(env):
    """Régression : sans élagage, la 6e version doit rester lisible (la chaîne remonte à la 1re)."""
    alice_enc, a_sig = k(env, "alice")
    for i in range(6):
        vault.add_file(env.shared, "alice", a_sig, "f.txt", f"v{i}".encode(), [])
    assert vault._versions(env.shared, "f.txt") == [1, 2, 3, 4, 5, 6]
    assert vault.read_file(env.shared, "alice", alice_enc, "f.txt") == b"v5"
    assert vault.read_file(env.shared, "alice", alice_enc, "f.txt", version=1) == b"v0"


# ---------- lecture et accès ----------

def test_roundtrip_membre_autorise(env):
    _, a_sig = k(env, "alice")
    bob_enc, _ = k(env, "bob")
    vault.add_file(env.shared, "alice", a_sig, "rapport.txt", b"bonjour", ["bob"])
    assert vault.read_file(env.shared, "bob", bob_enc, "rapport.txt") == b"bonjour"


def test_acces_refuse_a_un_non_destinataire(env):
    _, a_sig = k(env, "alice")
    eve_enc, _ = k(env, "eve")
    vault.add_file(env.shared, "alice", a_sig, "rapport.txt", b"bonjour", ["bob"])
    with pytest.raises(PermissionError):
        vault.read_file(env.shared, "eve", eve_enc, "rapport.txt")


def test_mauvaise_cle_privee_refusee(env):
    _, a_sig = k(env, "alice")
    vault.add_file(env.shared, "alice", a_sig, "rapport.txt", b"bonjour", ["bob"])
    eve_enc, _ = k(env, "eve")
    # eve tente de lire avec sa clé alors qu'elle se présente comme bob
    with pytest.raises(PermissionError):
        vault.read_file(env.shared, "bob", eve_enc, "rapport.txt")


def test_list_files_filtre_par_membre(env):
    _, a_sig = k(env, "alice")
    vault.add_file(env.shared, "alice", a_sig, "a.txt", b"1", ["bob"])
    vault.add_file(env.shared, "alice", a_sig, "b.txt", b"2", ["eve"])
    assert vault.list_files(env.shared, "bob") == [("a.txt", 1)]
    assert vault.list_files(env.shared, "eve") == [("b.txt", 1)]
    assert vault.list_files(env.shared, "alice") == [("a.txt", 1), ("b.txt", 1)]


def test_recipients_liste_triee_avec_auteur(env):
    _, a_sig = k(env, "alice")
    vault.add_file(env.shared, "alice", a_sig, "p.txt", b"x", ["eve", "bob"])
    assert vault.recipients(env.shared, "p.txt") == ["alice", "bob", "eve"]


def test_historique_limite_aux_versions_lisibles(env):
    _, a_sig = k(env, "alice")
    vault.add_file(env.shared, "alice", a_sig, "p.txt", b"v1", ["bob"])
    vault.add_file(env.shared, "alice", a_sig, "p.txt", b"v2", ["bob"])
    assert vault.versions_accessibles(env.shared, "p.txt", "bob") == [1, 2]
    assert vault.versions_accessibles(env.shared, "p.txt", "eve") == []


# ---------- intégrité ----------

def test_texte_chiffre_altere_detecte(env):
    alice_enc, a_sig = k(env, "alice")
    vault.add_file(env.shared, "alice", a_sig, "p.txt", b"donnees", [])
    path = vault._version_path(env.shared, "p.txt", 1)
    entry = json.loads(path.read_text(encoding="utf-8"))
    raw = bytearray(base64.b64decode(entry["ciphertext"]))
    raw[0] ^= 1
    entry["ciphertext"] = base64.b64encode(bytes(raw)).decode("ascii")
    path.write_text(json.dumps(entry), encoding="utf-8")
    with pytest.raises(vault.IntegrityError):
        vault.read_file(env.shared, "alice", alice_enc, "p.txt")


def test_cle_injectee_detectee(env):
    _, a_sig = k(env, "alice")
    eve_enc, _ = k(env, "eve")
    vault.add_file(env.shared, "alice", a_sig, "p.txt", b"secret", ["bob"])
    path = vault._version_path(env.shared, "p.txt", 1)
    entry = json.loads(path.read_text(encoding="utf-8"))
    entry["keys"]["eve"] = entry["keys"]["bob"]  # eve s'ajoute aux lecteurs
    path.write_text(json.dumps(entry), encoding="utf-8")
    with pytest.raises(vault.IntegrityError):
        vault.read_file(env.shared, "eve", eve_enc, "p.txt")


# ---------- droits : lecture et édition ----------

def test_lecteur_ne_peut_pas_publier(env):
    _, a_sig = k(env, "alice")
    _, bob_sig = k(env, "bob")
    vault.add_file(env.shared, "alice", a_sig, "p.txt", b"v1", ["bob"])
    with pytest.raises(PermissionError):
        vault.add_file(env.shared, "bob", bob_sig, "p.txt", b"v2", [])


def test_editeur_peut_publier(env):
    _, a_sig = k(env, "alice")
    _, bob_sig = k(env, "bob")
    vault.add_file(env.shared, "alice", a_sig, "p.txt", b"v1", ["bob"], editeurs=["bob"])
    assert vault.add_file(env.shared, "bob", bob_sig, "p.txt", b"v2", []) == 2


def test_editeur_ne_peut_pas_accorder(env):
    _, a_sig = k(env, "alice")
    bob_enc, bob_sig = k(env, "bob")
    vault.add_file(env.shared, "alice", a_sig, "p.txt", b"v1", ["bob"], editeurs=["bob"])
    with pytest.raises(PermissionError):
        vault.grant_access(env.shared, "p.txt", "bob", bob_enc, bob_sig, "eve")


def test_grant_access_ajoute_un_lecteur(env):
    alice_enc, a_sig = k(env, "alice")
    eve_enc, _ = k(env, "eve")
    vault.add_file(env.shared, "alice", a_sig, "p.txt", b"data", ["bob"])
    vault.grant_access(env.shared, "p.txt", "alice", alice_enc, a_sig, "eve")
    assert vault.read_file(env.shared, "eve", eve_enc, "p.txt") == b"data"
    assert vault.recipients(env.shared, "p.txt") == ["alice", "bob", "eve"]


def test_grant_refuse_a_un_membre_simple(env):
    _, a_sig = k(env, "alice")
    bob_enc, bob_sig = k(env, "bob")
    vault.add_file(env.shared, "alice", a_sig, "p.txt", b"data", ["bob"])
    with pytest.raises(PermissionError):
        vault.grant_access(env.shared, "p.txt", "bob", bob_enc, bob_sig, "eve")


def test_grant_refuse_si_deja_lecteur(env):
    alice_enc, a_sig = k(env, "alice")
    vault.add_file(env.shared, "alice", a_sig, "p.txt", b"data", ["bob"])
    vault.grant_access(env.shared, "p.txt", "alice", alice_enc, a_sig, "eve")
    with pytest.raises(ValueError):
        vault.grant_access(env.shared, "p.txt", "alice", alice_enc, a_sig, "eve")


def test_proprietaire_peut_accorder_sur_son_fichier(env):
    bob_enc, bob_sig = k(env, "bob")
    eve_enc, _ = k(env, "eve")
    vault.add_file(env.shared, "bob", bob_sig, "bobfile", b"x", [])
    vault.grant_access(env.shared, "bobfile", "bob", bob_enc, bob_sig, "eve")
    assert vault.read_file(env.shared, "eve", eve_enc, "bobfile") == b"x"


def test_proprietaire_conserve_apres_partage(env):
    alice_enc, a_sig = k(env, "alice")
    vault.add_file(env.shared, "alice", a_sig, "p.txt", b"data", ["bob"])
    vault.grant_access(env.shared, "p.txt", "alice", alice_enc, a_sig, "eve")
    entry = vault._get(env.shared, "p.txt", 1)
    assert entry["proprietaire"] == "alice"


# ---------- révocation ----------

def test_revoke_retire_l_acces(env):
    alice_enc, a_sig = k(env, "alice")
    bob_enc, _ = k(env, "bob")
    eve_enc, _ = k(env, "eve")
    vault.add_file(env.shared, "alice", a_sig, "p.txt", b"data", ["bob", "eve"])
    n = vault.revoke_member(env.shared, "p.txt", "alice", alice_enc, a_sig, "eve")
    assert n == 1  # la révocation réécrit la version, elle n'en crée pas
    assert vault.read_file(env.shared, "bob", bob_enc, "p.txt") == b"data"
    with pytest.raises(PermissionError):
        vault.read_file(env.shared, "eve", eve_enc, "p.txt")
    assert "eve" not in vault.recipients(env.shared, "p.txt")


def test_revoke_conserve_l_historique(env):
    alice_enc, a_sig = k(env, "alice")
    bob_enc, _ = k(env, "bob")
    eve_enc, _ = k(env, "eve")
    vault.add_file(env.shared, "alice", a_sig, "p.txt", b"v1", ["bob", "eve"])
    vault.add_file(env.shared, "alice", a_sig, "p.txt", b"v2", ["bob", "eve"])
    vault.revoke_member(env.shared, "p.txt", "alice", alice_enc, a_sig, "eve")
    assert vault._versions(env.shared, "p.txt") == [1, 2]
    assert vault.read_file(env.shared, "bob", bob_enc, "p.txt", version=1) == b"v1"
    with pytest.raises(PermissionError):
        vault.read_file(env.shared, "eve", eve_enc, "p.txt", version=1)


def test_auteur_d_origine_conserve_apres_revocation(env):
    alice_enc, a_sig = k(env, "alice")
    bob_enc, bob_sig = k(env, "bob")
    vault.add_file(env.shared, "alice", a_sig, "p.txt", b"v1", ["bob", "eve"])
    vault.grant_access(env.shared, "p.txt", "alice", alice_enc, a_sig, "bob", edition=True)
    vault.add_file(env.shared, "bob", bob_sig, "p.txt", b"v2")
    vault.revoke_member(env.shared, "p.txt", "alice", alice_enc, a_sig, "eve")
    entry = vault._get(env.shared, "p.txt", 2)
    assert entry["auteur_origine"] == "bob"
    assert entry["author"] == "alice"
    assert vault.read_file(env.shared, "bob", bob_enc, "p.txt") == b"v2"


def test_revoke_refuse_de_se_revoquer(env):
    alice_enc, a_sig = k(env, "alice")
    vault.add_file(env.shared, "alice", a_sig, "p.txt", b"data", ["bob"])
    with pytest.raises(ValueError):
        vault.revoke_member(env.shared, "p.txt", "alice", alice_enc, a_sig, "alice")


def test_revoke_refuse_a_un_membre_simple(env):
    _, a_sig = k(env, "alice")
    bob_enc, bob_sig = k(env, "bob")
    vault.add_file(env.shared, "alice", a_sig, "p.txt", b"data", ["bob", "eve"])
    with pytest.raises(PermissionError):
        vault.revoke_member(env.shared, "p.txt", "bob", bob_enc, bob_sig, "eve")


def test_revoke_refuse_le_proprietaire(env):
    alice_enc, a_sig = k(env, "alice")
    _, bob_sig = k(env, "bob")
    vault.add_file(env.shared, "bob", bob_sig, "bobfile", b"x", ["eve"])
    with pytest.raises(ValueError):
        vault.revoke_member(env.shared, "bobfile", "alice", alice_enc, a_sig, "bob")


def test_membre_revoque_ne_peut_plus_ecrire(env):
    alice_enc, a_sig = k(env, "alice")
    _, eve_sig = k(env, "eve")
    vault.add_file(env.shared, "alice", a_sig, "p.txt", b"v1", ["bob", "eve"], editeurs=["eve"])
    vault.revoke_member(env.shared, "p.txt", "alice", alice_enc, a_sig, "eve")
    with pytest.raises(PermissionError):
        vault.add_file(env.shared, "eve", eve_sig, "p.txt", b"hack", [])


# ---------- administrateurs ----------

def test_nomination_admin_synchronise_les_fichiers(env):
    alice_enc, a_sig = k(env, "alice")
    bob_enc, _ = k(env, "bob")
    vault.add_file(env.shared, "alice", a_sig, "p.txt", b"data", ["eve"])
    roles.set_admins(env.shared, "alice", a_sig, ["alice", "bob"])
    vault.synchroniser_admins(env.shared, "alice", alice_enc, a_sig)
    assert vault.read_file(env.shared, "bob", bob_enc, "p.txt") == b"data"