import pytest

from coffre import keystore
from coffre import crypto as c


@pytest.fixture
def dirs(tmp_path):
    return tmp_path / "keys", tmp_path / "shared"


def test_creation_et_chargement_pem(dirs):
    keys, shared = dirs
    keystore.create_member(keys, shared, "alice", b"pw")
    enc, sig = keystore.load_member_keys(keys, "alice", b"pw")
    enc_pub, sig_pub = keystore.load_public_keys(shared, "alice")
    assert enc.public_key().public_numbers() == enc_pub.public_numbers()
    assert sig.public_key().public_numbers() == sig_pub.public_numbers()


def test_cles_rsa_2048(dirs):
    keys, shared = dirs
    keystore.create_member(keys, shared, "alice", b"pw")
    enc_pub, sig_pub = keystore.load_public_keys(shared, "alice")
    assert enc_pub.key_size == 2048
    assert sig_pub.key_size == 2048


def test_paires_enc_et_sig_distinctes(dirs):
    keys, shared = dirs
    keystore.create_member(keys, shared, "alice", b"pw")
    enc_pub, sig_pub = keystore.load_public_keys(shared, "alice")
    assert enc_pub.public_numbers() != sig_pub.public_numbers()


def test_cles_privees_absentes_du_dossier_partage(dirs):
    keys, shared = dirs
    keystore.create_member(keys, shared, "alice", b"pw")
    fichiers = [p.name for p in shared.rglob("*") if p.is_file()]
    assert not any("key" in nom for nom in fichiers)


def test_mauvais_mot_de_passe(dirs):
    keys, shared = dirs
    keystore.create_member(keys, shared, "alice", b"bon")
    with pytest.raises(PermissionError):
        keystore.load_member_keys(keys, "alice", b"mauvais")


def test_scrypt_roundtrip_et_mauvais_mot_de_passe(dirs):
    keys, shared = dirs
    keystore.create_member(keys, shared, "bob", b"pw", protect="scrypt")
    enc, sig = keystore.load_member_keys(keys, "bob", b"pw")
    enc_pub, _ = keystore.load_public_keys(shared, "bob")
    assert enc.public_key().public_numbers() == enc_pub.public_numbers()
    with pytest.raises(PermissionError):
        keystore.load_member_keys(keys, "bob", b"mauvais")


def test_membre_en_double_refuse(dirs):
    keys, shared = dirs
    keystore.create_member(keys, shared, "alice", b"pw")
    with pytest.raises(FileExistsError):
        keystore.create_member(keys, shared, "alice", b"pw")


@pytest.mark.parametrize("mauvais", ["../evil", "a b", "", "x" * 33, "é"])
def test_identifiant_invalide(dirs, mauvais):
    keys, shared = dirs
    with pytest.raises(ValueError):
        keystore.create_member(keys, shared, mauvais, b"pw")


def test_list_members(dirs):
    keys, shared = dirs
    assert keystore.list_members(shared) == []
    keystore.create_member(keys, shared, "bob", b"pw")
    keystore.create_member(keys, shared, "alice", b"pw")
    assert keystore.list_members(shared) == ["alice", "bob"]


def test_membre_inconnu(dirs):
    keys, shared = dirs
    with pytest.raises(FileNotFoundError):
        keystore.load_public_keys(shared, "inconnu")
