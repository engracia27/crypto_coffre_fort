"""Tests de la session : connexion, droits, traces, administrateurs, historique."""

import pytest

from coffre import journal, keystore
from coffre.session import Session, initialiser

MDP = b"pw"


@pytest.fixture
def coffre(tmp_path):
    partage, cles = tmp_path / "shared", tmp_path / "keys"
    initialiser(partage, cles, "alice", MDP)
    s = Session(partage, cles)
    s.connecter("alice", MDP)
    s.ajouter_membre("bob", MDP)
    s.ajouter_membre("eve", MDP)
    return s


def autre_session(s, membre):
    nouvelle = Session(s.partage, s.cles)
    nouvelle.connecter(membre, MDP)
    return nouvelle


# ---------- connexion ----------

def test_sans_connexion_refuse(coffre):
    s = Session(coffre.partage, coffre.cles)
    with pytest.raises(PermissionError):
        s.lister()


def test_mauvais_mot_de_passe_refuse(coffre):
    s = Session(coffre.partage, coffre.cles)
    with pytest.raises(PermissionError):
        s.connecter("bob", b"faux")


def test_deconnexion_efface_les_cles(coffre):
    coffre.deconnecter()
    with pytest.raises(PermissionError):
        coffre.lister()


# ---------- membres ----------

def test_membre_simple_ne_peut_pas_creer_de_membre(coffre):
    bob = autre_session(coffre, "bob")
    with pytest.raises(PermissionError):
        bob.ajouter_membre("carol", MDP)


def test_creation_de_membre_tracee(coffre):
    coffre.ajouter_membre("carol", MDP)
    assert "carol" in keystore.list_members(coffre.partage)
    cle = journal.load_hmac_key(coffre.partage, "alice", coffre._enc)
    entrees = journal.Journal(coffre.partage, cle).entries()
    assert entrees[-1]["action"] == "membre-ajouter"


# ---------- fichiers et droits ----------

def test_partage_puis_revocation(coffre):
    coffre.ajouter("rapport.txt", b"contenu", vers=["bob"])
    coffre.partager("rapport.txt", "eve")
    eve = autre_session(coffre, "eve")
    assert eve.telecharger("rapport.txt") == b"contenu"
    coffre.revoquer("rapport.txt", "eve")
    with pytest.raises(PermissionError):
        eve.telecharger("rapport.txt")


def test_ajout_sans_vers_conserve_les_acces(coffre):
    coffre.ajouter("rapport.txt", b"v1", vers=["bob"])
    coffre.ajouter("rapport.txt", b"v2")
    bob = autre_session(coffre, "bob")
    assert bob.telecharger("rapport.txt") == b"v2"


def test_editeur_ne_peut_pas_partager(coffre):
    coffre.ajouter("rapport.txt", b"x", vers=["bob"], editeurs=["bob"])
    bob = autre_session(coffre, "bob")
    with pytest.raises(PermissionError):
        bob.partager("rapport.txt", "eve")


def test_editeur_peut_publier(coffre):
    coffre.ajouter("rapport.txt", b"x", vers=["bob"], editeurs=["bob"])
    bob = autre_session(coffre, "bob")
    assert bob.ajouter("rapport.txt", b"y") == 2


def test_droits(coffre):
    coffre.ajouter("rapport.txt", b"x", vers=["bob"], editeurs=["bob"])
    d = coffre.droits("rapport.txt")
    assert d["proprietaire"] == "alice"
    assert "bob" in d["lecteurs"]
    assert "bob" in d["editeurs"]


def test_historique_limite_aux_versions_lisibles(coffre):
    coffre.ajouter("rapport.txt", b"v1", vers=["bob"])
    coffre.ajouter("rapport.txt", b"v2")
    assert autre_session(coffre, "bob").historique("rapport.txt") == [1, 2]
    assert autre_session(coffre, "eve").historique("rapport.txt") == []


# ---------- administrateurs ----------

def test_admin_nomme_peut_partager_et_lit_les_fichiers(coffre):
    coffre.ajouter("rapport.txt", b"x", vers=["eve"])
    coffre.ajouter_membre("carol", MDP)
    coffre.ajouter_admin("bob")
    bob = autre_session(coffre, "bob")
    assert bob.telecharger("rapport.txt") == b"x"
    bob.partager("rapport.txt", "carol")
    assert autre_session(coffre, "carol").telecharger("rapport.txt") == b"x"