"""Tests de la CLI par menus : on simule les réponses saisies au clavier."""

import pytest

from coffre import cli, keystore
from coffre.session import Session, initialiser

MDP = "pw"          # ce que l'utilisateur tape dans getpass
MDP_BYTES = b"pw"   # ce que le coffre attend


@pytest.fixture
def coffre(tmp_path):
    partage, cles = tmp_path / "shared", tmp_path / "keys"
    initialiser(partage, cles, "nathalie", MDP_BYTES)
    s = Session(partage, cles)
    s.connecter("nathalie", MDP_BYTES)
    s.ajouter_membre("stephane", MDP_BYTES)
    s.ajouter_membre("donald", MDP_BYTES)
    s.deconnecter()
    return s


def jouer(session, reponses, mdp=MDP):
    """Joue les réponses dans l'ordre et renvoie les lignes affichées."""
    saisies = iter(reponses)
    affichage = []
    cli.Menu(
        session,
        entree=lambda *_: next(saisies),
        sortie=affichage.append,
        saisir_mdp=lambda *_: mdp,
    ).lancer()
    return affichage


def connecte(coffre, membre):
    s = Session(coffre.partage, coffre.cles)
    s.connecter(membre, MDP_BYTES)
    return s


def fichier_sur_pc(tmp_path, contenu=b"contenu"):
    chemin = tmp_path / "rapport.txt"
    chemin.write_bytes(contenu)
    return str(chemin)


# ---------- premier démarrage ----------

def test_premier_demarrage_cree_et_connecte_l_admin(tmp_path):
    partage, cles = tmp_path / "shared", tmp_path / "keys"
    affichage = jouer(Session(partage, cles), ["nathalie", "0"])
    assert "nathalie" in keystore.list_members(partage)
    assert any("Connecté : nathalie" in ligne for ligne in affichage)


def test_coffre_existant_affiche_la_connexion(coffre):
    affichage = jouer(coffre, ["0"])
    assert not any("Aucun coffre" in ligne for ligne in affichage)
    assert any("Se connecter" in ligne for ligne in affichage)


# ---------- menus ----------

def test_choix_invalide_est_redemande(coffre):
    affichage = jouer(coffre, ["9", "0"])
    assert any("Tapez un numéro" in ligne for ligne in affichage)


def test_ajout_puis_partage_depuis_le_menu(coffre, tmp_path):
    jouer(coffre, [
        "1", "nathalie",                                              # connexion
        "2", "rapport.txt", fichier_sur_pc(tmp_path), "stephane", "",  # ajouter
        "6", "rapport.txt", "donald", "n",                            # partager en lecture
        "0",
    ])
    assert connecte(coffre, "stephane").telecharger("rapport.txt") == b"contenu"
    assert connecte(coffre, "donald").telecharger("rapport.txt") == b"contenu"


def test_revocation_depuis_le_menu(coffre):
    s = connecte(coffre, "nathalie")
    s.ajouter("rapport.txt", b"contenu", vers=["donald"])
    s.deconnecter()
    jouer(coffre, ["1", "nathalie", "7", "rapport.txt", "donald", "0"])
    with pytest.raises(PermissionError):
        connecte(coffre, "donald").telecharger("rapport.txt")


def test_membre_simple_ne_peut_pas_administrer(coffre):
    affichage = jouer(coffre, ["1", "stephane", "8", "1", "eve", "0"])
    assert any(ligne.startswith("✗") for ligne in affichage)
    assert "eve" not in keystore.list_members(coffre.partage)


def test_mauvais_mot_de_passe_affiche_une_erreur(coffre):
    affichage = jouer(coffre, ["1", "nathalie", "0"], mdp="faux")
    assert any(ligne.startswith("✗") for ligne in affichage)