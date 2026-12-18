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


def partager_initial(coffre, editeur=None):
    """Crée rapport.txt par nathalie, lisible par stephane (éditrice si demandé)."""
    s = connecte(coffre, "nathalie")
    s.ajouter("rapport.txt", b"contenu",
              vers=["stephane"], editeurs=["stephane"] if editeur else None)
    s.deconnecter()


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


def test_revocation_refuse_si_le_membre_n_a_pas_acces(coffre):
    s = connecte(coffre, "nathalie")
    s.ajouter("rapport.txt", b"contenu", vers=["donald"])
    s.deconnecter()
    affichage = jouer(coffre, ["1", "nathalie", "7", "rapport.txt", "stephane", "0"])
    assert any("n'a pas accès" in ligne and "rien à révoquer" in ligne for ligne in affichage)


def test_membre_inconnu_est_refuse(coffre):
    s = connecte(coffre, "nathalie")
    s.ajouter("rapport.txt", b"contenu", vers=["donald"])
    s.deconnecter()
    affichage = jouer(coffre, ["1", "nathalie", "6", "rapport.txt", "inconnu", "0"])
    assert any("n'existe pas dans le coffre" in ligne for ligne in affichage)


# ---------- ajouter, voir, ouvrir ----------

def test_ajouter_refuse_un_nom_deja_utilise(coffre, tmp_path):
    partager_initial(coffre)
    affichage = jouer(coffre, ["1", "nathalie", "2", "rapport.txt", "0"])
    assert any("utilisez Ouvrir" in ligne for ligne in affichage)
    assert connecte(coffre, "nathalie").historique("rapport.txt") == [1]  # rien n'a été ajouté


def test_voir_les_fichiers_accessibles(coffre):
    partager_initial(coffre)
    affichage = jouer(coffre, ["1", "stephane", "1", "0"])
    assert "  rapport.txt" in affichage


def test_ouvrir_sans_droit_d_acces_est_refuse(coffre):
    partager_initial(coffre)
    affichage = jouer(coffre, ["1", "donald", "3", "rapport.txt", "0"])
    assert any("n'avez pas accès" in ligne for ligne in affichage)


def test_ouvrir_en_lecture_seule_n_enregistre_rien(coffre, monkeypatch):
    partager_initial(coffre)
    monkeypatch.setattr(cli.ouverture, "ouvrir_avec_appli", lambda chemin: None)
    affichage = jouer(coffre, ["1", "stephane", "3", "rapport.txt", "1", "0"])
    assert any("Lecture seule" in ligne for ligne in affichage)
    assert not any("enregistré dans le coffre" in ligne for ligne in affichage)
    assert connecte(coffre, "nathalie").droits("rapport.txt")  # le fichier existe toujours
    assert len(connecte(coffre, "nathalie").historique("rapport.txt")) == 1


def test_editeur_ouvre_modifie_et_enregistre_une_nouvelle_version(coffre, monkeypatch):
    partager_initial(coffre, editeur=True)

    def modifier(chemin):          # simule l'utilisateur qui édite le fichier dans son logiciel
        chemin.write_bytes(b"modifie")

    monkeypatch.setattr(cli.ouverture, "ouvrir_avec_appli", modifier)
    affichage = jouer(coffre, ["1", "stephane", "3", "rapport.txt", "1", "0"])
    assert any("enregistré dans le coffre" in ligne for ligne in affichage)
    nathalie = connecte(coffre, "nathalie")
    assert nathalie.telecharger("rapport.txt") == b"modifie"
    assert nathalie.historique("rapport.txt") == [1, 2]


def test_editeur_ferme_sans_enregistrer_ne_change_rien(coffre, monkeypatch):
    partager_initial(coffre, editeur=True)

    def modifier(chemin):
        chemin.write_bytes(b"ignore")

    monkeypatch.setattr(cli.ouverture, "ouvrir_avec_appli", modifier)
    jouer(coffre, ["1", "stephane", "3", "rapport.txt", "2", "0"])
    assert connecte(coffre, "nathalie").telecharger("rapport.txt") == b"contenu"


def test_membre_sans_acces_ne_voit_pas_les_droits(coffre):
    """Régression : sans accès, on ne voit ni le propriétaire ni la liste des lecteurs."""
    partager_initial(coffre)
    affichage = jouer(coffre, ["1", "donald", "5", "rapport.txt", "0"])
    assert any("n'avez pas accès" in ligne for ligne in affichage)
    assert not any("propriétaire" in ligne or "lecteurs" in ligne for ligne in affichage)


def test_membre_avec_acces_voit_les_droits(coffre):
    partager_initial(coffre)
    affichage = jouer(coffre, ["1", "stephane", "5", "rapport.txt", "0"])
    assert any("propriétaire" in ligne and "nathalie" in ligne for ligne in affichage)


def test_revocation_refusee_avant_affichage_des_lecteurs(coffre):
    """Régression : un membre non admin ne voit pas la liste des lecteurs en essayant de révoquer."""
    partager_initial(coffre, editeur=True)
    affichage = jouer(coffre, ["1", "stephane", "7", "rapport.txt", "donald", "0"])
    assert any(ligne.startswith("✗") for ligne in affichage)
    assert not any("Lecteurs actuels" in ligne for ligne in affichage)


def test_membre_sans_acces_ne_voit_pas_les_lecteurs_en_revoquant(coffre):
    partager_initial(coffre)
    affichage = jouer(coffre, ["1", "donald", "7", "rapport.txt", "0"])
    assert not any("Lecteurs actuels" in ligne for ligne in affichage)
    