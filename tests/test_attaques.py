"""Tests des trois attaques : chaque attaque réussit sur la version vulnérable
et échoue sur la version corrigée.

Lancer :  python -m pytest -q tests/test_attaques.py
"""

from demo import attaques


def test_nonce_fixe_revele_le_debut_du_secret():
    retrouve, attendu = attaques.attaque_nonce(attaques.chiffrer_nonce_fixe)
    assert retrouve == attendu


def test_nonce_aleatoire_resiste():
    retrouve, attendu = attaques.attaque_nonce(attaques.chiffrer_nonce_aleatoire)
    assert retrouve != attendu


def test_generateur_previsible_donne_la_cle():
    graine, clair = attaques.attaque_cle(attaques.cle_vulnerable)
    assert graine is not None
    assert clair == b"Mot de passe du serveur : cle-de-demo-2027"


def test_generateur_cryptographique_resiste():
    graine, clair = attaques.attaque_cle(attaques.cle_corrigee)
    assert graine is None
    assert clair is None


def test_membre_revoque_lit_la_version_suivante_si_la_cle_nest_pas_changee():
    clair = attaques.attaque_revocation(attaques.revocation_vulnerable)
    assert clair == b"Version 2 : donnees confidentielles apres revocation"


def test_membre_revoque_ne_lit_pas_la_version_suivante_si_la_cle_change():
    clair = attaques.attaque_revocation(attaques.revocation_corrigee)
    assert clair is None