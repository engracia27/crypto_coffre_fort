"""Trois attaques démontrées sur des versions volontairement vulnérables, puis leur correction.

Lancer :  python -m demo.attaques

Ce module n'est pas utilisé par le coffre. Il illustre, sur les primitives seules,
les erreurs à ne pas commettre. Chaque attaque a une version vulnérable (la mauvaise
pratique) et une version corrigée (celle qui est utilisée dans le coffre).
"""

import os
import random
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

OAEP = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
TAILLE_TAG = 16  # AESGCM.encrypt renvoie texte chiffré + étiquette de 16 octets


# ---------------------------------------------------------------------------
# Attaque 1 : réutilisation du nonce AES-GCM
# ---------------------------------------------------------------------------

def chiffrer_nonce_fixe(cle, clair, nom):
    """VULNÉRABLE : le nonce est toujours le même pour une clé donnée."""
    nonce = b"\x00" * 12
    sortie = AESGCM(cle).encrypt(nonce, clair, nom.encode("utf-8"))
    return sortie[:-TAILLE_TAG]  # on ne garde que le texte chiffré pour la démonstration


def chiffrer_nonce_aleatoire(cle, clair, nom):
    """CORRIGÉE : un nonce aléatoire de 12 octets à chaque chiffrement."""
    nonce = os.urandom(12)
    sortie = AESGCM(cle).encrypt(nonce, clair, nom.encode("utf-8"))
    return sortie[:-TAILLE_TAG]


def attaque_nonce(chiffrer):
    """Retrouve le début d'un secret à partir de deux textes chiffrés avec la même clé.

    L'attaquant connaît le début du premier message (un en-tête de document, par exemple).
    Renvoie (ce que l'attaquant retrouve, la vraie valeur) pour comparaison.
    """
    cle = AESGCM.generate_key(bit_length=256)
    connu = b"Document interne. Objet : "
    secret = b"Salaire du directeur : 185000 euros"
    c1 = chiffrer(cle, connu, "note.txt")
    c2 = chiffrer(cle, secret, "note.txt")

    n = min(len(connu), len(secret))
    # Le texte chiffré est le clair XOR un flux de clés. Pour une même clé et un même nonce,
    # le flux est identique : c1 XOR connu donne le flux, et c2 XOR flux donne le secret.
    flux = bytes(a ^ b for a, b in zip(c1[:n], connu[:n]))
    retrouve = bytes(a ^ b for a, b in zip(c2[:n], flux))
    return retrouve, secret[:n]


# ---------------------------------------------------------------------------
# Attaque 2 : clé générée avec un générateur prévisible
# ---------------------------------------------------------------------------

DATE_CREATION = 1765000000  # horodatage (en secondes) qui sert de graine à la version vulnérable


def cle_vulnerable(graine):
    """VULNÉRABLE : générateur pseudo-aléatoire, initialisé avec une graine prévisible."""
    return random.Random(graine).randbytes(32)


def cle_corrigee(_graine):
    """CORRIGÉE : générateur cryptographique du système, la graine est ignorée."""
    return secrets.token_bytes(32)


def attaque_cle(generer):
    """Retrouve le secret en essayant toutes les graines de la fenêtre de création (une heure).

    L'attaquant connaît le nonce et le texte chiffré, et sait à peu près quand le fichier
    a été créé. Une clé correcte est reconnue par l'étiquette GCM.
    Renvoie (graine trouvée ou None, clair retrouvé ou None).
    """
    secret = b"Mot de passe du serveur : cle-de-demo-2027"
    nom = "serveur.txt"
    nonce = os.urandom(12)
    ct = AESGCM(generer(DATE_CREATION)).encrypt(nonce, secret, nom.encode("utf-8"))

    for candidat in range(DATE_CREATION - 1800, DATE_CREATION + 1800):
        try:
            clair = AESGCM(generer(candidat)).decrypt(nonce, ct, nom.encode("utf-8"))
            return candidat, clair
        except InvalidTag:
            continue
    return None, None


# ---------------------------------------------------------------------------
# Attaque 3 : révocation oubliée
# ---------------------------------------------------------------------------

def generer_cle_rsa():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def envelopper(cle_aes, cle_publique):
    return cle_publique.encrypt(cle_aes, OAEP)


def deballer(enveloppe, cle_privee):
    return cle_privee.decrypt(enveloppe, OAEP)


def revocation_vulnerable(cle_v1, cle_admin_publique, clair_v2):
    """VULNÉRABLE : on retire l'enveloppe du membre révoqué, mais la clé AES ne change pas."""
    nonce = os.urandom(12)
    ct = AESGCM(cle_v1).encrypt(nonce, clair_v2, b"rapport")
    return nonce, ct


def revocation_corrigee(_cle_v1, cle_admin_publique, clair_v2):
    """CORRIGÉE : nouvelle clé AES pour la version 2, enveloppée seulement pour l'administrateur."""
    cle_v2 = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    ct = AESGCM(cle_v2).encrypt(nonce, clair_v2, b"rapport")
    return nonce, ct


def attaque_revocation(revoquer):
    """Le membre B lit la version 1, puis est révoqué. Il tente de lire la version 2.

    Renvoie le clair de la version 2 si l'attaque réussit, sinon None.
    """
    admin = generer_cle_rsa()
    membre_b = generer_cle_rsa()

    cle_v1 = AESGCM.generate_key(bit_length=256)
    enveloppe_b = envelopper(cle_v1, membre_b.public_key())
    # B a légitimement déchiffré la version 1 : il connaît donc la clé AES de la version 1.
    cle_connue_de_b = deballer(enveloppe_b, membre_b)

    # Révocation de B : l'administrateur publie la version 2.
    clair_v2 = b"Version 2 : donnees confidentielles apres revocation"
    nonce2, ct2 = revoquer(cle_v1, admin.public_key(), clair_v2)

    # B réutilise la clé qu'il connaît.
    try:
        return AESGCM(cle_connue_de_b).decrypt(nonce2, ct2, b"rapport")
    except InvalidTag:
        return None


# ---------------------------------------------------------------------------
# Affichage
# ---------------------------------------------------------------------------

def _titre(texte):
    print()
    print("=" * 70)
    print(texte)
    print("=" * 70)


def main():
    _titre("Attaque 1 : réutilisation du nonce AES-GCM")
    retrouve, attendu = attaque_nonce(chiffrer_nonce_fixe)
    print(f"Version vulnérable (nonce fixe)  : retrouvé = {retrouve.decode('utf-8', 'replace')!r}")
    print("  -> attaque réussie" if retrouve == attendu else "  -> attaque échouée")
    retrouve, attendu = attaque_nonce(chiffrer_nonce_aleatoire)
    print(f"Version corrigée (nonce aléatoire): retrouvé = {retrouve!r}")
    print("  -> attaque échouée" if retrouve != attendu else "  -> attaque réussie (anormal)")

    _titre("Attaque 2 : clé générée avec un générateur prévisible")
    graine, clair = attaque_cle(cle_vulnerable)
    if clair is not None:
        print(f"Version vulnérable (random, graine connue) : graine retrouvée = {graine}")
        print(f"  secret déchiffré : {clair.decode('utf-8')}")
    else:
        print("Version vulnérable : aucune graine trouvée (anormal)")
    graine, clair = attaque_cle(cle_corrigee)
    print("Version corrigée (secrets/os.urandom)     : " +
          ("aucune clé trouvée dans la fenêtre -> attaque échouée" if clair is None
           else "clé trouvée (anormal)"))

    _titre("Attaque 3 : révocation oubliée")
    clair = attaque_revocation(revocation_vulnerable)
    if clair is not None:
        print("Version vulnérable : le membre révoqué lit la version 2 :")
        print(f"  {clair.decode('utf-8')}")
    else:
        print("Version vulnérable : le membre révoqué ne lit rien (anormal)")
    clair = attaque_revocation(revocation_corrigee)
    print("Version corrigée   : " +
          ("le membre révoqué ne peut pas lire la version 2 -> attaque échouée" if clair is None
           else "le membre lit la version 2 (anormal)"))
    print()


if __name__ == "__main__":
    main()