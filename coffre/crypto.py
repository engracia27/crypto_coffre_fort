"""
Primitives cryptographiques du coffre-fort.

Règle du projet : aucun algorithme n'est réimplémenté. Ce module ne fait
qu'appeler la bibliothèque `cryptography` avec les paramètres imposés
par le sujet :
  - AES-GCM : clé de 256 bits, nonce de 12 octets (aléatoire, CSPRNG)
  - RSA : clés de 2048 bits minimum, exposant public 65537
  - RSA-OAEP : SHA-256 + MGF1(SHA-256), pour chiffrer une clé AES
  - RSA-PSS : SHA-256 + MGF1(SHA-256), sel de longueur maximale
  - HMAC-SHA-256 : pour le journal des opérations
  - scrypt : dérivation de clé par mot de passe (bonus)
"""
import base64
import json
import os

from cryptography.hazmat.primitives import hashes, hmac, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

# ---------------------------------------------------------------------------
# Constantes
# ---------------------------------------------------------------------------

SHA256 = hashes.SHA256()
RSA_BITS = 2048                 # minimum imposé par le sujet
AES_KEY_BITS = 256              # AES-256, imposé par le sujet
NONCE_BYTES = 12                # taille de nonce AES-GCM recommandée
HMAC_KEY_BYTES = 32             # clé HMAC-SHA-256 de 256 bits

# Paramètres scrypt (bonus). n=2**17, r=8, p=1 correspond à environ 128 Mo
# de mémoire, recommandation courante (RFC 7914, OWASP).
SCRYPT_N = 2 ** 17
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_SALT_BYTES = 16

# Contexte (AAD) utilisé pour protéger les fichiers de clés via scrypt
KEYSTORE_AAD = b"coffre-keystore-v1"


# ---------------------------------------------------------------------------
# Encodage et représentation déterministe
# ---------------------------------------------------------------------------

def b64e(data: bytes) -> str:
	"""Bytes -> texte base64 (pour le stockage JSON)."""
	return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
	"""Texte base64 -> bytes."""
	return base64.b64decode(text)


def canonical(obj) -> bytes:
	"""
	Représentation déterministe d'un objet : c'est ce qui est signé.
	Même objet => mêmes octets, quel que soit l'ordre d'insertion des clés.
	"""
	return json.dumps(obj, sort_keys=True).encode("utf-8")


# ---------------------------------------------------------------------------
# AES-GCM : chiffrement authentifié des fichiers
# ---------------------------------------------------------------------------

def new_aes_key() -> bytes:
	"""Génère une clé AES-256 avec le générateur cryptographique de la bibliothèque."""
	return AESGCM.generate_key(bit_length=AES_KEY_BITS)


def aes_encrypt(key: bytes, plaintext: bytes, aad: bytes):
	"""
	Chiffre `plaintext` avec un nonce neuf.
	Retourne (nonce, ciphertext_avec_tag). `aad` est authentifié mais non chiffré.
	"""
	nonce = os.urandom(NONCE_BYTES)     # CSPRNG du système, jamais random
	ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
	return nonce, ciphertext


def aes_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
	"""
	Déchiffre et vérifie l'authenticité.
	Lève cryptography.exceptions.InvalidTag si le chiffré, le nonce ou l'AAD
	ont été modifiés.
	"""
	return AESGCM(key).decrypt(nonce, ciphertext, aad)


# ---------------------------------------------------------------------------
# RSA : génération, chiffrement (OAEP) et signature (PSS)
# ---------------------------------------------------------------------------

# Remplissage OAEP : ne sert qu'à chiffrer une petite clé AES, jamais un fichier.
OAEP_PADDING = padding.OAEP(
	mgf=padding.MGF1(algorithm=SHA256),
	algorithm=SHA256,
	label=None,
)


def _pss_padding() -> padding.PSS:
	# Une fonction plutôt qu'une constante : un objet padding ne doit pas être partagé.
	return padding.PSS(
		mgf=padding.MGF1(SHA256),
		salt_length=padding.PSS.MAX_LENGTH,
	)


def generate_rsa_key() -> rsa.RSAPrivateKey:
	"""Génère une paire RSA 2048 bits (la clé publique est `.public_key()`)."""
	return rsa.generate_private_key(public_exponent=65537, key_size=RSA_BITS)


def oaep_wrap(public_key, data: bytes) -> bytes:
	"""Chiffre une petite donnée (clé AES, clé HMAC) avec RSA-OAEP."""
	return public_key.encrypt(data, OAEP_PADDING)


def oaep_unwrap(private_key, data: bytes) -> bytes:
	"""Déchiffre une donnée chiffrée avec RSA-OAEP."""
	return private_key.decrypt(data, OAEP_PADDING)


def pss_sign(private_key, message: bytes) -> bytes:
	"""Signe `message` avec RSA-PSS (SHA-256)."""
	return private_key.sign(message, _pss_padding(), SHA256)


def pss_verify(public_key, signature: bytes, message: bytes) -> None:
	"""
	Vérifie une signature RSA-PSS.
	Ne retourne rien en cas de succès, lève cryptography.exceptions.InvalidSignature sinon.
	"""
	public_key.verify(signature, message, _pss_padding(), SHA256)


# ---------------------------------------------------------------------------
# Sérialisation PEM
# ---------------------------------------------------------------------------

def public_pem(public_key) -> bytes:
	"""Clé publique -> PEM (format partageable)."""
	return public_key.public_bytes(
		serialization.Encoding.PEM,
		serialization.PublicFormat.SubjectPublicKeyInfo,
	)


def load_public_pem(data: bytes):
	"""PEM -> clé publique."""
	return serialization.load_pem_public_key(data)


def private_pem_protected(private_key, password: bytes) -> bytes:
	"""
	Clé privée -> PEM chiffré par mot de passe, avec la fonction fournie
	par cryptography (BestAvailableEncryption).
	"""
	return private_key.private_bytes(
		serialization.Encoding.PEM,
		serialization.PrivateFormat.PKCS8,
		serialization.BestAvailableEncryption(password),
	)


def load_private_pem(data: bytes, password: bytes):
	"""PEM chiffré par mot de passe -> clé privée."""
	return serialization.load_pem_private_key(data, password=password)


# ---------------------------------------------------------------------------
# HMAC-SHA-256 : protection du journal
# ---------------------------------------------------------------------------

def new_hmac_key() -> bytes:
	"""Clé HMAC de 256 bits, générée avec le CSPRNG."""
	return os.urandom(HMAC_KEY_BYTES)


def hmac_tag(key: bytes, message: bytes) -> bytes:
	"""Calcule le HMAC-SHA-256 d'un message."""
	h = hmac.HMAC(key, SHA256)
	h.update(message)
	return h.finalize()


def hmac_verify(key: bytes, message: bytes, tag: bytes) -> None:
	"""
	Vérifie un HMAC-SHA-256 en temps constant.
	Lève cryptography.exceptions.InvalidSignature si le tag ne correspond pas.
	"""
	h = hmac.HMAC(key, SHA256)
	h.update(message)
	h.verify(tag)


# ---------------------------------------------------------------------------
# BONUS : scrypt pour protéger les clés privées par mot de passe
# ---------------------------------------------------------------------------

def scrypt_derive(password: bytes, salt: bytes) -> bytes:
	"""Dérive une clé AES-256 à partir d'un mot de passe et d'un sel."""
	kdf = Scrypt(salt=salt, length=32, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P)
	return kdf.derive(password)


def protect_private_key_scrypt(private_key, password: bytes) -> bytes:
	"""
	Chiffre une clé privée : scrypt(mot de passe, sel) -> clé AES-GCM.
	Format de sortie : sel (16 o) || nonce (12 o) || ciphertext+tag.
	"""
	salt = os.urandom(SCRYPT_SALT_BYTES)
	key = scrypt_derive(password, salt)
	pem = private_key.private_bytes(
		serialization.Encoding.PEM,
		serialization.PrivateFormat.PKCS8,
		serialization.NoEncryption(),
	)
	nonce, ciphertext = aes_encrypt(key, pem, aad=KEYSTORE_AAD)
	return salt + nonce + ciphertext


def unprotect_private_key_scrypt(blob: bytes, password: bytes):
	"""
	Inverse de protect_private_key_scrypt.
	Mauvais mot de passe => lève InvalidTag.
	"""
	salt = blob[:SCRYPT_SALT_BYTES]
	nonce = blob[SCRYPT_SALT_BYTES:SCRYPT_SALT_BYTES + NONCE_BYTES]
	ciphertext = blob[SCRYPT_SALT_BYTES + NONCE_BYTES:]
	key = scrypt_derive(password, salt)
	pem = aes_decrypt(key, nonce, ciphertext, aad=KEYSTORE_AAD)
	return serialization.load_pem_private_key(pem, password=None)
