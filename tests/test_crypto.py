import pytest
from cryptography.exceptions import InvalidSignature, InvalidTag

from coffre import crypto as c


def test_aes_roundtrip():
	key = c.new_aes_key()
	assert len(key) == 32  # 256 bits
	nonce, ct = c.aes_encrypt(key, b"message", aad=b"nom.txt")
	assert len(nonce) == 12
	assert c.aes_decrypt(key, nonce, ct, aad=b"nom.txt") == b"message"


def test_aes_aad_modifiee_echoue():
	key = c.new_aes_key()
	nonce, ct = c.aes_encrypt(key, b"message", aad=b"nom.txt")
	with pytest.raises(InvalidTag):
		c.aes_decrypt(key, nonce, ct, aad=b"autre.txt")


def test_aes_chiffre_modifie_echoue():
	key = c.new_aes_key()
	nonce, ct = c.aes_encrypt(key, b"message", aad=b"nom.txt")
	altere = bytes([ct[0] ^ 1]) + ct[1:]  # on modifie un seul bit
	with pytest.raises(InvalidTag):
		c.aes_decrypt(key, nonce, altere, aad=b"nom.txt")


def test_nonces_differents():
	key = c.new_aes_key()
	n1, _ = c.aes_encrypt(key, b"x", aad=b"")
	n2, _ = c.aes_encrypt(key, b"x", aad=b"")
	assert n1 != n2


def test_oaep_roundtrip():
	priv = c.generate_rsa_key()
	wrapped = c.oaep_wrap(priv.public_key(), b"cle-aes-de-32-octets-aleatoires!")
	assert c.oaep_unwrap(priv, wrapped) == b"cle-aes-de-32-octets-aleatoires!"


def test_pss_signature_valide_et_alteree():
	priv = c.generate_rsa_key()
	msg = b"donnees a signer"
	sig = c.pss_sign(priv, msg)
	c.pss_verify(priv.public_key(), sig, msg)  # ne doit rien lever
	with pytest.raises(InvalidSignature):
		c.pss_verify(priv.public_key(), sig, msg + b"!")


def test_canonical_deterministe():
	a = {"b": 1, "a": [1, 2], "c": "x"}
	b = {"c": "x", "a": [1, 2], "b": 1}
	assert c.canonical(a) == c.canonical(b)


def test_pem_protege_roundtrip():
	priv = c.generate_rsa_key()
	pem = c.private_pem_protected(priv, b"motdepasse")
	recharge = c.load_private_pem(pem, b"motdepasse")
	assert recharge.public_key().public_numbers() == priv.public_key().public_numbers()


def test_hmac_roundtrip_et_alteration():
	key = c.new_hmac_key()
	tag = c.hmac_tag(key, b"entree du journal")
	c.hmac_verify(key, b"entree du journal", tag)
	with pytest.raises(InvalidSignature):
		c.hmac_verify(key, b"entree modifiee", tag)


def test_scrypt_protection_roundtrip():
	priv = c.generate_rsa_key()
	blob = c.protect_private_key_scrypt(priv, b"motdepasse")
	recharge = c.unprotect_private_key_scrypt(blob, b"motdepasse")
	assert recharge.public_key().public_numbers() == priv.public_key().public_numbers()


def test_scrypt_mauvais_mot_de_passe():
	priv = c.generate_rsa_key()
	blob = c.protect_private_key_scrypt(priv, b"bon")
	with pytest.raises(InvalidTag):
		c.unprotect_private_key_scrypt(blob, b"mauvais")
