"""Gestion des clés des membres.

Chaque membre possède deux paires RSA 2048 bits :
  - une paire de chiffrement (RSA-OAEP) : reçoit les clés AES des fichiers ;
  - une paire de signature (RSA-PSS) : signe les fichiers.

Les clés privées restent localement dans keys/<membre>/, protégées par mot de passe.
Les clés publiques sont copiées dans shared/members/<membre>/.
"""
import re
from pathlib import Path

from cryptography.exceptions import InvalidTag

from . import crypto as c

ROLES = ("enc", "sig")
PRIVATE_PEM = {"enc": "enc.key.pem", "sig": "sig.key.pem"}
PRIVATE_SCRYPT = {"enc": "enc.key.scrypt", "sig": "sig.key.scrypt"}
PUBLIC_PEM = {"enc": "enc.pub.pem", "sig": "sig.pub.pem"}

# Seuls les caractères sûrs pour un nom de dossier sont acceptés.
MEMBER_ID_RE = re.compile(r"[A-Za-z0-9_-]{1,32}")


def _check_member_id(member_id: str) -> None:
	if not MEMBER_ID_RE.fullmatch(member_id):
		raise ValueError(
			f"identifiant de membre invalide : {member_id!r} "
			"(lettres, chiffres, '-' et '_' uniquement, 32 caractères max)"
		)


def create_member(keys_dir, shared_dir, member_id: str, password: bytes, protect: str = "pem"):
	"""Crée les quatre clés d'un membre (deux paires RSA).

	``protect`` doit être ``pem`` ou ``scrypt``.
	"""
	_check_member_id(member_id)
	if protect not in ("pem", "scrypt"):
		raise ValueError("protect doit valoir 'pem' ou 'scrypt'")

	priv_dir = Path(keys_dir) / member_id
	pub_dir = Path(shared_dir) / "members" / member_id
	if priv_dir.exists() or pub_dir.exists():
		raise FileExistsError(f"le membre {member_id} existe déjà")

	priv_dir.mkdir(parents=True)
	pub_dir.mkdir(parents=True)

	for role in ROLES:
		key = c.generate_rsa_key()
		if protect == "pem":
			private_data = c.private_pem_protected(key, password)
			private_path = priv_dir / PRIVATE_PEM[role]
		else:
			private_data = c.protect_private_key_scrypt(key, password)
			private_path = priv_dir / PRIVATE_SCRYPT[role]
		private_path.write_bytes(private_data)
		(pub_dir / PUBLIC_PEM[role]).write_bytes(c.public_pem(key.public_key()))


def load_member_keys(keys_dir, member_id: str, password: bytes):
	"""Charge les clés privées et retourne (clé de chiffrement, clé de signature).

	Lève ``PermissionError`` si le mot de passe est incorrect.
	"""
	_check_member_id(member_id)
	priv_dir = Path(keys_dir) / member_id
	if not priv_dir.is_dir():
		raise FileNotFoundError(f"clés du membre {member_id} introuvables")

	loaded = {}
	for role in ROLES:
		pem_path = priv_dir / PRIVATE_PEM[role]
		scrypt_path = priv_dir / PRIVATE_SCRYPT[role]
		try:
			if pem_path.exists():
				loaded[role] = c.load_private_pem(pem_path.read_bytes(), password)
			elif scrypt_path.exists():
				loaded[role] = c.unprotect_private_key_scrypt(scrypt_path.read_bytes(), password)
			else:
				raise FileNotFoundError(f"clé {role} du membre {member_id} absente")
		except (ValueError, InvalidTag):
			raise PermissionError("mot de passe incorrect") from None
	return loaded["enc"], loaded["sig"]


def load_public_keys(shared_dir, member_id: str):
	"""Charge les clés publiques d'un membre depuis le dossier partagé."""
	_check_member_id(member_id)
	pub_dir = Path(shared_dir) / "members" / member_id
	if not pub_dir.is_dir():
		raise FileNotFoundError(f"membre inconnu : {member_id}")
	enc_pub = c.load_public_pem((pub_dir / PUBLIC_PEM["enc"]).read_bytes())
	sig_pub = c.load_public_pem((pub_dir / PUBLIC_PEM["sig"]).read_bytes())
	return enc_pub, sig_pub


def list_members(shared_dir):
	"""Liste les identifiants des membres connus, triés."""
	members_dir = Path(shared_dir) / "members"
	if not members_dir.is_dir():
		return []
	return sorted(p.name for p in members_dir.iterdir() if p.is_dir())
