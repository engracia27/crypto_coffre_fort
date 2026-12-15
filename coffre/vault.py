"""
Coffre-fort : versions multiples, ajout de membres et révocation.

Organisation du dossier partagé :

    shared/
      members/<membre>/enc.pub.pem, sig.pub.pem   (keystore.py)
      files/<nom>/v1.json, v2.json, ...            (ce module)

Chaque version est un document JSON :

    {
      "format": 1,
      "name": "rapport.txt",     nom du fichier, utilisé comme AAD
      "version": 2,
      "author": "alice",         dernier membre ayant signé cette version
      "created": "2026-12-15T...",
      "nonce": "<b64>",          12 octets aléatoires
      "ciphertext": "<b64>",     AES-256-GCM, tag inclus
      "keys": {"alice": "<b64>", "bob": "<b64>"},   clé AES chiffrée RSA-OAEP par membre
      "signature": "<b64>"       RSA-PSS sur tous les champs ci-dessus
    }

Règles de sécurité :
  - chaque version a sa propre clé AES-256 : un nonce n'est jamais réutilisé ;
  - l'AAD est le nom demandé par le lecteur : renommer le dossier ou modifier
    le champ "name" fait échouer la lecture ;
  - la signature est vérifiée AVANT tout déchiffrement ;
  - une version existante n'est jamais écrasée par un ajout.

Compromis documentés :
  - seules les MAX_VERSIONS dernières versions sont conservées ;
  - après une révocation, les anciennes versions que le membre révoqué pouvait
    lire sont supprimées ; l'historique est donc réduit à ce moment-là.
"""
import binascii
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidSignature, InvalidTag

from . import crypto as c
from . import keystore

FORMAT_VERSION = 1
MAX_VERSIONS = 5   # nombre de versions conservées par fichier

# Noms autorisés : pas de séparateur de dossier, pas de "." ni "..".
FILE_NAME_RE = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9._-]{0,99}")
VERSION_RE = re.compile(r"v([1-9][0-9]*)\.json")
REQUIRED_FIELDS = {"format", "name", "version", "author", "created",
                   "nonce", "ciphertext", "keys", "signature"}


class IntegrityError(Exception):
    """Le fichier chiffré, sa signature ou ses métadonnées ont été modifiés."""


# ---------------------------------------------------------------------------
# Outils internes
# ---------------------------------------------------------------------------

def _check_file_name(name: str) -> None:
    if not FILE_NAME_RE.fullmatch(name) or name in (".", ".."):
        raise ValueError(
            f"nom de fichier invalide : {name!r} "
            "(lettres, chiffres, '.', '-' et '_' uniquement, 100 caractères max)"
        )


def _file_dir(shared_dir, name: str) -> Path:
    _check_file_name(name)
    return Path(shared_dir) / "files" / name


def _versions(shared_dir, name: str):
    """Numéros de version présents pour un fichier, triés."""
    d = _file_dir(shared_dir, name)
    if not d.is_dir():
        return []
    found = []
    for p in d.iterdir():
        m = VERSION_RE.fullmatch(p.name)
        if m:
            found.append(int(m.group(1)))
    return sorted(found)


def _aad(name: str) -> bytes:
    return name.encode("utf-8")


def _signed_part(entry: dict) -> bytes:
    """Octets signés : tous les champs sauf la signature elle-même."""
    return c.canonical({k: v for k, v in entry.items() if k != "signature"})


def _sign(entry: dict, sig_key) -> None:
    entry["signature"] = c.b64e(c.pss_sign(sig_key, _signed_part(entry)))


def _load_entry(shared_dir, name: str, version: int) -> dict:
    path = _file_dir(shared_dir, name) / f"v{version}.json"
    if not path.is_file():
        raise FileNotFoundError(f"{name} v{version} introuvable")
    try:
        entry = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise IntegrityError(f"{name} v{version} : JSON illisible") from None
    if not isinstance(entry, dict):
        raise IntegrityError(f"{name} v{version} : format inattendu")
    return entry


def _write_entry(path: Path, entry: dict) -> None:
    """Écriture atomique : fichier temporaire, puis remplacement."""
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(entry, indent=2, sort_keys=True), encoding="utf-8")
    os.replace(tmp, path)


# ---------------------------------------------------------------------------
# API publique
# ---------------------------------------------------------------------------

def add_file(shared_dir, author_id: str, author_sig_key, name: str, data: bytes,
             recipients, max_versions: int = MAX_VERSIONS) -> int:
    """
    Chiffre `data` et l'enregistre comme nouvelle version de `name`.
    L'auteur est toujours ajouté aux destinataires. Retourne le numéro de version.
    """
    _check_file_name(name)
    if max_versions < 1:
        raise ValueError("max_versions doit être au moins 1")
    members = sorted(set(recipients) | {author_id})

    enc_pubs = {m: keystore.load_public_keys(shared_dir, m)[0] for m in members}

    aes_key = c.new_aes_key()
    nonce, ciphertext = c.aes_encrypt(aes_key, data, aad=_aad(name))

    versions = _versions(shared_dir, name)
    version = versions[-1] + 1 if versions else 1

    entry = {
        "format": FORMAT_VERSION,
        "name": name,
        "version": version,
        "author": author_id,
        "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "nonce": c.b64e(nonce),
        "ciphertext": c.b64e(ciphertext),
        "keys": {m: c.b64e(c.oaep_wrap(pub, aes_key)) for m, pub in enc_pubs.items()},
    }
    _sign(entry, author_sig_key)

    d = _file_dir(shared_dir, name)
    d.mkdir(parents=True, exist_ok=True)
    target = d / f"v{version}.json"
    if target.exists():
        raise FileExistsError(f"{name} v{version} existe déjà")
    _write_entry(target, entry)

    # Élagage : on ne garde que les max_versions dernières versions
    for old in _versions(shared_dir, name)[:-max_versions]:
        (d / f"v{old}.json").unlink()

    return version


def verify_entry(shared_dir, name: str, entry: dict) -> None:
    """
    Vérifie la structure, le nom et la signature RSA-PSS d'une version.
    Lève IntegrityError si quoi que ce soit a été modifié.
    """
    if set(entry) != REQUIRED_FIELDS:
        raise IntegrityError(f"{name} : champs inattendus")
    if entry["name"] != name:
        raise IntegrityError(f"{name} : le nom enregistré ne correspond pas")
    if not isinstance(entry["keys"], dict):
        raise IntegrityError(f"{name} : liste des clés invalide")
    try:
        _, sig_pub = keystore.load_public_keys(shared_dir, entry["author"])
        c.pss_verify(sig_pub, c.b64d(entry["signature"]), _signed_part(entry))
    except (InvalidSignature, binascii.Error, ValueError, TypeError, FileNotFoundError):
        raise IntegrityError(f"{name} : signature invalide") from None


def read_file(shared_dir, member_id: str, member_enc_key, name: str, version=None) -> bytes:
    """
    Vérifie puis déchiffre une version pour `member_id`.
    version=None : dernière version.
    """
    _check_file_name(name)
    if version is None:
        versions = _versions(shared_dir, name)
        if not versions:
            raise FileNotFoundError(f"fichier inconnu : {name}")
        version = versions[-1]

    entry = _load_entry(shared_dir, name, version)
    if entry.get("version") != version:
        raise IntegrityError(f"{name} : numéro de version incohérent")

    # 1. Signature d'abord : rien n'est déchiffré sans authentification
    verify_entry(shared_dir, name, entry)

    # 2. Contrôle d'accès
    if member_id not in entry["keys"]:
        raise PermissionError(f"{member_id} n'a pas accès à {name}")

    # 3. Déchiffrement authentifié (AAD = nom demandé)
    try:
        aes_key = c.oaep_unwrap(member_enc_key, c.b64d(entry["keys"][member_id]))
        return c.aes_decrypt(aes_key, c.b64d(entry["nonce"]),
                             c.b64d(entry["ciphertext"]), aad=_aad(name))
    except (InvalidTag, ValueError, binascii.Error):
        raise IntegrityError(f"{name} : déchiffrement refusé") from None


def list_files(shared_dir, member_id: str):
    """
    Fichiers dont la dernière version est accessible à `member_id`.
    Les versions illisibles ou à signature invalide sont ignorées.
    """
    root = Path(shared_dir) / "files"
    if not root.is_dir():
        return []
    result = []
    for d in sorted(root.iterdir()):
        if not d.is_dir() or not FILE_NAME_RE.fullmatch(d.name):
            continue
        versions = _versions(shared_dir, d.name)
        if not versions:
            continue
        try:
            entry = _load_entry(shared_dir, d.name, versions[-1])
            verify_entry(shared_dir, d.name, entry)
        except (IntegrityError, FileNotFoundError):
            continue
        if member_id in entry["keys"]:
            result.append(d.name)
    return result


def grant_access(shared_dir, name: str, admin_id, admin_enc_key, admin_sig_key, new_member):
    """
    Donne accès à la dernière version à un nouveau membre, sans changer la clé AES :
    on enveloppe la même clé pour lui, puis on re-signe la version.
    """
    versions = _versions(shared_dir, name)
    if not versions:
        raise FileNotFoundError(f"fichier inconnu : {name}")
    latest = versions[-1]
    entry = _load_entry(shared_dir, name, latest)
    verify_entry(shared_dir, name, entry)

    if admin_id not in entry["keys"]:
        raise PermissionError(f"{admin_id} n'a pas accès à {name}")
    if new_member in entry["keys"]:
        raise ValueError(f"{new_member} a déjà accès à {name}")

    aes_key = c.oaep_unwrap(admin_enc_key, c.b64d(entry["keys"][admin_id]))
    new_pub, _ = keystore.load_public_keys(shared_dir, new_member)
    entry["keys"][new_member] = c.b64e(c.oaep_wrap(new_pub, aes_key))

    # Le contenu signé a changé : l'admin devient le dernier signataire
    entry["author"] = admin_id
    _sign(entry, admin_sig_key)
    _write_entry(_file_dir(shared_dir, name) / f"v{latest}.json", entry)


def revoke_member(shared_dir, name: str, admin_id, admin_enc_key, admin_sig_key, revoked_id) -> int:
    """
    Révoque un membre :
      1. nouvelle version, chiffrée avec une nouvelle clé pour les membres restants ;
      2. suppression des anciennes versions que le membre révoqué pouvait lire.
    Retourne le numéro de la nouvelle version.
    """
    versions = _versions(shared_dir, name)
    if not versions:
        raise FileNotFoundError(f"fichier inconnu : {name}")
    latest = _load_entry(shared_dir, name, versions[-1])
    verify_entry(shared_dir, name, latest)

    if revoked_id == admin_id:
        raise ValueError("un administrateur ne peut pas se révoquer lui-même")
    if revoked_id not in latest["keys"]:
        raise ValueError(f"{revoked_id} n'a pas accès à {name}")

    data = read_file(shared_dir, admin_id, admin_enc_key, name)
    remaining = [m for m in latest["keys"] if m != revoked_id]
    new_version = add_file(shared_dir, admin_id, admin_sig_key, name, data, remaining)

    d = _file_dir(shared_dir, name)
    for v in _versions(shared_dir, name):
        if v == new_version:
            continue
        old = _load_entry(shared_dir, name, v)
        if revoked_id in old.get("keys", {}):
            (d / f"v{v}.json").unlink()

    return new_version