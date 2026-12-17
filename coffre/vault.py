"""Coffre-fort de fichiers partagés : versions chiffrées, signées, avec droits par fichier.

Organisation du dossier partagé :
    shared/files/<nom>/v1.json, v2.json, ...   une version = un fichier JSON

Droits par fichier :
    - propriétaire : créateur du fichier ; il accorde lecture et édition sur son fichier
    - éditeur : peut publier une version, sans pouvoir accorder de droits
    - lecteur : peut lire seulement
    - administrateur : accorde, retire, publie et lit tout ; il est lecteur de chaque fichier

Chaque version est signée par son signataire (author). auteur_origine garde la trace
de celui qui a écrit le contenu à l'origine, même après une réencryption.
"""

import base64
import json
import os
import re
from pathlib import Path

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import keystore, roles

FORMAT = "coffre-file-v3"
MAX_VERSIONS = 5
NONCE_BYTES = 12
FILE_NAME_RE = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9._-]{0,99}")
VERSION_RE = re.compile(r"v(\d+)\.json")
REQUIRED_FIELDS = {
    "format", "name", "version", "proprietaire", "auteur_origine", "author",
    "roles_version", "editeurs", "nonce", "ciphertext", "keys", "signature",
}

# Paramètres imposés par le sujet (identiques à crypto.py)
OAEP = padding.OAEP(
    mgf=padding.MGF1(algorithm=hashes.SHA256()),
    algorithm=hashes.SHA256(),
    label=None,
)
PSS = padding.PSS(
    mgf=padding.MGF1(algorithm=hashes.SHA256()),
    salt_length=padding.PSS.MAX_LENGTH,
)


class IntegrityError(Exception):
    """Une version ne passe pas la vérification (format, signature, droits ou déchiffrement)."""


# ---------- utilitaires ----------

def _b64e(data):
    return base64.b64encode(data).decode("ascii")


def _b64d(text):
    return base64.b64decode(text)


def _canonical(obj):
    return json.dumps(obj, sort_keys=True).encode("utf-8")


def _body(entry):
    return {k: v for k, v in entry.items() if k != "signature"}


def _check_name(name):
    if not isinstance(name, str) or not FILE_NAME_RE.fullmatch(name):
        raise ValueError(f"nom de fichier invalide : {name!r}")


def _file_dir(shared_dir, name):
    return Path(shared_dir) / "files" / name


def _version_path(shared_dir, name, n):
    return _file_dir(shared_dir, name) / f"v{n}.json"


def _versions(shared_dir, name):
    d = _file_dir(shared_dir, name)
    if not d.is_dir():
        return []
    nums = []
    for p in d.iterdir():
        m = VERSION_RE.fullmatch(p.name)
        if m:
            nums.append(int(m.group(1)))
    return sorted(nums)


def _tous_les_fichiers(shared_dir):
    base = Path(shared_dir) / "files"
    if not base.is_dir():
        return []
    return sorted(d.name for d in base.iterdir() if d.is_dir() and FILE_NAME_RE.fullmatch(d.name))


def _load_entry(shared_dir, name, n):
    path = _version_path(shared_dir, name, n)
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise IntegrityError(f"version {n} illisible : {exc}") from exc


def _write_entry(shared_dir, name, n, entry, overwrite=False):
    d = _file_dir(shared_dir, name)
    d.mkdir(parents=True, exist_ok=True)
    path = _version_path(shared_dir, name, n)
    if path.exists() and not overwrite:
        raise FileExistsError(f"version déjà présente : {path.name}")
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(entry, indent=2), encoding="utf-8")
    os.replace(tmp, path)


def _sign(entry, sig_key):
    entry["signature"] = _b64e(sig_key.sign(_canonical(_body(entry)), PSS, hashes.SHA256()))


# ---------- vérification ----------

def _auteur_autorise(shared_dir, name, entry, n):
    """L'auteur d'une version doit avoir eu le droit de publier à ce moment-là."""
    auteur = entry["author"]
    admins = roles.admins_at(shared_dir, entry["roles_version"])
    if n == 1:
        return auteur == entry["proprietaire"] or auteur in admins
    precedente = _get(shared_dir, name, n - 1)
    if precedente["proprietaire"] != entry["proprietaire"]:
        return False
    return (
        auteur == entry["proprietaire"]
        or auteur in admins
        or auteur in precedente["editeurs"]
    )


def verify_entry(shared_dir, name, entry, n):
    """Vérifie le format, la signature et les droits de l'auteur."""
    if not isinstance(entry, dict) or not REQUIRED_FIELDS <= set(entry):
        raise IntegrityError("format de version invalide")
    if entry["format"] != FORMAT or entry["name"] != name or entry["version"] != n:
        raise IntegrityError("en-tête incohérent (format, nom ou numéro de version)")
    _, author_sig_pub = keystore.load_public_keys(shared_dir, entry["author"])
    try:
        author_sig_pub.verify(
            _b64d(entry["signature"]),
            _canonical(_body(entry)),
            PSS,
            hashes.SHA256(),
        )
    except (InvalidSignature, ValueError, TypeError) as exc:
        raise IntegrityError("signature de version invalide") from exc
    if not _auteur_autorise(shared_dir, name, entry, n):
        raise IntegrityError(f"{entry['author']} n'avait pas le droit de publier la version {n}")


def _get(shared_dir, name, n):
    entry = _load_entry(shared_dir, name, n)
    verify_entry(shared_dir, name, entry, n)
    return entry


def _derniere(shared_dir, name):
    versions = _versions(shared_dir, name)
    if not versions:
        raise FileNotFoundError(f"fichier inconnu : {name}")
    return versions[-1], _get(shared_dir, name, versions[-1])


def _unwrap_key(entry, member_id, member_enc_key):
    wrapped = entry["keys"].get(member_id)
    if wrapped is None:
        raise PermissionError(f"{member_id} n'a pas accès à cette version")
    try:
        return member_enc_key.decrypt(_b64d(wrapped), OAEP)
    except ValueError as exc:
        raise PermissionError("clé privée incorrecte pour ce membre") from exc


def _dechiffrer(entry, member_id, member_enc_key, name):
    aes_key = _unwrap_key(entry, member_id, member_enc_key)
    try:
        return AESGCM(aes_key).decrypt(
            _b64d(entry["nonce"]),
            _b64d(entry["ciphertext"]),
            name.encode("utf-8"),
        )
    except InvalidTag as exc:
        raise IntegrityError("déchiffrement impossible : données altérées") from exc


def _prune(shared_dir, name, max_versions):
    for n in _versions(shared_dir, name)[:-max_versions]:
        _version_path(shared_dir, name, n).unlink()


# ---------- construction d'une version ----------

def _construire(shared_dir, name, n, data, *, proprietaire, auteur_origine,
                signataire, sig_key, lecteurs, editeurs):
    """Chiffre data et produit une version signée. Propriétaire, éditeurs et admins sont lecteurs."""
    editeurs_finaux = set(editeurs) | {proprietaire}
    lecteurs_finaux = set(lecteurs) | editeurs_finaux | set(roles.current_admins(shared_dir))

    aes_key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(NONCE_BYTES)
    ciphertext = AESGCM(aes_key).encrypt(nonce, data, name.encode("utf-8"))

    entry = {
        "format": FORMAT,
        "name": name,
        "version": n,
        "proprietaire": proprietaire,
        "auteur_origine": auteur_origine,
        "author": signataire,
        "roles_version": roles.version_courante(shared_dir),
        "editeurs": sorted(editeurs_finaux),
        "nonce": _b64e(nonce),
        "ciphertext": _b64e(ciphertext),
        "keys": {
            m: _b64e(keystore.load_public_keys(shared_dir, m)[0].encrypt(aes_key, OAEP))
            for m in sorted(lecteurs_finaux)
        },
    }
    _sign(entry, sig_key)
    return entry


def _reecrire(shared_dir, name, signataire_id, signataire_enc, signataire_sig, lecteurs, editeurs):
    """Réencrypte toutes les versions avec une nouvelle clé AES et les nouveaux droits.

    Toutes les anciennes versions sont lues et déchiffrées avant la première écriture,
    pour que leur vérification se fasse sur l'état d'origine.
    """
    anciennes = []
    for n in _versions(shared_dir, name):
        ancienne = _get(shared_dir, name, n)
        data = _dechiffrer(ancienne, signataire_id, signataire_enc, name)
        anciennes.append((n, ancienne, data))

    for n, ancienne, data in anciennes:
        nouvelle = _construire(
            shared_dir, name, n, data,
            proprietaire=ancienne["proprietaire"],
            auteur_origine=ancienne["auteur_origine"],
            signataire=signataire_id,
            sig_key=signataire_sig,
            lecteurs=lecteurs,
            editeurs=editeurs,
        )
        _write_entry(shared_dir, name, n, nouvelle, overwrite=True)


# ---------- opérations publiques ----------

def add_file(shared_dir, author_id, author_sig_key, name, data,
             lecteurs=(), editeurs=None, max_versions=MAX_VERSIONS):
    """Publie une version. Ne retire jamais de droit : seul un admin peut le faire."""
    _check_name(name)
    if not isinstance(data, bytes):
        raise TypeError("les données doivent être de type bytes")
    if max_versions < 1:
        raise ValueError("max_versions doit être au moins 1")

    admins = roles.current_admins(shared_dir)
    versions = _versions(shared_dir, name)
    if versions:
        _, precedente = _derniere(shared_dir, name)
        proprietaire = precedente["proprietaire"]
        n = versions[-1] + 1
        lecteurs_actuels = set(precedente["keys"])
        editeurs_actuels = set(precedente["editeurs"]) | {proprietaire}
        if not (author_id == proprietaire or author_id in admins or author_id in editeurs_actuels):
            raise PermissionError(f"{author_id} ne peut pas modifier {name}")
    else:
        proprietaire = author_id
        n = 1
        lecteurs_actuels = set()
        editeurs_actuels = {author_id}

    editeurs_demandes = editeurs_actuels if editeurs is None else set(editeurs) | {proprietaire}
    peut_accorder = author_id == proprietaire or author_id in admins
    ajouts = (set(lecteurs) - lecteurs_actuels) | (editeurs_demandes - editeurs_actuels)
    retraits = editeurs_actuels - editeurs_demandes
    if ajouts and not peut_accorder:
        raise PermissionError("seul le propriétaire ou un administrateur peut accorder des droits")
    if retraits and author_id not in admins:
        raise PermissionError("seul un administrateur peut retirer un droit d'édition")

    lecteurs_finaux = lecteurs_actuels | set(lecteurs) | editeurs_demandes
    entry = _construire(
        shared_dir, name, n, data,
        proprietaire=proprietaire,
        auteur_origine=author_id,
        signataire=author_id,
        sig_key=author_sig_key,
        lecteurs=lecteurs_finaux,
        editeurs=editeurs_demandes,
    )
    _write_entry(shared_dir, name, n, entry)
    _prune(shared_dir, name, max_versions)
    return n


def read_file(shared_dir, member_id, member_enc_key, name, version=None):
    """Lit une version (la dernière par défaut) après vérification de la signature et des droits."""
    _check_name(name)
    versions = _versions(shared_dir, name)
    if not versions:
        raise FileNotFoundError(f"fichier inconnu : {name}")
    n = versions[-1] if version is None else version
    if n not in versions:
        raise FileNotFoundError(f"version {n} absente pour {name}")
    entry = _get(shared_dir, name, n)
    return _dechiffrer(entry, member_id, member_enc_key, name)


def versions_accessibles(shared_dir, name, member_id):
    """Numéros des versions que ce membre peut lire (pour l'affichage de l'historique)."""
    _check_name(name)
    result = []
    for n in _versions(shared_dir, name):
        try:
            entry = _get(shared_dir, name, n)
        except (IntegrityError, FileNotFoundError):
            continue
        if member_id in entry["keys"]:
            result.append(n)
    return result


def list_files(shared_dir, member_id):
    """Liste (nom, version) des fichiers dont la dernière version est lisible par le membre."""
    base = Path(shared_dir) / "files"
    if not base.is_dir():
        return []
    result = []
    for d in sorted(base.iterdir()):
        if not d.is_dir() or not FILE_NAME_RE.fullmatch(d.name):
            continue
        for n in reversed(_versions(shared_dir, d.name)):
            try:
                entry = _get(shared_dir, d.name, n)
            except (IntegrityError, FileNotFoundError):
                continue
            if member_id in entry["keys"]:
                result.append((d.name, n))
            break
    return result


def droits(shared_dir, name):
    """Propriétaire, lecteurs et éditeurs de la dernière version."""
    _check_name(name)
    _, entry = _derniere(shared_dir, name)
    return {
        "proprietaire": entry["proprietaire"],
        "lecteurs": sorted(entry["keys"]),
        "editeurs": sorted(set(entry["editeurs"]) | {entry["proprietaire"]}),
    }


def recipients(shared_dir, name):
    """Lecteurs (triés) de la dernière version."""
    return droits(shared_dir, name)["lecteurs"]


def grant_access(shared_dir, name, signataire_id, signataire_enc, signataire_sig,
                 new_member, edition=False):
    """Accorde la lecture (et l'édition si demandé). Réservé au propriétaire et aux admins."""
    _check_name(name)
    admins = roles.current_admins(shared_dir)
    _, dern = _derniere(shared_dir, name)
    if not (signataire_id == dern["proprietaire"] or signataire_id in admins):
        raise PermissionError(f"{signataire_id} ne peut pas accorder d'accès à {name}")
    deja_lecteur = new_member in dern["keys"]
    deja_editeur = new_member in dern["editeurs"]
    if deja_lecteur and (not edition or deja_editeur):
        raise ValueError(f"{new_member} a déjà ce droit sur {name}")

    lecteurs = set(dern["keys"]) | {new_member}
    editeurs = set(dern["editeurs"]) | ({new_member} if edition else set())
    _reecrire(shared_dir, name, signataire_id, signataire_enc, signataire_sig, lecteurs, editeurs)
    return _versions(shared_dir, name)[-1]


def revoke_member(shared_dir, name, admin_id, admin_enc_key, admin_sig_key, revoked_id):
    """Retire lecture et édition à un membre, en réencryptant tout l'historique. Admin seul."""
    roles.require_admin(shared_dir, admin_id)
    _check_name(name)
    if revoked_id == admin_id:
        raise ValueError("un administrateur ne peut pas se révoquer lui-même")
    _, dern = _derniere(shared_dir, name)
    if revoked_id in roles.current_admins(shared_dir):
        raise ValueError("retirez d'abord le statut d'administrateur")
    if revoked_id == dern["proprietaire"]:
        raise ValueError("le propriétaire d'un fichier ne peut pas être révoqué")
    if revoked_id not in dern["keys"]:
        raise ValueError(f"{revoked_id} n'a pas accès à {name}")

    lecteurs = set(dern["keys"]) - {revoked_id}
    editeurs = set(dern["editeurs"]) - {revoked_id}
    _reecrire(shared_dir, name, admin_id, admin_enc_key, admin_sig_key, lecteurs, editeurs)
    return _versions(shared_dir, name)[-1]


def synchroniser_admins(shared_dir, signataire_id, signataire_enc, signataire_sig):
    """Après un changement d'administrateurs : tous les admins deviennent lecteurs de tous les fichiers."""
    roles.require_admin(shared_dir, signataire_id)
    for name in _tous_les_fichiers(shared_dir):
        _, dern = _derniere(shared_dir, name)
        _reecrire(
            shared_dir, name, signataire_id, signataire_enc, signataire_sig,
            set(dern["keys"]), set(dern["editeurs"]),
        )