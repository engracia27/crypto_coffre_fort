"""Administrateurs : liste signée et historisée dans shared/roles/vN.json.

Chaque version est signée par un administrateur de la version précédente.
La première version est signée par l'administrateur initial.
"""

import base64
import json
import os
import re
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

from . import keystore

FORMAT = "coffre-roles-v1"
ROLES_DIR = "roles"
VERSION_RE = re.compile(r"v(\d+)\.json")
PSS = padding.PSS(
    mgf=padding.MGF1(algorithm=hashes.SHA256()),
    salt_length=padding.PSS.MAX_LENGTH,
)


class RolesIntegrityError(Exception):
    """La chaîne des rôles est incohérente ou une signature est invalide."""


def _dir(shared_dir):
    return Path(shared_dir) / ROLES_DIR


def _canonical(obj):
    return json.dumps(obj, sort_keys=True).encode("utf-8")


def _body(rec):
    return {k: v for k, v in rec.items() if k != "signature"}


def _versions(shared_dir):
    d = _dir(shared_dir)
    if not d.is_dir():
        return []
    nums = []
    for p in d.iterdir():
        m = VERSION_RE.fullmatch(p.name)
        if m:
            nums.append(int(m.group(1)))
    return sorted(nums)


def _count_versions(shared_dir):
    nums = _versions(shared_dir)
    if nums != list(range(1, len(nums) + 1)):
        raise RolesIntegrityError("versions de rôles manquantes ou en désordre")
    return len(nums)


def _load(shared_dir, n):
    path = _dir(shared_dir) / f"v{n}.json"
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise RolesIntegrityError(f"version de rôles {n} illisible") from exc


def _verify_signature(shared_dir, rec):
    try:
        _, sig_pub = keystore.load_public_keys(shared_dir, rec["signer"])
    except FileNotFoundError as exc:
        raise RolesIntegrityError(f"signataire inconnu : {rec['signer']}") from exc
    try:
        sig_pub.verify(
            base64.b64decode(rec["signature"]),
            _canonical(_body(rec)),
            PSS,
            hashes.SHA256(),
        )
    except (InvalidSignature, ValueError, TypeError) as exc:
        raise RolesIntegrityError("signature de rôles invalide") from exc


def _verify_chain(shared_dir):
    """Vérifie toutes les versions et renvoie la dernière."""
    n = _count_versions(shared_dir)
    if n == 0:
        raise RolesIntegrityError("aucun rôle défini : initialiser le coffre")
    prev_admins = None
    rec = None
    for i in range(1, n + 1):
        rec = _load(shared_dir, i)
        if (
            rec.get("format") != FORMAT
            or rec.get("version") != i
            or not isinstance(rec.get("admins"), list)
            or rec["admins"] != sorted(set(rec["admins"]))
            or "signer" not in rec
            or "signature" not in rec
        ):
            raise RolesIntegrityError(f"version de rôles {i} invalide")
        if i == 1:
            if rec["admins"] != [rec["signer"]]:
                raise RolesIntegrityError(
                    "la première version doit être signée par l'unique administrateur initial"
                )
        elif rec["signer"] not in prev_admins:
            raise RolesIntegrityError(f"version {i} signée par un non-administrateur")
        _verify_signature(shared_dir, rec)
        prev_admins = rec["admins"]
    return rec


def _write(shared_dir, rec, sig_key):
    d = _dir(shared_dir)
    d.mkdir(parents=True, exist_ok=True)
    path = d / f"v{rec['version']}.json"
    if path.exists():
        raise FileExistsError(f"version de rôles déjà présente : {path.name}")
    rec["signature"] = base64.b64encode(
        sig_key.sign(_canonical(_body(rec)), PSS, hashes.SHA256())
    ).decode("ascii")
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(rec, indent=2), encoding="utf-8")
    os.replace(tmp, path)


# ---------- API publique ----------

def create_roles(shared_dir, admin_id, admin_sig_key):
    """Crée la version 1 : l'administrateur initial est le seul admin."""
    if _versions(shared_dir):
        raise FileExistsError("les rôles sont déjà créés")
    rec = {"format": FORMAT, "version": 1, "admins": [admin_id], "signer": admin_id}
    _write(shared_dir, rec, admin_sig_key)
    return 1


def current_admins(shared_dir):
    return list(_verify_chain(shared_dir)["admins"])


def version_courante(shared_dir):
    """Numéro de la dernière version des rôles (après vérification de la chaîne)."""
    _verify_chain(shared_dir)
    return _count_versions(shared_dir)


def admins_at(shared_dir, n):
    """Administrateurs tels qu'ils étaient dans la version n des rôles."""
    _verify_chain(shared_dir)
    if not 1 <= n <= _count_versions(shared_dir):
        raise RolesIntegrityError(f"version de rôles {n} inconnue")
    return list(_load(shared_dir, n)["admins"])


def require_admin(shared_dir, member_id):
    if member_id not in current_admins(shared_dir):
        raise PermissionError(f"{member_id} n'est pas administrateur")


def set_admins(shared_dir, signer_id, signer_sig_key, new_admins):
    """Remplace la liste des administrateurs. Seul un admin actuel peut le faire,
    et il ne peut pas se retirer lui-même."""
    require_admin(shared_dir, signer_id)
    new = sorted(set(new_admins))
    if not new:
        raise ValueError("il faut au moins un administrateur")
    if signer_id not in new:
        raise ValueError("un administrateur ne peut pas se retirer lui-même")
    for m in new:
        keystore.load_public_keys(shared_dir, m)  # lève une erreur si le membre est inconnu
    n = _count_versions(shared_dir) + 1
    rec = {"format": FORMAT, "version": n, "admins": new, "signer": signer_id}
    _write(shared_dir, rec, signer_sig_key)
    return n