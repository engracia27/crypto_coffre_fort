"""
Journal des opérations protégé par HMAC-SHA-256.

Fichiers partagés :
    shared/journal.jsonl            une ligne JSON par opération
    shared/hmac_keys/<membre>.bin   clé HMAC chiffrée (RSA-OAEP) pour chaque membre

Chaque ligne :
    {"entry": {"seq": n, "actor": ..., "action": ..., "target": ...,
               "version": ..., "ts": ...},
     "tag": "<b64>"}

    tag_n = HMAC(clé, tag_(n-1) || canonical(entry_n))
    tag_0 : 32 octets à zéro

Détecté : modification d'une ligne, échange ou suppression au milieu du journal,
numéros de séquence incohérents, mauvaise clé.

Limites connues :
  - quiconque possède la clé HMAC peut recalculer toute la chaîne ;
  - la suppression des dernières lignes n'est pas détectée sans ancrage externe ;
  - les fichiers hmac_keys/ ne sont pas signés : un attaquant qui peut les
    remplacer peut substituer sa propre clé.
"""
import json
import time
from pathlib import Path

from cryptography.exceptions import InvalidSignature

from . import crypto as c
from . import keystore
from .vault import IntegrityError

GENESIS = b"\x00" * 32
JOURNAL_NAME = "journal.jsonl"
HMAC_DIR = "hmac_keys"


def _journal_path(shared_dir) -> Path:
    return Path(shared_dir) / JOURNAL_NAME


def _hmac_path(shared_dir, member_id: str) -> Path:
    keystore._check_member_id(member_id)
    return Path(shared_dir) / HMAC_DIR / f"{member_id}.bin"


# ---------------------------------------------------------------------------
# Gestion de la clé HMAC
# ---------------------------------------------------------------------------

def create_hmac_key(shared_dir, members) -> bytes:
    """
    Crée la clé HMAC du coffre et la chiffre pour chaque membre initial.
    Ne peut être appelée qu'une fois, avant la création du journal.
    """
    if _journal_path(shared_dir).exists():
        raise FileExistsError("un journal existe déjà : la clé HMAC ne doit pas être recréée")
    key = c.new_hmac_key()
    for member in members:
        path = _hmac_path(shared_dir, member)
        if path.exists():
            raise FileExistsError(f"clé HMAC déjà présente pour {member}")
        path.parent.mkdir(parents=True, exist_ok=True)
        enc_pub, _ = keystore.load_public_keys(shared_dir, member)
        path.write_bytes(c.oaep_wrap(enc_pub, key))
    return key


def load_hmac_key(shared_dir, member_id: str, member_enc_key) -> bytes:
    """Déchiffre la clé HMAC pour un membre. Lève PermissionError si elle n'est pas accessible."""
    path = _hmac_path(shared_dir, member_id)
    if not path.is_file():
        raise PermissionError(f"{member_id} n'a pas accès à la clé HMAC")
    try:
        return c.oaep_unwrap(member_enc_key, path.read_bytes())
    except ValueError:
        raise PermissionError("clé privée incorrecte pour déchiffrer la clé HMAC") from None


def grant_hmac_access(shared_dir, admin_id: str, admin_enc_key, new_member: str) -> None:
    """Donne la clé HMAC à un nouveau membre, à partir de la clé déjà chiffrée pour l'admin."""
    key = load_hmac_key(shared_dir, admin_id, admin_enc_key)
    path = _hmac_path(shared_dir, new_member)
    if path.exists():
        raise ValueError(f"{new_member} a déjà la clé HMAC")
    enc_pub, _ = keystore.load_public_keys(shared_dir, new_member)
    path.write_bytes(c.oaep_wrap(enc_pub, key))


# ---------------------------------------------------------------------------
# Journal
# ---------------------------------------------------------------------------

class Journal:
    def __init__(self, shared_dir, hmac_key: bytes):
        self.path = _journal_path(shared_dir)
        self.key = hmac_key

    def _read_records(self):
        """Lit toutes les lignes du journal. Lève IntegrityError si une ligne est illisible."""
        if not self.path.exists():
            return []
        records = []
        for n, line in enumerate(self.path.read_text(encoding="utf-8").splitlines(), start=1):
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
                records.append((rec["entry"], rec["tag"]))
            except (ValueError, KeyError, TypeError):
                raise IntegrityError(f"ligne {n} : format illisible") from None
        return records

    def append(self, actor: str, action: str, target: str, version=None) -> int:
        """Ajoute une opération à la fin du journal. Retourne son numéro de séquence."""
        records = self._read_records()
        if records:
            last_entry, last_tag = records[-1]
            prev_tag = c.b64d(last_tag)
            seq = last_entry["seq"] + 1
        else:
            prev_tag = GENESIS
            seq = 1

        entry = {
            "seq": seq,
            "actor": actor,
            "action": action,
            "target": target,
            "version": version,
            "ts": int(time.time()),
        }
        tag = c.hmac_tag(self.key, prev_tag + c.canonical(entry))

        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps({"entry": entry, "tag": c.b64e(tag)}) + "\n")
        return seq

    def verify(self) -> int:
        """
        Recalcule toute la chaîne. Retourne le nombre d'entrées vérifiées.
        Lève IntegrityError au premier élément incohérent.
        """
        prev_tag = GENESIS
        count = 0
        for entry, tag_b64 in self._read_records():
            count += 1
            if entry.get("seq") != count:
                raise IntegrityError(f"ligne {count} : numéro de séquence incohérent")
            tag = c.b64d(tag_b64)
            try:
                c.hmac_verify(self.key, prev_tag + c.canonical(entry), tag)
            except InvalidSignature:
                raise IntegrityError(f"ligne {count} : journal altéré") from None
            prev_tag = tag
        return count

    def entries(self):
        """Liste des opérations, dans l'ordre (appeler verify() avant)."""
        return [entry for entry, _ in self._read_records()]