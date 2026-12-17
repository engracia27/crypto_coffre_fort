"""Tests des rôles administrateurs : création, nomination, contrôle et intégrité."""

import json
from types import SimpleNamespace

import pytest

from coffre import keystore, roles

PASSWORD = b"pw"


@pytest.fixture
def env(tmp_path):
    shared = tmp_path / "shared"
    keys = tmp_path / "keys"
    for m in ("alice", "bob", "eve"):
        keystore.create_member(keys, shared, m, PASSWORD, protect="pem")
    _, alice_sig = keystore.load_member_keys(keys, "alice", PASSWORD)
    _, bob_sig = keystore.load_member_keys(keys, "bob", PASSWORD)
    roles.create_roles(shared, "alice", alice_sig)
    return SimpleNamespace(shared=shared, alice_sig=alice_sig, bob_sig=bob_sig)


def test_creation_donne_un_admin(env):
    assert roles.current_admins(env.shared) == ["alice"]
    assert roles.version_courante(env.shared) == 1


def test_nomination_ajoute_un_admin(env):
    n = roles.set_admins(env.shared, "alice", env.alice_sig, ["alice", "bob"])
    assert n == 2
    assert roles.current_admins(env.shared) == ["alice", "bob"]


def test_admins_a_une_version_donnee(env):
    roles.set_admins(env.shared, "alice", env.alice_sig, ["alice", "bob"])
    assert roles.admins_at(env.shared, 1) == ["alice"]
    assert roles.admins_at(env.shared, 2) == ["alice", "bob"]


def test_require_admin_refuse_un_simple_membre(env):
    roles.require_admin(env.shared, "alice")
    with pytest.raises(PermissionError):
        roles.require_admin(env.shared, "eve")


def test_modification_manuelle_detectee(env):
    roles.set_admins(env.shared, "alice", env.alice_sig, ["alice", "bob"])
    path = env.shared / "roles" / "v2.json"
    entry = json.loads(path.read_text(encoding="utf-8"))
    entry["admins"] = ["alice", "bob", "eve"]  # eve s'ajoute elle-même
    path.write_text(json.dumps(entry), encoding="utf-8")
    with pytest.raises(roles.RolesIntegrityError):
        roles.version_courante(env.shared)