"""Operator-only pairing. The installed daemon never creates credentials."""

import os
import secrets

from memory_proxy.guards import fields, require, sha

from . import service
from .keychain import Keychain
from .remote import projects, roles
from .remote_client import sender


def enroll_yuu(home, host, approved):
    """Run once on Yuu for an explicitly reviewed list of project roles.

    Only the returned hashes, project fingerprints and roles go to Athena.
    A partial attempt leaves a nonsecret manifest and blocks an automatic
    retry. Never rewrite an old pairing or send a credential across hosts.
    """
    config, registry = service.registry_for(home, "yuu")
    identities = projects(registry, approved)
    sender(host)
    require(isinstance(approved, list) and approved)
    secrets_by_role = []
    grants = []
    for row in approved:
        fields(row, "engine", "bank", "write", "project")
        key = secrets.token_hex(32)
        secrets_by_role.append(key)
        grants.append(dict(row, key_sha256=sha(key)))
    dict(roles(grants, identities, config["writes"]))
    target = home / "athena.json"
    attempt = home / "pairing.attempt"
    require(not os.path.lexists(target) and not os.path.lexists(attempt))
    store = Keychain()
    manifest = {"host": host, "grants": grants}
    service.create(attempt, manifest)
    for index, grant in enumerate(grants):
        store.create(host, grant, secrets_by_role[index])
    require(service.read(attempt) == manifest)
    service.create(target, manifest)
    require(service.read(target) == manifest)
    return grants
