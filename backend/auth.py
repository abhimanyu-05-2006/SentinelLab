from __future__ import annotations

import hashlib
import hmac
import os
import secrets
from enum import Enum
from typing import Dict, List


class UserRole(str, Enum):
    AI_ENGINEER = "AI_ENGINEER"
    SECURITY_REVIEWER = "SECURITY_REVIEWER"
    AI_PRODUCT_MANAGER = "AI_PRODUCT_MANAGER"
    ADMINISTRATOR = "ADMINISTRATOR"


ROLE_PERMISSIONS: Dict[UserRole, List[str]] = {
    UserRole.AI_ENGINEER: [
        "overview:view",
        "playground:run",
        "agents:manage",
        "experiments:run",
        "experiments:view_own",
        "corpus:view",
        "corpus:manage",
        "defenses:view",
        "analytics:view",
        "reports:export",
        "audit_logs:view_own",
    ],
    UserRole.SECURITY_REVIEWER: [
        "overview:view",
        "experiments:view_all",
        "corpus:view",
        "defenses:view",
        "approvals:view",
        "approvals:decide",
        "analytics:view",
        "reports:export",
        "audit_logs:view_all",
    ],
    UserRole.AI_PRODUCT_MANAGER: [
        "overview:view",
        "experiments:view_all",
        "corpus:view",
        "defenses:view",
        "analytics:view",
        "reports:export",
    ],
    UserRole.ADMINISTRATOR: [
        "overview:view",
        "playground:run",
        "agents:manage",
        "experiments:run",
        "experiments:view_own",
        "experiments:view_all",
        "corpus:view",
        "corpus:manage",
        "defenses:view",
        "defenses:configure",
        "approvals:view",
        "approvals:decide",
        "analytics:view",
        "reports:export",
        "audit_logs:view_all",
        "audit_logs:view_own",
        "team:manage",
        "settings:manage",
        "system_health:view",
    ],
}

_SESSION_SECRET = os.environ.get("SENTINELLAB_SESSION_SECRET") or secrets.token_hex(32)


def has_permission(role: UserRole, permission: str) -> bool:
    return permission in ROLE_PERMISSIONS.get(role, [])


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    derived = hashlib.scrypt(password.encode("utf-8"), salt=salt.encode("utf-8"), n=16384, r=8, p=1, dklen=64)
    return f"{salt}:{derived.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    parts = stored_hash.split(":")
    if len(parts) != 2:
        return False
    salt, expected_hex = parts
    derived = hashlib.scrypt(password.encode("utf-8"), salt=salt.encode("utf-8"), n=16384, r=8, p=1, dklen=64)
    return hmac.compare_digest(derived, bytes.fromhex(expected_hex))


def hash_token(raw_token: str) -> str:
    return hmac.new(_SESSION_SECRET.encode("utf-8"), raw_token.encode("utf-8"), hashlib.sha256).hexdigest()
