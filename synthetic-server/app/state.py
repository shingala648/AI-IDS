from __future__ import annotations

from dataclasses import dataclass
from typing import Any


USERS: dict[str, dict[str, Any]] = {
    "analyst-user": {
        "type": "IAMUser",
        "arn": "arn:aws:iam::111122223333:user/analyst-user",
        "base_role": "AnalystRole",
    },
    "admin-user": {
        "type": "IAMUser",
        "arn": "arn:aws:iam::111122223333:user/admin-user",
        "base_role": "AdminRole",
    },
    "backup-service": {
        "type": "AWSService",
        "arn": "arn:aws:iam::111122223333:role/BackupServiceRole",
        "base_role": "BackupServiceRole",
    },
}

ROLES: dict[str, dict[str, Any]] = {
    "AnalystRole": {"permissions": ["ListBuckets"]},
    "AdminRole": {"permissions": ["ListBuckets", "GetObject"]},
    "BackupServiceRole": {"permissions": ["ListBuckets", "GetObject"]},
}

# Deliberately weak trust configuration for the demo scenario. This lets
# analyst-user assume AdminRole so the detector can observe the full chain.
ROLE_TRUST: dict[str, list[str]] = {
    "AdminRole": ["analyst-user", "admin-user"],
    "BackupServiceRole": ["backup-service"],
}

RESOURCES: dict[str, dict[str, Any]] = {
    "public-bucket": {"type": "S3Bucket", "sensitivity": "low"},
    "backup-bucket": {"type": "S3Bucket", "sensitivity": "medium"},
    "sensitive-data-bucket": {"type": "S3Bucket", "sensitivity": "high"},
}


@dataclass
class Session:
    session_id: str
    original_actor: str
    active_actor: str
    role: str
    source_ip: str
    region: str


SESSIONS: dict[str, Session] = {}
BLOCKED_SESSIONS: dict[str, dict[str, str]] = {}


def get_user(username: str) -> dict[str, Any] | None:
    return USERS.get(username)


def get_role(role_name: str) -> dict[str, Any] | None:
    return ROLES.get(role_name)


def has_permission(role_name: str, permission: str) -> bool:
    role = get_role(role_name)
    return bool(role and permission in role["permissions"])


def can_assume_role(actor: str, role_name: str) -> bool:
    return actor in ROLE_TRUST.get(role_name, [])
