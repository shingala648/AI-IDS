from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    source_ip: str = Field(default="198.51.100.10", min_length=1, max_length=64)
    region: str = Field(default="us-east-1", min_length=1, max_length=32)


class LoginResponse(BaseModel):
    session_id: str
    username: str
    role: str
    message: str


class RoleRequest(BaseModel):
    actor: str = Field(min_length=1, max_length=64)
    role_name: str = Field(min_length=1, max_length=64)
    source_ip: str = Field(default="198.51.100.10", min_length=1, max_length=64)
    session_id: str = Field(min_length=1, max_length=128)
    region: str = Field(default="us-east-1", min_length=1, max_length=32)


class RoleResponse(BaseModel):
    session_id: str
    assumed_role: str
    original_actor: str
    message: str


class ResourceRequest(BaseModel):
    actor: str = Field(min_length=1, max_length=64)
    source_ip: str = Field(default="198.51.100.10", min_length=1, max_length=64)
    session_id: str = Field(min_length=1, max_length=128)
    region: str = Field(default="us-east-1", min_length=1, max_length=32)


class DataRequest(ResourceRequest):
    resource_name: str = Field(default="sensitive-data-bucket", min_length=1, max_length=128)


class SyntheticEvent(BaseModel):
    event_id: str
    event_time: str
    event_source: str
    event_name: str
    user_identity: dict[str, Any]
    source_ip: str
    aws_region: str
    request_parameters: dict[str, Any]
    resource: str
    response_status: str
    session_id: str
    synthetic: bool = True


class ResetResponse(BaseModel):
    message: str
    active_sessions: int
    log_file: str


class BlockRequest(BaseModel):
    session_id: str = Field(min_length=1, max_length=128)
    reason: str = Field(default="Approved by console operator", min_length=1, max_length=256)
    approved_by: str = Field(default="console-operator", min_length=1, max_length=128)


class BlockResponse(BaseModel):
    session_id: str
    blocked: bool
    reason: str
    approved_by: str
    message: str
