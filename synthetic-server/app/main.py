from __future__ import annotations

import os
import uuid
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse

from .audit_logger import AuditLogger
from .detector import analyze_events
from .models import (
    BlockRequest,
    BlockResponse,
    DataRequest,
    LoginRequest,
    LoginResponse,
    ResetResponse,
    ResourceRequest,
    RoleRequest,
    RoleResponse,
)
from .state import (
    BLOCKED_SESSIONS,
    RESOURCES,
    ROLE_TRUST,
    ROLES,
    SESSIONS,
    USERS,
    Session,
    can_assume_role,
    get_role,
    get_user,
    has_permission,
)

DEFAULT_LOG_PATH = Path(__file__).resolve().parents[1] / "logs" / "audit.jsonl"
LOG_PATH = os.getenv("AUDIT_LOG_PATH", str(DEFAULT_LOG_PATH))
RESET_LOG_ON_START = os.getenv("RESET_LOG_ON_START", "true").lower() in {"1", "true", "yes"}
logger = AuditLogger(LOG_PATH)

# Local demo mode starts with a clean synthetic incident state. For any
# persistent/public deployment set RESET_LOG_ON_START=false.
if RESET_LOG_ON_START:
    logger.clear()

app = FastAPI(
    title="AI-IDS Synthetic Cloud Server",
    version="0.1.0",
    description=(
        "A local, intentionally synthetic cloud environment that emits "
        "CloudTrail-style audit events for authorized AI-IDS testing."
    ),
)


def require_session(session_id: str, actor: str) -> Session:
    session = SESSIONS.get(session_id)
    if session is None:
        raise HTTPException(status_code=401, detail="Unknown or expired session")
    if session_id in BLOCKED_SESSIONS:
        raise HTTPException(status_code=403, detail="Session blocked by AI-IDS response control")
    if actor not in {session.original_actor, session.active_actor}:
        raise HTTPException(status_code=403, detail="Actor does not belong to session")
    return session


def identity_for_actor(actor: str) -> tuple[str, str]:
    user = get_user(actor)
    if user:
        return user["type"], user["arn"]
    for role_name in ROLE_TRUST:
        if actor == role_name:
            return "AssumedRole", f"arn:aws:iam::111122223333:role/{role_name}"
    return "Unknown", f"arn:aws:iam::111122223333:unknown/{actor}"


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def root() -> str:
    public_path = Path(__file__).resolve().parent / "static" / "public.html"
    return public_path.read_text(encoding="utf-8")


@app.get("/console", response_class=HTMLResponse, include_in_schema=False)
def console() -> str:
    console_path = Path(__file__).resolve().parent / "static" / "console.html"
    return console_path.read_text(encoding="utf-8")


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "synthetic-cloud-server"}


@app.post("/login", response_model=LoginResponse)
def login(request: LoginRequest) -> LoginResponse:
    user = get_user(request.username)
    session_id = f"session-{uuid.uuid4().hex[:12]}"
    actor_type, actor_arn = identity_for_actor(request.username)
    result = "Success" if user else "AccessDenied"
    logger.write(
        event_source="synthetic-auth.amazonaws.com",
        event_name="ConsoleLogin",
        actor=request.username,
        actor_type=actor_type,
        actor_arn=actor_arn,
        source_ip=request.source_ip,
        region=request.region,
        resource="synthetic-auth-service",
        session_id=session_id,
        result=result,
        request_parameters={"username": request.username},
    )
    if user is None:
        raise HTTPException(status_code=401, detail="Unknown synthetic user")

    SESSIONS[session_id] = Session(
        session_id=session_id,
        original_actor=request.username,
        active_actor=request.username,
        role=user["base_role"],
        source_ip=request.source_ip,
        region=request.region,
    )
    return LoginResponse(
        session_id=session_id,
        username=request.username,
        role=user["base_role"],
        message="Synthetic login successful",
    )


@app.get("/resources")
def list_resources(request: ResourceRequest = Depends()) -> dict[str, object]:
    session = require_session(request.session_id, request.actor)
    actor_type, actor_arn = identity_for_actor(session.active_actor)
    result = "Success" if has_permission(session.role, "ListBuckets") else "AccessDenied"
    logger.write(
        event_source="synthetic-s3.amazonaws.com",
        event_name="ListBuckets",
        actor=session.active_actor,
        actor_type=actor_type,
        actor_arn=actor_arn,
        source_ip=request.source_ip,
        region=request.region,
        resource="synthetic-cloud-resources",
        session_id=request.session_id,
        result=result,
        request_parameters={},
    )
    if result != "Success":
        raise HTTPException(status_code=403, detail="Current role cannot list resources")
    return {"resources": list(RESOURCES), "actor": session.active_actor}


@app.post("/assume-role", response_model=RoleResponse)
def assume_role(request: RoleRequest) -> RoleResponse:
    session = require_session(request.session_id, request.actor)
    target_role = get_role(request.role_name)
    actor_type, actor_arn = identity_for_actor(session.active_actor)
    allowed = target_role is not None and can_assume_role(session.original_actor, request.role_name)
    result = "Success" if allowed else "AccessDenied"
    logger.write(
        event_source="synthetic-sts.amazonaws.com",
        event_name="AssumeRole",
        actor=session.active_actor,
        actor_type=actor_type,
        actor_arn=actor_arn,
        source_ip=request.source_ip,
        region=request.region,
        resource=request.role_name,
        session_id=request.session_id,
        result=result,
        request_parameters={"roleArn": request.role_name},
    )
    if not allowed:
        raise HTTPException(status_code=403, detail="Role assumption denied")

    session.active_actor = request.role_name
    session.role = request.role_name
    return RoleResponse(
        session_id=request.session_id,
        assumed_role=request.role_name,
        original_actor=session.original_actor,
        message="Synthetic role assumption successful",
    )


@app.get("/sensitive-data")
def read_sensitive_data(request: DataRequest = Depends()) -> dict[str, object]:
    session = require_session(request.session_id, request.actor)
    resource = RESOURCES.get(request.resource_name)
    actor_type, actor_arn = identity_for_actor(session.active_actor)
    allowed = resource is not None and (
        has_permission(session.role, "GetObject")
        if resource["sensitivity"] == "high"
        else has_permission(session.role, "ListBuckets")
    )
    result = "Success" if allowed else "AccessDenied"
    logger.write(
        event_source="synthetic-s3.amazonaws.com",
        event_name="GetObject",
        actor=session.active_actor,
        actor_type=actor_type,
        actor_arn=actor_arn,
        source_ip=request.source_ip,
        region=request.region,
        resource=request.resource_name,
        session_id=request.session_id,
        result=result,
        request_parameters={"bucket": request.resource_name, "key": "demo-record.txt"},
    )
    if not allowed:
        raise HTTPException(status_code=403, detail="Current role cannot read this resource")
    return {
        "resource": request.resource_name,
        "object": "demo-record.txt",
        "content": "Synthetic demonstration data only.",
        "actor": session.active_actor,
    }


@app.get("/events")
def events(limit: int = Query(default=100, ge=1, le=1000)) -> dict[str, object]:
    all_events = logger.read_all()
    return {"count": min(len(all_events), limit), "events": all_events[-limit:]}


@app.get("/analysis")
def analysis() -> dict[str, object]:
    return analyze_events(logger.read_all(), BLOCKED_SESSIONS)


@app.post("/response/block", response_model=BlockResponse)
def block_session(request: BlockRequest) -> BlockResponse:
    """Apply a human-approved block to one synthetic session."""
    if request.session_id not in SESSIONS:
        raise HTTPException(status_code=404, detail="Session not found")
    BLOCKED_SESSIONS[request.session_id] = {
        "reason": request.reason,
        "approved_by": request.approved_by,
    }
    session = SESSIONS[request.session_id]
    actor_type, actor_arn = identity_for_actor(session.active_actor)
    logger.write(
        event_source="synthetic-ids.amazonaws.com",
        event_name="BlockSession",
        actor="AI-IDS",
        actor_type="SecurityTool",
        actor_arn="arn:local:ai-ids:security-tool",
        source_ip="127.0.0.1",
        region=session.region,
        resource=request.session_id,
        session_id=request.session_id,
        result="Success",
        request_parameters={
            "target_actor": session.original_actor,
            "target_role": session.role,
            "reason": request.reason,
            "approved_by": request.approved_by,
        },
    )
    return BlockResponse(
        session_id=request.session_id,
        blocked=True,
        reason=request.reason,
        approved_by=request.approved_by,
        message="Synthetic session blocked; future session actions will be denied",
    )


@app.post("/reset", response_model=ResetResponse)
def reset() -> ResetResponse:
    SESSIONS.clear()
    BLOCKED_SESSIONS.clear()
    logger.clear()
    return ResetResponse(
        message="Synthetic server state and audit log reset",
        active_sessions=len(SESSIONS),
        log_file=str(Path(LOG_PATH)),
    )


@app.get("/synthetic-state")
def synthetic_state() -> dict[str, object]:
    return {
        "users": list(USERS),
        "roles": list(ROLES),
        "resources": RESOURCES,
        "active_sessions": len(SESSIONS),
    }
