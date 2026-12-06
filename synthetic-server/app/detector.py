from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
from typing import Any


SUSPICIOUS_IP_PREFIXES = ("203.0.113.",)
SENSITIVE_RESOURCES = {"sensitive-data-bucket"}
ATTACK_SEQUENCE = ["ConsoleLogin", "ListBuckets", "AssumeRole", "GetObject"]


def _event_time(event: dict[str, Any]) -> datetime:
    value = str(event.get("event_time", ""))
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return datetime.min.replace(tzinfo=timezone.utc)


def _identity(event: dict[str, Any]) -> str:
    identity = event.get("user_identity", {})
    return str(identity.get("principal_id", "unknown"))


def _event_score(event: dict[str, Any]) -> tuple[int, list[str]]:
    name = event.get("event_name")
    resource = event.get("resource")
    result = str(event.get("response_status", "")).lower()
    source_ip = str(event.get("source_ip", ""))
    score = 0
    reasons: list[str] = []

    if name == "ConsoleLogin" and source_ip.startswith(SUSPICIOUS_IP_PREFIXES):
        score += 20
        reasons.append("Login came from an unusual synthetic source IP")
    elif name == "ConsoleLogin" and result == "accessdenied":
        score += 8
        reasons.append("Login attempt was denied")

    if name in {"ListBuckets", "DescribeInstances", "ListResources"}:
        if source_ip.startswith(SUSPICIOUS_IP_PREFIXES):
            score += 10
            reasons.append("Cloud resource discovery activity from a suspicious source")

    if name == "AssumeRole":
        if resource == "AdminRole" and result == "success":
            score += 30
            reasons.append("Successful assumption of a privileged role")
        elif result == "accessdenied":
            score += 8
            reasons.append("Attempted role assumption was denied")
        else:
            score += 10
            reasons.append("Role assumption activity")

    if name == "GetObject":
        if resource in SENSITIVE_RESOURCES and result == "success":
            score += 30
            reasons.append("Successful access to a sensitive resource")
        elif resource in SENSITIVE_RESOURCES and result == "accessdenied":
            score += 8
            reasons.append("Attempted access to a sensitive resource was denied")
        elif source_ip.startswith(SUSPICIOUS_IP_PREFIXES):
            score += 3
            reasons.append("Object access activity from a suspicious source")

    if name in {"StopLogging", "DeleteTrail"}:
        score += 35
        reasons.append("Cloud audit logging tampering activity")

    if name in {"CreateAccessKey", "AttachUserPolicy", "PutUserPolicy"}:
        score += 25
        reasons.append("Identity persistence or privilege-policy activity")

    return score, reasons


def _severity(score: int) -> str:
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 30:
        return "medium"
    if score > 0:
        return "low"
    return "clear"


def _attack_type(event_names: set[str], sequence_found: bool, score: int) -> str:
    if score == 0:
        return "No active threat"
    if sequence_found:
        return "IAM role abuse"
    if "StopLogging" in event_names or "DeleteTrail" in event_names:
        return "CloudTrail tampering"
    if "GetObject" in event_names:
        return "Sensitive data access"
    if "AssumeRole" in event_names:
        return "Role assumption activity"
    if "ConsoleLogin" in event_names:
        return "Suspicious login activity"
    return "Suspicious cloud activity"


def _timeline_entry(event: dict[str, Any], score: int, reasons: list[str]) -> dict[str, Any]:
    return {
        "event_id": event.get("event_id", "unknown"),
        "event_time": event.get("event_time", "unknown"),
        "event_name": event.get("event_name", "unknown"),
        "actor": _identity(event),
        "resource": event.get("resource", "unknown"),
        "source_ip": event.get("source_ip", "unknown"),
        "result": event.get("response_status", "unknown"),
        "score": score,
        "reasons": reasons,
        "suspicious": score > 0,
    }


def _analyze_session(
    session_id: str,
    events: list[dict[str, Any]],
    blocked_sessions: dict[str, dict[str, str]] | None = None,
) -> dict[str, Any]:
    ordered = sorted(events, key=_event_time)
    event_names = {str(event.get("event_name")) for event in ordered}
    sequence_index = 0
    for event in ordered:
        if event.get("event_name") == ATTACK_SEQUENCE[sequence_index]:
            sequence_index += 1
            if sequence_index == len(ATTACK_SEQUENCE):
                break
    sequence_found = sequence_index == len(ATTACK_SEQUENCE)

    timeline: list[dict[str, Any]] = []
    score = 0
    for event in ordered:
        event_score, reasons = _event_score(event)
        timeline.append(_timeline_entry(event, event_score, reasons))
        score += event_score

    if sequence_found:
        score += 10
        sequence_reason = "Known IAM role-abuse sequence was reconstructed"
        for entry in timeline:
            if entry["suspicious"]:
                entry["reasons"].append(sequence_reason)

    score = min(score, 100)
    severity = _severity(score)
    event_names_ordered = [str(event.get("event_name")) for event in ordered]
    first_actor = _identity(ordered[0]) if ordered else "unknown"
    role_event = next((event for event in ordered if event.get("event_name") == "AssumeRole"), None)
    data_event = next((event for event in ordered if event.get("event_name") == "GetObject"), None)
    path = [first_actor]
    if role_event:
        path.append(str(role_event.get("resource", "unknown-role")))
    if data_event:
        path.append(str(data_event.get("resource", "unknown-resource")))

    suspicious_count = sum(1 for item in timeline if item["suspicious"])
    attack_type = _attack_type(event_names, sequence_found, score)
    if sequence_found:
        summary = (
            "A suspicious session performed resource discovery, assumed AdminRole, "
            "and successfully accessed sensitive-data-bucket."
        )
        what_happened = [
            "The session started from the synthetic suspicious IP 203.0.113.20.",
            "The identity enumerated available cloud resources.",
            "The identity moved into the privileged AdminRole.",
            "The privileged role read an object from sensitive-data-bucket.",
        ]
        impact = [
            "AdminRole was successfully obtained.",
            "A high-sensitivity synthetic resource was accessed.",
            "The logs prove access, but do not prove data exfiltration.",
        ]
        recommended_action = {
            "title": "Block this session",
            "reason": "Stop further actions from the suspicious identity and session.",
            "requires_human_approval": True,
        }
    elif score > 0:
        summary = "Suspicious cloud activity was detected in the synthetic environment."
        what_happened = ["One or more events matched explainable detection rules."]
        impact = ["The available evidence is insufficient to prove the full attack chain."]
        recommended_action = {
            "title": "Review the evidence",
            "reason": "Confirm the activity before applying a response control.",
            "requires_human_approval": True,
        }
    else:
        summary = "No suspicious activity was detected in this session."
        what_happened = ["The available events did not match an active threat rule."]
        impact = ["No impact was identified by the MVP detector."]
        recommended_action = {
            "title": "No action required",
            "reason": "Continue monitoring the synthetic environment.",
            "requires_human_approval": False,
        }

    block_info = (blocked_sessions or {}).get(session_id)
    active_risk_score = 0 if block_info else score
    active_severity = "blocked" if block_info else severity
    return {
        "session_id": session_id,
        "blocked": block_info is not None,
        "block_info": block_info,
        "alert_status": "BLOCKED" if block_info else ("ALERT" if score >= 30 else "CLEAR"),
        "risk_score": active_risk_score,
        "historical_risk_score": score,
        "severity": active_severity,
        "attack_type": attack_type,
        "summary": summary,
        "what_happened": what_happened,
        "impact": impact,
        "recommended_action": recommended_action,
        "sequence_found": sequence_found,
        "sequence": event_names_ordered,
        "attack_path": path,
        "timeline": timeline,
        "evidence": [
            {
                "event_id": item["event_id"],
                "event_name": item["event_name"],
                "reasons": item["reasons"],
                "score": item["score"],
            }
            for item in timeline
            if item["suspicious"]
        ],
    }


def analyze_events(
    events: list[dict[str, Any]],
    blocked_sessions: dict[str, dict[str, str]] | None = None,
) -> dict[str, Any]:
    """Analyze synthetic audit events and return an explainable dashboard payload."""
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for event in events:
        grouped[str(event.get("session_id", "unknown-session"))].append(event)

    analyses = [
        _analyze_session(session_id, session_events, blocked_sessions)
        for session_id, session_events in grouped.items()
    ]
    best = max(analyses, key=lambda item: item["risk_score"], default=None)
    total_suspicious = sum(
        1 for analysis in analyses for item in analysis["timeline"] if item["suspicious"]
    )
    total_events = len(events)

    if best is None:
        best = {
            "session_id": None,
            "blocked": False,
            "block_info": None,
            "alert_status": "CLEAR",
            "risk_score": 0,
            "historical_risk_score": 0,
            "severity": "clear",
            "attack_type": "No active threat",
            "summary": "No events are available yet. Run the synthetic activity simulator.",
            "sequence_found": False,
            "sequence": [],
            "attack_path": [],
            "timeline": [],
            "evidence": [],
        }

    return {
        **best,
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
        "metrics": {
            "total_events": total_events,
            "suspicious_events": total_suspicious,
            "sessions_analyzed": len(analyses),
            "attack_sequence_detected": bool(best["sequence_found"]),
        },
    }
