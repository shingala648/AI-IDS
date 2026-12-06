from __future__ import annotations

import json
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .models import SyntheticEvent


class AuditLogger:
    """Append CloudTrail-style synthetic events to a JSONL file."""

    def __init__(self, log_path: str | Path) -> None:
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def write(
        self,
        *,
        event_source: str,
        event_name: str,
        actor: str,
        actor_type: str,
        actor_arn: str,
        source_ip: str,
        region: str,
        resource: str,
        session_id: str,
        result: str,
        request_parameters: dict[str, Any] | None = None,
    ) -> SyntheticEvent:
        event = SyntheticEvent(
            event_id=f"evt-{uuid.uuid4().hex[:12]}",
            event_time=datetime.now(timezone.utc).isoformat(),
            event_source=event_source,
            event_name=event_name,
            user_identity={
                "type": actor_type,
                "principal_id": actor,
                "arn": actor_arn,
            },
            source_ip=source_ip,
            aws_region=region,
            request_parameters=request_parameters or {},
            resource=resource,
            response_status=result,
            session_id=session_id,
        )
        line = event.model_dump_json()
        with self._lock:
            with self.log_path.open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")
                handle.flush()
        return event

    def read_all(self) -> list[dict[str, Any]]:
        if not self.log_path.exists():
            return []
        events: list[dict[str, Any]] = []
        with self._lock:
            with self.log_path.open("r", encoding="utf-8") as handle:
                for line in handle:
                    if line.strip():
                        events.append(json.loads(line))
        return events

    def clear(self) -> None:
        with self._lock:
            self.log_path.write_text("", encoding="utf-8")
