from __future__ import annotations

import os
import sys
from pathlib import Path

import httpx

BASE_URL = os.getenv("SYNTHETIC_SERVER_URL", "http://127.0.0.1:8000")
ATTACK_IP = "203.0.113.20"


def main() -> None:
    with httpx.Client(base_url=BASE_URL, timeout=10.0) as client:
        login = client.post(
            "/login",
            json={"username": "analyst-user", "source_ip": ATTACK_IP},
        )
        login.raise_for_status()
        session_id = login.json()["session_id"]
        common = {
            "actor": "analyst-user",
            "source_ip": ATTACK_IP,
            "session_id": session_id,
            "region": "us-east-1",
        }

        client.get("/resources", params=common).raise_for_status()
        client.post(
            "/assume-role",
            json={**common, "role_name": "AdminRole"},
        ).raise_for_status()
        client.get(
            "/sensitive-data",
            params={**common, "resource_name": "sensitive-data-bucket"},
        ).raise_for_status()

        print("Synthetic attack sequence completed")
        print(f"Session: {session_id}")
        print("Sequence: ConsoleLogin → ListBuckets → AssumeRole → GetObject")


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    main()
