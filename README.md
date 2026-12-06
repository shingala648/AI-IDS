# AI-IDS Synthetic Cloud Server

A small, local, intentionally synthetic cloud environment for authorized AI-IDS testing. It does not connect to AWS and does not perform attacks against real systems.

## What it provides

- Fake users, roles, and S3-like resources
- Login, resource discovery, role assumption, and data-access endpoints
- CloudTrail-style JSONL audit events in `logs/audit.jsonl`
- A repeatable role-abuse demo sequence
- Docker support for later connection to the AI-IDS detector
- Explainable `/analysis` endpoint and `/console` dashboard
- A fictional public-facing Morrow Supply storefront at `/`
- Demo-only shopping and checkout interactions that generate audit events
- Human-approved synthetic session containment via `/response/block`

## Run locally

From this directory:

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

Open the fictional public-facing Morrow Supply storefront at `http://127.0.0.1:8000/`.

Open the AI-IDS incident console at `http://127.0.0.1:8000/console`.

Open the API documentation at `http://127.0.0.1:8000/docs`.

In another terminal, run one of the activity scripts:

```bash
python simulator/normal_activity.py
python simulator/attack_activity.py
```

Inspect generated events:

```bash
python -c 'import json; print("events:", sum(1 for _ in open("logs/audit.jsonl")))'
```

The safer way to inspect the API is to open `http://127.0.0.1:8000/events`.

Reset the synthetic environment and log:

```bash
curl -X POST http://127.0.0.1:8000/reset
```

## Run with Docker

```bash
docker build -t ai-ids-synthetic-server .
docker run --rm -p 8000:8000 -v "$PWD/logs:/app/logs" ai-ids-synthetic-server
```

## Main endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/health` | Health check |
| `POST` | `/login` | Create a synthetic session |
| `GET` | `/resources` | List fake cloud resources |
| `POST` | `/assume-role` | Attempt a role transition |
| `GET` | `/sensitive-data` | Attempt a fake object read |
| `GET` | `/events` | Read generated audit events |
| `GET` | `/analysis` | Run explainable AI-IDS analysis |
| `GET` | `/console` | Open the AI-IDS incident console |
| `POST` | `/response/block` | Apply an approved block to a synthetic session |
| `GET` | `/synthetic-state` | Inspect fake environment state |
| `POST` | `/reset` | Clear sessions and audit log |

## Demo attack chain

```text
analyst-user
  -> ConsoleLogin from 203.0.113.20
  -> ListBuckets
  -> AssumeRole(AdminRole)
  -> GetObject(sensitive-data-bucket)
```

The demo uses documentation-only IP ranges (`203.0.113.0/24` and `198.51.100.0/24`) and synthetic data.

## Security boundary

This server is a local test fixture. It is not an AWS emulator, does not create cloud credentials, and must not be exposed to the public internet. Keep it bound to localhost during development unless the team explicitly needs a private Docker network.

## Restart behavior

Local demo mode clears `logs/audit.jsonl` when the application starts, so an old attack does not remain visible after a restart. To preserve logs in a persistent/public deployment, set:

```bash
RESET_LOG_ON_START=false
```

Never enable reset-on-start for a production log source.
