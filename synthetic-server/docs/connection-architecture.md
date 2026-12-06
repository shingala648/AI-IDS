# AI-IDS Connection Architecture

## Current MVP: same local FastAPI process

At the moment the synthetic server and AI-IDS detector are intentionally in one local application so the team can validate the idea quickly.

```text
Synthetic activity
        ↓
AuditLogger
        ↓
logs/audit.jsonl
        ↓
/analysis endpoint → detector.py
        ↓
/console
```

The console calls `GET /analysis`. That endpoint reads the local audit log, applies the explainable detection rules, reconstructs the timeline and attack path, and returns the result to the browser.

When an operator approves containment, the console calls:

```text
POST /response/block
```

The local server records the approval and marks that synthetic session as blocked. Future actions using that session are denied. This is only a synthetic control; it does not change any real AWS permission.

## Why this is suitable for the first prototype

- No network exposure is required.
- No AWS credentials are needed.
- The full detection and response loop is easy to demonstrate.
- The output is deterministic and easy to evaluate.

## Target deployment: separate AI-IDS service and public log source

For a real or public server, do not put the detector in the target server's process. Use a separate service:

```text
Public cloud/server
  ├─ Audit log producer
  └─ Authenticated event/log endpoint or log shipper
              │ HTTPS / private network
              ▼
AI-IDS collector
  ├─ Fetches or receives events
  ├─ Normalizes and stores them
  ├─ Runs detection and reconstruction
  └─ Serves the analyst console
              │ authenticated response request
              ▼
Approved response adapter
  └─ Applies a narrowly scoped block in the target environment
```

## How the public connection should work

1. The public server publishes audit events through an authenticated API, queue, or log shipper. Prefer a queue/object store/log service over exposing raw logs directly.
2. AI-IDS stores the server identifier and last-read event cursor. It fetches only new events and deduplicates by `event_id`.
3. Transport must use HTTPS. Credentials must be stored as environment secrets or a secret manager, never in source code or the browser.
4. The public event endpoint should use an API key with read-only scope, mTLS, or a signed service identity. Do not make `/events` public without authentication.
5. AI-IDS should have a separate response credential with the minimum permission required for the approved control. Read and response credentials should not be the same.
6. A human approval should be required before containment in the MVP. The response request should include incident ID, target session/identity, reason, operator identity and an idempotency key.
7. Every response should be logged and auditable. The system must show whether the action was requested, approved, applied, failed, or rolled back.

## Recommended production pattern

```text
CloudTrail / server audit logs
        ↓
S3, CloudWatch, queue, or log shipper
        ↓
AI-IDS collector (outbound connection)
        ↓
Normalizer → event store → detector
        ↓
AI-IDS console
        ↓ human approval
Response adapter with least-privilege credentials
```

An outbound AI-IDS connection is preferable to opening an inbound port on the public server. If an inbound webhook is required, protect it with HTTPS, authentication, request signing, rate limiting, replay protection and network restrictions.

## What changes from this MVP to the public version?

| MVP | Public deployment |
|---|---|
| Local `audit.jsonl` | Cloud log service, queue, or authenticated API |
| Same FastAPI process | Separate collector, detector, API and console services |
| In-memory sessions | Persistent incident/control store |
| Local block flag | Narrowly scoped IAM/firewall/session response adapter |
| No authentication | TLS plus service identity and least-privilege credentials |
| Manual browser refresh | Cursor-based polling or event streaming |

The current implementation deliberately stays on the MVP side of this table. It must not be exposed directly to the public internet.
