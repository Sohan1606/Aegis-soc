# Security notes and safe-use boundary

## What this demo enforces

- No credentials are committed; `.env` is ignored by Git. Production configuration fails at startup unless `AEGIS_API_KEY` is at least 32 characters.
- Mutating HTTP requests are guarded server-side by the configured API key. Without a configured key, mutation access is loopback-only. CORS is limited to configured origins; no credentialed cross-origin cookies are used.
- Request models bound batch size and text fields. Search values are truncated; ORM filters use bound parameters. Ingestion normalizes malformed timestamps and rejects non-object entries.
- Log ingestion stores a fingerprint and commits the inserted log/alert/correlation updates in one transaction; errors roll back. Repeated alert escalation returns the existing incident when already linked.
- An in-memory per-client request limit bounds the local demo. Response headers include MIME-sniffing and referrer controls.
- UI output escapes alert/event text. API keys are entered into a password input and kept in JavaScript memory only; no browser storage is used.
- Automated response endpoints validate action targets, persist approval-required proposals, and explicitly return `executed: false`, even if an `approved` field is supplied. Stable request fingerprints deduplicate retries. There is no command, shell, firewall, IAM, or EDR executor.
- State-changing routes and response proposal requests create database-backed audit events with timestamp, client address, action, entity, and bounded details. These are append-only through the app API, not cryptographically tamper-proof.
- Threat intel data and seed events are synthetic. Provider adapters do not send network requests and return unknown/unconfigured status.

## Known gaps — do not infer production security

This project does not include user accounts, MFA, password reset, verified email, RBAC, per-user audit identity, secrets rotation, API-key hashing/rotation UI, database row-level security, TLS termination, distributed rate limits, a production-grade queue, external-provider request validation, threat-intel caching, or an independently reviewed CSP. When configured, a single shared API key gates read/write API routes and the WebSocket; it is not user identity or per-role authorization. With no key, these routes are local-loopback only. Never place real sensitive SOC events in this demo or expose it to untrusted networks. Use a trusted TLS reverse proxy and implement application identity/authorization before deployment.

SQLite is the default and is suitable only for local evaluation. Back up data before maintenance. Do not use `docker compose down -v` unless intentionally deleting the demo volume. `.env` and generated model artifacts are excluded from Git; verify `git status` before pushing.

## Safe verification

Run `python -m pytest -q` locally. The tests use synthetic data and a test client; they are not a penetration test, fuzz campaign, production outage drill, or proof against all failure modes. Docker execution could not be verified in environments without Docker installed. Never run destructive failure experiments against production or real incident data.
