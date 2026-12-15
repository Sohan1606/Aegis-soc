# Aegis SOC contribution rules

## Think first
- Read the touched files and tests before editing; state a short plan for multi-file changes.
- Change only what the task needs; ask before deleting or renaming files.
- Never claim production readiness, safety, or test success without evidence.

## Security and safety
- Secrets belong in environment variables or an untracked `.env`; never commit keys, tokens, user data, or production logs.
- All untrusted input must be bounded and validated at the API boundary; use parameterized ORM queries.
- Keep mutation authorization server-side. Do not treat UI visibility as authorization.
- Never add an endpoint that executes host commands, firewall rules, account changes, or endpoint isolation without an explicit reviewed approval design.
- Third-party lookups must have timeouts, response validation, and an honest unavailable/unknown result. Mock intelligence must never be represented as verified.
- Keep database changes transactional; roll back on failure and make repeated actions idempotent where practical.
- Do not run destructive tests against production or real customer data. Use local fixtures and test databases.

## Workflow
- Add a focused test for each behavior change; run `pytest -q` before reporting completion.
- Keep dependencies lean; explain newly added packages in the change summary.
- Do not print secrets or sensitive payloads in logs.
- Preserve existing APIs and visual behavior unless the task explicitly changes them.

## Local commands
- `./start.sh` installs the Python requirements, seeds synthetic demo data, trains the optional classifier and starts the local app.
- `python -m pytest -q` runs tests.
- `docker compose up --build` runs the container (set `AEGIS_API_KEY` first).
