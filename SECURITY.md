# Security Policy

## Supported versions

Latch is pre-1.0. Report issues against `main`.

## Reporting a vulnerability

Email **admin.null0@proton.me** with a description, impact, and repro steps.
Do not open a public issue for unfixed vulnerabilities.

We aim to acknowledge reports within 7 days.

## Hard rules in this repo

- Never commit `identity.json`, seed files, private keys, `.env`, or invite secrets.
- Layer 1 must not send telemetry to project-operated servers by default.
- Treat signed invites as capability tokens: scopes + expiry are mandatory.
- TLS 1.3 is the default. Clients pin the invite certificate and fail closed on identity mismatch. Cleartext requires explicit loopback-only configuration.
- Certificate verification bypasses are disabled. Invites are subject-bound by default. Transferable invites require an explicit server opt-in.
- See [`docs/threat-model.md`](docs/threat-model.md) for the living threat model (not an audit).
