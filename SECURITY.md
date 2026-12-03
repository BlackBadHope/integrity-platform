# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `2.0.0-alpha.2` (current `main`) | Yes |
| `< 2.0.0-alpha.2` | No (upgrade to latest) |

## Reporting a Vulnerability

Please **do not** open public GitHub issues for suspected security vulnerabilities, cryptographic flaws, auth bypasses, or privilege escalation bugs.

Report vulnerabilities privately via one of the following channels:

1. **GitHub Private Vulnerability Reporting (Preferred):** Use the **Security -> Advisories -> Report a vulnerability** button on [github.com/BlackBadHope/integrity-platform](https://github.com/BlackBadHope/integrity-platform/security/advisories).
2. **Direct Security Contact:** `security@integrityharness.dev`

Please include:
- A clear description of the vulnerability and affected component (`daemon-go`, `control-plane`, or `policy`)
- Steps to reproduce or a minimal proof-of-concept
- Expected vs. actual security boundary behavior

We aim to acknowledge reports within 48 hours and publish coordinated fixes with full credit to reporters (unless anonymity is requested).

## Security Design Invariants

- **Zero Vendor Backdoor:** `TenantDO` explicitly rejects vendor/support override paths (`403 VENDOR_BACKDOOR_FORBIDDEN`). Autonomous agents can only tighten Killswitch posture.
- **HTTPS-Only JWKS Discovery:** `daemon-go` rejects plaintext `http://` JWKS endpoints by default and rate-limits unknown-`kid` refreshes.
- **Persistent Single-Use GO-Tokens:** Ed25519 JIT GO-Token nonces are persisted atomically on disk (bounded with TTL pruning) and verified remotely against `TenantDO` SQLite when a control plane is configured.
- **Authenticated Local IPC:** Both Unix Domain Sockets (inside `0700` private runtime directories with `0600` socket permissions) and Windows loopback IPC enforce constant-time 256-bit token authentication.
