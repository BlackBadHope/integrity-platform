# Integrity Platform 2.0 — Enterprise Architecture Specification

## Executive Summary

Integrity Platform 2.0 is the next-generation evolution of the live v1.3 Integrity Control Plane (`integrity.subnet.zp.ua`). Building on the operational lessons of v1.3's lightweight Cloudflare KV architecture, Platform 2.0 introduces a **linearizable, cryptographically verifiable, zero-backdoor enterprise architecture** engineered for high-concurrency fleets and independent third-party auditability:

1. **Per-Tenant SQLite Durable Objects (`TenantDO`)** store all mutable control-plane state with single-writer ACID serializability, deterministic per-tenant plan quotas (`plan_tier` & `max_hosts`), and strictly monotonic per-host Witness hash chains.
2. **Asymmetric Ed25519 Witness & GO-Token Cryptography (`/.well-known/jwks.json`)** enables offline third-party auditors and endpoint daemons to verify Witness receipts and single-use JIT GO-Tokens using only public JWKS keys—zero shared secrets required.
3. **Zero Vendor Backdoor Governance** removes global vendor/support override paths by construction. Autonomous agents can only tighten Killswitch severity (`OPEN -> READ_ONLY -> LOCKDOWN -> KILL`); loosening requires verified `tenant_owner` authority with optimistic `version` CAS.
4. **Go 1.23 Single-Binary Endpoint Split (`integrity` + `integrityd`)** isolates local policy enforcement behind a sub-2ms local IPC boundary (Unix Domain Socket on Linux/macOS; `authenticated-loopback` on Windows), keeping cloud sync completely off the agent hot path.
5. **One Unified Policy-as-Code Specification (`policy/integrity.schema.json`)** converges Killswitch posture, JIT GO-Token rules (`ssh`, `deploy`, `terraform`, `db_write`), Evidence-Gate freshness, and ONE canonical secret redaction ruleset into a single source of truth.

---

## System Topology

```mermaid
flowchart LR
    subgraph Endpoint["Developer / CI Endpoint (Linux, macOS, Windows)"]
        IDE["IDE / Agent Host\n(Claude, Cursor, Codex, Gemini, Antigravity)"]
        CLI["integrity CLI Shim\n(<2ms PreToolUse Hook)"]
        DAEMON["integrityd Endpoint Daemon\n- Unified Policy Engine\n- Ed25519 GO-Token Verifier\n- Fast .git/index Evidence Cache\n- Background Cloud Sync & Shippers"]
        IDE -->|"stdin/stdout JSON"| CLI
        CLI <-->|"Unix Socket / authenticated-loopback (<2ms)"| DAEMON
    end

    subgraph ControlPlane["Cloudflare Edge Control Plane (v2)"]
        WORKER["Edge Router (worker.mjs)\n- HSTS / CSP / nosniff / Allowlisted CORS\n- Per-IP/Tenant Rate Limit\n- Public /.well-known/jwks.json"]
        DO["Per-Tenant Durable Object (TenantDO)\nEmbedded SQLite (Linearizable ACID)\n- hosts, tenant_plan, subkeys\n- killswitch_state, witness_receipts\n- go_nonces, audit_events, rate_buckets"]
        R2["Cloudflare R2 Archive\n(Cold Witness Storage)"]
        WORKER -->|"idFromName(tenant_id)"| DO
        DO -->|"Async Archive Copy"| R2
    end

    subgraph Audit["External Zero-Trust Verification"]
        SIEM["Customer SIEM\n(OCSF v1.3 NDJSON Stream)"]
        AUDITOR["Offline Auditor CLI\n(integrity-verify.mjs)"]
    end

    DAEMON -->|"HTTPS Background Sync,\nWitness Notarization & Nonce Verify"| WORKER
    WORKER -->|"GET /api/v2/audit/export"| SIEM
    WORKER -.->|"Public Ed25519 JWKS Only"| AUDITOR
    R2 -.->|"Signed Receipt JSON"| AUDITOR
```

---

## Implementation Status (Implemented Today vs Planned Roadmap)

| Subsystem / Capability | Status | Scope & Notes |
| :--- | :--- | :--- |
| **Per-Tenant SQLite Durable Objects (`TenantDO`)** | **Implemented & Verified Today** | Embedded SQLite (`new_sqlite_classes`), ACID host registry, per-tenant plan quotas (`plan_tier`, `max_hosts`, `suspended`), billing provision bridge (`POST /api/v2/billing/provision`), tenant overview (`GET /api/v2/overview`), and strict allowlisted CORS. |
| **Asymmetric Ed25519 JWKS Witness** | **Implemented & Verified Today** | Web Crypto Ed25519 signing, `kid` key rotation, public `/.well-known/jwks.json`, per-host monotonic `seq` + `prev_receipt_sha256` chaining, fail-closed `503 SIGNING_KEY_UNAVAILABLE` if signing key is absent. |
| **Offline Third-Party Verifier CLI** | **Implemented & Verified Today** | Zero-dependency `control-plane/cli/integrity-verify.mjs` validates single receipts and full rotated chains offline using only public JWKS JSON. |
| **Optimistic CAS Killswitch & Zero Vendor Backdoor** | **Implemented & Verified Today** | Strict `expectedVersion` CAS (`409 VERSION_CONFLICT`), tighten-only semantics for agents/operators (`403 TIGHTEN_ONLY_VIOLATION`), explicit block on vendor roles (`403 VENDOR_BACKDOOR_FORBIDDEN`). |
| **JIT GO-Token Issuance & Single-Use Nonce Guard** | **Implemented & Verified Today** | `POST /api/v2/go/issue` mints compact EdDSA JWS (`IGOT+jwt`) tokens clamped to 30–900s TTL; `POST /api/v2/go/verify-nonce` enforces persistent SQLite single-use consumption (`200` 1st use / `409` replay across DO eviction). |
| **SIEM OCSF v1.3 NDJSON Audit Export** | **Implemented & Verified Today** | Unlimited SQLite `audit_events` table streamed via `GET /api/v2/audit/export` (`application/x-ndjson`). |
| **Go Endpoint Daemon & CLI (`daemon-go`)** | **Implemented & Verified Today** | Zero-dependency Go binary (`integrity` + `integrityd`): Unix Domain Socket (`0600`, Linux/macOS) + `authenticated-loopback` (Windows) IPC, unified policy & redaction engine, `.git/index` evidence cache, offline Ed25519 GO-Token verification, and background shippers. |
| **OS-Level Process Ancestry & Sandbox Enforcement** | **Planned Roadmap** | Linux eBPF/LSM process-tree attestation and Windows AppContainer / Job Object containment for untrusted child processes. |
| **Native Windows Named Pipe DACL Transport** | **Planned Roadmap** | Replace Windows `authenticated-loopback` IPC with native Named Pipes (`\\.\pipe\integrityd`) bound to explicit SDDL/DACL security descriptors. |
| **Enterprise IdP OIDC / WebAuthn Verification** | **Planned Roadmap** | Direct OIDC/WebAuthn JWT assertion verification against `OIDC_ISSUER_JWKS_URL` for interactive `tenant_owner` Killswitch loosening ceremonies. |
| **Cloudflare R2 Object Lock WORM Retention** | **Planned Roadmap** | Automated bucket-level Object Lock compliance retention rules and legal-hold lifecycle policies on archived Witness bundles. |

---

## Evolution from v1.3 KV Prototype to Platform 2.0 ACID Architecture

The live `v1.3` release on `integrity.subnet.zp.ua` validated the core Integrity workflow on Cloudflare Workers + KV for individual operators and small teams. Platform 2.0 evolves each architectural layer to support concurrent enterprise fleets and independent compliance audits:

| Capability | v1.3 KV Prototype (`integrity.subnet.zp.ua`) | Platform 2.0 ACID Architecture (`TenantDO` + Ed25519 + `integrityd`) |
| :--- | :--- | :--- |
| **Control-plane storage** | Cloudflare KV key-value documents (designed for lightweight low-concurrency state) | **Per-tenant Cloudflare Durable Object with embedded SQLite (`new_sqlite_classes`)** providing single-writer ACID transactions |
| **Concurrent host registration** | Document-level KV updates suited to periodic single-host heartbeats | **Row-level `hosts` table inside `transactionSync`** — verified 500/500 concurrent heartbeats persisted with 0% loss |
| **Plan quota enforcement** | Application-level KV count check before write | **Atomic SQLite `SELECT COUNT(*)` + `INSERT` + per-tenant `tenant_plan` table** — zero TOCTOU race under burst registration and immediate `403 TENANT_SUSPENDED` enforcement |
| **Witness chain sequencing** | Best-effort per-request sequencing over KV | **Per-host serialized async lock + `UNIQUE(host_id, seq)`** — strictly monotonic `seq 1..N` with unbroken `prev_receipt_sha256` links |
| **Witness & GO-Token cryptography** | Symmetric HMAC verification within the control plane | **Asymmetric Web Crypto Ed25519 + `kid` rotation + public `/.well-known/jwks.json`** — 100% offline third-party auditor and endpoint verification |
| **Signing key availability** | Graceful fallback when signing key is unconfigured | **Strict fail-closed (`503 SIGNING_KEY_UNAVAILABLE`)** for both Witness notarization and JIT GO-Token issuance |
| **Killswitch governance** | Admin-driven mode updates | **Optimistic `version` CAS + tighten-only agent semantics + zero vendor override path (`403 VENDOR_BACKDOOR_FORBIDDEN`)** |
| **JIT GO-Token replay guard** | Short-TTL check across edge workers | **Persistent SQLite `go_nonces` table (`PRIMARY KEY`)** — 1st use `200`, 2nd use `409 NONCE_REPLAY_DETECTED`, durable across DO restarts |
| **Audit log export** | Bounded recent-event history for dashboard display | **Unlimited SQLite `audit_events` + streaming OCSF v1.3 NDJSON (`GET /api/v2/audit/export`)** for external SIEM ingestion |
| **Endpoint hook runtime** | Per-IDE integration scripts tailored to each host environment | **Go 1.23 static single binary (`integrity` + `integrityd`)** with `<2ms` local IPC (`Unix Domain Socket` on Linux/macOS, `authenticated-loopback` on Windows) |
| **Policy & secret redaction** | Independent per-tool configuration files | **ONE unified schema (`policy/integrity.schema.json`)** and canonical secret redaction ruleset |

---

## Core Security Invariants

### 1. Linearizability Without Global Bottlenecks
Each tenant maps deterministically to a dedicated Durable Object instance (`env.TENANT_DO.idFromName(tenantId)`). All state transitions for that tenant execute against a single SQLite database colocated with the object isolate:
- **Zero cross-tenant blast radius:** Tenant A's SQLite database, plan quota, rate buckets, and audit stream are physically isolated from Tenant B.
- **Hermetic local parity:** `createNodeSqliteStorage(db)` adapts Node 24's built-in `node:sqlite` (`DatabaseSync`) to the exact Cloudflare `ctx.storage.sql` + `ctx.storage.transactionSync` interface, so the production `TenantDO` class is stress-tested directly without mocks.

### 2. Cryptographic Non-Repudiation (Asymmetric Ed25519 Witness & GO-Tokens)
- **Witness receipts** sign a deterministic canonical JSON payload (`buildWitnessPayload`: `version`, `tenant_id`, `host_id`, `seq`, `event_sha256`, `prev_receipt_sha256`, `notarized_at`, `kid`) using the active Ed25519 private key in `WitnessKeyRing` (`alg: EdDSA`, `crv: Ed25519`). The chain digest is `receipt_sha256 = SHA-256(canonicalPayload + "." + signatureB64u)`.
- **JIT GO-Tokens** (`POST /api/v2/go/issue`) are compact EdDSA JWS tokens (`b64u(header).b64u(payload).b64u(sig)`) with header `{ alg: "EdDSA", typ: "IGOT+jwt", kid }` and claims `{ tenant_id, nonce, category, command_sha256, issued_to, iat, exp }`, wire-compatible with `daemon-go/internal/gotoken`.
- Rotating keys via `WitnessKeyRing.rotate(newKid)` immediately drops the retired private key from memory while retaining the retired public JWK in `/.well-known/jwks.json` so historical chains remain verifiable indefinitely.

### 3. Zero Vendor Backdoor
`TenantDO.updateKillswitch` explicitly blocks all vendor/platform-support roles (`vendor_admin`, `platform_support`, `superadmin`, `god_mode`, `break_glass_vendor`) with `403 VENDOR_BACKDOOR_FORBIDDEN` and logs a severity-5 OCSF Security Finding (`killswitch.vendor_override_blocked`) directly into the tenant's immutable SIEM audit stream.

### 4. Sub-2ms Endpoint Hot Path (`integrity` <-> `integrityd`)
- Autonomous agent hooks never make synchronous internet round trips.
- `integrityd` owns the compiled policy bundle, local killswitch posture, Ed25519 JWKS keyring for GO-Token verification, and fast `.git/HEAD` + `.git/index` SHA-256 evidence digest cache.
- Local IPC uses a `0600` Unix Domain Socket on Linux/macOS and an `authenticated-loopback` (`127.0.0.1` + per-process random token) listener on Windows (native Named Pipe DACL transport is on the Planned Roadmap).
- Background goroutines sync Killswitch posture, Witness receipts, and heartbeats with the Cloudflare Worker Control Plane, while an offline lease watchdog fails closed to `READ_ONLY` if connectivity lapses beyond `lease_ttl_seconds`.
- If `integrityd` itself is unreachable, the thin `integrity hook` shim fails closed (`decision: "deny"`, exit code `2`).

---

## API Surface (`control-plane/src/worker.mjs`)

| Method & Endpoint | Auth | Purpose |
| :--- | :--- | :--- |
| `GET /.well-known/jwks.json` | Public | Public Ed25519 JWKS trust root (active + retired verification keys; never exposes `d`) |
| `GET /api/v2/health` | Public | Control-plane health and JWKS key count (zero secret leakage) |
| `POST /api/v2/tenants/bootstrap` | `X-Bootstrap-Secret` | Strictly one-time first-boot `tenant_owner` provisioning (permanently locked with `409` after 1st key) |
| `POST /api/v2/billing/provision` | `X-Bootstrap-Secret` (`BILLING_BRIDGE_SECRET` or `TENANT_BOOTSTRAP_SECRET`) | Provision or suspend per-tenant `plan_tier` (`free\|pro\|team\|enterprise\|suspended`) & `max_hosts` quota |
| `GET /api/v2/overview` | Bearer (`tenant_owner` / `operator` / `auditor`, `hosts:read` or `overview:read`) | Bounded tenant dashboard overview (`plan`, `killswitch`, `host_count`, `hosts`, `recent_witness`, `recent_audit`) |
| `POST /api/v2/hosts/heartbeat` | Bearer (`daemon`+) | Linearizable host registration & heartbeat enforcing per-tenant `tenant_plan` quota / suspension |
| `GET /api/v2/hosts` | Bearer (`hosts:read`) | List registered tenant hosts |
| `DELETE /api/v2/hosts/:id` | Bearer (`operator` / `tenant_owner`, `hosts:delete`) | Deregister host |
| `POST /api/v2/witness/notarize` | Bearer (`daemon`+ / `agent`, `witness:notarize`) | Strictly monotonic Ed25519 Witness notarization + R2 archive copy |
| `GET /api/v2/killswitch` | Bearer (`killswitch:read`) | Read current Killswitch mode & CAS `version` |
| `POST /api/v2/killswitch` | Bearer (`killswitch:tighten` / `killswitch:write`) | Optimistic CAS Killswitch update (tighten-only for agents; `tenant_owner` only to loosen) |
| `GET / POST / DELETE /api/v2/keys` | Bearer (`tenant_owner`, `auditor` for `GET`) | Scoped subkey lifecycle (SHA-256 hashed, constant-time verified) |
| `POST /api/v2/go/issue` | Bearer (`tenant_owner` / `operator`, `go:issue`) | Mint compact EdDSA JWS (`IGOT+jwt`) JIT GO-Token (TTL clamped 30–900s, fail-closed `503`) |
| `POST /api/v2/go/verify-nonce` | Bearer (`tenant_owner` / `operator` / `daemon`, `go:verify`) | Persistent single-use JIT GO-Token nonce consumption (`409` on replay) |
| `GET /api/v2/audit/export` | Bearer (`tenant_owner` / `auditor`, `audit:export`) | Streaming SIEM-ready OCSF v1.3 `application/x-ndjson` export |

All HTTP responses enforce `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'; base-uri 'none'`, and `Referrer-Policy: no-referrer`. Strict allowlisted CORS (`https://integrity.subnet.zp.ua`, `http://localhost:*`, and `OPTIONS` preflight) enables direct dashboard integration without wildcard exposure.
