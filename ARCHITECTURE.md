# Integrity Platform 2.0 — Enterprise Architecture Specification

## Executive Summary

Integrity Platform 2.0 replaces the eventually consistent v1.3 Cloudflare KV prototype and multi-runtime hook scripts with a **linearizable, cryptographically verifiable, zero-backdoor enterprise architecture**:

1. **Per-Tenant SQLite Durable Objects (`TenantDO`)** replace Cloudflare KV for all mutable control-plane state, providing single-writer ACID serializability and eliminating lost updates, TOCTOU quota races, and Witness chain forks.
2. **Asymmetric Ed25519 Witness Notarization (`/.well-known/jwks.json`)** replaces symmetric HMAC shared secrets so any external auditor or SOC2/ISO27001 assessor can verify receipts completely offline without possessing any secret key material.
3. **Zero Vendor Backdoor Governance** removes every global vendor/support override path. Autonomous agents can only tighten Killswitch severity (`OPEN -> READ_ONLY -> LOCKDOWN -> KILL`); loosening requires verified `tenant_owner` authority (OIDC/WebAuthn or tenant owner key) with optimistic `version` CAS.
4. **Go 1.23 Single-Binary Endpoint Split (`integrity` + `integrityd`)** isolates privileged policy enforcement (`root` / `SYSTEM`) behind a `<2ms` local Unix Domain Socket / Windows Named Pipe IPC boundary, keeping network sync completely off the agent hot path.
5. **One Unified Policy-as-Code Specification (`policy/integrity.schema.json`)** converges Killswitch, JIT GO-Token rules (`ssh`, `deploy`, `terraform`, `db_write`), Evidence-Gate freshness, and ONE canonical secret redaction ruleset into a single source of truth.

---

## System Topology

```mermaid
flowchart LR
    subgraph Endpoint["Developer / CI Endpoint (Linux, macOS, Windows)"]
        IDE["IDE / Agent Host\n(Claude, Cursor, Codex, Gemini, Antigravity)"]
        CLI["integrity CLI Shim\n(<2ms PreToolUse Hook)"]
        DAEMON["integrityd Privileged Daemon\n(root / SYSTEM)\n- Unified Policy Engine\n- Fast .git/index Evidence Cache\n- Local Event Bus\n- Background Cloud Sync"]
        IDE -->|"stdin/stdout JSON"| CLI
        CLI <-->|"Unix Socket / Named Pipe (<2ms)"| DAEMON
    end

    subgraph ControlPlane["Cloudflare Edge Control Plane (v2)"]
        WORKER["Edge Router (worker.mjs)\n- HSTS / CSP / nosniff\n- Per-IP/Tenant Rate Limit\n- Public /.well-known/jwks.json"]
        DO["Per-Tenant Durable Object (TenantDO)\nEmbedded SQLite (Linearizable ACID)\n- hosts, subkeys, killswitch_state\n- witness_receipts, go_nonces\n- audit_events, rate_buckets"]
        R2["Cloudflare R2 WORM Archive\n(Object Lock Cold Storage)"]
        WORKER -->|"idFromName(tenant_id)"| DO
        DO -->|"Async WORM Copy"| R2
    end

    subgraph Audit["External Zero-Trust Verification"]
        SIEM["Customer SIEM\n(OCSF v1.3 NDJSON Stream)"]
        AUDITOR["Offline Auditor CLI\n(integrity-verify.mjs)"]
    end

    DAEMON -->|"HTTPS/SSE Background Sync\n& Witness Notarization"| WORKER
    WORKER -->|"GET /api/v2/audit/export"| SIEM
    WORKER -.->|"Public Ed25519 JWKS Only"| AUDITOR
    R2 -.->|"Signed Receipt JSON"| AUDITOR
```

---

## v1.3 Prototype vs Platform 2.0 Architecture Comparison

| Capability / Threat Vector | v1.3 KV Prototype | Platform 2.0 (`TenantDO` + Ed25519 + `integrityd`) |
| :--- | :--- | :--- |
| **Control-plane storage** | Cloudflare KV (eventual consistency, read-modify-write JSON blobs) | **Per-tenant Cloudflare Durable Object with embedded SQLite (`new_sqlite_classes`)** — strict ACID transactions |
| **Concurrent host registration (500 bursts)** | Last-writer-wins blob overwrite -> massive lost hosts | **500/500 persisted (0% loss)** via row-level `hosts` table inside `transactionSync` |
| **Plan quota enforcement (`maxHosts=3`)** | Read-check-write TOCTOU race -> arbitrary quota bypass | **Zero TOCTOU**: atomic `SELECT COUNT(*)` + `INSERT` inside SQLite transaction (**3 accepted, 17 rejected**) |
| **Witness chain sequencing** | Concurrent requests read stale tip -> duplicate `seq` / chain forks | **Per-host serialized linearizable lock + `UNIQUE(host_id, seq)`** -> strictly monotonic `seq 1..N`, 0 forks |
| **Witness cryptography** | Symmetric HMAC secret (vendor can forge; customer cannot verify offline without secret) | **Asymmetric Web Crypto Ed25519 + `kid` rotation + public `/.well-known/jwks.json`** -> 100% offline auditor verification |
| **Signing key outage behavior** | Could emit unsigned/null signatures | **Strict fail-closed (`503 SIGNING_KEY_UNAVAILABLE`)** — never emits `signature: null` |
| **Killswitch governance** | Global vendor override / unversioned overwrites | **Optimistic `version` CAS + tighten-only agents + ZERO vendor god-mode backdoor (`403 VENDOR_BACKDOOR_FORBIDDEN`)** |
| **JIT GO-Token replay guard** | Ephemeral memory or eventually consistent KV -> replayable across PoPs/restarts | **Persistent SQLite `go_nonces` table (`PRIMARY KEY`)** -> 1st use `200`, 2nd use `409 NONCE_REPLAY_DETECTED` even across DO eviction |
| **Audit log export** | 100-item bounded ring buffer -> silent audit loss | **Unlimited SQLite `audit_events` + streaming OCSF v1.3 NDJSON (`GET /api/v2/audit/export`)** |
| **Endpoint hook runtime** | Heavy scripting runtimes / fragmented per-IDE scripts / duplicated regexes | **Go 1.23 static single binary (`integrity` + `integrityd`)**, `<2ms` local IPC, zero external deps |
| **Policy & secret redaction** | Split configs across tools -> drift between IDE hooks & backend | **ONE unified schema (`policy/integrity.schema.json`)** & canonical secret redaction ruleset |

---

## Core Security Invariants

### 1. Linearizability Without Global Bottlenecks
Each tenant maps deterministically to a dedicated Durable Object instance (`env.TENANT_DO.idFromName(tenantId)`). All state transitions for that tenant execute against a single SQLite database colocated with the object isolate:
- **Zero cross-tenant blast radius:** Tenant A's SQLite database, rate buckets, and audit stream are physically isolated from Tenant B.
- **Hermetic local parity:** `createNodeSqliteStorage(db)` adapts Node 24's built-in `node:sqlite` (`DatabaseSync`) to the exact Cloudflare `ctx.storage.sql` + `ctx.storage.transactionSync` interface, so the production `TenantDO` class is stress-tested directly without mocks.

### 2. Cryptographic Non-Repudiation (Asymmetric Ed25519 Witness)
Every Witness receipt signs a deterministic canonical JSON payload (`buildWitnessPayload`):
- `version`, `tenant_id`, `host_id`, `seq`, `event_sha256`, `prev_receipt_sha256`, `notarized_at`, `kid`
- Signed with the active Ed25519 private key in `WitnessKeyRing` (`alg: EdDSA`, `crv: Ed25519`).
- Chain link digest is computed as `receipt_sha256 = SHA-256(canonicalPayload + "." + signatureB64u)`.
- Rotating keys via `WitnessKeyRing.rotate(newKid)` immediately drops the retired private key from memory while retaining the retired public JWK in `/.well-known/jwks.json` so historical chains remain verifiable indefinitely.

### 3. Zero Vendor Backdoor
`TenantDO.updateKillswitch` explicitly blocks all vendor/platform-support roles (`vendor_admin`, `platform_support`, `superadmin`, `god_mode`, `break_glass_vendor`) with `403 VENDOR_BACKDOOR_FORBIDDEN` and logs a severity-5 OCSF Security Finding (`killswitch.vendor_override_blocked`) directly into the tenant's immutable SIEM audit stream.

### 4. Sub-2ms Endpoint Hot Path (`integrity` <-> `integrityd`)
- Autonomous agent hooks never make synchronous internet round trips.
- `integrityd` owns the compiled policy bundle, local killswitch posture, and fast `.git/HEAD` + `.git/index` SHA-256 evidence digest cache.
- Background goroutines sync Killswitch posture and heartbeats with the Cloudflare Worker Control Plane, while an offline lease watchdog fails closed to `READ_ONLY` if connectivity lapses beyond `lease_ttl_seconds`.
- If `integrityd` itself is unreachable, the thin `integrity hook` shim fails closed (`decision: "deny"`, exit code `2`).

---

## API Surface (`control-plane/src/worker.mjs`)

| Method & Endpoint | Auth | Purpose |
| :--- | :--- | :--- |
| `GET /.well-known/jwks.json` | Public | Public Ed25519 JWKS trust root (active + retired verification keys; never exposes `d`) |
| `GET /api/v2/health` | Public | Control-plane health and JWKS key count (zero secret leakage) |
| `POST /api/v2/hosts/heartbeat` | Bearer (`daemon`+) | Linearizable host registration & heartbeat with atomic `maxHosts` quota check |
| `GET /api/v2/hosts` | Bearer | List registered tenant hosts |
| `DELETE /api/v2/hosts/:id` | Bearer (`operator` / `tenant_owner`) | Deregister host |
| `POST /api/v2/witness/notarize` | Bearer (`daemon`+) | Strictly monotonic Ed25519 Witness notarization + R2 WORM archival |
| `GET /api/v2/killswitch` | Bearer | Read current Killswitch mode & CAS `version` |
| `POST /api/v2/killswitch` | Bearer | Optimistic CAS Killswitch update (tighten-only for agents; `tenant_owner` only to loosen) |
| `GET / POST / DELETE /api/v2/keys` | Bearer (`tenant_owner`) | Scoped subkey lifecycle (SHA-256 hashed, constant-time verified) |
| `POST /api/v2/go/verify-nonce` | Bearer | Persistent single-use JIT GO-Token nonce consumption (`409` on replay) |
| `GET /api/v2/audit/export` | Bearer (`tenant_owner` / `auditor`) | Streaming SIEM-ready OCSF v1.3 `application/x-ndjson` export |

All HTTP responses enforce `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'; base-uri 'none'`, and `Referrer-Policy: no-referrer`.
