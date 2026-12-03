<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hero-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/hero-light.svg">
    <img src="docs/assets/hero-light.svg" alt="Integrity Platform 2.0" width="100%">
  </picture>
</p>

<h1 align="center">Integrity Platform 2.0</h1>
<p align="center"><b>Local Go execution firewall (integrityd), Cloudflare Durable Object SQLite control plane &amp; offline-verifiable Ed25519 JWKS witness.</b></p>

<p align="center">
  <a href="https://github.com/BlackBadHope/integrity-platform/actions/workflows/ci.yml"><img src="https://github.com/BlackBadHope/integrity-platform/actions/workflows/ci.yml/badge.svg" alt="CI Status"></a>
  <img src="docs/assets/badge-runtime.svg" alt="Runtime: Go 1.23 + Node 24">
  <img src="docs/assets/badge-deps.svg" alt="Dependencies: 0 runtime deps">
  <img src="docs/assets/badge-tests.svg" alt="Tests: 34 passing (Go + Node E2E)">
  <img src="docs/assets/badge-crypto.svg" alt="Witness: Ed25519 JWKS Offline">
  <img src="docs/assets/badge-platforms.svg" alt="Platforms: Linux, macOS, Windows">
</p>

<p align="center">
  <a href="#quick-start">Quick Start</a> ·
  <a href="#verified-live-demo">Live Demo</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#verified-stress--security-suite">Stress Suite</a> ·
  <a href="#offline-third-party-witness-verification">Offline Witness</a> ·
  <a href="#endpoint-daemon--ide-hook-integration-daemon-go">Daemon &amp; Hooks</a> ·
  <a href="#integrity-harness-ecosystem">Ecosystem</a>
</p>

---

Autonomous coding agents will eventually run `terraform apply`, drop a table, or exfiltrate a credential if the only thing stopping them is a system prompt. **Integrity Platform 2.0** replaces prompt-level hope with a sub-2ms local Go execution firewall (`integrityd`), single-use Ed25519 Just-In-Time (JIT) cryptographic GO-Tokens, git-index bound Evidence-Gates, and a linearizable Cloudflare SQLite Durable Objects control plane (`TenantDO`) with offline third-party JWKS auditability.

> [!IMPORTANT]
> **Zero Vendor Backdoor by Construction:** Autonomous agents can only tighten Killswitch posture (`OPEN -> READ_ONLY -> LOCKDOWN -> KILL`). Loosening requires verified `tenant_owner` authority with optimistic `version` CAS (`409 VERSION_CONFLICT` on races), and vendor/support override paths are explicitly rejected (`403 VENDOR_BACKDOOR_FORBIDDEN`).

---

<h2 id="quick-start">30-Second Quick Start</h2>

Zero external runtime packages required — runs directly on **Node 24** (`node:sqlite` + Web Crypto `Ed25519`) and **Go 1.23+**:

```bash
# 1. Verify the linearizable TenantDO control plane & Ed25519 JWKS stress suite (12 tests)
node --test control-plane/tests/test_tenant_do.mjs

# 2. Verify the zero-dependency Go endpoint daemon & IDE hook shim (21 tests)
cd daemon-go && go test -v ./...

# 3. Verify compiled Go binaries <-> live worker.mjs + TenantDO Ed25519 cross-language E2E
cd .. && node --test control-plane/tests/test_cross_language_go_e2e.mjs
```

---

<h2 id="verified-live-demo">Verified Live Demo</h2>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/demo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/demo-light.svg">
    <img src="docs/assets/demo-light.svg" alt="Integrity Platform 2.0 verified Node 24 stress benchmark, Go daemon test suite, and cross-language E2E output" width="100%">
  </picture>
</p>

---

<h2 id="architecture">Architecture</h2>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/architecture-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/architecture-light.svg">
    <img src="docs/assets/architecture-light.svg" alt="Integrity Platform 2.0 five-stage execution firewall and Ed25519 witness architecture diagram" width="100%">
  </picture>
</p>

See [ARCHITECTURE.md](./ARCHITECTURE.md) for the **Evolution from v1.3 KV Prototype to Platform 2.0 ACID Architecture**, linearizability guarantees, zero-vendor-backdoor invariants, and complete v2 API surface.

### Implementation Status

| Status | Capabilities |
| :--- | :--- |
| **Implemented & Verified Today** | Per-tenant SQLite Durable Objects (`TenantDO`); per-tenant plan quotas & billing provisioning (`POST /api/v2/billing/provision`); tenant overview (`GET /api/v2/overview`) & allowlisted CORS; Ed25519 JWKS Witness (`/.well-known/jwks.json`) & offline verifier CLI (`integrity-verify.mjs`); optimistic CAS Killswitch with tighten-only agent semantics & zero vendor backdoor; Ed25519 JIT GO-Token issuance (`POST /api/v2/go/issue`) + persistent single-use nonce guard (`POST /api/v2/go/verify-nonce`); streaming OCSF v1.3 NDJSON audit export; Go 1.23 endpoint daemon (`integrityd` / `integrity`) with Unix Domain Socket (Linux/macOS) + `authenticated-loopback` (Windows) IPC, unified policy/redaction engine, `.git/index` evidence cache, and background shippers. |
| **Planned Roadmap** | OS-level process ancestry & sandbox enforcement (Linux eBPF/LSM, Windows AppContainer); native Windows Named Pipe IPC with SDDL/DACL security descriptors (replacing `authenticated-loopback`); enterprise IdP OIDC/WebAuthn JWT verification for interactive `tenant_owner` ceremonies; automated Cloudflare R2 Object Lock WORM retention policies. |

---

## Repository Layout

```text
integrity-platform/
├── control-plane/                # Cloudflare Workers + SQLite Durable Objects + Ed25519 JWKS
│   ├── wrangler.toml             # Production TenantDO SQLite migration + R2 archive binding
│   ├── src/
│   │   ├── crypto.mjs            # Native Web Crypto Ed25519 keyring, JWKS export, GO-Token JWS, SHA-256
│   │   ├── tenant_do.mjs         # Linearizable per-tenant SQLite Durable Object (DO + node:sqlite adapter)
│   │   └── worker.mjs            # Edge HTTP v2 router, security headers, allowlisted CORS, rate limiting
│   ├── cli/
│   │   └── integrity-verify.mjs  # Zero-dependency offline third-party auditor CLI
│   └── tests/
│       ├── test_tenant_do.mjs            # Node 24 hermetic stress & security test suite (node:sqlite + Ed25519)
│       └── test_cross_language_go_e2e.mjs # Real compiled Go <-> worker.mjs + TenantDO + Ed25519 E2E
├── policy/                       # Single Unified Policy-as-Code Specification
│   ├── integrity.schema.json     # JSON Schema Draft 2020-12 (Killswitch + JIT + Evidence + Secret Redaction)
│   └── examples/
│       └── enterprise.integrity.yaml
├── daemon-go/                    # Go 1.23 Single-Binary Endpoint Architecture (0 external deps)
│   ├── cmd/integrity/            # Thin <2ms CLI & IDE hook shim (claude|cursor|codex|gemini|antigravity)
│   ├── cmd/integrityd/           # Endpoint daemon: policy, GO-Token verifier, cloud sync, IPC, cache
│   └── internal/
│       ├── ipc/                  # Unix Domain Socket (Linux/macOS) + authenticated-loopback (Windows) IPC
│       ├── gotoken/              # Offline Ed25519 JWS GO-Token verification & remote nonce consumption
│       ├── policy/               # Unified policy engine & canonical secret redaction
│       ├── evidence/             # Sub-millisecond .git/index + HEAD SHA-256 evidence digest cache
│       └── hooks/                # Cross-IDE PreToolUse hook installer (Claude, Cursor, Codex, Gemini, Antigravity)
├── docs/assets/                  # Deterministic stdlib SVG generator & Light/Dark showcase assets
├── .github/workflows/ci.yml      # Node 24 stress suite + Go 1.23 race tests + static cross-platform builds
├── ARCHITECTURE.md               # Evolution from v1.3 KV Prototype to Platform 2.0 ACID Architecture
└── README.md
```

---

<h2 id="verified-stress--security-suite">Verified Stress &amp; Security Suite (Node 24 `node:sqlite` + Web Crypto `Ed25519`)</h2>

Run the full control-plane verification suite locally with zero external packages:

```bash
node --test control-plane/tests/test_tenant_do.mjs
```

| Test Scenario | Guarantee Proven |
| :--- | :--- |
| **500 concurrent host heartbeats** | 500/500 persisted (0% loss) via atomic SQLite `transactionSync` |
| **20 concurrent Pro-plan hosts (`maxHosts=3`)** | Strictly 3 accepted, 17 rejected (`403 HOST_QUOTA_EXCEEDED`), 0 TOCTOU bypass |
| **50 concurrent Witness notarizations (same host)** | Strictly monotonic `seq 1..50`, unbroken hash chain, 0 forks, offline JWKS PASS |
| **Ed25519 JWKS rotation + offline CLI verify** | Valid rotated chain PASS; 1-byte tamper FAIL (exit 1) |
| **Persistent JIT GO-Token nonce replay guard** | Survives Durable Object eviction/restart: 1st use `200`, 2nd use `409 NONCE_REPLAY_DETECTED` |
| **JIT GO-Token issuance + offline Ed25519 verify + nonce replay** | `POST /api/v2/go/issue` mints `IGOT+jwt` verifiable offline via `/.well-known/jwks.json`; `verify-nonce` 1st `200` / 2nd `409` |
| **Per-tenant billing plan quota override & suspension** | `POST /api/v2/billing/provision` enforces `max_hosts=2` over global `DEFAULT_MAX_HOSTS=25` and blocks new hosts with `403 TENANT_SUSPENDED` when suspended |
| **Tenant overview + strict allowlisted CORS** | `GET /api/v2/overview` returns tenant posture; `OPTIONS` preflight allows `https://integrityharness.dev` and `http://localhost:*` while rejecting unallowlisted origins (`403`) |
| **Tighten-only Killswitch CAS + zero vendor backdoor** | Vendor override `403`, agent loosen `403`, verified owner loosen `200`, 520+ OCSF NDJSON audit events streamed without truncation |

---

<h2 id="offline-third-party-witness-verification">Offline Third-Party Witness Verification</h2>

External auditors do **not** need API credentials, shared HMAC secrets, or network access to the Integrity Control Plane. Using only the tenant's public `/.well-known/jwks.json` snapshot:

```bash
# Verify a single receipt + optional predecessor chain link
node control-plane/cli/integrity-verify.mjs \
  --receipt receipt.json \
  --prev-receipt prev-receipt.json \
  --jwks jwks.json

# Verify an entire host receipt chain (JSON array or NDJSON)
node control-plane/cli/integrity-verify.mjs \
  --chain host-witness-chain.json \
  --jwks jwks.json
```

---

<h2 id="endpoint-daemon--ide-hook-integration-daemon-go">Endpoint Daemon &amp; IDE Hook Integration (`daemon-go`)</h2>

### Linux / macOS (`bash`)

```bash
cd daemon-go
go test -v ./...
mkdir -p bin && go build -o bin/ ./cmd/integrityd ./cmd/integrity

# Start endpoint daemon (Unix Domain Socket on Linux/macOS)
./bin/integrityd --tenant tenant-acme-prod

# Thin <2ms IDE PreToolUse hook shim
echo '{"command":"terraform apply plan.out"}' | ./bin/integrity hook --format claude
./bin/integrity status
./bin/integrity evidence --check unit-tests -- go test ./...
./bin/integrity panic --reason "suspicious_exfiltration_detected"
```

### Windows (`pwsh 7`)

```powershell
Set-Location daemon-go
go test -v ./...
New-Item -ItemType Directory -Force -Path bin | Out-Null
go build -o bin\ .\cmd\integrityd .\cmd\integrity

# Start endpoint daemon (authenticated-loopback IPC on Windows)
.\bin\integrityd.exe --tenant tenant-acme-prod

# Thin <2ms IDE PreToolUse hook shim
'{"command":"terraform apply plan.out"}' | .\bin\integrity.exe hook --format claude
.\bin\integrity.exe --help
```

---

<h2 id="integrity-harness-ecosystem">Integrity Harness Ecosystem</h2>

Part of the **[Integrity Harness](https://integrityharness.dev)** open-source suite for deterministic, fail-closed autonomous agent operations:

| Repository | Role in the Integrity Harness |
| :--- | :--- |
| **[BlackBadHope/agent-killswitch](https://github.com/BlackBadHope/agent-killswitch)** | Hardware-grade 4-level circuit breaker & OS process-tree containment for runaway coding agents |
| **[BlackBadHope/agent-token-forensics](https://github.com/BlackBadHope/agent-token-forensics)** | Prompt cache-cliff forensics, per-turn USD cost accounting, and runaway loop detection |
| **[BlackBadHope/evidence-gate](https://github.com/BlackBadHope/evidence-gate)** | Content-addressed SHA-256 PASS cache & deterministic verification gate for test/lint/build claims |
| **[BlackBadHope/integrity-platform](https://github.com/BlackBadHope/integrity-platform)** *(this repo)* | **Local `<2ms` Go execution firewall, Ed25519 JIT GO-Tokens, and linearizable SQLite DO Witness control plane** |
| **[BlackBadHope/neon-studio](https://github.com/BlackBadHope/neon-studio)** | Unified fail-closed local Gemini Harness Pack with CAS edits, Scoped GO-Gate, 3-stage cross-review & P0 ledger |
| **[BlackBadHope/integrity-landing](https://github.com/BlackBadHope/integrity-landing)** | Public control-plane portal & documentation site at [integrityharness.dev](https://integrityharness.dev) |

---

## License & Security

- **License:** [MIT License](./LICENSE) — Copyright (c) 2026 BlackBadHope.
- **Security Policy:** See [SECURITY.md](./SECURITY.md) for coordinated vulnerability disclosure and cryptographic invariants.
- **Independent Open-Source Project:** Integrity Platform is an independent open-source project by BlackBadHope and is not affiliated with, endorsed by, or sponsored by Cloudflare, Anthropic, OpenAI, Google, Cursor, or any other third-party vendor. All third-party product names and trademarks remain the property of their respective owners.
