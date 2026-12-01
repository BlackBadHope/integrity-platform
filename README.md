# Integrity Platform 2.0

**The Local Execution Firewall & JIT Sudo-Gate for Autonomous Coding Agents**

Integrity Platform 2.0 is a linearizable execution governance control plane and zero-dependency endpoint daemon designed for autonomous coding agents (`Claude Code`, `Cursor`, `Codex`, `Gemini`, `Antigravity`). It enforces sub-2ms local command policy, single-use Ed25519 Just-In-Time (JIT) cryptographic GO-Tokens, git-index bound Evidence-Gates, and linearizable asymmetric Ed25519 Witness notarization with offline third-party auditability.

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
│       └── test_tenant_do.mjs    # Node 24 hermetic stress & security test suite (node:sqlite + Ed25519)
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
├── .github/workflows/ci.yml      # Node 24 stress suite + Go 1.23 race tests + static cross-platform builds
├── ARCHITECTURE.md               # Evolution from v1.3 KV Prototype to Platform 2.0 ACID Architecture
└── README.md
```

## Implementation Status

| Status | Capabilities |
| :--- | :--- |
| **Implemented & Verified Today** | Per-tenant SQLite Durable Objects (`TenantDO`); per-tenant plan quotas & billing provisioning (`POST /api/v2/billing/provision`); tenant overview (`GET /api/v2/overview`) & allowlisted CORS; Ed25519 JWKS Witness (`/.well-known/jwks.json`) & offline verifier CLI (`integrity-verify.mjs`); optimistic CAS Killswitch with tighten-only agent semantics & zero vendor backdoor; Ed25519 JIT GO-Token issuance (`POST /api/v2/go/issue`) + persistent single-use nonce guard (`POST /api/v2/go/verify-nonce`); streaming OCSF v1.3 NDJSON audit export; Go 1.23 endpoint daemon (`integrityd` / `integrity`) with Unix Domain Socket (Linux/macOS) + `authenticated-loopback` (Windows) IPC, unified policy/redaction engine, `.git/index` evidence cache, and background shippers. |
| **Planned Roadmap** | OS-level process ancestry & sandbox enforcement (Linux eBPF/LSM, Windows AppContainer); native Windows Named Pipe IPC with SDDL/DACL security descriptors (replacing `authenticated-loopback`); enterprise IdP OIDC/WebAuthn JWT verification for interactive `tenant_owner` ceremonies; automated Cloudflare R2 Object Lock WORM retention policies. |

## Verified Stress & Security Suite (Node 24 `node:sqlite` + Web Crypto `Ed25519`)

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

## Offline Third-Party Witness Verification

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

## Endpoint Daemon & IDE Hook Integration (`daemon-go`)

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

## Architecture & Evolution Deep Dive

See [ARCHITECTURE.md](./ARCHITECTURE.md) for the **Evolution from v1.3 KV Prototype to Platform 2.0 ACID Architecture**, implementation status matrix, linearizability guarantees, zero-vendor-backdoor invariants, and complete v2 API surface.
