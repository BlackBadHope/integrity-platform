# Integrity Platform 2.0

**The Local Execution Firewall & JIT Sudo-Gate for Autonomous Coding Agents**

Integrity Platform 2.0 is a Fortune-500 execution governance control plane and zero-dependency endpoint daemon designed for autonomous coding agents (`Claude Code`, `Cursor`, `Codex`, `Gemini`, `Antigravity`). It enforces sub-2ms local command policy, single-use Just-In-Time (JIT) cryptographic GO-Tokens, git-index bound Evidence-Gates, and linearizable asymmetric Ed25519 Witness notarization with offline third-party auditability.

## Repository Layout

```text
integrity-platform/
├── control-plane/                # Cloudflare Workers + SQLite Durable Objects + Ed25519 JWKS
│   ├── wrangler.toml             # Production TenantDO SQLite migration + R2 WORM archive
│   ├── src/
│   │   ├── crypto.mjs            # Native Web Crypto Ed25519 keyring, JWKS export, canonical JSON, SHA-256
│   │   ├── tenant_do.mjs         # Linearizable per-tenant SQLite Durable Object (DO + node:sqlite adapter)
│   │   └── worker.mjs            # Edge HTTP v2 router, security headers, per-IP/tenant rate limiting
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
│   ├── cmd/integrityd/           # Privileged endpoint daemon (root/SYSTEM): policy, cloud sync, IPC, cache
│   └── internal/
│       ├── ipc/                  # Unix Domain Socket / Windows Named Pipe IPC transport
│       ├── policy/               # Unified policy engine & canonical secret redaction
│       └── evidence/             # Sub-millisecond .git/index + HEAD SHA-256 evidence digest cache
├── .github/workflows/ci.yml      # Node 24 stress suite + Go 1.23 race tests + static cross-platform builds
├── ARCHITECTURE.md               # Deep architectural comparison (v1.3 KV vs Platform 2.0) & threat model
└── README.md
```

## Verified Stress & Security Benchmarks (Node 24 `node:sqlite` + Web Crypto `Ed25519`)

Run the full control-plane verification suite locally with zero external packages:

```bash
node --test control-plane/tests/test_tenant_do.mjs
```

| Test Scenario | Guarantee Proven | Observed Result (Node v24.18.0) |
| :--- | :--- | :--- |
| **500 concurrent host heartbeats** | Zero lost updates under concurrency | **500/500 persisted (0% loss)** in ~47 ms |
| **20 concurrent Pro-plan hosts (`maxHosts=3`)** | Zero TOCTOU quota bypass | **Strictly 3 accepted, 17 rejected (`403`)** in ~2.4 ms |
| **50 concurrent Witness notarizations (same host)** | Strictly monotonic `seq 1..50`, unbroken hash chain, 0 forks | **50/50 monotonic, 0 forks, offline JWKS PASS** in ~21 ms |
| **Ed25519 JWKS rotation + offline CLI verify** | Asymmetric zero-shared-secret auditability | **Valid rotated chain PASS; 1-byte tamper FAIL (exit 1)** |
| **Persistent JIT GO-Token nonce replay guard** | Survives Durable Object eviction/cold restart | **1st use `200`, 2nd use `409 NONCE_REPLAY_DETECTED`** |
| **Tighten-only Killswitch CAS + zero vendor backdoor** | Optimistic `version` CAS, zero vendor god-mode override | **Vendor override `403`, agent loosen `403`, owner loosen `200`** |
| **SIEM OCSF NDJSON audit export** | Streaming export with zero 100-item ring truncation | **526 OCSF v1.3 events streamed (0 truncation)** |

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

```bash
cd daemon-go
go test -race ./...
go build -o bin/integrityd ./cmd/integrityd
go build -o bin/integrity ./cmd/integrity

# Start privileged endpoint daemon
./bin/integrityd --tenant tenant-acme-prod

# Thin <2ms IDE PreToolUse hook shim
echo '{"command":"terraform apply plan.out"}' | ./bin/integrity hook --format claude
./bin/integrity status
./bin/integrity evidence --check unit-tests -- go test ./...
./bin/integrity panic --reason "suspicious_exfiltration_detected"
```

## Architecture & Security Deep Dive

See [ARCHITECTURE.md](./ARCHITECTURE.md) for the complete comparison between the v1.3 KV prototype and Platform 2.0, including linearizability proofs, threat model, zero-vendor-backdoor invariants, and WORM compliance design.
