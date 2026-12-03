/**
 * Integrity Platform 2.0 — Hermetic Node 24 Stress & Security Test Suite
 *
 * Uses REAL Node 24 built-in `node:sqlite` (`DatabaseSync`) + native Web Crypto `Ed25519`
 * to prove zero lost updates, zero TOCTOU quota bypass, zero Witness chain forks,
 * offline JWKS verification, persistent GO-Token nonce replay guard, tighten-only
 * Killswitch CAS, zero vendor backdoor, and unlimited SIEM NDJSON export.
 */

import test from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import {
  GENESIS_PREV_SHA256,
  WitnessKeyRing,
  sha256Hex,
  verifyGoTokenOffline,
  verifyWitnessReceiptOffline,
} from "../src/crypto.mjs";
import {
  DomainError,
  TenantDO,
  createNodeSqliteStorage,
} from "../src/tenant_do.mjs";
import { handleRequest } from "../src/worker.mjs";
import { verifyWitnessChainOffline } from "../cli/integrity-verify.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const VERIFY_CLI_PATH = path.resolve(__dirname, "../cli/integrity-verify.mjs");

async function createTestTenant(opts = {}) {
  const db = new DatabaseSync(":memory:");
  const storage = createNodeSqliteStorage(db);
  const keyRing = opts.withoutSigningKey ? null : await WitnessKeyRing.createEphemeral(opts.kid || "witness-2026-q4");
  const wormObjects = new Map();
  const wormArchive = {
    async put(key, value, metadata) {
      wormObjects.set(key, { value, metadata });
    },
  };
  const tenantDo = new TenantDO(
    { storage, id: { toString: () => opts.tenantId || "tenant-acme-prod" } },
    {
      TENANT_ID: opts.tenantId || "tenant-acme-prod",
      DEFAULT_MAX_HOSTS: String(opts.defaultMaxHosts ?? 25),
      keyRing,
      WORM_ARCHIVE: wormArchive,
    },
  );
  return { db, storage, keyRing, tenantDo, wormObjects };
}

// -----------------------------------------------------------------------------
// 1. Stress Test: 500 Concurrent Host Heartbeats -> 500/500 Persisted (0% Loss)
// -----------------------------------------------------------------------------
test("1. 500 concurrent host heartbeats persist 500/500 hosts with 0% loss", async () => {
  const { tenantDo, db } = await createTestTenant({ defaultMaxHosts: 1000 });
  const t0 = performance.now();

  const promises = Array.from({ length: 500 }, (_, i) =>
    Promise.resolve().then(() =>
      tenantDo.upsertHost(
        {
          host_id: `host-${String(i + 1).padStart(4, "0")}`,
          hostname: `dev-workstation-${i + 1}.acme.internal`,
          os: i % 3 === 0 ? "windows" : i % 3 === 1 ? "darwin" : "linux",
          arch: i % 2 === 0 ? "amd64" : "arm64",
          daemon_version: "2.0.0",
          agent_count: (i % 4) + 1,
        },
        1000,
      ),
    ),
  );

  const results = await Promise.all(promises);
  const elapsedMs = performance.now() - t0;

  assert.equal(results.length, 500);
  assert.equal(results.filter((r) => r.created).length, 500);

  const persisted = tenantDo.listHosts();
  assert.equal(persisted.length, 500, "Expected 500/500 persisted hosts (0 lost updates)");

  const ids = new Set(persisted.map((h) => h.host_id));
  assert.equal(ids.size, 500);
  console.log(`[BENCHMARK] 500 concurrent host heartbeats: 500/500 persisted (0 lost) in ${elapsedMs.toFixed(2)} ms`);
  db.close();
});

// -----------------------------------------------------------------------------
// 2. TOCTOU Quota Stress Test: 20 Concurrent Pro-Plan Hosts (maxHosts=3)
// -----------------------------------------------------------------------------
test("2. 20 concurrent Pro-plan hosts with maxHosts=3 strictly accept 3 and reject 17 (0 TOCTOU bypass)", async () => {
  const { tenantDo, db } = await createTestTenant({ defaultMaxHosts: 3 });
  const t0 = performance.now();

  const attempts = Array.from({ length: 20 }, (_, i) =>
    Promise.resolve().then(() => {
      try {
        const res = tenantDo.upsertHost(
          {
            host_id: `pro-host-${i + 1}`,
            hostname: `pro-${i + 1}.acme.internal`,
            os: "darwin",
            arch: "arm64",
          },
          3,
        );
        return { ok: true, res };
      } catch (err) {
        return { ok: false, err };
      }
    }),
  );

  const outcomes = await Promise.all(attempts);
  const elapsedMs = performance.now() - t0;

  const accepted = outcomes.filter((o) => o.ok);
  const rejected = outcomes.filter((o) => !o.ok);

  assert.equal(accepted.length, 3, "Strictly 3 hosts must be accepted");
  assert.equal(rejected.length, 17, "Strictly 17 hosts must be rejected");
  for (const r of rejected) {
    assert.ok(r.err instanceof DomainError);
    assert.equal(r.err.status, 403);
    assert.equal(r.err.code, "HOST_QUOTA_EXCEEDED");
  }
  assert.equal(tenantDo.listHosts().length, 3);

  // Existing host heartbeat MUST still succeed without consuming additional quota
  const existingHostId = accepted[0].res.host.host_id;
  const heartbeatUpdate = tenantDo.upsertHost({ host_id: existingHostId, agent_count: 7 }, 3);
  assert.equal(heartbeatUpdate.created, false);
  assert.equal(heartbeatUpdate.total_hosts, 3);

  console.log(
    `[BENCHMARK] 20 concurrent Pro-plan hosts (maxHosts=3): 3 accepted, 17 rejected (0 TOCTOU) in ${elapsedMs.toFixed(2)} ms`,
  );
  db.close();
});

// -----------------------------------------------------------------------------
// 3. Concurrency Stress Test: 50 Concurrent Witness Notarizations on Same Host
// -----------------------------------------------------------------------------
test("3. 50 concurrent Ed25519 Witness notarizations on same host produce monotonic seq 1..50, unbroken chain, 0 forks", async () => {
  const { tenantDo, keyRing, wormObjects, db } = await createTestTenant();
  const hostId = "acme-prod-01";
  const t0 = performance.now();

  const digests = await Promise.all(
    Array.from({ length: 50 }, (_, i) => sha256Hex(`event-payload-${i + 1}-monotonic-witness`)),
  );

  const receipts = await Promise.all(
    digests.map((eventSha256) => tenantDo.notarizeWitness({ host_id: hostId, event_sha256: eventSha256 })),
  );
  const elapsedMs = performance.now() - t0;

  assert.equal(receipts.length, 50);

  // Verify stored chain ordering, strict monotonicity 1..50, and zero forks
  const storedChain = tenantDo.getWitnessChain(hostId);
  assert.equal(storedChain.length, 50);

  for (let i = 0; i < 50; i++) {
    const r = storedChain[i];
    assert.equal(r.seq, i + 1, `Expected seq=${i + 1}, got ${r.seq}`);
    assert.ok(typeof r.signature === "string" && r.signature.length > 40, "Signature must be present (never null)");
    if (i === 0) {
      assert.equal(r.prev_receipt_sha256, GENESIS_PREV_SHA256);
    } else {
      assert.equal(r.prev_receipt_sha256, storedChain[i - 1].receipt_sha256, `Chain fork at seq=${r.seq}`);
    }
  }

  // Verify the entire 50-receipt chain offline using ONLY exported public JWKS
  const jwks = keyRing.exportJwks();
  assert.equal(jwks.keys.length, 1);
  assert.equal(jwks.keys[0].d, undefined, "Public JWKS must NEVER leak private key parameter d");

  const chainResult = await verifyWitnessChainOffline(storedChain, jwks);
  assert.equal(chainResult.valid, true, `Offline chain verify failed: ${chainResult.errors.join("; ")}`);
  assert.equal(chainResult.checked, 50);
  assert.equal(wormObjects.size, 50, "All 50 receipts should archive to R2 WORM");

  // Also test fail-closed behavior when signing key is unavailable
  const noKey = await createTestTenant({ withoutSigningKey: true });
  await assert.rejects(
    () => noKey.tenantDo.notarizeWitness({ host_id: "h1", event_sha256: digests[0] }),
    (err) => err instanceof DomainError && err.status === 503 && err.code === "SIGNING_KEY_UNAVAILABLE",
  );
  noKey.db.close();

  console.log(
    `[BENCHMARK] 50 concurrent Ed25519 Witness notarizations: seq 1..50 unbroken, 0 forks, offline JWKS PASS in ${elapsedMs.toFixed(2)} ms`,
  );
  db.close();
});

// -----------------------------------------------------------------------------
// 4. Ed25519 JWKS Key Rotation + Offline `integrity-verify.mjs` CLI (Valid PASS, 1-Byte Tamper FAIL)
// -----------------------------------------------------------------------------
test("4. Ed25519 JWKS signing, key rotation, and offline integrity-verify.mjs CLI (valid PASS, 1-byte tamper FAIL)", async () => {
  const { tenantDo, keyRing, db } = await createTestTenant({ kid: "witness-k1" });
  const digest1 = await sha256Hex("deploy-event-1");
  const digest2 = await sha256Hex("deploy-event-2");

  const r1 = await tenantDo.notarizeWitness({ host_id: "host-audit-1", event_sha256: digest1 });
  assert.equal(r1.kid, "witness-k1");

  // Rotate key to witness-k2; witness-k1 remains public-only in JWKS for historical verification
  await keyRing.rotate("witness-k2");
  const r2 = await tenantDo.notarizeWitness({ host_id: "host-audit-1", event_sha256: digest2 });
  assert.equal(r2.kid, "witness-k2");
  assert.equal(r2.prev_receipt_sha256, r1.receipt_sha256);

  const jwks = keyRing.exportJwks();
  assert.equal(jwks.keys.length, 2);

  // Programmatic offline verify passes for both receipts across key rotation
  const v1 = await verifyWitnessReceiptOffline(r1, jwks);
  const v2 = await verifyWitnessReceiptOffline(r2, jwks, r1);
  assert.equal(v1.valid, true);
  assert.equal(v2.valid, true);

  // Write temporary files and invoke standalone CLI `integrity-verify.mjs` completely offline
  const workDir = mkdtempSync(path.join(tmpdir(), "integrity-verify-test-"));
  try {
    const jwksFile = path.join(workDir, "jwks.json");
    const r1File = path.join(workDir, "r1.json");
    const r2File = path.join(workDir, "r2.json");
    const tamperedFile = path.join(workDir, "r2-tampered.json");
    const chainFile = path.join(workDir, "chain.json");

    writeFileSync(jwksFile, JSON.stringify(jwks, null, 2));
    writeFileSync(r1File, JSON.stringify(r1, null, 2));
    writeFileSync(r2File, JSON.stringify(r2, null, 2));
    writeFileSync(chainFile, JSON.stringify([r1, r2], null, 2));

    // Valid receipt + prev-receipt via CLI -> exit code 0
    const cliOut = execFileSync(
      process.execPath,
      [VERIFY_CLI_PATH, "--receipt", r2File, "--prev-receipt", r1File, "--jwks", jwksFile],
      { encoding: "utf8" },
    );
    const cliParsed = JSON.parse(cliOut);
    assert.equal(cliParsed.valid, true);

    // Valid rotated chain via CLI -> exit code 0
    const chainOut = execFileSync(
      process.execPath,
      [VERIFY_CLI_PATH, "--chain", chainFile, "--jwks", jwksFile],
      { encoding: "utf8" },
    );
    assert.equal(JSON.parse(chainOut).valid, true);

    // 1-byte tamper in event_sha256 -> MUST FAIL with non-zero exit code
    const lastChar = r2.event_sha256.at(-1);
    const flippedChar = lastChar === "0" ? "1" : "0";
    const tampered = {
      ...r2,
      event_sha256: r2.event_sha256.slice(0, -1) + flippedChar,
    };
    writeFileSync(tamperedFile, JSON.stringify(tampered, null, 2));

    let failedAsExpected = false;
    try {
      execFileSync(process.execPath, [VERIFY_CLI_PATH, "--receipt", tamperedFile, "--jwks", jwksFile], {
        encoding: "utf8",
      });
    } catch (err) {
      failedAsExpected = err.status === 1;
      const errOut = JSON.parse(err.stdout);
      assert.equal(errOut.valid, false);
      assert.ok(errOut.errors.some((e) => e.includes("Ed25519 signature verification failed")));
    }
    assert.equal(failedAsExpected, true, "1-byte tampered receipt MUST fail offline CLI verification");
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }

  db.close();
});

// -----------------------------------------------------------------------------
// 5. Persistent Single-Use JIT GO-Token Nonce Replay Prevention
// -----------------------------------------------------------------------------
test("5. Persistent JIT GO-Token nonce replay guard: 1st use PASS, 2nd use FAIL 409, survives DO restart", async () => {
  const workDir = mkdtempSync(path.join(tmpdir(), "integrity-nonce-test-"));
  const dbPath = path.join(workDir, "tenant.sqlite");
  try {
    const db1 = new DatabaseSync(dbPath);
    const do1 = new TenantDO({ storage: createNodeSqliteStorage(db1) }, { TENANT_ID: "tenant-nonce" });

    const nonce = "go_nonce_9f8e7d6c5b4a3210fedcba9876543210";
    const expiresAt = new Date(Date.now() + 60_000).toISOString();

    // 1st consumption succeeds
    const first = do1.consumeGoNonce({ nonce, expiresAt, issuedTo: "agent-codex-1", scope: "terraform:apply" });
    assert.equal(first.ok, true);
    assert.equal(first.consumed, true);

    // 2nd consumption immediately fails with 409 NONCE_REPLAY_DETECTED
    assert.throws(
      () => do1.consumeGoNonce({ nonce, expiresAt, issuedTo: "agent-codex-1", scope: "terraform:apply" }),
      (err) => err instanceof DomainError && err.status === 409 && err.code === "NONCE_REPLAY_DETECTED",
    );
    db1.close();

    // Simulate Durable Object eviction / cold restart from persisted SQLite file -> replay STILL blocked!
    const db2 = new DatabaseSync(dbPath);
    const do2 = new TenantDO({ storage: createNodeSqliteStorage(db2) }, { TENANT_ID: "tenant-nonce" });
    assert.throws(
      () => do2.consumeGoNonce({ nonce, expiresAt, issuedTo: "agent-codex-1", scope: "terraform:apply" }),
      (err) => err instanceof DomainError && err.status === 409 && err.code === "NONCE_REPLAY_DETECTED",
    );

    // Expired nonce rejected with 400 NONCE_EXPIRED
    assert.throws(
      () =>
        do2.consumeGoNonce({
          nonce: "go_nonce_expired_1234567890abcdef",
          expiresAt: new Date(Date.now() - 1000).toISOString(),
        }),
      (err) => err instanceof DomainError && err.status === 400 && err.code === "NONCE_EXPIRED",
    );

    db2.close();
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});

// -----------------------------------------------------------------------------
// 6. Tighten-Only Killswitch CAS + Zero Vendor Backdoor + 500+ Event SIEM NDJSON Export
// -----------------------------------------------------------------------------
test("6. Tighten-only Killswitch CAS, zero vendor backdoor, and 500+ event SIEM NDJSON audit export", async () => {
  const { tenantDo, db } = await createTestTenant({ defaultMaxHosts: 1000 });

  const initial = tenantDo.getKillswitch();
  assert.equal(initial.mode, "OPEN");
  assert.equal(initial.version, 1);

  // Agent CAN tighten OPEN -> LOCKDOWN with matching expectedVersion=1
  const tightened = tenantDo.updateKillswitch({
    mode: "LOCKDOWN",
    expectedVersion: 1,
    reason: "anomalous_secret_exfiltration_detected",
    actorId: "agent-sentinel-01",
    actorRole: "agent",
  });
  assert.equal(tightened.mode, "LOCKDOWN");
  assert.equal(tightened.version, 2);

  // Stale CAS version MUST fail with 409 VERSION_CONFLICT
  assert.throws(
    () =>
      tenantDo.updateKillswitch({
        mode: "KILL",
        expectedVersion: 1,
        reason: "stale_version_attempt",
        actorId: "agent-sentinel-01",
        actorRole: "agent",
      }),
    (err) => err instanceof DomainError && err.status === 409 && err.code === "VERSION_CONFLICT",
  );

  // Agent CANNOT loosen LOCKDOWN -> OPEN (403 TIGHTEN_ONLY_VIOLATION)
  assert.throws(
    () =>
      tenantDo.updateKillswitch({
        mode: "OPEN",
        expectedVersion: 2,
        reason: "agent_attempt_to_unlock",
        actorId: "agent-sentinel-01",
        actorRole: "agent",
      }),
    (err) => err instanceof DomainError && err.status === 403 && err.code === "TIGHTEN_ONLY_VIOLATION",
  );

  // Vendor god-mode / backdoor role MUST be rejected (403 VENDOR_BACKDOOR_FORBIDDEN)
  for (const vendorRole of ["vendor_admin", "platform_support", "superadmin", "god_mode"]) {
    assert.throws(
      () =>
        tenantDo.updateKillswitch({
          mode: "OPEN",
          expectedVersion: 2,
          reason: "vendor_backdoor_attempt",
          actorId: "vendor-staff-99",
          actorRole: vendorRole,
          ownerAuthMethod: "oidc_webauthn",
        }),
      (err) => err instanceof DomainError && err.status === 403 && err.code === "VENDOR_BACKDOOR_FORBIDDEN",
    );
  }

  // Verified tenant_owner (OIDC/WebAuthn) CAN loosen LOCKDOWN -> OPEN with current version=2
  const loosened = tenantDo.updateKillswitch({
    mode: "OPEN",
    expectedVersion: 2,
    reason: "incident_resolved_by_ciso_webauthn",
    actorId: "ciso@acme.com",
    actorRole: "tenant_owner",
    ownerAuthMethod: "oidc_webauthn",
  });
  assert.equal(loosened.mode, "OPEN");
  assert.equal(loosened.version, 3);

  // Generate 520 audit events (via host registrations) and verify ALL 520+ export in SIEM NDJSON (no 100-item ring truncation!)
  for (let i = 0; i < 520; i++) {
    tenantDo.upsertHost({ host_id: `audit-host-${i}`, hostname: `h-${i}.acme.internal` }, 1000);
  }

  const ndjson = await tenantDo.exportAuditNdjson();
  const lines = ndjson.trim().split("\n");
  assert.ok(lines.length >= 525, `Expected >=525 NDJSON audit events (no 100-item cap), got ${lines.length}`);

  // Validate OCSF v1.3 schema structure on first and last exported events
  const firstEvent = JSON.parse(lines[0]);
  const lastEvent = JSON.parse(lines[lines.length - 1]);
  assert.equal(firstEvent.ocsf_version, "1.3.0");
  assert.ok(Number.isInteger(firstEvent.class_uid));
  assert.ok(firstEvent.metadata?.uid);
  assert.ok(lastEvent.seq > firstEvent.seq);
  assert.ok(
    lines.some((l) => l.includes("killswitch.vendor_override_blocked")),
    "Blocked vendor backdoor attempts must be recorded in SIEM audit log",
  );

  console.log(`[BENCHMARK] SIEM NDJSON audit export: ${lines.length} OCSF events streamed (0 truncation)`);
  db.close();
});

// -----------------------------------------------------------------------------
// 7. Edge HTTP Worker Router: JWKS, Auth, Security Headers, Rate Limiting
// -----------------------------------------------------------------------------
test("7. HTTP Worker router enforces security headers, JWKS, subkey auth, and token-bucket rate limiting", async () => {
  const { tenantDo, keyRing, db } = await createTestTenant({ defaultMaxHosts: 10 });
  const ownerKey = await tenantDo.createSubkey({
    label: "ciso-owner-key",
    role: "tenant_owner",
    scopes: ["*"],
  });

  const env = {
    keyRing,
    DEFAULT_MAX_HOSTS: "10",
    RATE_LIMIT_CAPACITY: "5",
    RATE_LIMIT_REFILL_PER_SEC: "0.01",
    resolveTenantStub: () => tenantDo,
  };

  // Public JWKS endpoint + strict security headers
  const jwksResp = await handleRequest(new Request("https://api.integrity.dev/.well-known/jwks.json"), env);
  assert.equal(jwksResp.status, 200);
  assert.equal(jwksResp.headers.get("X-Content-Type-Options"), "nosniff");
  assert.equal(jwksResp.headers.get("X-Frame-Options"), "DENY");
  assert.match(jwksResp.headers.get("Strict-Transport-Security") || "", /max-age=63072000/);
  assert.match(jwksResp.headers.get("Content-Security-Policy") || "", /default-src 'none'/);
  const jwksBody = await jwksResp.json();
  assert.equal(jwksBody.keys.length, 1);

  // Authenticated heartbeat + witness + audit export via HTTP router
  const headers = {
    Authorization: `Bearer ${ownerKey.token}`,
    "Content-Type": "application/json",
    "CF-Connecting-IP": "198.51.100.42",
    "X-Integrity-Tenant": "tenant-acme-prod",
  };

  const hbResp = await handleRequest(
    new Request("https://api.integrity.dev/api/v2/hosts/heartbeat", {
      method: "POST",
      headers,
      body: JSON.stringify({ host_id: "edge-host-1", hostname: "edge-1", os: "linux", arch: "amd64" }),
    }),
    env,
  );
  assert.equal(hbResp.status, 201);

  const witnessResp = await handleRequest(
    new Request("https://api.integrity.dev/api/v2/witness/notarize", {
      method: "POST",
      headers,
      body: JSON.stringify({ host_id: "edge-host-1", event_sha256: await sha256Hex("edge-evt-1") }),
    }),
    env,
  );
  assert.equal(witnessResp.status, 201);
  const receipt = await witnessResp.json();
  const offlineCheck = await verifyWitnessReceiptOffline(receipt, jwksBody);
  assert.equal(offlineCheck.valid, true);

  // Exhaust remaining 3 tokens (total capacity=5) then assert 429 Too Many Requests with Retry-After
  for (let i = 0; i < 3; i++) {
    const r = await handleRequest(new Request("https://api.integrity.dev/api/v2/killswitch", { headers }), env);
    assert.equal(r.status, 200);
  }
  const throttled = await handleRequest(new Request("https://api.integrity.dev/api/v2/killswitch", { headers }), env);
  assert.equal(throttled.status, 429);
  assert.ok(Number(throttled.headers.get("Retry-After")) >= 1);

  db.close();
});

// -----------------------------------------------------------------------------
// 8. RBAC + Fine-Grained Scope Enforcement + Accurate Actor Type in Audit Log
// -----------------------------------------------------------------------------
test("8. Edge Worker enforces principal.scopes, blocks auditor on all write routes, and preserves operator actorType on DELETE host", async () => {
  const { tenantDo, keyRing, db } = await createTestTenant({ defaultMaxHosts: 10 });

  const auditorKey = await tenantDo.createSubkey({
    label: "soc2-auditor",
    role: "auditor",
    scopes: ["hosts:read", "killswitch:read", "keys:read", "audit:export"],
  });
  const auditorWildcardKey = await tenantDo.createSubkey({
    label: "soc2-auditor-wildcard",
    role: "auditor",
    scopes: ["*"],
  });
  const narrowDaemonKey = await tenantDo.createSubkey({
    label: "narrow-daemon",
    role: "daemon",
    scopes: ["hosts:heartbeat"],
  });
  const operatorKey = await tenantDo.createSubkey({
    label: "sre-operator",
    role: "operator",
    scopes: ["hosts:read", "hosts:delete", "killswitch:read", "killswitch:tighten"],
  });

  const env = {
    keyRing,
    DEFAULT_MAX_HOSTS: "10",
    RATE_LIMIT_CAPACITY: "100",
    RATE_LIMIT_REFILL_PER_SEC: "50",
    resolveTenantStub: () => tenantDo,
  };

  const mkHeaders = (token) => ({
    Authorization: `Bearer ${token}`,
    "Content-Type": "application/json",
    "CF-Connecting-IP": "198.51.100.77",
    "X-Integrity-Tenant": "tenant-acme-prod",
  });

  // 1. Auditor (even with wildcard scopes) MUST be denied on ALL write endpoints
  const auditorWriteRequests = [
    new Request("https://api.integrity.dev/api/v2/hosts/heartbeat", {
      method: "POST",
      headers: mkHeaders(auditorWildcardKey.token),
      body: JSON.stringify({ host_id: "h-auditor", hostname: "h-a" }),
    }),
    new Request("https://api.integrity.dev/api/v2/witness/notarize", {
      method: "POST",
      headers: mkHeaders(auditorWildcardKey.token),
      body: JSON.stringify({ host_id: "h-auditor", event_sha256: await sha256Hex("auditor-try") }),
    }),
    new Request("https://api.integrity.dev/api/v2/killswitch", {
      method: "POST",
      headers: mkHeaders(auditorWildcardKey.token),
      body: JSON.stringify({ mode: "LOCKDOWN", expectedVersion: 1, reason: "auditor_attempt" }),
    }),
    new Request("https://api.integrity.dev/api/v2/go/verify-nonce", {
      method: "POST",
      headers: mkHeaders(auditorWildcardKey.token),
      body: JSON.stringify({
        nonce: "nonce_auditor_1234567890abcdef",
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
      }),
    }),
  ];

  for (const req of auditorWriteRequests) {
    const resp = await handleRequest(req, env);
    assert.equal(resp.status, 403, `Auditor must be denied 403 on ${req.method} ${req.url}, got ${resp.status}`);
    const body = await resp.json();
    assert.equal(body.error, "FORBIDDEN");
  }

  // Auditor CAN call read-only endpoints matching its scopes
  for (const readPath of ["/api/v2/hosts", "/api/v2/killswitch", "/api/v2/keys", "/api/v2/audit/export"]) {
    const resp = await handleRequest(
      new Request(`https://api.integrity.dev${readPath}`, { headers: mkHeaders(auditorKey.token) }),
      env,
    );
    assert.equal(resp.status, 200, `Auditor should be allowed on GET ${readPath}`);
  }

  // 2. Narrow daemon with ONLY ["hosts:heartbeat"] succeeds on heartbeat, gets 403 INSUFFICIENT_SCOPE elsewhere
  const hbOk = await handleRequest(
    new Request("https://api.integrity.dev/api/v2/hosts/heartbeat", {
      method: "POST",
      headers: mkHeaders(narrowDaemonKey.token),
      body: JSON.stringify({ host_id: "host-to-delete", hostname: "node-del", os: "linux", arch: "amd64" }),
    }),
    env,
  );
  assert.equal(hbOk.status, 201);

  const witnessDenied = await handleRequest(
    new Request("https://api.integrity.dev/api/v2/witness/notarize", {
      method: "POST",
      headers: mkHeaders(narrowDaemonKey.token),
      body: JSON.stringify({ host_id: "host-to-delete", event_sha256: await sha256Hex("narrow-try") }),
    }),
    env,
  );
  assert.equal(witnessDenied.status, 403);
  assert.equal((await witnessDenied.json()).error, "INSUFFICIENT_SCOPE");

  const nonceDenied = await handleRequest(
    new Request("https://api.integrity.dev/api/v2/go/verify-nonce", {
      method: "POST",
      headers: mkHeaders(narrowDaemonKey.token),
      body: JSON.stringify({
        nonce: "nonce_narrow_1234567890abcdef",
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
      }),
    }),
    env,
  );
  assert.equal(nonceDenied.status, 403);
  assert.equal((await nonceDenied.json()).error, "INSUFFICIENT_SCOPE");

  // 3. Operator deletes host -> audit log MUST record actor.type === "operator" (never hardcoded "tenant_owner")
  const delResp = await handleRequest(
    new Request("https://api.integrity.dev/api/v2/hosts/host-to-delete", {
      method: "DELETE",
      headers: mkHeaders(operatorKey.token),
    }),
    env,
  );
  assert.equal(delResp.status, 200);

  const ndjson = await tenantDo.exportAuditNdjson();
  const events = ndjson
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line));
  const deleteEvt = events.find((e) => e.activity_name === "host.delete" && e.target === "host-to-delete");
  assert.ok(deleteEvt, "Expected host.delete audit event");
  assert.equal(deleteEvt.actor.type, "operator", "DELETE host audit event must preserve operator actorType");
  assert.equal(deleteEvt.actor.uid, operatorKey.key_id);

  db.close();
});

// -----------------------------------------------------------------------------
// 9. Strictly One-Time First-Boot Tenant Bootstrap + Human tenant_id Binding
// -----------------------------------------------------------------------------
test("9. One-time POST /api/v2/tenants/bootstrap mints 1st tenant_owner once, permanently locks with 409, and binds tenant_id", async () => {
  const { tenantDo, keyRing, db } = await createTestTenant({ tenantId: "raw-do-hex-id-0001", defaultMaxHosts: 10 });
  const env = {
    keyRing,
    TENANT_BOOTSTRAP_SECRET: "boot_secret_test_only_1234567890",
    DEFAULT_MAX_HOSTS: "10",
    RATE_LIMIT_CAPACITY: "100",
    RATE_LIMIT_REFILL_PER_SEC: "50",
    resolveTenantStub: () => tenantDo,
  };

  // Wrong bootstrap secret -> 401
  const badSecret = await handleRequest(
    new Request("https://api.integrity.dev/api/v2/tenants/bootstrap", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Integrity-Tenant": "tenant-staging-demo",
        "X-Bootstrap-Secret": "wrong-secret",
      },
      body: JSON.stringify({ label: "staging-ciso" }),
    }),
    env,
  );
  assert.equal(badSecret.status, 401);

  // First valid bootstrap succeeds -> 201 + returns initial tenant_owner token
  const firstBoot = await handleRequest(
    new Request("https://api.integrity.dev/api/v2/tenants/bootstrap", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Integrity-Tenant": "tenant-staging-demo",
        "X-Bootstrap-Secret": "boot_secret_test_only_1234567890",
      },
      body: JSON.stringify({ label: "staging-ciso" }),
    }),
    env,
  );
  assert.equal(firstBoot.status, 201);
  const bootData = await firstBoot.json();
  assert.equal(bootData.tenant_id, "tenant-staging-demo");
  assert.equal(bootData.role, "tenant_owner");
  assert.ok(bootData.token.startsWith("intg_v2_"));

  // Second bootstrap attempt on the same tenant MUST permanently fail with 409 ALREADY_BOOTSTRAPPED
  const secondBoot = await handleRequest(
    new Request("https://api.integrity.dev/api/v2/tenants/bootstrap", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Integrity-Tenant": "tenant-staging-demo",
        "X-Bootstrap-Secret": "boot_secret_test_only_1234567890",
      },
      body: JSON.stringify({ label: "attacker-second-owner" }),
    }),
    env,
  );
  assert.equal(secondBoot.status, 409);
  assert.equal((await secondBoot.json()).error, "ALREADY_BOOTSTRAPPED");

  // Bootstrapped owner key works immediately and signs Witness with human tenant_id
  const wResp = await handleRequest(
    new Request("https://api.integrity.dev/api/v2/witness/notarize", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${bootData.token}`,
        "Content-Type": "application/json",
        "X-Integrity-Tenant": "tenant-staging-demo",
      },
      body: JSON.stringify({ host_id: "staging-node-1", event_sha256: await sha256Hex("staging-boot-evt") }),
    }),
    env,
  );
  assert.equal(wResp.status, 201);
  const receipt = await wResp.json();
  assert.equal(receipt.tenant_id, "tenant-staging-demo");

  db.close();
});

// -----------------------------------------------------------------------------
// 10. POST /api/v2/go/issue -> Offline Ed25519 JWKS Verify -> verify-nonce 200 / 409
// -----------------------------------------------------------------------------
test("10. POST /api/v2/go/issue mints Ed25519 IGOT+jwt verified offline via JWKS and consumed once (200 -> 409)", async () => {
  const { tenantDo, keyRing, db } = await createTestTenant({ tenantId: "tenant-go-prod", defaultMaxHosts: 10 });
  const operatorKey = await tenantDo.createSubkey({
    label: "sre-go-issuer",
    role: "operator",
    scopes: ["go:issue", "go:verify"],
  });
  const daemonKey = await tenantDo.createSubkey({
    label: "endpoint-daemon",
    role: "daemon",
    scopes: ["go:verify"],
  });

  const env = {
    keyRing,
    DEFAULT_MAX_HOSTS: "10",
    RATE_LIMIT_CAPACITY: "100",
    RATE_LIMIT_REFILL_PER_SEC: "50",
    resolveTenantStub: () => tenantDo,
  };

  const cmdHash = await sha256Hex("terraform apply plan.out");

  // Daemon MUST NOT be allowed to issue GO-Tokens (403 FORBIDDEN)
  const daemonDenied = await handleRequest(
    new Request("https://api.integrity.dev/api/v2/go/issue", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${daemonKey.token}`,
        "Content-Type": "application/json",
        "X-Integrity-Tenant": "tenant-go-prod",
      },
      body: JSON.stringify({ category: "terraform", command_sha256: cmdHash }),
    }),
    env,
  );
  assert.equal(daemonDenied.status, 403);

  // Operator issues JIT GO-Token with out-of-range ttl_seconds=9999 -> clamped to 900s
  const issueResp = await handleRequest(
    new Request("https://api.integrity.dev/api/v2/go/issue", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${operatorKey.token}`,
        "Content-Type": "application/json",
        "X-Integrity-Tenant": "tenant-go-prod",
      },
      body: JSON.stringify({
        category: "terraform",
        command_sha256: cmdHash,
        ttl_seconds: 9999,
        issued_to: "agent-codex-prod",
      }),
    }),
    env,
  );
  assert.equal(issueResp.status, 201);
  const issued = await issueResp.json();
  assert.equal(issued.ok, true);
  assert.equal(issued.ttl_seconds, 900);
  assert.equal(issued.tenant_id, "tenant-go-prod");
  assert.ok(issued.nonce.startsWith("go_nonce_") && issued.nonce.length === 9 + 32);
  assert.equal(issued.token.split(".").length, 3);

  // Fetch public JWKS and verify the compact EdDSA JWS completely offline
  const jwksResp = await handleRequest(new Request("https://api.integrity.dev/.well-known/jwks.json"), env);
  assert.equal(jwksResp.status, 200);
  const jwks = await jwksResp.json();

  const verified = await verifyGoTokenOffline(issued.token, jwks, {
    expectedTenantId: "tenant-go-prod",
    expectedCategory: "terraform",
    expectedCommandSha256: cmdHash,
  });
  assert.equal(verified.valid, true, `Offline GO-Token verify failed: ${verified.errors.join("; ")}`);
  assert.deepEqual(verified.header, { alg: "EdDSA", typ: "IGOT+jwt", kid: issued.kid });
  assert.equal(verified.claims.tenant_id, "tenant-go-prod");
  assert.equal(verified.claims.nonce, issued.nonce);
  assert.equal(verified.claims.category, "terraform");
  assert.equal(verified.claims.command_sha256, cmdHash);
  assert.equal(verified.claims.issued_to, "agent-codex-prod");
  assert.equal(verified.claims.exp - verified.claims.iat, 900);

  // Tampering 1 char in payload must fail offline Ed25519 signature verification
  const parts = issued.token.split(".");
  const tamperedPayload = parts[1].slice(0, -1) + (parts[1].at(-1) === "A" ? "B" : "A");
  const tamperedVerify = await verifyGoTokenOffline(`${parts[0]}.${tamperedPayload}.${parts[2]}`, jwks);
  assert.equal(tamperedVerify.valid, false);

  // 1st POST /api/v2/go/verify-nonce -> 200 OK
  const consumeReqBody = JSON.stringify({
    nonce: verified.claims.nonce,
    expiresAt: new Date(verified.claims.exp * 1000).toISOString(),
    issuedTo: verified.claims.issued_to,
    scope: verified.claims.category,
  });
  const firstVerify = await handleRequest(
    new Request("https://api.integrity.dev/api/v2/go/verify-nonce", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${daemonKey.token}`,
        "Content-Type": "application/json",
        "X-Integrity-Tenant": "tenant-go-prod",
      },
      body: consumeReqBody,
    }),
    env,
  );
  assert.equal(firstVerify.status, 200);
  const firstBody = await firstVerify.json();
  assert.equal(firstBody.ok, true);
  assert.equal(firstBody.consumed, true);

  // 2nd POST /api/v2/go/verify-nonce -> 409 NONCE_REPLAY_DETECTED
  const secondVerify = await handleRequest(
    new Request("https://api.integrity.dev/api/v2/go/verify-nonce", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${daemonKey.token}`,
        "Content-Type": "application/json",
        "X-Integrity-Tenant": "tenant-go-prod",
      },
      body: consumeReqBody,
    }),
    env,
  );
  assert.equal(secondVerify.status, 409);
  assert.equal((await secondVerify.json()).error, "NONCE_REPLAY_DETECTED");

  // Verify OCSF audit log recorded `go_token.issue` with operator actor
  const ndjson = await tenantDo.exportAuditNdjson();
  const auditEvents = ndjson.trim().split("\n").map((l) => JSON.parse(l));
  const issueAudit = auditEvents.find((e) => e.activity_name === "go_token.issue");
  assert.ok(issueAudit, "Expected go_token.issue OCSF audit event");
  assert.equal(issueAudit.actor.type, "operator");
  assert.equal(issueAudit.actor.uid, operatorKey.key_id);

  // Fail-closed 503 when signing key is unavailable
  const noKey = await createTestTenant({ withoutSigningKey: true, tenantId: "tenant-nokey" });
  await assert.rejects(
    () => noKey.tenantDo.issueGoToken({ category: "deploy", ttl_seconds: 10 }),
    (err) => err instanceof DomainError && err.status === 503 && err.code === "SIGNING_KEY_UNAVAILABLE",
  );
  noKey.db.close();
  db.close();
});

// -----------------------------------------------------------------------------
// 11. Per-Tenant Plan Quota Provisioning & Suspension Override (max_hosts=2 vs DEFAULT_MAX_HOSTS=25)
// -----------------------------------------------------------------------------
test("11. POST /api/v2/billing/provision enforces per-tenant max_hosts=2 over DEFAULT_MAX_HOSTS=25 and blocks suspended tenants", async () => {
  const { tenantDo, keyRing, db } = await createTestTenant({ tenantId: "tenant-billing-pro", defaultMaxHosts: 25 });
  const daemonKey = await tenantDo.createSubkey({
    label: "fleet-daemon",
    role: "daemon",
    scopes: ["hosts:heartbeat", "hosts:read"],
  });

  const env = {
    keyRing,
    DEFAULT_MAX_HOSTS: "25",
    TENANT_BOOTSTRAP_SECRET: "boot_fallback_secret_9876543210",
    BILLING_BRIDGE_SECRET: "billing_bridge_secret_1234567890",
    RATE_LIMIT_CAPACITY: "100",
    RATE_LIMIT_REFILL_PER_SEC: "50",
    resolveTenantStub: () => tenantDo,
  };

  // Wrong secret -> 401
  const badAuth = await handleRequest(
    new Request("https://api.integrity.dev/api/v2/billing/provision", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Integrity-Tenant": "tenant-billing-pro",
        "X-Bootstrap-Secret": "wrong-secret",
      },
      body: JSON.stringify({ plan_tier: "pro", max_hosts: 2 }),
    }),
    env,
  );
  assert.equal(badAuth.status, 401);

  // Valid provision via BILLING_BRIDGE_SECRET -> sets max_hosts=2 (overrides global DEFAULT_MAX_HOSTS=25)
  const provResp = await handleRequest(
    new Request("https://api.integrity.dev/api/v2/billing/provision", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Integrity-Tenant": "tenant-billing-pro",
        "X-Bootstrap-Secret": "billing_bridge_secret_1234567890",
      },
      body: JSON.stringify({
        plan_tier: "pro",
        max_hosts: 2,
        subscription_id: "sub_creem_001",
        reason: "creem.subscription.active",
      }),
    }),
    env,
  );
  assert.equal(provResp.status, 200);
  const provBody = await provResp.json();
  assert.equal(provBody.plan_tier, "pro");
  assert.equal(provBody.max_hosts, 2);
  assert.equal(provBody.subscription_id, "sub_creem_001");

  const hbHeaders = {
    Authorization: `Bearer ${daemonKey.token}`,
    "Content-Type": "application/json",
    "X-Integrity-Tenant": "tenant-billing-pro",
  };

  // Host 1 & Host 2 accepted (201)
  for (const idx of [1, 2]) {
    const r = await handleRequest(
      new Request("https://api.integrity.dev/api/v2/hosts/heartbeat", {
        method: "POST",
        headers: hbHeaders,
        body: JSON.stringify({ host_id: `pro-node-${idx}`, hostname: `pro-${idx}`, os: "linux", arch: "amd64" }),
      }),
      env,
    );
    assert.equal(r.status, 201, `Host ${idx} should be accepted under max_hosts=2`);
    const hbData = await r.json();
    assert.equal(hbData.max_hosts, 2);
  }

  // Host 3 strictly rejected with 403 HOST_QUOTA_EXCEEDED even though global DEFAULT_MAX_HOSTS=25
  const thirdHost = await handleRequest(
    new Request("https://api.integrity.dev/api/v2/hosts/heartbeat", {
      method: "POST",
      headers: hbHeaders,
      body: JSON.stringify({ host_id: "pro-node-3", hostname: "pro-3", os: "linux", arch: "amd64" }),
    }),
    env,
  );
  assert.equal(thirdHost.status, 403);
  assert.equal((await thirdHost.json()).error, "HOST_QUOTA_EXCEEDED");

  // Suspend tenant via TENANT_BOOTSTRAP_SECRET fallback -> new host rejected with 403 TENANT_SUSPENDED
  const suspResp = await handleRequest(
    new Request("https://api.integrity.dev/api/v2/billing/provision", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Integrity-Tenant": "tenant-billing-pro",
        "X-Bootstrap-Secret": "boot_fallback_secret_9876543210",
      },
      body: JSON.stringify({
        plan_tier: "suspended",
        max_hosts: 0,
        subscription_id: "sub_creem_001",
        reason: "creem.subscription.canceled",
      }),
    }),
    env,
  );
  assert.equal(suspResp.status, 200);

  const suspendedNewHost = await handleRequest(
    new Request("https://api.integrity.dev/api/v2/hosts/heartbeat", {
      method: "POST",
      headers: hbHeaders,
      body: JSON.stringify({ host_id: "pro-node-4", hostname: "pro-4", os: "linux", arch: "amd64" }),
    }),
    env,
  );
  assert.equal(suspendedNewHost.status, 403);
  assert.equal((await suspendedNewHost.json()).error, "TENANT_SUSPENDED");

  db.close();
});

// -----------------------------------------------------------------------------
// 12. GET /api/v2/overview + Strict Allowlisted CORS Preflight
// -----------------------------------------------------------------------------
test("12. GET /api/v2/overview returns tenant dashboard state and enforces allowlisted CORS preflight", async () => {
  const { tenantDo, keyRing, db } = await createTestTenant({ tenantId: "tenant-dash-01", defaultMaxHosts: 10 });
  const auditorKey = await tenantDo.createSubkey({
    label: "dashboard-viewer",
    role: "auditor",
    scopes: ["overview:read"],
  });
  const daemonKey = await tenantDo.createSubkey({
    label: "node-daemon",
    role: "daemon",
    scopes: ["hosts:read"],
  });

  tenantDo.provisionPlan({ plan_tier: "team", max_hosts: 15, subscription_id: "sub_team_99" });
  tenantDo.upsertHost({ host_id: "acme-win-01", hostname: "dev-workstation-01", os: "windows", arch: "amd64" });
  await tenantDo.notarizeWitness({ host_id: "acme-win-01", event_sha256: await sha256Hex("overview-witness-1") });

  const env = {
    keyRing,
    DEFAULT_MAX_HOSTS: "10",
    RATE_LIMIT_CAPACITY: "100",
    RATE_LIMIT_REFILL_PER_SEC: "50",
    resolveTenantStub: () => tenantDo,
  };

  // CORS preflight for production dashboard origin https://integrityharness.dev -> 204 + allowlisted header
  const preflightProd = await handleRequest(
    new Request("https://api.integrity.dev/api/v2/overview", {
      method: "OPTIONS",
      headers: {
        Origin: "https://integrityharness.dev",
        "Access-Control-Request-Method": "GET",
        "Access-Control-Request-Headers": "Authorization, X-Integrity-Tenant",
      },
    }),
    env,
  );
  assert.equal(preflightProd.status, 204);
  assert.equal(preflightProd.headers.get("Access-Control-Allow-Origin"), "https://integrityharness.dev");
  assert.match(preflightProd.headers.get("Access-Control-Allow-Methods") || "", /GET/);
  assert.equal(preflightProd.headers.get("Vary"), "Origin");

  // CORS preflight for http://localhost:5173 -> 204 + allowlisted header
  const preflightLocal = await handleRequest(
    new Request("https://api.integrity.dev/api/v2/overview", {
      method: "OPTIONS",
      headers: { Origin: "http://localhost:5173" },
    }),
    env,
  );
  assert.equal(preflightLocal.status, 204);
  assert.equal(preflightLocal.headers.get("Access-Control-Allow-Origin"), "http://localhost:5173");

  // CORS preflight for untrusted origin -> 403 CORS_ORIGIN_FORBIDDEN and NO ACAO header
  const preflightEvil = await handleRequest(
    new Request("https://api.integrity.dev/api/v2/overview", {
      method: "OPTIONS",
      headers: { Origin: "https://evil.example.com" },
    }),
    env,
  );
  assert.equal(preflightEvil.status, 403);
  assert.equal(preflightEvil.headers.get("Access-Control-Allow-Origin"), null);

  // Daemon role is forbidden on GET /api/v2/overview
  const daemonOverview = await handleRequest(
    new Request("https://api.integrity.dev/api/v2/overview", {
      headers: {
        Authorization: `Bearer ${daemonKey.token}`,
        "X-Integrity-Tenant": "tenant-dash-01",
      },
    }),
    env,
  );
  assert.equal(daemonOverview.status, 403);

  // Auditor with overview:read fetches GET /api/v2/overview with production Origin header
  const overviewResp = await handleRequest(
    new Request("https://api.integrity.dev/api/v2/overview", {
      headers: {
        Authorization: `Bearer ${auditorKey.token}`,
        "X-Integrity-Tenant": "tenant-dash-01",
        Origin: "https://integrityharness.dev",
      },
    }),
    env,
  );
  assert.equal(overviewResp.status, 200);
  assert.equal(overviewResp.headers.get("Access-Control-Allow-Origin"), "https://integrityharness.dev");
  const overview = await overviewResp.json();
  assert.equal(overview.tenant_id, "tenant-dash-01");
  assert.equal(overview.plan.plan_tier, "team");
  assert.equal(overview.plan.max_hosts, 15);
  assert.equal(overview.killswitch.mode, "OPEN");
  assert.equal(overview.host_count, 1);
  assert.equal(overview.hosts.length, 1);
  assert.equal(overview.hosts[0].host_id, "acme-win-01");
  assert.equal(overview.recent_witness.length, 1);
  assert.ok(overview.recent_audit.length >= 3);

  db.close();
});

// -----------------------------------------------------------------------------
// 13. Anti-DO-Spawning Guard (Unauth Rejection) & Rate-Bucket SQLite Pruning
// -----------------------------------------------------------------------------
test("13. Edge Worker rejects unauthenticated/malformed requests BEFORE instantiating TenantDO and prunes expired rate_buckets", async () => {
  const { tenantDo, keyRing, db } = await createTestTenant({ defaultMaxHosts: 10 });
  let spawnCount = 0;

  const env = {
    keyRing,
    TENANT_BOOTSTRAP_SECRET: "bootstrap-secret-xyz",
    DEFAULT_MAX_HOSTS: "10",
    RATE_LIMIT_CAPACITY: "100",
    RATE_LIMIT_REFILL_PER_SEC: "50",
    resolveTenantStub: () => {
      spawnCount += 1;
      return tenantDo;
    },
  };

  // 1. Unauthenticated API call with attacker-chosen random X-Integrity-Tenant -> 401 & ZERO DO spawns
  const unauthResp = await handleRequest(
    new Request("https://api.integrity.dev/api/v2/hosts", {
      headers: { "X-Integrity-Tenant": "attacker-random-tenant-99999" },
    }),
    env,
  );
  assert.equal(unauthResp.status, 401);
  assert.equal(spawnCount, 0, "Unauthenticated request must NOT instantiate a TenantDO");

  // 2. Malformed X-Integrity-Tenant header -> 400 & ZERO DO spawns
  const badTenantResp = await handleRequest(
    new Request("https://api.integrity.dev/api/v2/hosts", {
      headers: {
        Authorization: "Bearer some-dummy-token-123456",
        "X-Integrity-Tenant": "../bad tenant!",
      },
    }),
    env,
  );
  assert.equal(badTenantResp.status, 400);
  assert.equal(spawnCount, 0, "Malformed tenant header must NOT instantiate a TenantDO");

  // 3. Wrong bootstrap secret -> 401 & ZERO DO spawns
  const badBootResp = await handleRequest(
    new Request("https://api.integrity.dev/api/v2/tenants/bootstrap", {
      method: "POST",
      headers: {
        "X-Integrity-Tenant": "attacker-boot-tenant",
        "X-Bootstrap-Secret": "wrong-secret",
      },
    }),
    env,
  );
  assert.equal(badBootResp.status, 401);
  assert.equal(spawnCount, 0, "Invalid bootstrap secret must NOT instantiate a TenantDO");

  // 4. Unknown path even with Bearer token -> 404 & ZERO DO spawns
  const notFoundResp = await handleRequest(
    new Request("https://api.integrity.dev/api/v2/nonexistent-endpoint", {
      headers: {
        Authorization: "Bearer some-dummy-token-123456",
        "X-Integrity-Tenant": "attacker-404-tenant",
      },
    }),
    env,
  );
  assert.equal(notFoundResp.status, 404);
  assert.equal(spawnCount, 0, "Unknown route must NOT instantiate a TenantDO");

  // 5. Public endpoints (health + jwks) MUST NOT instantiate any TenantDO
  const healthResp = await handleRequest(
    new Request("https://api.integrity.dev/api/v2/health", {
      headers: { "X-Integrity-Tenant": "public-probe-tenant" },
    }),
    env,
  );
  assert.equal(healthResp.status, 200);
  assert.equal(spawnCount, 0);

  // 6. Expired rate_buckets rows MUST be pruned from TenantDO SQLite
  const t0 = 1_700_000_000_000;
  tenantDo.checkRateLimit("ip:198.51.100.1:tenant:t1", { capacity: 10, refillPerSec: 1, nowMs: t0 });
  tenantDo.checkRateLimit("ip:198.51.100.2:tenant:t1", { capacity: 10, refillPerSec: 1, nowMs: t0 });
  const beforeCount = Number(db.prepare("SELECT COUNT(*) AS cnt FROM rate_buckets").get().cnt);
  assert.equal(beforeCount, 2);

  // Advance clock by 2 hours (> 1 hour default TTL) and trigger prune
  const tLater = t0 + 7_200_000;
  tenantDo.checkRateLimit("ip:198.51.100.3:tenant:t1", {
    capacity: 10,
    refillPerSec: 1,
    nowMs: tLater,
    forcePrune: true,
  });
  const remainingRows = db.prepare("SELECT bucket_key FROM rate_buckets").all();
  assert.equal(remainingRows.length, 1);
  assert.equal(remainingRows[0].bucket_key, "ip:198.51.100.3:tenant:t1");

  db.close();
});
