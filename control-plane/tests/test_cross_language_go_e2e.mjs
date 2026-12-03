/**
 * Real Cross-Language E2E Test:
 * Compiled Go `integrity` + `integrityd` binaries <-> Live Node 24 `worker.mjs` + SQLite `TenantDO` + Ed25519 JWKS
 *
 * Proves with ZERO mocks:
 * 1. `integrityd` boots and automatically sends `POST /api/v2/hosts/heartbeat` into TenantDO SQLite.
 * 2. `integrity hook` blocks `terraform apply plan.out` without evidence/GO-token AND `integrityd` ships
 *    the SHA-256 event digest to `POST /api/v2/witness/notarize`.
 * 3. `integrity-verify.mjs` verifies the live Witness receipt offline using ONLY `GET /.well-known/jwks.json` (exit 0).
 * 4. `integrity evidence` caches fresh workspace digest in `integrityd`.
 * 5. `integrity go-mint` calls live `POST /api/v2/go/issue` and receives a real Ed25519 JWS GO-Token.
 * 6. `integrity hook --go-token <tok>` verifies the Ed25519 signature against live JWKS and consumes the
 *    single-use nonce via `POST /api/v2/go/verify-nonce`: 1st run ALLOW (exit 0), 2nd replay DENY (exit 2 / 409).
 */

import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { DatabaseSync } from "node:sqlite";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { execFileSync, spawn, spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import { WitnessKeyRing } from "../src/crypto.mjs";
import { TenantDO, createNodeSqliteStorage } from "../src/tenant_do.mjs";
import { handleRequest } from "../src/worker.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DAEMON_GO_DIR = path.resolve(__dirname, "../../daemon-go");
const VERIFY_CLI_PATH = path.resolve(__dirname, "../cli/integrity-verify.mjs");
const TENANT_ID = "tenant-cross-e2e";

function hasGoCompiler() {
  const r = spawnSync("go", ["version"], { encoding: "utf8" });
  return r.status === 0;
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function runBin(bin, args, opts = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(bin, args, { ...opts, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => (stdout += d.toString("utf8")));
    child.stderr.on("data", (d) => (stderr += d.toString("utf8")));
    child.on("error", reject);
    child.on("close", (code) => resolve({ status: code, stdout, stderr }));
  });
}

async function startLiveControlPlane() {
  const db = new DatabaseSync(":memory:");
  const storage = createNodeSqliteStorage(db);
  const keyRing = await WitnessKeyRing.createEphemeral("witness-cross-e2e-k1");
  const tenantDo = new TenantDO(
    { storage, id: { toString: () => TENANT_ID } },
    { TENANT_ID, DEFAULT_MAX_HOSTS: "10", keyRing },
  );

  const ownerKey = await tenantDo.createSubkey({
    label: "e2e-owner",
    role: "tenant_owner",
    scopes: ["*"],
  });
  const daemonKey = await tenantDo.createSubkey({
    label: "e2e-daemon",
    role: "daemon",
    scopes: ["hosts:heartbeat", "hosts:read", "witness:notarize", "killswitch:read", "killswitch:tighten", "go:verify"],
  });

  const env = {
    keyRing,
    DEFAULT_MAX_HOSTS: "10",
    RATE_LIMIT_CAPACITY: "200",
    RATE_LIMIT_REFILL_PER_SEC: "100",
    resolveTenantStub: () => tenantDo,
  };

  const server = http.createServer(async (req, res) => {
    try {
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      const body = chunks.length > 0 ? Buffer.concat(chunks) : undefined;
      const url = `http://127.0.0.1:${server.address().port}${req.url}`;
      const webReq = new Request(url, {
        method: req.method,
        headers: req.headers,
        body: req.method === "GET" || req.method === "HEAD" ? undefined : body,
      });
      const webResp = await handleRequest(webReq, env);
      res.statusCode = webResp.status;
      for (const [k, v] of webResp.headers.entries()) {
        res.setHeader(k, v);
      }
      const respBuf = Buffer.from(await webResp.arrayBuffer());
      res.end(respBuf);
    } catch (err) {
      res.statusCode = 500;
      res.end(JSON.stringify({ error: String(err) }));
    }
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  return { server, baseUrl, db, tenantDo, keyRing, ownerKey, daemonKey };
}

test("Cross-Language E2E: compiled Go integrity + integrityd <-> live worker.mjs + TenantDO + Ed25519 JWKS", {
  skip: !hasGoCompiler() ? "go compiler not installed" : false,
}, async () => {
  const workDir = mkdtempSync(path.join(tmpdir(), "integrity-cross-e2e-"));
  const repoDir = path.join(workDir, "project");
  const ext = process.platform === "win32" ? ".exe" : "";
  const integrityBin = path.join(workDir, `integrity${ext}`);
  const integritydBin = path.join(workDir, `integrityd${ext}`);
  const ipcEndpoint =
    process.platform === "win32"
      ? `127.0.0.1:${47300 + Math.floor(Math.random() * 1000)}`
      : path.join(workDir, "integrityd.sock");

  const cp = await startLiveControlPlane();
  let daemonProc = null;

  try {
    // 0. Build real Go binaries (`integrity` + `integrityd`)
    execFileSync("go", ["build", "-o", integrityBin, "./cmd/integrity"], { cwd: DAEMON_GO_DIR, stdio: "pipe" });
    execFileSync("go", ["build", "-o", integritydBin, "./cmd/integrityd"], { cwd: DAEMON_GO_DIR, stdio: "pipe" });

    // Create sample workspace
    execFileSync("git", ["init", repoDir], { stdio: "pipe" });
    writeFileSync(path.join(repoDir, "main.tf"), 'resource "null_resource" "prod" {}\n');

    // 1. Launch real `integrityd` connected to live Control Plane HTTP server
    daemonProc = spawn(
      integritydBin,
      [
        "-ipc", ipcEndpoint,
        "-tenant", TENANT_ID,
        "-control-plane", cp.baseUrl,
        "-token", cp.daemonKey.token,
        "-nonce-store", path.join(workDir, "consumed_nonces.json"),
        "-allow-insecure-loopback-jwks",
      ],
      { stdio: ["ignore", "pipe", "pipe"] },
    );

    // Wait for `integrity status` to succeed and heartbeat to persist in TenantDO SQLite
    let ready = false;
    for (let i = 0; i < 40; i++) {
      const st = await runBin(integrityBin, ["status", "-ipc", ipcEndpoint]);
      if (st.status === 0 && cp.tenantDo.listHosts().length >= 1) {
        ready = true;
        break;
      }
      await sleep(100);
    }
    assert.equal(ready, true, "integrityd must come online and persist live heartbeat in TenantDO SQLite");
    const hosts = cp.tenantDo.listHosts();
    assert.equal(hosts.length, 1);
    const hostId = hosts[0].host_id;

    // 2. Blocked `integrity hook` without evidence/GO-token -> exit 2 AND Witness notarized in TenantDO
    const deniedHook = await runBin(
      integrityBin,
      ["hook", "-format", "codex", "-ipc", ipcEndpoint, "-command", "terraform apply plan.out"],
      { cwd: repoDir },
    );
    assert.equal(deniedHook.status, 2, `Expected exit 2 without evidence/GO, got ${deniedHook.status}: ${deniedHook.stdout}`);

    // Wait briefly for async Witness shipper goroutine to notarize the blocked hook event
    let chain = [];
    for (let i = 0; i < 30; i++) {
      chain = cp.tenantDo.getWitnessChain(hostId);
      if (chain.length >= 1) break;
      await sleep(100);
    }
    assert.ok(chain.length >= 1, "integrityd witness shipper must notarize blocked hook event to TenantDO");

    // 3. Fetch live `/.well-known/jwks.json` over HTTP and verify the shipped receipt completely OFFLINE!
    const jwksResp = await fetch(`${cp.baseUrl}/.well-known/jwks.json`);
    assert.equal(jwksResp.status, 200);
    const jwksDoc = await jwksResp.json();
    const jwksPath = path.join(workDir, "live-jwks.json");
    const receiptPath = path.join(workDir, "live-receipt.json");
    writeFileSync(jwksPath, JSON.stringify(jwksDoc));
    writeFileSync(receiptPath, JSON.stringify(chain[0]));

    const verifyRun = await runBin(process.execPath, [VERIFY_CLI_PATH, "--receipt", receiptPath, "--jwks", jwksPath]);
    assert.equal(verifyRun.status, 0, `integrity-verify failed: ${verifyRun.stderr}`);
    assert.equal(JSON.parse(verifyRun.stdout).valid, true, "Offline CLI MUST verify Go-shipped Ed25519 Witness receipt");

    // 4. Record fresh evidence via real `integrity evidence`
    const evRun = await runBin(
      integrityBin,
      ["evidence", "-check", "unit-tests", "-ipc", ipcEndpoint, "--", process.execPath, "-e", "process.exit(0)"],
      { cwd: repoDir },
    );
    assert.equal(evRun.status, 0, `integrity evidence failed: ${evRun.stderr}`);

    // 5. Mint a real Ed25519 JIT GO-Token via real `integrity go-mint` calling live `POST /api/v2/go/issue`
    const mintRun = await runBin(integrityBin, [
      "go-mint",
      "-control-plane", cp.baseUrl,
      "-tenant", TENANT_ID,
      "-token", cp.ownerKey.token,
      "-category", "terraform",
      "-command", "terraform apply plan.out",
      "-ttl", "180",
    ]);
    assert.equal(mintRun.status, 0, `integrity go-mint failed: ${mintRun.stderr}`);
    const minted = JSON.parse(mintRun.stdout);
    assert.ok(typeof minted.token === "string" && minted.token.split(".").length === 3);

    // 6. Execute `integrity hook --go-token <minted>` -> 1st run ALLOWED (exit 0)
    const allowedRun = await runBin(
      integrityBin,
      ["hook", "-format", "codex", "-ipc", ipcEndpoint, "-command", "terraform apply plan.out", "-go-token", minted.token],
      { cwd: repoDir },
    );
    assert.equal(allowedRun.status, 0, `Expected 1st Ed25519 GO-Token use ALLOWED (exit 0), got ${allowedRun.status}: ${allowedRun.stdout}`);

    // 7. Replay the EXACT same GO-Token -> MUST BE BLOCKED (exit 2) by single-use nonce guard!
    const replayRun = await runBin(
      integrityBin,
      ["hook", "-format", "codex", "-ipc", ipcEndpoint, "-command", "terraform apply plan.out", "-go-token", minted.token],
      { cwd: repoDir },
    );
    assert.equal(replayRun.status, 2, `Expected replayed GO-Token BLOCKED (exit 2), got ${replayRun.status}: ${replayRun.stdout}`);
    assert.match(replayRun.stdout, /replay/i);
  } finally {
    if (daemonProc && !daemonProc.killed) {
      daemonProc.kill();
      await sleep(150);
    }
    cp.server.close();
    cp.db.close();
    rmSync(workDir, { recursive: true, force: true });
  }
});
