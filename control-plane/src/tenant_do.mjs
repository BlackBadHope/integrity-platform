/**
 * Integrity Platform 2.0 — Linearizable SQLite-Backed Per-Tenant Durable Object (`TenantDO`)
 *
 * Works seamlessly on BOTH:
 *   1. Cloudflare Workers Durable Objects SQLite storage (`ctx.storage.sql` + `ctx.storage.transactionSync`)
 *   2. Node 24 built-in `node:sqlite` (`DatabaseSync`) via `createNodeSqliteStorage(db)` for hermetic testing
 *
 * Eliminates every KV eventual-consistency / lost-update / TOCTOU flaw from v1.3:
 *   - Atomic SQLite transactions for host quota enforcement & 500+ concurrent host persistence
 *   - Strictly monotonic per-host Witness sequence numbers with unbroken `prev_receipt_sha256` hash chains
 *   - Fail-closed Ed25519 signing (never emits `signature: null`)
 *   - Optimistic-version CAS Killswitch with tighten-only agent semantics & ZERO vendor backdoor
 *   - Persistent SQLite-backed single-use JIT GO-Token nonce replay prevention
 *   - Streaming OCSF-aligned NDJSON SIEM export with zero 100-item ring-buffer truncation
 */

import {
  GENESIS_PREV_SHA256,
  WitnessKeyRing,
  buildWitnessPayload,
  computeReceiptSha256,
  hashToken,
  randomHex,
  signGoToken,
  timingSafeEqualString,
} from "./crypto.mjs";

export const KILLSWITCH_MODES = Object.freeze({
  OPEN: 0,
  READ_ONLY: 1,
  LOCKDOWN: 2,
  KILL: 3,
});

export const VALID_MODES = new Set(Object.keys(KILLSWITCH_MODES));

export const PLAN_TIER_DEFAULTS = Object.freeze({
  free: 3,
  pro: 10,
  team: 25,
  enterprise: 500,
  suspended: 0,
});

export const VALID_PLAN_TIERS = new Set(Object.keys(PLAN_TIER_DEFAULTS));

/**
 * Forbidden vendor backdoor / god-mode actor roles.
 * Platform 2.0 has ZERO vendor override authority over tenant killswitches or keys.
 */
export const FORBIDDEN_VENDOR_ROLES = new Set([
  "vendor",
  "vendor_admin",
  "vendor_support",
  "platform_admin",
  "platform_support",
  "superadmin",
  "god_mode",
  "backdoor",
  "break_glass_vendor",
]);

export const OCSF_CLASSES = Object.freeze({
  AUTHENTICATION: 3002,
  API_ACTIVITY: 6003,
  SECURITY_FINDING: 2001,
  CONFIG_CHANGE: 3004,
});

/**
 * Structured domain error with HTTP status & machine code.
 */
export class DomainError extends Error {
  /**
   * @param {number} status
   * @param {string} code
   * @param {string} message
   * @param {object} [details]
   */
  constructor(status, code, message, details = undefined) {
    super(message);
    this.name = "DomainError";
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

/**
 * Wrap a Node 24 `node:sqlite` `DatabaseSync` instance with the exact Cloudflare
 * Durable Object `ctx.storage` SQLite surface (`storage.sql.exec` + `storage.transactionSync`).
 *
 * @param {import("node:sqlite").DatabaseSync} db
 */
export function createNodeSqliteStorage(db) {
  let txDepth = 0;

  const sql = {
    /**
     * Execute a parameterized SQL statement, returning a Cloudflare DO-compatible cursor.
     * @param {string} query
     * @param {...unknown} params
     */
    exec(query, ...params) {
      const trimmed = query.trim();
      const stmt = db.prepare(trimmed);
      const upper = trimmed.toUpperCase();
      const returnsRows =
        upper.startsWith("SELECT") ||
        upper.startsWith("PRAGMA") ||
        upper.startsWith("WITH") ||
        upper.includes(" RETURNING ");

      let rows = [];
      let rowsWritten = 0;
      if (returnsRows) {
        rows = stmt.all(...params);
      } else {
        const res = stmt.run(...params);
        rowsWritten = Number(res?.changes ?? 0);
      }

      return {
        toArray() {
          return rows;
        },
        one() {
          if (rows.length !== 1) {
            throw new Error(`Expected exactly 1 row, got ${rows.length}`);
          }
          return rows[0];
        },
        get rowsRead() {
          return rows.length;
        },
        get rowsWritten() {
          return rowsWritten;
        },
        [Symbol.iterator]() {
          return rows[Symbol.iterator]();
        },
      };
    },
  };

  return {
    sql,
    /**
     * Execute `fn` atomically inside an IMMEDIATE transaction (with nested SAVEPOINT support).
     * @template T
     * @param {() => T} fn
     * @returns {T}
     */
    transactionSync(fn) {
      if (txDepth === 0) {
        db.exec("BEGIN IMMEDIATE");
        txDepth++;
        try {
          const result = fn();
          db.exec("COMMIT");
          return result;
        } catch (err) {
          try {
            db.exec("ROLLBACK");
          } catch {
            // ignore rollback error if already aborted
          }
          throw err;
        } finally {
          txDepth--;
        }
      }

      const sp = `sp_${txDepth}`;
      db.exec(`SAVEPOINT ${sp}`);
      txDepth++;
      try {
        const result = fn();
        db.exec(`RELEASE SAVEPOINT ${sp}`);
        return result;
      } catch (err) {
        try {
          db.exec(`ROLLBACK TO SAVEPOINT ${sp}`);
          db.exec(`RELEASE SAVEPOINT ${sp}`);
        } catch {
          // ignore
        }
        throw err;
      } finally {
        txDepth--;
      }
    },
  };
}

const SCHEMA_STATEMENTS = [
  `CREATE TABLE IF NOT EXISTS killswitch_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    mode TEXT NOT NULL,
    version INTEGER NOT NULL,
    reason TEXT NOT NULL,
    updated_by TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    expires_at TEXT
  )`,
  `CREATE TABLE IF NOT EXISTS hosts (
    host_id TEXT PRIMARY KEY,
    hostname TEXT NOT NULL,
    os TEXT NOT NULL,
    arch TEXT NOT NULL,
    daemon_version TEXT NOT NULL,
    agent_count INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'online',
    policy_sha256 TEXT,
    last_seen_at TEXT NOT NULL,
    first_seen_at TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}'
  )`,
  `CREATE TABLE IF NOT EXISTS subkeys (
    key_id TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    role TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    scopes_json TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    revoked_at TEXT,
    expires_at TEXT
  )`,
  `CREATE TABLE IF NOT EXISTS witness_receipts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    event_sha256 TEXT NOT NULL,
    prev_receipt_sha256 TEXT NOT NULL,
    receipt_sha256 TEXT NOT NULL UNIQUE,
    kid TEXT NOT NULL,
    signature_b64u TEXT NOT NULL,
    notarized_at TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    UNIQUE(host_id, seq)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_witness_host_seq ON witness_receipts (host_id, seq DESC)`,
  `CREATE TABLE IF NOT EXISTS audit_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    ts TEXT NOT NULL,
    actor_type TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT,
    outcome TEXT NOT NULL,
    ocsf_class_uid INTEGER NOT NULL,
    severity_id INTEGER NOT NULL DEFAULT 1,
    details_json TEXT NOT NULL DEFAULT '{}'
  )`,
  `CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_events (ts, seq)`,
  `CREATE TABLE IF NOT EXISTS go_nonces (
    nonce TEXT PRIMARY KEY,
    issued_to TEXT,
    scope TEXT,
    consumed_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_go_nonces_exp ON go_nonces (expires_at)`,
  `CREATE TABLE IF NOT EXISTS rate_buckets (
    bucket_key TEXT PRIMARY KEY,
    tokens REAL NOT NULL,
    capacity REAL NOT NULL,
    refill_per_sec REAL NOT NULL,
    updated_at_ms INTEGER NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_rate_buckets_updated ON rate_buckets (updated_at_ms)`,
  `CREATE TABLE IF NOT EXISTS tenant_meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    tenant_id TEXT NOT NULL,
    updated_at TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS tenant_plan (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    plan_tier TEXT NOT NULL,
    max_hosts INTEGER NOT NULL,
    subscription_id TEXT,
    reason TEXT,
    updated_at TEXT NOT NULL
  )`,
];

/**
 * Per-tenant linearizable Durable Object (`TenantDO`).
 */
export class TenantDO {
  /**
   * @param {{ storage: ReturnType<typeof createNodeSqliteStorage>, id?: { toString(): string }, waitUntil?: (p: Promise<unknown>) => void }} ctx
   * @param {{ WITNESS_KEYRING_JSON?: string, WORM_ARCHIVE?: { put(key: string, value: string, opts?: object): Promise<unknown> }, DEFAULT_MAX_HOSTS?: string, TENANT_ID?: string, keyRing?: WitnessKeyRing }} env
   */
  constructor(ctx, env = {}) {
    this.ctx = ctx;
    this.storage = ctx.storage;
    this.sql = ctx.storage.sql;
    this.env = env;
    this.tenantId = env.TENANT_ID || (ctx.id ? String(ctx.id) : "tenant-default");
    /** @type {WitnessKeyRing | null} */
    this._keyRing = env.keyRing ?? null;
    /** @type {Promise<WitnessKeyRing | null> | null} */
    this._keyRingLoadPromise = null;
    /**
     * Per-host async mutex queue guaranteeing strict serializability across the
     * async Ed25519 `crypto.subtle.sign` boundary so concurrent witness notarizations
     * never race on `prev_receipt_sha256` or `seq`.
     * @type {Map<string, Promise<unknown>>}
     */
    this._hostWitnessLocks = new Map();

    this.initSchema();
  }

  /**
   * Initialize SQLite tables & singleton killswitch row idempotently.
   */
  initSchema() {
    this.storage.transactionSync(() => {
      for (const stmt of SCHEMA_STATEMENTS) {
        this.sql.exec(stmt);
      }
      const existing = this.sql.exec("SELECT id FROM killswitch_state WHERE id = 1").toArray();
      if (existing.length === 0) {
        this.sql.exec(
          `INSERT INTO killswitch_state (id, mode, version, reason, updated_by, updated_at, expires_at)
           VALUES (1, 'OPEN', 1, 'initial_bootstrap', 'system:bootstrap', ?, NULL)`,
          new Date().toISOString(),
        );
      }
      const metaRows = this.sql.exec("SELECT tenant_id FROM tenant_meta WHERE id = 1").toArray();
      if (metaRows.length === 1 && metaRows[0].tenant_id) {
        this.tenantId = String(metaRows[0].tenant_id);
      }
    });
  }

  /**
   * Bind the human-readable tenant identifier once (so Cloudflare DO hex IDs are
   * never leaked into Witness receipts or SIEM OCSF exports).
   * @param {string} tenantId
   */
  bindTenantId(tenantId) {
    if (!tenantId || typeof tenantId !== "string" || !/^[a-zA-Z0-9._-]{2,64}$/.test(tenantId)) {
      return;
    }
    if (this.tenantId === tenantId) return;
    this.tenantId = tenantId;
    this.sql.exec(
      `INSERT INTO tenant_meta (id, tenant_id, updated_at)
       VALUES (1, ?, ?)
       ON CONFLICT(id) DO UPDATE SET tenant_id = excluded.tenant_id, updated_at = excluded.updated_at`,
      tenantId,
      new Date().toISOString(),
    );
  }

  /**
   * Resolve active WitnessKeyRing. Returns null if unconfigured (callers MUST fail closed).
   * @returns {Promise<WitnessKeyRing | null>}
   */
  async getKeyRing() {
    if (this._keyRing) return this._keyRing;
    if (this._keyRingLoadPromise) return this._keyRingLoadPromise;
    if (this.env.WITNESS_KEYRING_JSON) {
      this._keyRingLoadPromise = WitnessKeyRing.fromJSON(this.env.WITNESS_KEYRING_JSON).then((ring) => {
        this._keyRing = ring;
        return ring;
      });
      return this._keyRingLoadPromise;
    }
    return null;
  }

  /**
   * Inject or rotate keyring at runtime (for tests or key rotation ceremonies).
   * @param {WitnessKeyRing | null} keyRing
   */
  setKeyRing(keyRing) {
    this._keyRing = keyRing;
    this._keyRingLoadPromise = null;
  }

  /**
   * Append an immutable OCSF-aligned audit event into SQLite (unlimited retention; no 100-item ring buffer).
   */
  recordAuditEvent({
    actorType = "system",
    actorId = "unknown",
    action,
    target = null,
    outcome = "success",
    ocsfClassUid = OCSF_CLASSES.API_ACTIVITY,
    severityId = 1,
    details = {},
    ts = new Date().toISOString(),
  }) {
    const eventId = `evt_${randomHex(12)}`;
    this.sql.exec(
      `INSERT INTO audit_events
        (event_id, ts, actor_type, actor_id, action, target, outcome, ocsf_class_uid, severity_id, details_json)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      eventId,
      ts,
      actorType,
      actorId,
      action,
      target,
      outcome,
      ocsfClassUid,
      severityId,
      JSON.stringify(details),
    );
    return eventId;
  }

  // ---------------------------------------------------------------------------
  // 1. Linearizable Host Registry & Quota Enforcement (Zero TOCTOU / Zero Lost Updates)
  // ---------------------------------------------------------------------------

  /**
   * Atomically register or update a host heartbeat while strictly enforcing `maxHosts`.
   * If a per-tenant plan row exists in SQLite (`tenant_plan`), its `max_hosts` overrides
   * the global `DEFAULT_MAX_HOSTS` fallback, and `plan_tier === "suspended"` rejects new
   * hosts with `403 TENANT_SUSPENDED`.
   *
   * @param {object} host
   * @param {number} [maxHosts]
   * @param {{ actorType?: string, actorId?: string }} [actor]
   */
  upsertHost(host, maxHosts = Number(this.env.DEFAULT_MAX_HOSTS ?? 25), actor = { actorType: "daemon", actorId: host?.host_id || "unknown" }) {
    if (!host || typeof host.host_id !== "string" || host.host_id.trim().length === 0) {
      throw new DomainError(400, "INVALID_HOST_ID", "host_id must be a non-empty string");
    }
    if (!Number.isInteger(maxHosts) || maxHosts < 1) {
      throw new DomainError(400, "INVALID_MAX_HOSTS", "maxHosts must be a positive integer");
    }

    const hostId = host.host_id.trim();
    const hostname = typeof host.hostname === "string" && host.hostname.trim() ? host.hostname.trim() : hostId;
    const os = typeof host.os === "string" && host.os.trim() ? host.os.trim() : "unknown";
    const arch = typeof host.arch === "string" && host.arch.trim() ? host.arch.trim() : "unknown";
    const daemonVersion =
      typeof host.daemon_version === "string" && host.daemon_version.trim() ? host.daemon_version.trim() : "2.0.0";
    const agentCount = Number.isInteger(host.agent_count) && host.agent_count >= 0 ? host.agent_count : 0;
    const status = typeof host.status === "string" && host.status.trim() ? host.status.trim() : "online";
    const policySha256 = typeof host.policy_sha256 === "string" ? host.policy_sha256 : null;
    const metadataJson = JSON.stringify(host.metadata && typeof host.metadata === "object" ? host.metadata : {});
    const now = new Date().toISOString();

    return this.storage.transactionSync(() => {
      const planRows = this.sql
        .exec("SELECT plan_tier, max_hosts FROM tenant_plan WHERE id = 1")
        .toArray();
      const effectivePlanTier = planRows.length === 1 ? String(planRows[0].plan_tier) : null;
      const effectiveMaxHosts = planRows.length === 1 ? Number(planRows[0].max_hosts) : maxHosts;

      const existingRows = this.sql
        .exec("SELECT host_id, first_seen_at FROM hosts WHERE host_id = ?", hostId)
        .toArray();

      if (existingRows.length > 0) {
        this.sql.exec(
          `UPDATE hosts
           SET hostname = ?, os = ?, arch = ?, daemon_version = ?, agent_count = ?,
               status = ?, policy_sha256 = ?, last_seen_at = ?, metadata_json = ?
           WHERE host_id = ?`,
          hostname,
          os,
          arch,
          daemonVersion,
          agentCount,
          status,
          policySha256,
          now,
          metadataJson,
          hostId,
        );
        const countRow = this.sql.exec("SELECT COUNT(*) AS cnt FROM hosts").one();
        this.recordAuditEvent({
          actorType: actor.actorType || "daemon",
          actorId: actor.actorId || hostId,
          action: "host.heartbeat.update",
          target: hostId,
          outcome: "success",
          details: { hostname, os, arch, daemon_version: daemonVersion, total_hosts: Number(countRow.cnt) },
          ts: now,
        });
        return {
          created: false,
          total_hosts: Number(countRow.cnt),
          max_hosts: effectiveMaxHosts,
          plan_tier: effectivePlanTier || "default",
          host: {
            host_id: hostId,
            hostname,
            os,
            arch,
            daemon_version: daemonVersion,
            agent_count: agentCount,
            status,
            policy_sha256: policySha256,
            first_seen_at: existingRows[0].first_seen_at,
            last_seen_at: now,
          },
        };
      }

      // New host: reject immediately if tenant subscription is suspended
      if (effectivePlanTier === "suspended") {
        this.recordAuditEvent({
          actorType: actor.actorType || "daemon",
          actorId: actor.actorId || hostId,
          action: "host.register.rejected",
          target: hostId,
          outcome: "denied",
          ocsfClassUid: OCSF_CLASSES.SECURITY_FINDING,
          severityId: 3,
          details: { reason: "TENANT_SUSPENDED", plan_tier: "suspended" },
          ts: now,
        });
        throw new DomainError(
          403,
          "TENANT_SUSPENDED",
          "Tenant subscription is suspended; new host registrations are rejected",
          { plan_tier: "suspended" },
        );
      }

      // New host: atomically enforce plan quota inside the same SQLite transaction
      const countRow = this.sql.exec("SELECT COUNT(*) AS cnt FROM hosts").one();
      const currentCount = Number(countRow.cnt);
      if (currentCount >= effectiveMaxHosts) {
        this.recordAuditEvent({
          actorType: actor.actorType || "daemon",
          actorId: actor.actorId || hostId,
          action: "host.register.rejected",
          target: hostId,
          outcome: "denied",
          ocsfClassUid: OCSF_CLASSES.SECURITY_FINDING,
          severityId: 3,
          details: {
            reason: "HOST_QUOTA_EXCEEDED",
            current_hosts: currentCount,
            max_hosts: effectiveMaxHosts,
            plan_tier: effectivePlanTier || "default",
          },
          ts: now,
        });
        throw new DomainError(
          403,
          "HOST_QUOTA_EXCEEDED",
          `Tenant host quota exceeded (${currentCount}/${effectiveMaxHosts})`,
          { current_hosts: currentCount, max_hosts: effectiveMaxHosts, plan_tier: effectivePlanTier || "default" },
        );
      }

      this.sql.exec(
        `INSERT INTO hosts
          (host_id, hostname, os, arch, daemon_version, agent_count, status, policy_sha256, last_seen_at, first_seen_at, metadata_json)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        hostId,
        hostname,
        os,
        arch,
        daemonVersion,
        agentCount,
        status,
        policySha256,
        now,
        now,
        metadataJson,
      );

      this.recordAuditEvent({
        actorType: actor.actorType || "daemon",
        actorId: actor.actorId || hostId,
        action: "host.register",
        target: hostId,
        outcome: "success",
        details: {
          hostname,
          os,
          arch,
          daemon_version: daemonVersion,
          total_hosts: currentCount + 1,
          max_hosts: effectiveMaxHosts,
          plan_tier: effectivePlanTier || "default",
        },
        ts: now,
      });

      return {
        created: true,
        total_hosts: currentCount + 1,
        max_hosts: effectiveMaxHosts,
        plan_tier: effectivePlanTier || "default",
        host: {
          host_id: hostId,
          hostname,
          os,
          arch,
          daemon_version: daemonVersion,
          agent_count: agentCount,
          status,
          policy_sha256: policySha256,
          first_seen_at: now,
          last_seen_at: now,
        },
      };
    });
  }

  /**
   * List all registered hosts for this tenant.
   */
  listHosts() {
    return this.sql
      .exec(
        `SELECT host_id, hostname, os, arch, daemon_version, agent_count, status, policy_sha256, first_seen_at, last_seen_at, metadata_json
         FROM hosts ORDER BY first_seen_at ASC, host_id ASC`,
      )
      .toArray()
      .map((row) => ({
        ...row,
        agent_count: Number(row.agent_count),
        metadata: JSON.parse(row.metadata_json || "{}"),
      }));
  }

  /**
   * Delete a host by ID.
   * @param {string} hostId
   * @param {{ actorType?: string, actorId?: string }} [actor]
   */
  deleteHost(hostId, actor = { actorType: "tenant_owner", actorId: "owner" }) {
    if (!hostId || typeof hostId !== "string") {
      throw new DomainError(400, "INVALID_HOST_ID", "hostId is required");
    }
    return this.storage.transactionSync(() => {
      const existing = this.sql.exec("SELECT host_id FROM hosts WHERE host_id = ?", hostId).toArray();
      if (existing.length === 0) {
        throw new DomainError(404, "HOST_NOT_FOUND", `Host not found: ${hostId}`);
      }
      this.sql.exec("DELETE FROM hosts WHERE host_id = ?", hostId);
      this.recordAuditEvent({
        actorType: actor.actorType || "tenant_owner",
        actorId: actor.actorId || "owner",
        action: "host.delete",
        target: hostId,
        outcome: "success",
      });
      return { deleted: true, host_id: hostId };
    });
  }

  // ---------------------------------------------------------------------------
  // 2. Linearizable Monotonic Ed25519 Witness Notarization (Fail-Closed, Zero Forks)
  // ---------------------------------------------------------------------------

  /**
   * Execute an async task serialized per `host_id` so concurrent notarizations on
   * the same host never interleave between reading the previous tip, signing, and committing.
   * @template T
   * @param {string} hostId
   * @param {() => Promise<T>} fn
   * @returns {Promise<T>}
   */
  _withHostWitnessLock(hostId, fn) {
    const previous = this._hostWitnessLocks.get(hostId) || Promise.resolve();
    const run = previous.then(fn, fn);
    const cleanup = run.finally(() => {
      if (this._hostWitnessLocks.get(hostId) === cleanup) {
        this._hostWitnessLocks.delete(hostId);
      }
    });
    this._hostWitnessLocks.set(hostId, cleanup);
    return run;
  }

  /**
   * Atomically allocate the next monotonic `seq` for `host_id`, chain `prev_receipt_sha256`,
   * sign with asymmetric Ed25519 (`WitnessKeyRing`), persist to SQLite, and optionally archive to R2 WORM.
   *
   * Fails closed (`503 SIGNING_KEY_UNAVAILABLE`) if no active Ed25519 private signing key is loaded.
   * NEVER emits `signature: null`.
   *
   * @param {{ host_id: string, event_sha256: string, metadata?: object }} req
   * @param {{ actorType?: string, actorId?: string }} [actor]
   */
  async notarizeWitness(req, actor = { actorType: "daemon", actorId: req?.host_id || "unknown" }) {
    if (!req || typeof req.host_id !== "string" || req.host_id.trim().length === 0) {
      throw new DomainError(400, "INVALID_HOST_ID", "host_id is required");
    }
    if (typeof req.event_sha256 !== "string" || !/^[a-f0-9]{64}$/i.test(req.event_sha256)) {
      throw new DomainError(400, "INVALID_EVENT_SHA256", "event_sha256 must be a 64-char hex SHA-256 digest");
    }

    const keyRing = await this.getKeyRing();
    if (!keyRing || !keyRing.hasActiveSigningKey()) {
      throw new DomainError(
        503,
        "SIGNING_KEY_UNAVAILABLE",
        "Witness Ed25519 signing key unavailable; refusing to issue unsigned receipt (fail-closed)",
      );
    }

    const hostId = req.host_id.trim();
    const eventSha256 = req.event_sha256.toLowerCase();

    return this._withHostWitnessLock(hostId, async () => {
      // Re-check signing key inside lock in case keyring was revoked concurrently
      const activeRing = await this.getKeyRing();
      if (!activeRing || !activeRing.hasActiveSigningKey()) {
        throw new DomainError(
          503,
          "SIGNING_KEY_UNAVAILABLE",
          "Witness Ed25519 signing key unavailable; refusing to issue unsigned receipt (fail-closed)",
        );
      }

      const tipRows = this.sql
        .exec(
          `SELECT seq, receipt_sha256
           FROM witness_receipts
           WHERE host_id = ?
           ORDER BY seq DESC
           LIMIT 1`,
          hostId,
        )
        .toArray();

      const nextSeq = tipRows.length === 0 ? 1 : Number(tipRows[0].seq) + 1;
      const prevReceiptSha256 = tipRows.length === 0 ? GENESIS_PREV_SHA256 : String(tipRows[0].receipt_sha256);
      const notarizedAt = new Date().toISOString();
      const kid = activeRing.getActiveKid();

      const receiptBody = {
        version: "2.0",
        tenant_id: this.tenantId,
        host_id: hostId,
        seq: nextSeq,
        event_sha256: eventSha256,
        prev_receipt_sha256: prevReceiptSha256,
        notarized_at: notarizedAt,
        kid,
      };

      const canonicalPayload = buildWitnessPayload(receiptBody);
      const { signatureB64u } = await activeRing.sign(canonicalPayload);
      if (!signatureB64u) {
        throw new DomainError(503, "SIGNING_FAILED", "Ed25519 signing returned empty signature");
      }

      const receiptSha256 = await computeReceiptSha256(canonicalPayload, signatureB64u);
      const fullReceipt = {
        ...receiptBody,
        signature: signatureB64u,
        receipt_sha256: receiptSha256,
      };

      this.storage.transactionSync(() => {
        this.sql.exec(
          `INSERT INTO witness_receipts
            (host_id, seq, event_sha256, prev_receipt_sha256, receipt_sha256, kid, signature_b64u, notarized_at, payload_json)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          hostId,
          nextSeq,
          eventSha256,
          prevReceiptSha256,
          receiptSha256,
          kid,
          signatureB64u,
          notarizedAt,
          JSON.stringify(fullReceipt),
        );

        this.recordAuditEvent({
          actorType: actor.actorType || "daemon",
          actorId: actor.actorId || hostId,
          action: "witness.notarize",
          target: `${hostId}#${nextSeq}`,
          outcome: "success",
          details: { seq: nextSeq, kid, event_sha256: eventSha256, receipt_sha256: receiptSha256 },
          ts: notarizedAt,
        });
      });

      // Optional cold WORM archive write to Cloudflare R2
      if (this.env.WORM_ARCHIVE && typeof this.env.WORM_ARCHIVE.put === "function") {
        const archiveKey = `witness/${this.tenantId}/${hostId}/${String(nextSeq).padStart(12, "0")}_${receiptSha256}.json`;
        const putPromise = this.env.WORM_ARCHIVE.put(archiveKey, JSON.stringify(fullReceipt), {
          httpMetadata: { contentType: "application/json" },
          customMetadata: { tenant_id: this.tenantId, host_id: hostId, seq: String(nextSeq), kid },
        });
        if (this.ctx.waitUntil) {
          this.ctx.waitUntil(putPromise);
        } else {
          await putPromise;
        }
      }

      return fullReceipt;
    });
  }

  /**
   * Fetch all witness receipts for a host in strictly ascending sequence order.
   * @param {string} hostId
   */
  getWitnessChain(hostId) {
    return this.sql
      .exec(
        `SELECT payload_json
         FROM witness_receipts
         WHERE host_id = ?
         ORDER BY seq ASC`,
        hostId,
      )
      .toArray()
      .map((r) => JSON.parse(r.payload_json));
  }

  // ---------------------------------------------------------------------------
  // 3. Killswitch Optimistic CAS + Tighten-Only + Zero Vendor Backdoor
  // ---------------------------------------------------------------------------

  getKillswitch() {
    const row = this.sql
      .exec("SELECT mode, version, reason, updated_by, updated_at, expires_at FROM killswitch_state WHERE id = 1")
      .one();
    return {
      tenant_id: this.tenantId,
      mode: row.mode,
      severity: KILLSWITCH_MODES[row.mode],
      version: Number(row.version),
      reason: row.reason,
      updated_by: row.updated_by,
      updated_at: row.updated_at,
      expires_at: row.expires_at,
    };
  }

  /**
   * Update killswitch state with strict optimistic `version` CAS, tighten-only semantics
   * for agent/operator tokens, and ZERO global vendor god-mode backdoor.
   *
   * Loosening (`newSeverity <= currentSeverity`) requires `actorRole === "tenant_owner"`
   * with verified `ownerAuthMethod` (`oidc_webauthn` or `tenant_owner_key`).
   *
   * @param {{
   *   mode: string,
   *   expectedVersion: number,
   *   reason: string,
   *   actorId: string,
   *   actorRole: string,
   *   ownerAuthMethod?: "oidc_webauthn" | "tenant_owner_key" | null,
   *   expiresAt?: string | null,
   * }} params
   */
  updateKillswitch(params) {
    const {
      mode,
      expectedVersion,
      reason = "",
      actorId = "unknown",
      actorRole = "agent",
      ownerAuthMethod = null,
      expiresAt = null,
    } = params || {};

    const normalizedRole = String(actorRole || "").toLowerCase().trim();
    const now = new Date().toISOString();

    // Hard architectural invariant: ZERO vendor god-mode / backdoor authority
    if (FORBIDDEN_VENDOR_ROLES.has(normalizedRole)) {
      this.storage.transactionSync(() => {
        this.recordAuditEvent({
          actorType: normalizedRole,
          actorId,
          action: "killswitch.vendor_override_blocked",
          target: "killswitch",
          outcome: "denied",
          ocsfClassUid: OCSF_CLASSES.SECURITY_FINDING,
          severityId: 5,
          details: { attempted_mode: mode, reason: "ZERO_VENDOR_BACKDOOR_POLICY" },
          ts: now,
        });
      });
      throw new DomainError(
        403,
        "VENDOR_BACKDOOR_FORBIDDEN",
        "Vendor or platform-admin killswitch overrides are architecturally forbidden (zero vendor backdoor)",
      );
    }

    if (!VALID_MODES.has(mode)) {
      throw new DomainError(
        400,
        "INVALID_KILLSWITCH_MODE",
        `Invalid killswitch mode '${mode}'. Expected one of: ${[...VALID_MODES].join(", ")}`,
      );
    }

    if (!Number.isInteger(expectedVersion) || expectedVersion < 1) {
      throw new DomainError(400, "INVALID_EXPECTED_VERSION", "expectedVersion must be a positive integer for CAS");
    }

    if (typeof reason !== "string" || reason.trim().length < 3) {
      throw new DomainError(400, "REASON_REQUIRED", "A non-empty reason (>=3 chars) is required for killswitch changes");
    }

    return this.storage.transactionSync(() => {
      const current = this.sql
        .exec("SELECT mode, version, reason, updated_by, updated_at, expires_at FROM killswitch_state WHERE id = 1")
        .one();

      const currentVersion = Number(current.version);
      const currentSeverity = KILLSWITCH_MODES[current.mode];
      const targetSeverity = KILLSWITCH_MODES[mode];

      if (expectedVersion !== currentVersion) {
        this.recordAuditEvent({
          actorType: normalizedRole,
          actorId,
          action: "killswitch.cas_conflict",
          target: "killswitch",
          outcome: "conflict",
          ocsfClassUid: OCSF_CLASSES.CONFIG_CHANGE,
          severityId: 2,
          details: { expected_version: expectedVersion, current_version: currentVersion, current_mode: current.mode, requested_mode: mode },
          ts: now,
        });
        throw new DomainError(
          409,
          "VERSION_CONFLICT",
          `Killswitch CAS conflict: expected version ${expectedVersion}, current version is ${currentVersion}`,
          { current_version: currentVersion, current_mode: current.mode },
        );
      }

      const isTightening = targetSeverity > currentSeverity;
      if (!isTightening) {
        // Any non-tightening transition (loosening or same-level reset) requires tenant_owner + verified auth method
        const validOwnerAuth = ownerAuthMethod === "oidc_webauthn" || ownerAuthMethod === "tenant_owner_key";
        if (normalizedRole !== "tenant_owner" || !validOwnerAuth) {
          this.recordAuditEvent({
            actorType: normalizedRole,
            actorId,
            action: "killswitch.tighten_only_violation",
            target: "killswitch",
            outcome: "denied",
            ocsfClassUid: OCSF_CLASSES.SECURITY_FINDING,
            severityId: 4,
            details: {
              current_mode: current.mode,
              requested_mode: mode,
              owner_auth_method: ownerAuthMethod,
            },
            ts: now,
          });
          throw new DomainError(
            403,
            "TIGHTEN_ONLY_VIOLATION",
            `Role '${normalizedRole}' may only tighten killswitch severity (${current.mode} -> ${mode} denied; loosening requires verified tenant_owner)`,
          );
        }
      }

      const nextVersion = currentVersion + 1;
      const updateResult = this.sql.exec(
        `UPDATE killswitch_state
         SET mode = ?, version = ?, reason = ?, updated_by = ?, updated_at = ?, expires_at = ?
         WHERE id = 1 AND version = ?`,
        mode,
        nextVersion,
        reason.trim(),
        `${normalizedRole}:${actorId}`,
        now,
        expiresAt,
        currentVersion,
      );

      if (updateResult.rowsWritten !== 1) {
        throw new DomainError(409, "VERSION_CONFLICT", "Concurrent killswitch modification detected");
      }

      this.recordAuditEvent({
        actorType: normalizedRole,
        actorId,
        action: isTightening ? "killswitch.tighten" : "killswitch.loosen",
        target: "killswitch",
        outcome: "success",
        ocsfClassUid: OCSF_CLASSES.CONFIG_CHANGE,
        severityId: targetSeverity >= KILLSWITCH_MODES.LOCKDOWN ? 4 : 2,
        details: {
          previous_mode: current.mode,
          new_mode: mode,
          previous_version: currentVersion,
          new_version: nextVersion,
          reason: reason.trim(),
          owner_auth_method: ownerAuthMethod,
        },
        ts: now,
      });

      return {
        tenant_id: this.tenantId,
        mode,
        severity: targetSeverity,
        version: nextVersion,
        reason: reason.trim(),
        updated_by: `${normalizedRole}:${actorId}`,
        updated_at: now,
        expires_at: expiresAt,
      };
    });
  }

  // ---------------------------------------------------------------------------
  // 4. Persistent Single-Use JIT GO-Token Issuance & Nonce Replay Guard
  // ---------------------------------------------------------------------------

  /**
   * Mint a signed single-use Ed25519 JIT GO-Token (`IGOT+jwt` compact EdDSA JWS)
   * wire-compatible with `daemon-go/internal/gotoken`.
   *
   * Clamps `ttl_seconds` to `30..900` seconds, generates a 32-hex-char random
   * `go_nonce_...`, fails closed with `503 SIGNING_KEY_UNAVAILABLE` if no active
   * Ed25519 signing key exists, and logs an OCSF `go_token.issue` audit event.
   *
   * @param {{
   *   category?: string,
   *   command_sha256?: string | null,
   *   ttl_seconds?: number,
   *   issued_to?: string | null,
   * }} [params]
   * @param {{ actorType?: string, actorId?: string }} [actor]
   */
  async issueGoToken(params = {}, actor = { actorType: "tenant_owner", actorId: "owner" }) {
    const {
      category = "*",
      command_sha256 = null,
      ttl_seconds = 300,
      issued_to = null,
    } = params || {};

    if (category !== undefined && category !== null && typeof category !== "string") {
      throw new DomainError(400, "INVALID_CATEGORY", "category must be a string");
    }
    const cleanCategory =
      typeof category === "string" && category.trim().length > 0 ? category.trim() : "*";
    if (cleanCategory.length > 64) {
      throw new DomainError(400, "INVALID_CATEGORY", "category must be at most 64 characters");
    }

    let cleanCommandSha256 = null;
    if (command_sha256 !== undefined && command_sha256 !== null && command_sha256 !== "") {
      if (typeof command_sha256 !== "string" || !/^[a-f0-9]{64}$/i.test(command_sha256.trim())) {
        throw new DomainError(400, "INVALID_COMMAND_SHA256", "command_sha256 must be a 64-char hex SHA-256 digest");
      }
      cleanCommandSha256 = command_sha256.trim().toLowerCase();
    }

    const parsedTtl = Number.isFinite(Number(ttl_seconds)) ? Math.floor(Number(ttl_seconds)) : 300;
    const clampedTtl = Math.min(900, Math.max(30, parsedTtl));

    const cleanIssuedTo =
      typeof issued_to === "string" && issued_to.trim().length > 0
        ? issued_to.trim()
        : actor?.actorId || "unknown";

    const keyRing = await this.getKeyRing();
    if (!keyRing || !keyRing.hasActiveSigningKey()) {
      throw new DomainError(
        503,
        "SIGNING_KEY_UNAVAILABLE",
        "Witness Ed25519 signing key unavailable; refusing to issue unsigned GO-Token (fail-closed)",
      );
    }

    const nonce = `go_nonce_${randomHex(16)}`;
    const iat = Math.floor(Date.now() / 1000);
    const exp = iat + clampedTtl;
    const issuedAtIso = new Date(iat * 1000).toISOString();
    const expiresAtIso = new Date(exp * 1000).toISOString();
    const kid = keyRing.getActiveKid();

    const claims = {
      tenant_id: this.tenantId,
      nonce,
      category: cleanCategory,
      ...(cleanCommandSha256 ? { command_sha256: cleanCommandSha256 } : {}),
      issued_to: cleanIssuedTo,
      iat,
      exp,
    };

    const token = await signGoToken(keyRing, claims);

    this.storage.transactionSync(() => {
      this.recordAuditEvent({
        actorType: actor?.actorType || "tenant_owner",
        actorId: actor?.actorId || "owner",
        action: "go_token.issue",
        target: nonce.slice(0, 16) + "...",
        outcome: "success",
        ocsfClassUid: OCSF_CLASSES.AUTHENTICATION,
        severityId: 2,
        details: {
          kid,
          category: cleanCategory,
          command_sha256: cleanCommandSha256,
          issued_to: cleanIssuedTo,
          ttl_seconds: clampedTtl,
          expires_at: expiresAtIso,
        },
        ts: issuedAtIso,
      });
    });

    return {
      ok: true,
      token,
      kid,
      tenant_id: this.tenantId,
      nonce,
      category: cleanCategory,
      command_sha256: cleanCommandSha256,
      issued_to: cleanIssuedTo,
      ttl_seconds: clampedTtl,
      iat,
      exp,
      issued_at: issuedAtIso,
      expires_at: expiresAtIso,
    };
  }

  /**
   * Atomically consume a single-use JIT GO-Token nonce.
   * 1st use succeeds and persists the nonce in SQLite; 2nd use fails with 409 NONCE_REPLAY_DETECTED.
   *
   * @param {{ nonce: string, expiresAt: string, issuedTo?: string, scope?: string, nowMs?: number }} params
   */
  consumeGoNonce({ nonce, expiresAt, issuedTo = null, scope = null, nowMs = Date.now() }) {
    if (typeof nonce !== "string" || nonce.trim().length < 16 || nonce.trim().length > 256) {
      throw new DomainError(400, "INVALID_NONCE", "nonce must be a string between 16 and 256 characters");
    }
    const expMs = Date.parse(expiresAt);
    if (!Number.isFinite(expMs)) {
      throw new DomainError(400, "INVALID_EXPIRES_AT", "expiresAt must be a valid ISO-8601 timestamp");
    }
    const nowIso = new Date(nowMs).toISOString();
    if (expMs <= nowMs) {
      throw new DomainError(400, "NONCE_EXPIRED", "JIT GO-Token nonce is already expired");
    }

    const cleanNonce = nonce.trim();

    return this.storage.transactionSync(() => {
      const existing = this.sql
        .exec("SELECT nonce, consumed_at, expires_at FROM go_nonces WHERE nonce = ?", cleanNonce)
        .toArray();

      if (existing.length > 0) {
        this.recordAuditEvent({
          actorType: "agent",
          actorId: issuedTo || "unknown",
          action: "go_nonce.replay_blocked",
          target: cleanNonce.slice(0, 12) + "...",
          outcome: "denied",
          ocsfClassUid: OCSF_CLASSES.SECURITY_FINDING,
          severityId: 4,
          details: { scope, original_consumed_at: existing[0].consumed_at },
          ts: nowIso,
        });
        throw new DomainError(
          409,
          "NONCE_REPLAY_DETECTED",
          "JIT GO-Token nonce has already been consumed (replay blocked)",
          { consumed_at: existing[0].consumed_at },
        );
      }

      // Prune strictly expired old nonces (only those expired > 5 minutes ago to keep short-window diagnostics)
      const pruneCutoff = new Date(nowMs - 5 * 60 * 1000).toISOString();
      this.sql.exec("DELETE FROM go_nonces WHERE expires_at < ?", pruneCutoff);

      this.sql.exec(
        `INSERT INTO go_nonces (nonce, issued_to, scope, consumed_at, expires_at)
         VALUES (?, ?, ?, ?, ?)`,
        cleanNonce,
        issuedTo,
        scope,
        nowIso,
        new Date(expMs).toISOString(),
      );

      this.recordAuditEvent({
        actorType: "agent",
        actorId: issuedTo || "unknown",
        action: "go_nonce.consume",
        target: cleanNonce.slice(0, 12) + "...",
        outcome: "success",
        ocsfClassUid: OCSF_CLASSES.AUTHENTICATION,
        severityId: 2,
        details: { scope, expires_at: new Date(expMs).toISOString() },
        ts: nowIso,
      });

      return {
        ok: true,
        consumed: true,
        consumed_at: nowIso,
        expires_at: new Date(expMs).toISOString(),
      };
    });
  }

  // ---------------------------------------------------------------------------
  // 5. Subkey Lifecycle, One-Time Owner Bootstrap & Constant-Time Bearer Auth
  // ---------------------------------------------------------------------------

  /**
   * Strictly one-time first-boot provisioning of the initial `tenant_owner` key.
   * Atomically checks `COUNT(*) FROM subkeys == 0` inside SQLite: once ANY key exists,
   * this method permanently fails with `409 ALREADY_BOOTSTRAPPED` (zero vendor backdoor).
   */
  async bootstrapOwner({ label = "initial-tenant-owner", rawToken = null } = {}) {
    const cleanLabel = typeof label === "string" && label.trim().length > 0 ? label.trim() : "initial-tenant-owner";
    const keyId = `key_${randomHex(8)}`;
    const token = rawToken || `intg_v2_${randomHex(24)}`;
    const tokenHash = await hashToken(token);
    const now = new Date().toISOString();

    this.storage.transactionSync(() => {
      const cnt = Number(this.sql.exec("SELECT COUNT(*) AS cnt FROM subkeys").one().cnt);
      if (cnt > 0) {
        throw new DomainError(
          409,
          "ALREADY_BOOTSTRAPPED",
          "Tenant already has provisioned keys; one-time bootstrap is permanently closed",
        );
      }
      this.sql.exec(
        `INSERT INTO subkeys (key_id, label, role, token_hash, scopes_json, created_by, created_at, revoked_at, expires_at)
         VALUES (?, ?, 'tenant_owner', ?, '["*"]', 'system:one-time-bootstrap', ?, NULL, NULL)`,
        keyId,
        cleanLabel,
        tokenHash,
        now,
      );
      this.recordAuditEvent({
        actorType: "system",
        actorId: "one-time-bootstrap",
        action: "tenant.bootstrap_owner",
        target: keyId,
        outcome: "success",
        ocsfClassUid: OCSF_CLASSES.CONFIG_CHANGE,
        severityId: 3,
        details: { label: cleanLabel, role: "tenant_owner", tenant_id: this.tenantId },
        ts: now,
      });
    });

    return {
      tenant_id: this.tenantId,
      key_id: keyId,
      label: cleanLabel,
      role: "tenant_owner",
      scopes: ["*"],
      created_at: now,
      token, // Shown once
    };
  }

  /**
   * Create a scoped tenant subkey (tenant_owner, operator, daemon, agent).
   * Raw secret token is returned ONCE on creation; only SHA-256 hash is persisted.
   */
  async createSubkey({
    label,
    role = "daemon",
    scopes = ["hosts:heartbeat", "hosts:read", "witness:notarize", "killswitch:read", "killswitch:tighten", "go:verify"],
    createdBy = "tenant_owner",
    expiresAt = null,
    rawToken = null,
  }) {
    const normalizedRole = String(role || "").toLowerCase().trim();
    if (FORBIDDEN_VENDOR_ROLES.has(normalizedRole)) {
      throw new DomainError(403, "VENDOR_BACKDOOR_FORBIDDEN", "Cannot create subkeys with vendor god-mode role");
    }
    const allowedRoles = new Set(["tenant_owner", "operator", "daemon", "agent", "auditor"]);
    if (!allowedRoles.has(normalizedRole)) {
      throw new DomainError(400, "INVALID_ROLE", `Unsupported subkey role: ${role}`);
    }
    if (typeof label !== "string" || label.trim().length === 0) {
      throw new DomainError(400, "INVALID_LABEL", "Subkey label is required");
    }

    const keyId = `key_${randomHex(8)}`;
    const token = rawToken || `intg_v2_${randomHex(24)}`;
    const tokenHash = await hashToken(token);
    const now = new Date().toISOString();

    this.storage.transactionSync(() => {
      this.sql.exec(
        `INSERT INTO subkeys (key_id, label, role, token_hash, scopes_json, created_by, created_at, revoked_at, expires_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?)`,
        keyId,
        label.trim(),
        normalizedRole,
        tokenHash,
        JSON.stringify(Array.isArray(scopes) ? scopes : []),
        createdBy,
        now,
        expiresAt,
      );
      this.recordAuditEvent({
        actorType: "tenant_owner",
        actorId: createdBy,
        action: "subkey.create",
        target: keyId,
        outcome: "success",
        ocsfClassUid: OCSF_CLASSES.CONFIG_CHANGE,
        severityId: 2,
        details: { label: label.trim(), role: normalizedRole, scopes },
        ts: now,
      });
    });

    return {
      key_id: keyId,
      label: label.trim(),
      role: normalizedRole,
      scopes: Array.isArray(scopes) ? scopes : [],
      created_at: now,
      expires_at: expiresAt,
      token, // Shown once
    };
  }

  listSubkeys() {
    return this.sql
      .exec(
        `SELECT key_id, label, role, scopes_json, created_by, created_at, revoked_at, expires_at
         FROM subkeys ORDER BY created_at ASC`,
      )
      .toArray()
      .map((row) => ({
        key_id: row.key_id,
        label: row.label,
        role: row.role,
        scopes: JSON.parse(row.scopes_json || "[]"),
        created_by: row.created_by,
        created_at: row.created_at,
        revoked_at: row.revoked_at,
        expires_at: row.expires_at,
      }));
  }

  revokeSubkey(keyId, actorId = "tenant_owner") {
    const now = new Date().toISOString();
    return this.storage.transactionSync(() => {
      const existing = this.sql.exec("SELECT key_id, revoked_at FROM subkeys WHERE key_id = ?", keyId).toArray();
      if (existing.length === 0) {
        throw new DomainError(404, "KEY_NOT_FOUND", `Subkey not found: ${keyId}`);
      }
      this.sql.exec("UPDATE subkeys SET revoked_at = ? WHERE key_id = ?", now, keyId);
      this.recordAuditEvent({
        actorType: "tenant_owner",
        actorId,
        action: "subkey.revoke",
        target: keyId,
        outcome: "success",
        ocsfClassUid: OCSF_CLASSES.CONFIG_CHANGE,
        severityId: 3,
        ts: now,
      });
      return { revoked: true, key_id: keyId, revoked_at: now };
    });
  }

  /**
   * Authenticate a raw bearer token using SHA-256 + constant-time hash comparison.
   * @param {string} rawToken
   */
  async authenticateToken(rawToken) {
    if (typeof rawToken !== "string" || rawToken.length < 16) return null;
    const candidateHash = await hashToken(rawToken);
    const rows = this.sql
      .exec(
        `SELECT key_id, label, role, token_hash, scopes_json, revoked_at, expires_at
         FROM subkeys WHERE token_hash = ?`,
        candidateHash,
      )
      .toArray();
    if (rows.length !== 1) return null;
    const row = rows[0];
    if (!timingSafeEqualString(row.token_hash, candidateHash)) return null;
    if (row.revoked_at) return null;
    if (row.expires_at && Date.parse(row.expires_at) <= Date.now()) return null;

    return {
      key_id: row.key_id,
      label: row.label,
      role: row.role,
      scopes: JSON.parse(row.scopes_json || "[]"),
      ownerAuthMethod: row.role === "tenant_owner" ? "tenant_owner_key" : null,
    };
  }

  // ---------------------------------------------------------------------------
  // 6. Atomic SQLite Token-Bucket Rate Limiting
  // ---------------------------------------------------------------------------

  /**
   * Delete expired `rate_buckets` rows that have already refilled to full capacity and
   * remained idle longer than `ttlMs`, preventing unbounded SQLite growth under IP churn.
   * @param {number} [nowMs]
   * @param {number} [ttlMs]
   * @returns {number} number of pruned rows
   */
  pruneRateBuckets(nowMs = Date.now(), ttlMs = 3_600_000) {
    const safeTtlMs = Math.max(60_000, Number(ttlMs) || 3_600_000);
    const cutoffMs = nowMs - safeTtlMs;
    const before = this.sql.exec("SELECT COUNT(*) AS cnt FROM rate_buckets WHERE updated_at_ms < ?", cutoffMs).toArray();
    const expiredCount = Number(before[0]?.cnt || 0);
    if (expiredCount > 0) {
      this.sql.exec("DELETE FROM rate_buckets WHERE updated_at_ms < ?", cutoffMs);
    }
    return expiredCount;
  }

  /**
   * Consume tokens from an atomic per-IP/tenant SQLite token bucket.
   * @param {string} bucketKey
   * @param {{ capacity?: number, refillPerSec?: number, cost?: number, nowMs?: number, pruneTtlMs?: number, forcePrune?: boolean }} [opts]
   */
  checkRateLimit(
    bucketKey,
    { capacity = 120, refillPerSec = 20, cost = 1, nowMs = Date.now(), pruneTtlMs = 3_600_000, forcePrune = false } = {},
  ) {
    return this.storage.transactionSync(() => {
      this._rateLimitOps = (this._rateLimitOps || 0) + 1;
      if (forcePrune || this._rateLimitOps % 32 === 0) {
        const fullRefillMs = Math.ceil((capacity / Math.max(0.001, refillPerSec)) * 1000);
        const effectiveTtlMs = Math.max(60_000, Number(pruneTtlMs) || 3_600_000, fullRefillMs);
        this.sql.exec("DELETE FROM rate_buckets WHERE updated_at_ms < ?", nowMs - effectiveTtlMs);
      }

      const rows = this.sql
        .exec("SELECT tokens, capacity, refill_per_sec, updated_at_ms FROM rate_buckets WHERE bucket_key = ?", bucketKey)
        .toArray();

      let currentTokens = capacity;
      if (rows.length === 1) {
        const elapsedSec = Math.max(0, (nowMs - Number(rows[0].updated_at_ms)) / 1000);
        currentTokens = Math.min(capacity, Number(rows[0].tokens) + elapsedSec * refillPerSec);
      }

      if (currentTokens < cost) {
        const deficit = cost - currentTokens;
        const retryAfterSec = Math.max(1, Math.ceil(deficit / Math.max(0.001, refillPerSec)));
        this.sql.exec(
          `INSERT INTO rate_buckets (bucket_key, tokens, capacity, refill_per_sec, updated_at_ms)
           VALUES (?, ?, ?, ?, ?)
           ON CONFLICT(bucket_key) DO UPDATE SET
             tokens = excluded.tokens,
             capacity = excluded.capacity,
             refill_per_sec = excluded.refill_per_sec,
             updated_at_ms = excluded.updated_at_ms`,
          bucketKey,
          currentTokens,
          capacity,
          refillPerSec,
          nowMs,
        );
        return { allowed: false, remaining: 0, retryAfterSec };
      }

      const remaining = currentTokens - cost;
      this.sql.exec(
        `INSERT INTO rate_buckets (bucket_key, tokens, capacity, refill_per_sec, updated_at_ms)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(bucket_key) DO UPDATE SET
           tokens = excluded.tokens,
           capacity = excluded.capacity,
           refill_per_sec = excluded.refill_per_sec,
           updated_at_ms = excluded.updated_at_ms`,
        bucketKey,
        remaining,
        capacity,
        refillPerSec,
        nowMs,
      );
      return { allowed: true, remaining: Math.floor(remaining), retryAfterSec: 0 };
    });
  }

  // ---------------------------------------------------------------------------
  // 7. Streaming SIEM-Ready OCSF NDJSON Audit Export (Zero 100-Item Truncation)
  // ---------------------------------------------------------------------------

  /**
   * Export audit events as SIEM-ready OCSF v1.3 NDJSON lines (`sinceTs` optional).
   * Streams in chunks so 500+ / 10,000+ audit events export with zero ring-buffer loss.
   *
   * @param {{ sinceTs?: string | null, sinceSeq?: number, pageSize?: number }} [opts]
   * @returns {ReadableStream<Uint8Array>}
   */
  exportAuditNdjsonStream({ sinceTs = null, sinceSeq = 0, pageSize = 250 } = {}) {
    const encoder = new TextEncoder();
    const self = this;
    let cursorSeq = Number.isInteger(sinceSeq) && sinceSeq > 0 ? sinceSeq : 0;

    return new ReadableStream({
      pull(controller) {
        const rows = sinceTs
          ? self.sql
              .exec(
                `SELECT seq, event_id, ts, actor_type, actor_id, action, target, outcome, ocsf_class_uid, severity_id, details_json
                 FROM audit_events
                 WHERE ts >= ? AND seq > ?
                 ORDER BY seq ASC
                 LIMIT ?`,
                sinceTs,
                cursorSeq,
                pageSize,
              )
              .toArray()
          : self.sql
              .exec(
                `SELECT seq, event_id, ts, actor_type, actor_id, action, target, outcome, ocsf_class_uid, severity_id, details_json
                 FROM audit_events
                 WHERE seq > ?
                 ORDER BY seq ASC
                 LIMIT ?`,
                cursorSeq,
                pageSize,
              )
              .toArray();

        if (rows.length === 0) {
          controller.close();
          return;
        }

        let chunk = "";
        for (const row of rows) {
          cursorSeq = Number(row.seq);
          const ocsfRecord = {
            ocsf_version: "1.3.0",
            class_uid: Number(row.ocsf_class_uid),
            category_uid: Math.floor(Number(row.ocsf_class_uid) / 1000),
            severity_id: Number(row.severity_id),
            time: row.ts,
            seq: cursorSeq,
            metadata: {
              uid: row.event_id,
              product: { name: "Integrity Platform", vendor_name: "Integrity", version: "2.0.0" },
              tenant_uid: self.tenantId,
            },
            actor: {
              type: row.actor_type,
              uid: row.actor_id,
            },
            activity_name: row.action,
            target: row.target,
            status: row.outcome,
            unmapped: JSON.parse(row.details_json || "{}"),
          };
          chunk += JSON.stringify(ocsfRecord) + "\n";
        }
        controller.enqueue(encoder.encode(chunk));
      },
    });
  }

  /**
   * Convenience helper returning complete NDJSON string (drains the streaming exporter).
   * @param {{ sinceTs?: string | null, sinceSeq?: number, pageSize?: number }} [opts]
   * @returns {Promise<string>}
   */
  async exportAuditNdjson(opts = {}) {
    const stream = this.exportAuditNdjsonStream(opts);
    const reader = stream.getReader();
    const decoder = new TextDecoder();
    let out = "";
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      out += decoder.decode(value, { stream: true });
    }
    out += decoder.decode();
    return out;
  }

  // ---------------------------------------------------------------------------
  // 7b. Per-Tenant Plan Quota Provisioning & Dashboard Overview
  // ---------------------------------------------------------------------------

  /**
   * Read the active per-tenant billing plan from SQLite, falling back to `DEFAULT_MAX_HOSTS`.
   */
  getPlan() {
    const rows = this.sql
      .exec("SELECT plan_tier, max_hosts, subscription_id, reason, updated_at FROM tenant_plan WHERE id = 1")
      .toArray();
    if (rows.length === 1) {
      return {
        configured: true,
        plan_tier: String(rows[0].plan_tier),
        max_hosts: Number(rows[0].max_hosts),
        subscription_id: rows[0].subscription_id ?? null,
        reason: rows[0].reason ?? null,
        updated_at: rows[0].updated_at,
      };
    }
    return {
      configured: false,
      plan_tier: "default",
      max_hosts: Number(this.env.DEFAULT_MAX_HOSTS ?? 25),
      subscription_id: null,
      reason: null,
      updated_at: null,
    };
  }

  /**
   * Provision or update the per-tenant subscription plan & host quota (`tenant_plan`).
   * Overrides the global `DEFAULT_MAX_HOSTS` inside `upsertHost`.
   *
   * @param {{
   *   plan_tier: "free" | "pro" | "team" | "enterprise" | "suspended",
   *   max_hosts?: number,
   *   subscription_id?: string | null,
   *   reason?: string,
   * }} params
   * @param {{ actorType?: string, actorId?: string }} [actor]
   */
  provisionPlan(params = {}, actor = { actorType: "billing_bridge", actorId: "billing:webhook" }) {
    const {
      plan_tier,
      max_hosts,
      subscription_id = null,
      reason = "billing_provision",
    } = params || {};

    const normalizedTier = String(plan_tier || "").toLowerCase().trim();
    if (!VALID_PLAN_TIERS.has(normalizedTier)) {
      throw new DomainError(
        400,
        "INVALID_PLAN_TIER",
        `Invalid plan_tier '${plan_tier}'. Expected one of: ${[...VALID_PLAN_TIERS].join(", ")}`,
      );
    }

    let effectiveMaxHosts;
    if (max_hosts !== undefined && max_hosts !== null) {
      const parsedMax = Number(max_hosts);
      const minAllowed = normalizedTier === "suspended" ? 0 : 1;
      if (!Number.isInteger(parsedMax) || parsedMax < minAllowed) {
        throw new DomainError(
          400,
          "INVALID_MAX_HOSTS",
          `max_hosts must be an integer >= ${minAllowed} for plan_tier '${normalizedTier}'`,
        );
      }
      effectiveMaxHosts = parsedMax;
    } else {
      effectiveMaxHosts = PLAN_TIER_DEFAULTS[normalizedTier];
    }

    const cleanSubId =
      typeof subscription_id === "string" && subscription_id.trim().length > 0
        ? subscription_id.trim()
        : null;
    const cleanReason =
      typeof reason === "string" && reason.trim().length > 0 ? reason.trim() : "billing_provision";
    const now = new Date().toISOString();

    return this.storage.transactionSync(() => {
      const prevRows = this.sql
        .exec("SELECT plan_tier, max_hosts, subscription_id FROM tenant_plan WHERE id = 1")
        .toArray();
      const previous = prevRows.length === 1 ? prevRows[0] : null;

      this.sql.exec(
        `INSERT INTO tenant_plan (id, plan_tier, max_hosts, subscription_id, reason, updated_at)
         VALUES (1, ?, ?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET
           plan_tier = excluded.plan_tier,
           max_hosts = excluded.max_hosts,
           subscription_id = excluded.subscription_id,
           reason = excluded.reason,
           updated_at = excluded.updated_at`,
        normalizedTier,
        effectiveMaxHosts,
        cleanSubId,
        cleanReason,
        now,
      );

      this.recordAuditEvent({
        actorType: actor?.actorType || "billing_bridge",
        actorId: actor?.actorId || "billing:webhook",
        action: "billing.plan.provision",
        target: this.tenantId,
        outcome: "success",
        ocsfClassUid: OCSF_CLASSES.CONFIG_CHANGE,
        severityId: normalizedTier === "suspended" ? 4 : 2,
        details: {
          previous_plan_tier: previous ? previous.plan_tier : null,
          previous_max_hosts: previous ? Number(previous.max_hosts) : null,
          plan_tier: normalizedTier,
          max_hosts: effectiveMaxHosts,
          subscription_id: cleanSubId,
          reason: cleanReason,
        },
        ts: now,
      });

      return {
        ok: true,
        tenant_id: this.tenantId,
        plan_tier: normalizedTier,
        max_hosts: effectiveMaxHosts,
        subscription_id: cleanSubId,
        reason: cleanReason,
        updated_at: now,
      };
    });
  }

  /**
   * Build a bounded dashboard overview snapshot for this tenant.
   */
  getOverview() {
    const plan = this.getPlan();
    const killswitch = this.getKillswitch();
    const hosts = this.listHosts();
    const recentWitness = this.sql
      .exec(
        `SELECT payload_json
         FROM witness_receipts
         ORDER BY id DESC
         LIMIT 20`,
      )
      .toArray()
      .map((row) => JSON.parse(row.payload_json));
    const recentAudit = this.sql
      .exec(
        `SELECT seq, event_id, ts, actor_type, actor_id, action, target, outcome, ocsf_class_uid, severity_id, details_json
         FROM audit_events
         ORDER BY seq DESC
         LIMIT 25`,
      )
      .toArray()
      .map((row) => ({
        seq: Number(row.seq),
        event_id: row.event_id,
        ts: row.ts,
        actor_type: row.actor_type,
        actor_id: row.actor_id,
        action: row.action,
        target: row.target,
        outcome: row.outcome,
        ocsf_class_uid: Number(row.ocsf_class_uid),
        severity_id: Number(row.severity_id),
        details: JSON.parse(row.details_json || "{}"),
      }));

    return {
      tenant_id: this.tenantId,
      plan,
      killswitch,
      host_count: hosts.length,
      hosts,
      recent_witness: recentWitness,
      recent_audit: recentAudit,
    };
  }

  /**
   * Cloudflare Durable Object `fetch(request)` entry point when invoked via stub.
   * Delegates cleanly to the internal JSON RPC dispatch.
   * @param {Request} request
   */
  async fetch(request) {
    const url = new URL(request.url);
    const method = request.method.toUpperCase();
    const headerTenant = request.headers.get("X-Integrity-Tenant");
    if (headerTenant) {
      this.bindTenantId(headerTenant);
    }
    try {
      if (method === "POST" && url.pathname === "/internal/bootstrap") {
        const body = await request.json().catch(() => ({}));
        const created = await this.bootstrapOwner(body);
        return jsonResponse(201, created);
      }
      if (method === "GET" && url.pathname === "/internal/health") {
        const ring = await this.getKeyRing();
        return jsonResponse(200, {
          ok: true,
          tenant_id: this.tenantId,
          api_version: "2.0",
          storage: "sqlite-do",
          signing_key_active: Boolean(ring && ring.hasActiveSigningKey()),
          active_kid: ring && ring.hasActiveSigningKey() ? ring.getActiveKid() : null,
        });
      }
      if (method === "GET" && url.pathname === "/internal/jwks") {
        const ring = await this.getKeyRing();
        return jsonResponse(200, ring ? ring.exportJwks() : { keys: [] });
      }
      if (method === "POST" && url.pathname === "/internal/rate-limit") {
        const body = await request.json();
        return jsonResponse(200, this.checkRateLimit(body.bucketKey, body));
      }
      if (method === "POST" && url.pathname === "/internal/auth") {
        const body = await request.json();
        const principal = await this.authenticateToken(body.token);
        return jsonResponse(principal ? 200 : 401, principal ? { ok: true, principal } : { ok: false });
      }
      if (method === "POST" && url.pathname === "/internal/hosts/heartbeat") {
        const body = await request.json();
        const result = this.upsertHost(body.host, body.maxHosts, body.actor);
        return jsonResponse(result.created ? 201 : 200, result);
      }
      if (method === "GET" && url.pathname === "/internal/hosts") {
        return jsonResponse(200, { hosts: this.listHosts() });
      }
      if (method === "DELETE" && url.pathname.startsWith("/internal/hosts/")) {
        const hostId = decodeURIComponent(url.pathname.slice("/internal/hosts/".length));
        const actor = request.headers.get("X-Actor-Id") || "owner";
        const actorType = request.headers.get("X-Actor-Type") || "tenant_owner";
        return jsonResponse(200, this.deleteHost(hostId, { actorType, actorId: actor }));
      }
      if (method === "POST" && url.pathname === "/internal/witness/notarize") {
        const body = await request.json();
        const receipt = await this.notarizeWitness(body, body.actor);
        return jsonResponse(201, receipt);
      }
      if (method === "GET" && url.pathname === "/internal/killswitch") {
        return jsonResponse(200, this.getKillswitch());
      }
      if (method === "POST" && url.pathname === "/internal/killswitch") {
        const body = await request.json();
        return jsonResponse(200, this.updateKillswitch(body));
      }
      if (method === "GET" && url.pathname === "/internal/keys") {
        return jsonResponse(200, { keys: this.listSubkeys() });
      }
      if (method === "POST" && url.pathname === "/internal/keys") {
        const body = await request.json();
        const created = await this.createSubkey(body);
        return jsonResponse(201, created);
      }
      if (method === "DELETE" && url.pathname.startsWith("/internal/keys/")) {
        const keyId = decodeURIComponent(url.pathname.slice("/internal/keys/".length));
        const actor = request.headers.get("X-Actor-Id") || "tenant_owner";
        return jsonResponse(200, this.revokeSubkey(keyId, actor));
      }
      if (method === "POST" && url.pathname === "/internal/go/issue") {
        const body = await request.json();
        const issued = await this.issueGoToken(body, body.actor);
        return jsonResponse(201, issued);
      }
      if (method === "POST" && url.pathname === "/internal/go/verify-nonce") {
        const body = await request.json();
        return jsonResponse(200, this.consumeGoNonce(body));
      }
      if (method === "POST" && url.pathname === "/internal/billing/provision") {
        const body = await request.json();
        return jsonResponse(200, this.provisionPlan(body, body.actor));
      }
      if (method === "GET" && url.pathname === "/internal/overview") {
        return jsonResponse(200, this.getOverview());
      }
      if (method === "GET" && url.pathname === "/internal/audit/export") {
        const sinceTs = url.searchParams.get("sinceTs") || url.searchParams.get("since");
        const sinceSeq = Number(url.searchParams.get("sinceSeq") || "0");
        const stream = this.exportAuditNdjsonStream({ sinceTs, sinceSeq });
        return new Response(stream, {
          status: 200,
          headers: { "Content-Type": "application/x-ndjson; charset=utf-8" },
        });
      }
      return jsonResponse(404, { error: "NOT_FOUND", message: `Unknown DO route: ${method} ${url.pathname}` });
    } catch (err) {
      if (err instanceof DomainError) {
        return jsonResponse(err.status, {
          error: err.code,
          message: err.message,
          ...(err.details ? { details: err.details } : {}),
        });
      }
      return jsonResponse(500, {
        error: "INTERNAL_ERROR",
        message: err instanceof Error ? err.message : "Internal Durable Object error",
      });
    }
  }
}

function jsonResponse(status, body) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8" },
  });
}
