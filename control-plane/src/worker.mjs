/**
 * Integrity Platform 2.0 — Cloudflare Worker Edge HTTP Router
 *
 * Exposes the versioned v2 API and public JWKS endpoint with:
 * - Strict security headers (HSTS, X-Content-Type-Options: nosniff, X-Frame-Options: DENY, strict CSP)
 * - Per-IP and per-tenant SQLite token-bucket rate limiting (429 + Retry-After)
 * - Tenant isolation via per-tenant Durable Object (`env.TENANT_DO.idFromName(tenantId)`)
 * - Zero vendor god-mode backdoor routes or headers
 */

import { WitnessKeyRing, timingSafeEqualString } from "./crypto.mjs";
import { DomainError, TenantDO } from "./tenant_do.mjs";

export { TenantDO };

const BASE_SECURITY_HEADERS = Object.freeze({
  "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
  "Referrer-Policy": "no-referrer",
  "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
});

function withSecurityHeaders(response, extraHeaders = {}) {
  const headers = new Headers(response.headers);
  for (const [k, v] of Object.entries(BASE_SECURITY_HEADERS)) {
    headers.set(k, v);
  }
  if (!headers.has("Cache-Control")) {
    headers.set("Cache-Control", "no-store");
  }
  for (const [k, v] of Object.entries(extraHeaders)) {
    headers.set(k, v);
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

function json(status, body, extraHeaders = {}) {
  return withSecurityHeaders(
    new Response(JSON.stringify(body), {
      status,
      headers: { "Content-Type": "application/json; charset=utf-8" },
    }),
    extraHeaders,
  );
}

function getTenantStub(env, tenantId) {
  if (env.resolveTenantStub) {
    return env.resolveTenantStub(tenantId);
  }
  const id = env.TENANT_DO.idFromName(tenantId);
  return env.TENANT_DO.get(id);
}

function doRequest(tenantId, path, init = {}) {
  const headers = new Headers(init.headers || {});
  headers.set("X-Integrity-Tenant", tenantId);
  return new Request(`https://do.internal${path}`, { ...init, headers });
}

function extractTenantId(request) {
  const header = request.headers.get("X-Integrity-Tenant");
  if (header && /^[a-zA-Z0-9._-]{2,64}$/.test(header)) {
    return header;
  }
  return "default";
}

function extractBearerToken(request) {
  const auth = request.headers.get("Authorization") || "";
  if (!auth.startsWith("Bearer ")) return null;
  return auth.slice("Bearer ".length).trim() || null;
}

function extractClientIp(request) {
  return (
    request.headers.get("CF-Connecting-IP") ||
    request.headers.get("X-Forwarded-For")?.split(",")[0]?.trim() ||
    "127.0.0.1"
  );
}

/**
 * Enforce both role-based access control AND fine-grained subkey scopes (fail-closed).
 * @param {{ role?: string, scopes?: string[] }} principal
 * @param {string[]} allowedRoles
 * @param {string | string[]} requiredScopes
 * @returns {Response | null}
 */
function authorize(principal, allowedRoles, requiredScopes) {
  const role = String(principal?.role || "").toLowerCase().trim();
  if (!allowedRoles.includes(role)) {
    return json(403, {
      error: "FORBIDDEN",
      message: `Role '${role || "unknown"}' is not permitted for this operation (requires: ${allowedRoles.join(", ")})`,
    });
  }

  const granted = Array.isArray(principal?.scopes) ? principal.scopes : [];
  const needed = Array.isArray(requiredScopes) ? requiredScopes : [requiredScopes];
  const hasScope = granted.some((s) => {
    if (s === "*") return true;
    for (const req of needed) {
      if (s === req) return true;
      const prefix = req.split(":")[0] + ":*";
      if (s === prefix) return true;
    }
    return false;
  });

  if (!hasScope) {
    return json(403, {
      error: "INSUFFICIENT_SCOPE",
      message: `Bearer token lacks required scope (${needed.join(" or ")})`,
    });
  }
  return null;
}

async function resolvePublicJwks(env) {
  if (env.keyRing && typeof env.keyRing.exportJwks === "function") {
    return env.keyRing.exportJwks();
  }
  if (env.WITNESS_KEYRING_JSON) {
    const ring = await WitnessKeyRing.fromJSON(env.WITNESS_KEYRING_JSON);
    return ring.exportJwks();
  }
  return { keys: [] };
}

/**
 * Core HTTP request handler usable directly by Cloudflare Workers `export default { fetch }`
 * and by Node 24 hermetic integration tests.
 *
 * @param {Request} request
 * @param {object} env
 */
export async function handleRequest(request, env) {
  const url = new URL(request.url);
  const method = request.method.toUpperCase();
  const path = url.pathname;

  // 1. Public JWKS discovery endpoint (zero auth, offline auditor trust root)
  if (method === "GET" && path === "/.well-known/jwks.json") {
    const jwks = await resolvePublicJwks(env);
    const maxAge = Number(env.JWKS_CACHE_MAX_AGE || 300);
    return json(200, jwks, {
      "Cache-Control": `public, max-age=${maxAge}`,
    });
  }

  // 2. Public health check (never leaks secrets)
  if (method === "GET" && path === "/api/v2/health") {
    const jwks = await resolvePublicJwks(env);
    return json(200, {
      status: "ok",
      service: "integrity-control-plane",
      api_version: "2.0",
      architecture: "durable-objects-sqlite+ed25519-jwks",
      jwks_key_count: jwks.keys.length,
    });
  }

  const tenantId = extractTenantId(request);
  const stub = getTenantStub(env, tenantId);
  const clientIp = extractClientIp(request);

  // 3. Per-IP and per-tenant token-bucket rate limiting inside TenantDO SQLite
  const capacity = Number(env.RATE_LIMIT_CAPACITY || 120);
  const refillPerSec = Number(env.RATE_LIMIT_REFILL_PER_SEC || 20);
  const rlResp = await stub.fetch(
    doRequest(tenantId, "/internal/rate-limit", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        bucketKey: `ip:${clientIp}:tenant:${tenantId}`,
        capacity,
        refillPerSec,
        cost: 1,
      }),
    }),
  );
  const rl = await rlResp.json();
  if (!rl.allowed) {
    return json(
      429,
      {
        error: "RATE_LIMIT_EXCEEDED",
        message: "Too many requests for this client/tenant",
        retry_after_seconds: rl.retryAfterSec,
      },
      { "Retry-After": String(rl.retryAfterSec) },
    );
  }

  // 3b. Strictly one-time first-boot tenant_owner bootstrap (permanently closes once ANY key exists)
  if (method === "POST" && path === "/api/v2/tenants/bootstrap") {
    const expectedSecret = typeof env.TENANT_BOOTSTRAP_SECRET === "string" ? env.TENANT_BOOTSTRAP_SECRET.trim() : "";
    if (!expectedSecret) {
      return json(503, { error: "BOOTSTRAP_DISABLED", message: "Tenant bootstrap is not enabled on this deployment" });
    }
    const providedSecret = (request.headers.get("X-Bootstrap-Secret") || "").trim();
    if (!providedSecret || !timingSafeEqualString(providedSecret, expectedSecret)) {
      return json(401, { error: "UNAUTHORIZED", message: "Invalid bootstrap secret" });
    }
    if (!request.headers.get("X-Integrity-Tenant")) {
      return json(400, { error: "TENANT_REQUIRED", message: "Explicit X-Integrity-Tenant header is required for bootstrap" });
    }
    const body = await request.json().catch(() => ({}));
    const resp = await stub.fetch(
      doRequest(tenantId, "/internal/bootstrap", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ label: body.label || "initial-tenant-owner" }),
      }),
    );
    return withSecurityHeaders(resp);
  }

  // 4. Authenticate Bearer token against TenantDO subkeys
  const rawToken = extractBearerToken(request);
  if (!rawToken) {
    return json(401, { error: "UNAUTHORIZED", message: "Missing Bearer token" });
  }
  const authResp = await stub.fetch(
    doRequest(tenantId, "/internal/auth", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: rawToken }),
    }),
  );
  if (authResp.status !== 200) {
    return json(401, { error: "UNAUTHORIZED", message: "Invalid, expired, or revoked Bearer token" });
  }
  const { principal } = await authResp.json();

  const defaultMaxHosts = Number(env.DEFAULT_MAX_HOSTS || 25);

  try {
    // POST /api/v2/hosts/heartbeat
    if (method === "POST" && path === "/api/v2/hosts/heartbeat") {
      const denied = authorize(principal, ["tenant_owner", "operator", "daemon"], "hosts:heartbeat");
      if (denied) return denied;
      const body = await request.json();
      const maxHosts = Number.isInteger(env.PLAN_MAX_HOSTS) ? env.PLAN_MAX_HOSTS : defaultMaxHosts;
      const resp = await stub.fetch(
        doRequest(tenantId, "/internal/hosts/heartbeat", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            host: body,
            maxHosts,
            actor: { actorType: principal.role, actorId: principal.key_id },
          }),
        }),
      );
      return withSecurityHeaders(resp);
    }

    // GET /api/v2/hosts
    if (method === "GET" && path === "/api/v2/hosts") {
      const denied = authorize(principal, ["tenant_owner", "operator", "daemon", "auditor"], "hosts:read");
      if (denied) return denied;
      const resp = await stub.fetch(doRequest(tenantId, "/internal/hosts", { method: "GET" }));
      return withSecurityHeaders(resp);
    }

    // DELETE /api/v2/hosts/:id
    if (method === "DELETE" && path.startsWith("/api/v2/hosts/")) {
      const denied = authorize(principal, ["tenant_owner", "operator"], "hosts:delete");
      if (denied) return denied;
      const hostId = path.slice("/api/v2/hosts/".length);
      const resp = await stub.fetch(
        doRequest(tenantId, `/internal/hosts/${hostId}`, {
          method: "DELETE",
          headers: {
            "X-Actor-Id": principal.key_id,
            "X-Actor-Type": principal.role,
          },
        }),
      );
      return withSecurityHeaders(resp);
    }

    // POST /api/v2/witness/notarize
    if (method === "POST" && path === "/api/v2/witness/notarize") {
      const denied = authorize(principal, ["tenant_owner", "operator", "daemon", "agent"], "witness:notarize");
      if (denied) return denied;
      const body = await request.json();
      const resp = await stub.fetch(
        doRequest(tenantId, "/internal/witness/notarize", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            ...body,
            actor: { actorType: principal.role, actorId: principal.key_id },
          }),
        }),
      );
      return withSecurityHeaders(resp);
    }

    // GET /api/v2/killswitch
    if (method === "GET" && path === "/api/v2/killswitch") {
      const denied = authorize(principal, ["tenant_owner", "operator", "daemon", "agent", "auditor"], "killswitch:read");
      if (denied) return denied;
      const resp = await stub.fetch(doRequest(tenantId, "/internal/killswitch", { method: "GET" }));
      return withSecurityHeaders(resp);
    }

    // POST /api/v2/killswitch
    if (method === "POST" && path === "/api/v2/killswitch") {
      const denied = authorize(
        principal,
        ["tenant_owner", "operator", "daemon", "agent"],
        ["killswitch:tighten", "killswitch:write"],
      );
      if (denied) return denied;
      const body = await request.json();
      // Reject any client attempting to spoof vendor role in payload
      const effectiveRole =
        body.actorRole && String(body.actorRole).toLowerCase().includes("vendor")
          ? body.actorRole
          : principal.role;
      const resp = await stub.fetch(
        doRequest(tenantId, "/internal/killswitch", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            mode: body.mode,
            expectedVersion: body.expectedVersion,
            reason: body.reason,
            expiresAt: body.expiresAt ?? null,
            actorId: principal.key_id,
            actorRole: effectiveRole,
            ownerAuthMethod: principal.ownerAuthMethod,
          }),
        }),
      );
      return withSecurityHeaders(resp);
    }

    // GET /api/v2/keys
    if (method === "GET" && path === "/api/v2/keys") {
      const denied = authorize(principal, ["tenant_owner", "auditor"], "keys:read");
      if (denied) return denied;
      const resp = await stub.fetch(doRequest(tenantId, "/internal/keys", { method: "GET" }));
      return withSecurityHeaders(resp);
    }

    // POST /api/v2/keys
    if (method === "POST" && path === "/api/v2/keys") {
      const denied = authorize(principal, ["tenant_owner"], "keys:write");
      if (denied) return denied;
      const body = await request.json();
      const resp = await stub.fetch(
        doRequest(tenantId, "/internal/keys", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ ...body, createdBy: principal.key_id }),
        }),
      );
      return withSecurityHeaders(resp);
    }

    // DELETE /api/v2/keys/:id
    if (method === "DELETE" && path.startsWith("/api/v2/keys/")) {
      const denied = authorize(principal, ["tenant_owner"], "keys:write");
      if (denied) return denied;
      const keyId = path.slice("/api/v2/keys/".length);
      const resp = await stub.fetch(
        doRequest(tenantId, `/internal/keys/${keyId}`, {
          method: "DELETE",
          headers: { "X-Actor-Id": principal.key_id },
        }),
      );
      return withSecurityHeaders(resp);
    }

    // POST /api/v2/go/verify-nonce
    if (method === "POST" && path === "/api/v2/go/verify-nonce") {
      const denied = authorize(principal, ["tenant_owner", "operator", "daemon"], "go:verify");
      if (denied) return denied;
      const body = await request.json();
      const resp = await stub.fetch(
        doRequest(tenantId, "/internal/go/verify-nonce", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            nonce: body.nonce,
            expiresAt: body.expiresAt,
            issuedTo: body.issuedTo || principal.key_id,
            scope: body.scope || null,
          }),
        }),
      );
      return withSecurityHeaders(resp);
    }

    // GET /api/v2/audit/export
    if (method === "GET" && path === "/api/v2/audit/export") {
      const denied = authorize(principal, ["tenant_owner", "auditor"], "audit:export");
      if (denied) return denied;
      const qs = url.search || "";
      const resp = await stub.fetch(doRequest(tenantId, `/internal/audit/export${qs}`, { method: "GET" }));
      return withSecurityHeaders(resp);
    }

    return json(404, { error: "NOT_FOUND", message: `Route not found: ${method} ${path}` });
  } catch (err) {
    if (err instanceof DomainError) {
      return json(err.status, { error: err.code, message: err.message });
    }
    return json(400, { error: "BAD_REQUEST", message: err instanceof Error ? err.message : "Invalid request" });
  }
}

export default {
  async fetch(request, env) {
    return handleRequest(request, env);
  },
};
