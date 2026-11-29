/**
 * Integrity Platform 2.0 — Asymmetric Ed25519 Witness Cryptography & JWKS Keyring
 *
 * Uses native Web Crypto API (`crypto.subtle` with Ed25519 + SHA-256) so the
 * exact same module runs unmodified in Cloudflare Workers AND Node 24+.
 *
 * Security invariants:
 * - Zero symmetric shared secret for Witness receipts.
 * - Offline third-party auditors verify receipts solely with `/.well-known/jwks.json`.
 * - Fails closed if no active Ed25519 private signing key is present (never emits null signatures).
 */

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export const GENESIS_PREV_SHA256 = "0".repeat(64);

/**
 * Encode a Uint8Array to base64url without padding (Web & Node compatible).
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function toBase64Url(bytes) {
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

/**
 * Decode a base64url string to Uint8Array (Web & Node compatible).
 * @param {string} b64u
 * @returns {Uint8Array}
 */
export function fromBase64Url(b64u) {
  if (typeof b64u !== "string" || !/^[A-Za-z0-9_-]+$/.test(b64u)) {
    throw new Error("Invalid base64url input");
  }
  const padded = b64u.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (b64u.length % 4)) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

/**
 * Encode bytes as lowercase hexadecimal.
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function toHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

/**
 * Deterministic Canonical JSON serialization (RFC 8785 / JCS object-key sorting).
 * Strips `undefined` object properties (matching JSON.stringify) and sorts keys
 * lexicographically by UTF-16 code units across nested objects.
 * @param {unknown} value
 * @returns {string}
 */
export function canonicalJson(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map((item) => (item === undefined ? "null" : canonicalJson(item))).join(",") + "]";
  }
  const keys = Object.keys(value)
    .filter((k) => value[k] !== undefined)
    .sort();
  const parts = [];
  for (const k of keys) {
    parts.push(JSON.stringify(k) + ":" + canonicalJson(value[k]));
  }
  return "{" + parts.join(",") + "}";
}

/**
 * Compute SHA-256 lowercase hex digest of string or Uint8Array.
 * @param {string | Uint8Array} data
 * @returns {Promise<string>}
 */
export async function sha256Hex(data) {
  const bytes = typeof data === "string" ? textEncoder.encode(data) : data;
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return toHex(new Uint8Array(digest));
}

/**
 * Constant-time equality check over equal-or-different-length strings.
 * Avoids early-exit timing leaks when comparing bearer token hashes.
 * @param {string} a
 * @param {string} b
 * @returns {boolean}
 */
export function timingSafeEqualString(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const ab = textEncoder.encode(a);
  const bb = textEncoder.encode(b);
  const maxLen = Math.max(ab.length, bb.length);
  let diff = ab.length ^ bb.length;
  for (let i = 0; i < maxLen; i++) {
    diff |= (ab[i] ?? 0) ^ (bb[i] ?? 0);
  }
  return diff === 0;
}

/**
 * Generate cryptographically secure random hex string.
 * @param {number} byteLength
 * @returns {string}
 */
export function randomHex(byteLength = 16) {
  const buf = new Uint8Array(byteLength);
  crypto.getRandomValues(buf);
  return toHex(buf);
}

/**
 * Hash a raw bearer token to SHA-256 hex for storage and constant-time lookup.
 * @param {string} rawToken
 * @returns {Promise<string>}
 */
export async function hashToken(rawToken) {
  return sha256Hex(`integrity-token-v2:${rawToken}`);
}

/**
 * Build the canonical signing payload for a Witness receipt.
 * Only deterministic, auditor-verifiable fields are included.
 * @param {object} receiptBody
 * @returns {string}
 */
export function buildWitnessPayload(receiptBody) {
  return canonicalJson({
    version: "2.0",
    tenant_id: receiptBody.tenant_id,
    host_id: receiptBody.host_id,
    seq: receiptBody.seq,
    event_sha256: receiptBody.event_sha256,
    prev_receipt_sha256: receiptBody.prev_receipt_sha256,
    notarized_at: receiptBody.notarized_at,
    kid: receiptBody.kid,
  });
}

/**
 * Compute the chain digest (`receipt_sha256`) over canonical payload + Ed25519 signature.
 * Chaining over both payload and signature binds the next receipt to the exact signed witness.
 * @param {string} canonicalPayload
 * @param {string} signatureB64u
 * @returns {Promise<string>}
 */
export async function computeReceiptSha256(canonicalPayload, signatureB64u) {
  return sha256Hex(`${canonicalPayload}.${signatureB64u}`);
}

/**
 * Generate a fresh Ed25519 keypair with deterministic RFC 7638-style kid (or explicit kid).
 * @param {string} [kid]
 */
export async function generateEd25519KeyEntry(kid) {
  const keyPair = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
  const publicJwkRaw = await crypto.subtle.exportKey("jwk", keyPair.publicKey);
  const privateJwkRaw = await crypto.subtle.exportKey("jwk", keyPair.privateKey);
  const derivedKid =
    kid ||
    `witness-${(await sha256Hex(canonicalJson({ crv: "Ed25519", kty: "OKP", x: publicJwkRaw.x }))).slice(0, 16)}`;

  return {
    kid: derivedKid,
    status: "active",
    createdAt: new Date().toISOString(),
    privateKey: keyPair.privateKey,
    publicKey: keyPair.publicKey,
    publicJwk: {
      kty: "OKP",
      crv: "Ed25519",
      kid: derivedKid,
      use: "sig",
      alg: "EdDSA",
      x: publicJwkRaw.x,
    },
    privateJwk: {
      ...privateJwkRaw,
      kid: derivedKid,
    },
  };
}

/**
 * Import a public Ed25519 JWK for offline signature verification.
 * @param {{ kty: string, crv: string, x: string, kid?: string }} jwk
 * @returns {Promise<CryptoKey>}
 */
export async function importEd25519PublicJwk(jwk) {
  if (!jwk || jwk.kty !== "OKP" || jwk.crv !== "Ed25519" || typeof jwk.x !== "string") {
    throw new Error("Invalid Ed25519 public JWK");
  }
  return crypto.subtle.importKey(
    "jwk",
    { kty: "OKP", crv: "Ed25519", x: jwk.x, ext: true },
    { name: "Ed25519" },
    true,
    ["verify"],
  );
}

/**
 * Import a private Ed25519 JWK for signing.
 * @param {{ kty: string, crv: string, x: string, d: string, kid?: string }} jwk
 * @returns {Promise<CryptoKey>}
 */
export async function importEd25519PrivateJwk(jwk) {
  if (!jwk || jwk.kty !== "OKP" || jwk.crv !== "Ed25519" || typeof jwk.d !== "string" || typeof jwk.x !== "string") {
    throw new Error("Invalid Ed25519 private JWK");
  }
  return crypto.subtle.importKey(
    "jwk",
    { kty: "OKP", crv: "Ed25519", x: jwk.x, d: jwk.d, ext: true },
    { name: "Ed25519" },
    true,
    ["sign"],
  );
}

/**
 * Ed25519 Witness KeyRing supporting zero-downtime `kid` rotation and JWKS export.
 */
export class WitnessKeyRing {
  constructor() {
    /** @type {Map<string, { kid: string, status: "active"|"retired", createdAt: string, privateKey: CryptoKey|null, publicKey: CryptoKey, publicJwk: object }>} */
    this.keys = new Map();
    /** @type {string | null} */
    this.activeKid = null;
  }

  /**
   * Create a new KeyRing with one freshly generated active Ed25519 key.
   * @param {string} [kid]
   * @returns {Promise<WitnessKeyRing>}
   */
  static async createEphemeral(kid) {
    const ring = new WitnessKeyRing();
    await ring.rotate(kid);
    return ring;
  }

  /**
   * Load a keyring from serialized JWK array (e.g. Cloudflare Worker secret `WITNESS_KEYRING_JSON`).
   * @param {string | Array<object>} serialized
   * @returns {Promise<WitnessKeyRing>}
   */
  static async fromJSON(serialized) {
    const ring = new WitnessKeyRing();
    const list = typeof serialized === "string" ? JSON.parse(serialized) : serialized;
    if (!Array.isArray(list)) {
      throw new Error("WITNESS_KEYRING_JSON must be a JSON array");
    }
    for (const item of list) {
      if (!item || typeof item.kid !== "string") {
        throw new Error("Each keyring entry requires a string kid");
      }
      const status = item.status === "retired" ? "retired" : "active";
      const publicKey = await importEd25519PublicJwk(item);
      const privateKey = item.d ? await importEd25519PrivateJwk(item) : null;
      ring.keys.set(item.kid, {
        kid: item.kid,
        status,
        createdAt: item.createdAt || new Date().toISOString(),
        privateKey,
        publicKey,
        publicJwk: {
          kty: "OKP",
          crv: "Ed25519",
          kid: item.kid,
          use: "sig",
          alg: "EdDSA",
          x: item.x,
        },
      });
      if (status === "active" && privateKey) {
        ring.activeKid = item.kid;
      }
    }
    return ring;
  }

  /**
   * Generate a new active Ed25519 key, retiring the previous active key for verification-only.
   * @param {string} [kid]
   */
  async rotate(kid) {
    if (this.activeKid && this.keys.has(this.activeKid)) {
      const prev = this.keys.get(this.activeKid);
      prev.status = "retired";
      prev.privateKey = null; // Drop retired private key material from signing path
    }
    const entry = await generateEd25519KeyEntry(kid);
    this.keys.set(entry.kid, entry);
    this.activeKid = entry.kid;
    return entry.publicJwk;
  }

  /**
   * Check whether an active Ed25519 signing key is available.
   * @returns {boolean}
   */
  hasActiveSigningKey() {
    if (!this.activeKid) return false;
    const entry = this.keys.get(this.activeKid);
    return Boolean(entry && entry.status === "active" && entry.privateKey);
  }

  /**
   * Return the active `kid`, or throw if no active signing key exists (fail-closed).
   * @returns {string}
   */
  getActiveKid() {
    if (!this.hasActiveSigningKey()) {
      const err = new Error("No active Ed25519 signing key available (fail-closed)");
      err.code = "SIGNING_KEY_UNAVAILABLE";
      throw err;
    }
    return /** @type {string} */ (this.activeKid);
  }

  /**
   * Sign UTF-8 payload string with the active Ed25519 private key.
   * Fails closed if signing key is missing.
   * @param {string} payload
   * @returns {Promise<{ kid: string, signatureB64u: string }>}
   */
  async sign(payload) {
    const kid = this.getActiveKid();
    const entry = this.keys.get(kid);
    const sigBuf = await crypto.subtle.sign("Ed25519", entry.privateKey, textEncoder.encode(payload));
    return {
      kid,
      signatureB64u: toBase64Url(new Uint8Array(sigBuf)),
    };
  }

  /**
   * Verify signature against a specific `kid` in this keyring.
   * @param {string} kid
   * @param {string} payload
   * @param {string} signatureB64u
   * @returns {Promise<boolean>}
   */
  async verify(kid, payload, signatureB64u) {
    const entry = this.keys.get(kid);
    if (!entry) return false;
    try {
      const sigBytes = fromBase64Url(signatureB64u);
      return await crypto.subtle.verify("Ed25519", entry.publicKey, sigBytes, textEncoder.encode(payload));
    } catch {
      return false;
    }
  }

  /**
   * Export public-only JWKS document suitable for `GET /.well-known/jwks.json`.
   * Private key field `d` is NEVER included.
   * @returns {{ keys: Array<{ kty: "OKP", crv: "Ed25519", kid: string, use: "sig", alg: "EdDSA", x: string }> }}
   */
  exportJwks() {
    const keys = [];
    for (const entry of this.keys.values()) {
      keys.push({
        kty: "OKP",
        crv: "Ed25519",
        kid: entry.publicJwk.kid,
        use: "sig",
        alg: "EdDSA",
        x: entry.publicJwk.x,
      });
    }
    return { keys };
  }
}

/**
 * Verify a signed Witness receipt completely offline using ONLY a public JWKS object.
 * @param {object} receipt
 * @param {{ keys: Array<object> }} jwks
 * @param {object} [prevReceipt]
 * @returns {Promise<{ valid: boolean, errors: string[], computed_receipt_sha256: string | null }>}
 */
export async function verifyWitnessReceiptOffline(receipt, jwks, prevReceipt = null) {
  const errors = [];
  if (!receipt || typeof receipt !== "object") {
    return { valid: false, errors: ["Receipt must be a JSON object"], computed_receipt_sha256: null };
  }
  if (!jwks || !Array.isArray(jwks.keys)) {
    return { valid: false, errors: ["JWKS must contain a keys array"], computed_receipt_sha256: null };
  }

  const requiredStrings = [
    "tenant_id",
    "host_id",
    "event_sha256",
    "prev_receipt_sha256",
    "receipt_sha256",
    "notarized_at",
    "kid",
    "signature",
  ];
  for (const field of requiredStrings) {
    if (typeof receipt[field] !== "string" || receipt[field].length === 0) {
      errors.push(`Missing or empty required string field: ${field}`);
    }
  }
  if (!Number.isInteger(receipt.seq) || receipt.seq < 1) {
    errors.push("Field seq must be a positive integer");
  }
  if (errors.length > 0) {
    return { valid: false, errors, computed_receipt_sha256: null };
  }

  // Chain link verification
  if (receipt.seq === 1 && !prevReceipt) {
    if (receipt.prev_receipt_sha256 !== GENESIS_PREV_SHA256) {
      errors.push(`Genesis receipt (seq=1) must have prev_receipt_sha256=${GENESIS_PREV_SHA256}`);
    }
  }
  if (prevReceipt) {
    if (prevReceipt.host_id !== receipt.host_id) {
      errors.push(`Host mismatch across chain link: ${prevReceipt.host_id} != ${receipt.host_id}`);
    }
    if (receipt.seq !== prevReceipt.seq + 1) {
      errors.push(`Sequence gap/fork detected: expected seq=${prevReceipt.seq + 1}, got ${receipt.seq}`);
    }
    if (receipt.prev_receipt_sha256 !== prevReceipt.receipt_sha256) {
      errors.push(
        `Broken prev_receipt_sha256 chain link: expected ${prevReceipt.receipt_sha256}, got ${receipt.prev_receipt_sha256}`,
      );
    }
  }

  const jwk = jwks.keys.find((k) => k && k.kid === receipt.kid && k.kty === "OKP" && k.crv === "Ed25519");
  if (!jwk) {
    errors.push(`No matching Ed25519 JWK found for kid=${receipt.kid}`);
    return { valid: false, errors, computed_receipt_sha256: null };
  }

  const canonicalPayload = buildWitnessPayload(receipt);
  const computedReceiptSha256 = await computeReceiptSha256(canonicalPayload, receipt.signature);
  if (computedReceiptSha256 !== receipt.receipt_sha256) {
    errors.push(`receipt_sha256 mismatch: expected ${computedReceiptSha256}, got ${receipt.receipt_sha256}`);
  }

  try {
    const publicKey = await importEd25519PublicJwk(jwk);
    const sigBytes = fromBase64Url(receipt.signature);
    const sigValid = await crypto.subtle.verify(
      "Ed25519",
      publicKey,
      sigBytes,
      textEncoder.encode(canonicalPayload),
    );
    if (!sigValid) {
      errors.push("Ed25519 signature verification failed");
    }
  } catch (err) {
    errors.push(`Signature verification threw: ${err.message}`);
  }

  return {
    valid: errors.length === 0,
    errors,
    computed_receipt_sha256: computedReceiptSha256,
  };
}

/**
 * Sign a single-use JIT GO-Token as a compact EdDSA JWS (`b64u(header).b64u(payload).b64u(sig)`),
 * wire-compatible with `daemon-go/internal/gotoken/gotoken.go`.
 *
 * Protected header: `{ alg: "EdDSA", typ: "IGOT+jwt", kid }`
 * Payload claims: `{ tenant_id, nonce, category, command_sha256, issued_to, iat, exp }`
 *
 * Fails closed (`SIGNING_KEY_UNAVAILABLE`) if `keyRing` has no active Ed25519 signing key.
 *
 * @param {WitnessKeyRing} keyRing
 * @param {{
 *   tenant_id: string,
 *   nonce: string,
 *   category?: string,
 *   command_sha256?: string,
 *   issued_to?: string,
 *   iat?: number,
 *   exp: number,
 * }} claims
 * @returns {Promise<string>}
 */
export async function signGoToken(keyRing, claims) {
  if (!keyRing || typeof keyRing.getActiveKid !== "function" || typeof keyRing.sign !== "function") {
    const err = new Error("No active Ed25519 signing key available (fail-closed)");
    err.code = "SIGNING_KEY_UNAVAILABLE";
    throw err;
  }
  const kid = keyRing.getActiveKid();

  if (!claims || typeof claims !== "object") {
    throw new Error("claims must be an object");
  }
  if (typeof claims.tenant_id !== "string" || claims.tenant_id.trim().length === 0) {
    throw new Error("claims.tenant_id is required");
  }
  if (typeof claims.nonce !== "string" || claims.nonce.trim().length < 16) {
    throw new Error("claims.nonce must be at least 16 characters");
  }
  if (!Number.isInteger(claims.exp) || claims.exp <= 0) {
    throw new Error("claims.exp must be a positive integer Unix timestamp");
  }
  const iat =
    Number.isInteger(claims.iat) && claims.iat > 0 ? claims.iat : Math.floor(Date.now() / 1000);

  const header = {
    alg: "EdDSA",
    typ: "IGOT+jwt",
    kid,
  };

  /** @type {Record<string, unknown>} */
  const payload = {
    tenant_id: claims.tenant_id.trim(),
    nonce: claims.nonce.trim(),
  };
  if (typeof claims.category === "string" && claims.category.trim().length > 0) {
    payload.category = claims.category.trim();
  }
  if (typeof claims.command_sha256 === "string" && claims.command_sha256.trim().length > 0) {
    payload.command_sha256 = claims.command_sha256.trim().toLowerCase();
  }
  if (typeof claims.issued_to === "string" && claims.issued_to.trim().length > 0) {
    payload.issued_to = claims.issued_to.trim();
  }
  payload.iat = iat;
  payload.exp = claims.exp;

  const headerB64u = toBase64Url(textEncoder.encode(JSON.stringify(header)));
  const payloadB64u = toBase64Url(textEncoder.encode(JSON.stringify(payload)));
  const signingInput = `${headerB64u}.${payloadB64u}`;
  const { signatureB64u } = await keyRing.sign(signingInput);
  return `${signingInput}.${signatureB64u}`;
}

/**
 * Verify a compact EdDSA JWS JIT GO-Token completely offline against a public JWKS document.
 * Mirrors the cryptographic & claim validation semantics of `daemon-go/internal/gotoken/gotoken.go`.
 *
 * @param {string} token
 * @param {{ keys: Array<object> }} jwks
 * @param {{ nowUnix?: number, expectedTenantId?: string, expectedCategory?: string, expectedCommandSha256?: string }} [opts]
 * @returns {Promise<{ valid: boolean, errors: string[], header: object | null, claims: object | null }>}
 */
export async function verifyGoTokenOffline(token, jwks, opts = {}) {
  const errors = [];
  if (typeof token !== "string" || token.trim().length === 0) {
    return { valid: false, errors: ["Missing JIT GO-Token"], header: null, claims: null };
  }
  if (!jwks || !Array.isArray(jwks.keys)) {
    return { valid: false, errors: ["JWKS must contain a keys array"], header: null, claims: null };
  }

  const parts = token.trim().split(".");
  if (parts.length !== 3) {
    return {
      valid: false,
      errors: ["Malformed JIT GO-Token: expected EdDSA JWS (header.payload.signature)"],
      header: null,
      claims: null,
    };
  }

  let header = null;
  let claims = null;
  try {
    header = JSON.parse(textDecoder.decode(fromBase64Url(parts[0])));
  } catch {
    return { valid: false, errors: ["Invalid GO-Token header encoding or JSON"], header: null, claims: null };
  }

  if (!header || typeof header !== "object") {
    errors.push("GO-Token header must be a JSON object");
  } else {
    if (header.alg !== "EdDSA") {
      errors.push(`Unsupported GO-Token alg '${header.alg}' (required: EdDSA)`);
    }
    if (header.typ && header.typ !== "IGOT+jwt") {
      errors.push(`Unexpected GO-Token typ '${header.typ}' (expected: IGOT+jwt)`);
    }
    if (typeof header.kid !== "string" || header.kid.trim().length === 0) {
      errors.push("Missing GO-Token kid");
    }
  }

  try {
    claims = JSON.parse(textDecoder.decode(fromBase64Url(parts[1])));
  } catch {
    return { valid: false, errors: ["Invalid GO-Token payload encoding or JSON"], header, claims: null };
  }

  if (errors.length > 0) {
    return { valid: false, errors, header, claims };
  }

  const jwk = jwks.keys.find((k) => k && k.kid === header.kid && k.kty === "OKP" && k.crv === "Ed25519");
  if (!jwk) {
    errors.push(`No matching Ed25519 JWK found for kid=${header.kid}`);
    return { valid: false, errors, header, claims };
  }

  try {
    const publicKey = await importEd25519PublicJwk(jwk);
    const sigBytes = fromBase64Url(parts[2]);
    if (sigBytes.length !== 64) {
      errors.push("Invalid Ed25519 GO-Token signature length");
    } else {
      const signingInput = `${parts[0]}.${parts[1]}`;
      const sigValid = await crypto.subtle.verify(
        "Ed25519",
        publicKey,
        sigBytes,
        textEncoder.encode(signingInput),
      );
      if (!sigValid) {
        errors.push("Ed25519 GO-Token signature verification failed");
      }
    }
  } catch (err) {
    errors.push(`GO-Token signature verification threw: ${err.message}`);
  }

  if (!claims || typeof claims !== "object") {
    errors.push("GO-Token claims must be a JSON object");
    return { valid: false, errors, header, claims };
  }

  if (typeof claims.tenant_id !== "string" || claims.tenant_id.trim().length === 0) {
    errors.push("Missing claims.tenant_id");
  } else if (opts.expectedTenantId && claims.tenant_id !== opts.expectedTenantId) {
    errors.push(`GO-Token tenant_id '${claims.tenant_id}' does not match '${opts.expectedTenantId}'`);
  }

  const cleanNonce = typeof claims.nonce === "string" ? claims.nonce.trim() : "";
  if (cleanNonce.length < 16 || cleanNonce.length > 256) {
    errors.push("GO-Token nonce must be between 16 and 256 characters");
  }

  const nowUnix = Number.isInteger(opts.nowUnix) ? opts.nowUnix : Math.floor(Date.now() / 1000);
  if (!Number.isInteger(claims.exp) || claims.exp <= nowUnix) {
    errors.push("GO-Token is expired");
  }
  if (Number.isInteger(claims.iat) && claims.iat > nowUnix + 60) {
    errors.push("GO-Token iat is in the future");
  }

  if (
    opts.expectedCategory &&
    claims.category &&
    claims.category !== "*" &&
    claims.category.toLowerCase() !== opts.expectedCategory.toLowerCase()
  ) {
    errors.push(`GO-Token category '${claims.category}' does not authorize '${opts.expectedCategory}'`);
  }

  if (
    opts.expectedCommandSha256 &&
    claims.command_sha256 &&
    claims.command_sha256.toLowerCase() !== opts.expectedCommandSha256.toLowerCase()
  ) {
    errors.push("GO-Token command_sha256 binding mismatch");
  }

  return {
    valid: errors.length === 0,
    errors,
    header,
    claims,
  };
}

export { textEncoder, textDecoder };
