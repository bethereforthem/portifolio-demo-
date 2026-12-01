// URL cryptography:
//   - AES-256-GCM encryption of individual URL parameters (confidential + tamper-evident)
//   - HMAC-SHA256 signatures over a whole URL (path + every query parameter + expiry)
//
// Keys come only from the environment (never from the database or the browser):
//   URL_ENCRYPTION_KEYS = "k2:<base64 32 bytes>,k1:<base64 32 bytes>"
//   URL_SIGNING_KEYS    = "s2:<base64 >=32 bytes>,s1:<base64 >=32 bytes>"
// The FIRST key of each list is used for new tokens; the others are still accepted,
// which is how keys are rotated (prepend a new key, remove the old one later).
// Generate keys with `npm run keys`.
import { createCipheriv, createDecipheriv, createHmac, randomBytes, timingSafeEqual } from "node:crypto";

export class UrlSecurityError extends Error {
  // status: 400 malformed, 403 forged / not allowed, 410 expired / revoked / used, 503 not configured
  constructor(status, code, message) {
    super(message ?? code);
    this.status = status;
    this.code = code;
  }
}

const KID = /^[A-Za-z0-9]{1,8}$/;

// "kid:base64,kid:base64" -> { active, keys: Map(kid -> Buffer) } (throws on bad input).
export function parseKeyList(raw, { minBytes, exactBytes, name }) {
  const keys = new Map();
  let active = null;
  for (const part of String(raw ?? "").split(",").map((p) => p.trim()).filter(Boolean)) {
    const sep = part.indexOf(":");
    const kid = part.slice(0, sep);
    const key = Buffer.from(part.slice(sep + 1), "base64");
    if (sep < 1 || !KID.test(kid)) throw new Error(`${name}: each entry must look like "kid:base64key" (kid = 1-8 letters/digits).`);
    if (keys.has(kid)) throw new Error(`${name}: key id "${kid}" is used twice.`);
    if (exactBytes && key.length !== exactBytes) throw new Error(`${name}: key "${kid}" must be exactly ${exactBytes} bytes (base64).`);
    if (minBytes && key.length < minBytes) throw new Error(`${name}: key "${kid}" must be at least ${minBytes} bytes (base64).`);
    keys.set(kid, key);
    active ??= kid;
  }
  return { active, keys };
}

let cache = { encRaw: undefined, sigRaw: undefined, enc: null, sig: null, error: null };

// Re-parsed only when the environment value changes (tests and key rotation).
function keyring() {
  const encRaw = process.env.URL_ENCRYPTION_KEYS ?? "";
  const sigRaw = process.env.URL_SIGNING_KEYS ?? "";
  if (cache.encRaw === encRaw && cache.sigRaw === sigRaw) return cache;
  const next = { encRaw, sigRaw, enc: null, sig: null, error: null };
  try {
    next.enc = parseKeyList(encRaw, { exactBytes: 32, name: "URL_ENCRYPTION_KEYS" });
    next.sig = parseKeyList(sigRaw, { minBytes: 32, name: "URL_SIGNING_KEYS" });
  } catch (error) {
    next.error = error.message;
    console.error(`[url-crypto] ${error.message}`);
  }
  cache = next;
  return cache;
}

// For the admin page and the setup check: never returns key material.
export function keyStatus() {
  const k = keyring();
  return {
    error: k.error,
    encryption: { configured: Boolean(k.enc?.active), active: k.enc?.active ?? null, keyIds: [...(k.enc?.keys.keys() ?? [])] },
    signing: { configured: Boolean(k.sig?.active), active: k.sig?.active ?? null, keyIds: [...(k.sig?.keys.keys() ?? [])] },
  };
}

export const encryptionConfigured = () => Boolean(keyring().enc?.active);
export const signingConfigured = () => Boolean(keyring().sig?.active);

// --- AES-256-GCM parameter encryption ------------------------------------------------
//
// Token: e1.<kid>.<base64url( iv[12] | ciphertext | tag[16] )>
// The "purpose" (e.g. "param:/secure/report:ref") is authenticated as AAD, so a
// token made for one URL / parameter is rejected anywhere else.

const ENC_TOKEN = /^e1\.([A-Za-z0-9]{1,8})\.([A-Za-z0-9_-]{38,2700})$/;
const IV_BYTES = 12;
const TAG_BYTES = 16;

export const looksEncrypted = (value) => typeof value === "string" && value.startsWith("e1.");

export function encryptParam(value, { purpose, ttlSeconds = 0, now = Date.now() } = {}) {
  const k = keyring();
  if (!k.enc?.active) throw new UrlSecurityError(503, "encryption_not_configured", "URL_ENCRYPTION_KEYS is not configured.");
  if (typeof purpose !== "string" || !purpose) throw new TypeError("purpose is required");
  const kid = k.enc.active;
  const payload = { v: String(value) };
  if (ttlSeconds > 0) payload.exp = Math.floor(now / 1000) + Math.floor(ttlSeconds);
  const iv = randomBytes(IV_BYTES);
  const cipher = createCipheriv("aes-256-gcm", k.enc.keys.get(kid), iv, { authTagLength: TAG_BYTES });
  cipher.setAAD(Buffer.from(`e1|${kid}|${purpose}`));
  const body = Buffer.concat([cipher.update(JSON.stringify(payload), "utf8"), cipher.final()]);
  return `e1.${kid}.${Buffer.concat([iv, body, cipher.getAuthTag()]).toString("base64url")}`;
}

export function decryptParam(token, { purpose, now = Date.now() } = {}) {
  const k = keyring();
  if (!k.enc?.active) throw new UrlSecurityError(503, "encryption_not_configured", "URL_ENCRYPTION_KEYS is not configured.");
  const m = ENC_TOKEN.exec(String(token ?? ""));
  if (!m) throw new UrlSecurityError(400, "param_malformed");
  const key = k.enc.keys.get(m[1]);
  if (!key) throw new UrlSecurityError(400, "param_invalid"); // unknown or retired key
  const raw = Buffer.from(m[2], "base64url");
  if (raw.length < IV_BYTES + TAG_BYTES + 1 || raw.toString("base64url") !== m[2]) throw new UrlSecurityError(400, "param_malformed");
  let plain;
  try {
    const decipher = createDecipheriv("aes-256-gcm", key, raw.subarray(0, IV_BYTES), { authTagLength: TAG_BYTES });
    decipher.setAAD(Buffer.from(`e1|${m[1]}|${purpose}`));
    decipher.setAuthTag(raw.subarray(raw.length - TAG_BYTES));
    plain = Buffer.concat([decipher.update(raw.subarray(IV_BYTES, raw.length - TAG_BYTES)), decipher.final()]).toString("utf8");
  } catch {
    throw new UrlSecurityError(400, "param_invalid"); // tampered, wrong key or wrong purpose
  }
  let payload;
  try {
    payload = JSON.parse(plain);
  } catch {
    throw new UrlSecurityError(400, "param_invalid");
  }
  if (typeof payload?.v !== "string") throw new UrlSecurityError(400, "param_invalid");
  if (payload.exp !== undefined && (!Number.isInteger(payload.exp) || payload.exp * 1000 <= now)) {
    throw new UrlSecurityError(410, "param_expired");
  }
  return payload.v;
}

// --- HMAC-SHA256 signed URLs ----------------------------------------------------------
//
// Signed query parameters: lid (link id), exp (unix seconds), kid, sig.
// The signature covers the path and EVERY other query parameter (sorted), so
// adding, removing or changing any of them invalidates it.

export const SIGNATURE_PARAMS = ["lid", "exp", "kid", "sig"];
const SIG = /^[A-Za-z0-9_-]{43}$/;
const LID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

const enc = (s) => encodeURIComponent(s).replace(/[!'()*]/g, (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase());

export function canonicalString(path, searchParams) {
  const pairs = [];
  for (const [key, value] of searchParams) if (key !== "sig") pairs.push([enc(key), enc(value)]);
  pairs.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0));
  return `v1\nGET\n${path}\n${pairs.map(([k, v]) => `${k}=${v}`).join("&")}`;
}

const hmac = (key, data) => createHmac("sha256", key).update(data).digest("base64url");

// params: [[key, value], ...] (already encrypted where needed). Returns "path?query".
export function signUrl(path, params, { linkId, expiresAt }) {
  const k = keyring();
  if (!k.sig?.active) throw new UrlSecurityError(503, "signing_not_configured", "URL_SIGNING_KEYS is not configured.");
  if (!LID.test(linkId)) throw new TypeError("linkId must be a UUID");
  const sp = new URLSearchParams();
  for (const [key, value] of params) {
    if (SIGNATURE_PARAMS.includes(key)) throw new TypeError(`"${key}" is a reserved parameter`);
    sp.append(key, value);
  }
  sp.set("lid", linkId);
  sp.set("exp", String(Math.floor(expiresAt / 1000)));
  sp.set("kid", k.sig.active);
  sp.set("sig", hmac(k.sig.keys.get(k.sig.active), canonicalString(path, sp)));
  return `${path}?${sp.toString()}`;
}

// Returns { linkId, expiresAt, sig } or throws UrlSecurityError.
// Checks only the cryptography and the expiry; revocation / one-time use is the
// link store's job (lib/url-security.mjs).
export function verifySignedUrl(path, searchParams, { now = Date.now() } = {}) {
  const k = keyring();
  if (!k.sig?.active) throw new UrlSecurityError(503, "signing_not_configured", "URL_SIGNING_KEYS is not configured.");
  const counts = Object.fromEntries(SIGNATURE_PARAMS.map((p) => [p, searchParams.getAll(p).length]));
  if (!counts.sig) throw new UrlSecurityError(403, "signature_required");
  if (Object.values(counts).some((n) => n !== 1)) throw new UrlSecurityError(400, "signature_malformed");
  const sig = searchParams.get("sig");
  const kid = searchParams.get("kid");
  const exp = searchParams.get("exp");
  const lid = searchParams.get("lid");
  if (!SIG.test(sig) || !KID.test(kid) || !/^\d{1,12}$/.test(exp) || !LID.test(lid)) throw new UrlSecurityError(400, "signature_malformed");
  const key = k.sig.keys.get(kid);
  if (!key) throw new UrlSecurityError(403, "signature_invalid"); // unknown or retired key
  const expected = Buffer.from(hmac(key, canonicalString(path, searchParams)));
  const given = Buffer.from(sig);
  if (expected.length !== given.length || !timingSafeEqual(expected, given)) throw new UrlSecurityError(403, "signature_invalid");
  const expiresAt = Number(exp) * 1000;
  if (expiresAt <= now) throw new UrlSecurityError(410, "link_expired");
  return { linkId: lid, expiresAt, sig };
}
