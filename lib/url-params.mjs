// =============================================================================
// URL parameter security: validation of every query string the server receives.
//
// Two phases, both run by the gate in server.mjs:
//
//  1. inspectQuery(rawUrl)  -- every request, before any access rule or handler.
//     Rejects what no legitimate page of this site ever sends:
//       414 query_too_long      query string over MAX_QUERY_BYTES
//       400 query_too_many      more than MAX_PARAMS parameters
//       400 query_malformed     broken %-encoding, control characters, bad names,
//                               over-long values, invalid UTF-8
//       400 query_duplicate     the same parameter twice (HTTP parameter pollution:
//                               "?scope=public&scope=assigned" is read differently
//                               by different parsers)
//       400 query_credentials   passwords, tokens or API keys in the URL (they leak
//                               into history, logs and Referer headers)
//
//  2. checkSchema(path, searchParams)  -- after signed links / encrypted params
//     have been verified and decrypted (lib/url-security.mjs), for every server
//     endpoint that reads parameters. Strict allowlist:
//       400 query_unexpected    a parameter the endpoint does not accept
//       400 query_invalid       a value that does not match its pattern
//     API routes without a schema accept no parameters at all.
//     Static pages keep any well-formed parameter (they are read by the page's
//     own script, which validates them; marketing tags like utm_* stay usable).
// =============================================================================

export const MAX_QUERY_BYTES = 2048;
export const MAX_PARAMS = 30;
export const MAX_VALUE_LENGTH = 1024;

const NAME_RE = /^[A-Za-z0-9_.-]{1,64}$/;
// C0/C1 control characters and the Unicode bidi overrides used to disguise text.
const CONTROL_RE = /[\u0000-\u001f\u007f-\u009f‪-‮⁦-⁩]/;
const LONE_SURROGATE_RE = /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/;

// Names that must never carry a value in a URL. token_hash (one-time e-mail
// links) and sig (signed links) are intentionally not here: they are designed
// for URLs, single-use / short-lived, and are stripped or validated elsewhere.
const CREDENTIAL_RE =
  /^(pass(word|wd)?|pwd|secret|client_secret|access_?token|refresh_?token|id_token|auth(orization)?|bearer|api_?key|apikey|private_?key|session(_?id)?|sid|jwt|cookie|otp|mfa_?code|totp)$/i;

export class QueryError extends Error {
  constructor(status, reason) {
    super(reason);
    this.status = status;
    this.reason = reason;
  }
}

function decodeComponent(text) {
  // "+" means space in query strings; anything else must be valid %XX UTF-8.
  try {
    return decodeURIComponent(text.replace(/\+/g, " "));
  } catch {
    throw new QueryError(400, "query_malformed");
  }
}

// Parses and checks the raw query of a request URL. Returns the decoded
// parameters as [name, value] pairs, or throws QueryError.
export function parseQuery(rawUrl) {
  const raw = String(rawUrl ?? "");
  const at = raw.indexOf("?");
  if (at === -1) return [];
  let query = raw.slice(at + 1);
  const hash = query.indexOf("#");
  if (hash !== -1) query = query.slice(0, hash);
  if (Buffer.byteLength(query) > MAX_QUERY_BYTES) throw new QueryError(414, "query_too_long");
  if (query === "") return [];

  const pieces = query.split("&");
  if (pieces.length > MAX_PARAMS) throw new QueryError(400, "query_too_many");
  const seen = new Set();
  const pairs = [];
  for (const piece of pieces) {
    if (piece === "") continue; // "a=1&&b=2" is harmless
    const eq = piece.indexOf("=");
    const name = decodeComponent(eq === -1 ? piece : piece.slice(0, eq));
    const value = eq === -1 ? "" : decodeComponent(piece.slice(eq + 1));
    if (!NAME_RE.test(name)) throw new QueryError(400, "query_malformed");
    if (value.length > MAX_VALUE_LENGTH) throw new QueryError(400, "query_malformed");
    if (CONTROL_RE.test(value) || LONE_SURROGATE_RE.test(value)) throw new QueryError(400, "query_malformed");
    if (CREDENTIAL_RE.test(name)) throw new QueryError(400, "query_credentials");
    const key = name.toLowerCase();
    if (seen.has(key)) throw new QueryError(400, "query_duplicate");
    seen.add(key);
    pairs.push([name, value]);
  }
  return pairs;
}

// Phase 1. Returns null, or { status, reason } to refuse the request.
export function inspectQuery(rawUrl) {
  try {
    parseQuery(rawUrl);
    return null;
  } catch (error) {
    if (error instanceof QueryError) return { status: error.status, reason: error.reason, mechanism: "params" };
    throw error;
  }
}

// --- Phase 2: per-endpoint allowlists ---------------------------------------------

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const optional = (re) => (v) => v === "" || re.test(v);
const oneOf = (...values) => (v) => values.includes(v);
const text = (max) => (v) => v.trim().length > 0 && v.length <= max;

// Every server endpoint that reads query parameters, and exactly what it accepts.
// Keep in sync with ctx.query.get(...) / searchParams.get(...) in the handlers.
export const SCHEMAS = {
  "/api/threat-search": { q: text(200) },
  "/api/auth/confirm": { token_hash: (v) => /^[A-Za-z0-9_-]{10,200}$/.test(v), type: oneOf("signup") },
  "/api/articles": { level: oneOf("", "beginner", "intermediate", "advanced") },
  "/api/issues": { scope: oneOf("public", "mine", "assigned") },
  "/api/admin/security/access-logs": {
    limit: (v) => /^\d{1,4}$/.test(v),
    decision: oneOf("", "allowed", "denied"),
    ip: optional(/^[0-9A-Fa-f:.\/ ]{1,64}$/),
    country: optional(/^[A-Za-z]{2}$/),
    device: optional(/^[0-9A-Fa-f]{4}-?[0-9A-Fa-f]{4}$/),
    mechanism: optional(/^[a-z_]{2,20}$/),
  },
  "/api/admin/security/tls": { refresh: oneOf("0", "1") },
  // Reached only through a signed link; "ref" has already been decrypted here.
  "/secure/report": { ref: (v) => UUID.test(v) },
};

// Phase 2. Returns null, or { status, reason } to refuse the request.
export function checkSchema(path, searchParams) {
  const schema = SCHEMAS[path] ?? (path.startsWith("/api/") ? {} : null);
  if (!schema) return null; // static page: phase 1 is enough
  for (const [name, value] of searchParams) {
    const valid = Object.hasOwn(schema, name) ? schema[name] : null;
    if (!valid) return { status: 400, reason: "query_unexpected", mechanism: "params", param: name };
    if (!valid(value)) return { status: 400, reason: "query_invalid", mechanism: "params", param: name };
  }
  return null;
}

// Pages that receive one-time secrets in their URL (e-mail links). The server
// sends them with no-store and no-referrer, and the page removes the secret from
// the address bar as soon as it has read it.
export const SENSITIVE_URL_PATHS = new Set(["/reset-password.html", "/api/auth/confirm"]);
