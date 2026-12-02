// Access control applied to every request before any page or API runs:
//   - IP / CIDR allow and block rules (IPv4 and IPv6, permanent or temporary)
//   - country rules (country comes from the trusted edge proxy, never the browser)
//   - approved devices (the web-safe replacement for MAC filtering, see SECURITY.md)
//   - session lifetime / idle limits and revocation
//   - the access log (who tried to reach which URL, and the decision)
//
// The policy lives in Supabase (supabase/migrations/20261130000000_access_control.sql)
// and is cached in memory, refreshed every 15 seconds and right after an admin change.
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { BlockList, isIP } from "node:net";
import tls from "node:tls";

import { adminClient, isSupabaseConfigured, logSecurityEvent } from "./supabase.mjs";

export const DEFAULT_POLICY = Object.freeze({
  force_https: true,
  hsts: true,
  ip_mode: "open",
  geo_enabled: false,
  geo_mode: "allow",
  countries: [],
  unknown_country: "allow",
  device_mode: "off",
  allowed_hosts: [],
  session_max_hours: 168,
  session_idle_minutes: 0,
  login_alerts: true,
  // URL security (supabase/migrations/20261201000000_url_security.sql)
  url_policies_enabled: true,
  signed_urls_enabled: true,
  param_encryption_enabled: true,
  geo_lookup_enabled: true,
  device_binding: false,
  link_default_minutes: 60,
  link_max_minutes: 43200,
});

const REFRESH_MS = 15_000;
const DEVICE_CACHE_MS = 30_000;
const SESSION_CACHE_MS = 30_000;
const TOUCH_MS = 2 * 60_000;
const LOG_RETENTION_DAYS = 30;

// --- IP helpers -------------------------------------------------------------------

// Returns a canonical IPv4 / IPv6 string, or null. Accepts "[::1]:443",
// "1.2.3.4:5678", zone ids and IPv4-mapped IPv6 ("::ffff:1.2.3.4").
export function normalizeIp(raw) {
  let ip = String(raw ?? "").trim();
  if (ip.startsWith("[")) ip = ip.slice(1, ip.indexOf("]") === -1 ? undefined : ip.indexOf("]"));
  const zone = ip.indexOf("%");
  if (zone !== -1) ip = ip.slice(0, zone);
  if (/^\d{1,3}(\.\d{1,3}){3}:\d+$/.test(ip)) ip = ip.split(":")[0];
  if (/^::ffff:\d{1,3}(\.\d{1,3}){3}$/i.test(ip)) ip = ip.slice(7);
  return isIP(ip) ? ip.toLowerCase() : null;
}

const familyOf = (ip) => (isIP(ip) === 4 ? "ipv4" : "ipv6");

// "192.168.1.0/24", "2001:db8::/32" or a single address (treated as /32 or /128).
export function parseCidr(input) {
  const value = String(input ?? "").trim().toLowerCase();
  const parts = value.split("/");
  if (parts.length > 2) return null;
  const address = normalizeIp(parts[0]);
  if (!address) return null;
  const family = familyOf(address);
  const max = family === "ipv4" ? 32 : 128;
  const prefix = parts[1] === undefined ? max : /^\d{1,3}$/.test(parts[1]) ? Number(parts[1]) : NaN;
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > max) return null;
  const list = new BlockList();
  list.addSubnet(address, prefix, family);
  return { cidr: `${address}/${prefix}`, address, prefix, family, list };
}

// --- Client IP behind reverse proxies ------------------------------------------------
//
// X-Forwarded-For is only read when the TCP peer is itself a trusted proxy
// (TRUSTED_PROXIES, default loopback). The chain is then walked from the right,
// skipping at most `trustProxy` hops and only while each hop is a trusted proxy,
// so entries a visitor typed into the header are never used.

let trustedCache = { raw: undefined, list: [] };
export function trustedProxies() {
  const raw = process.env.TRUSTED_PROXIES ?? "";
  if (trustedCache.raw !== raw) {
    const items = raw.trim() ? raw.split(",") : ["127.0.0.0/8", "::1"];
    const list = items.map((c) => parseCidr(c)).filter(Boolean);
    for (const bad of items.filter((c) => !parseCidr(c))) console.warn(`[access] TRUSTED_PROXIES: ignoring invalid entry "${bad.trim()}"`);
    trustedCache = { raw, list };
  }
  return trustedCache.list;
}

export function isTrustedProxy(ip, list = trustedProxies()) {
  const addr = normalizeIp(ip);
  if (!addr) return false;
  const family = familyOf(addr);
  return list.some((r) => r.family === family && r.list.check(addr, family));
}

export function resolveClientIp({ peer, forwardedFor, trustProxy = 0, trusted = trustedProxies() }) {
  const peerIp = normalizeIp(peer);
  if (!peerIp) return "unknown";
  if (trustProxy <= 0 || !isTrustedProxy(peerIp, trusted)) return peerIp;
  const raw = String(forwardedFor ?? "").split(",").map((p) => p.trim()).filter(Boolean);
  if (raw.length > 50) return peerIp; // absurd header: do not trust it at all
  const chain = [...raw.map((p) => normalizeIp(p)), peerIp];
  let i = chain.length - 1;
  for (let hops = 0; hops < trustProxy && i > 0 && isTrustedProxy(chain[i], trusted); hops++) i--;
  // A malformed entry where the client should be: fall back to the last trusted hop.
  return chain[i] ?? chain[i + 1] ?? peerIp;
}

function compileRule(row) {
  const parsed = parseCidr(row.cidr);
  if (!parsed) return null;
  return { ...row, ...parsed, expiresAt: row.expires_at ? Date.parse(row.expires_at) : null };
}

// The most specific matching rule wins (a /32 allow beats a /16 block);
// on equal prefixes, block wins.
export function matchIpRule(rules, ip, now = Date.now()) {
  if (!ip || !isIP(ip)) return null; // "unknown" or garbage never matches a rule
  const family = familyOf(ip);
  let best = null;
  for (const rule of rules) {
    if (rule.expiresAt && rule.expiresAt <= now) continue;
    if (rule.family !== family || !rule.list.check(ip, family)) continue;
    if (!best || rule.prefix > best.prefix || (rule.prefix === best.prefix && rule.action === "block")) best = rule;
  }
  return best;
}

// --- Edge country (ngrok traffic policy adds these headers) -------------------------

function sameSecret(a, b) {
  const x = Buffer.from(String(a ?? ""));
  const y = Buffer.from(String(b ?? ""));
  return x.length === y.length && x.length > 0 && timingSafeEqual(x, y);
}

// The country is trusted only when the request also carries the shared EDGE_SECRET,
// which only the edge proxy knows. A visitor cannot fake it by sending the header.
export function edgeCountry(req) {
  const secret = process.env.EDGE_SECRET;
  if (!secret || !sameSecret(req.headers["x-edge-auth"], secret)) return null;
  state.edgeSeenAt = Date.now();
  const country = String(req.headers["x-edge-country"] ?? "").trim().toUpperCase();
  return /^[A-Z]{2}$/.test(country) ? country : null;
}

// --- Policy state -------------------------------------------------------------------

const state = {
  enabled: false,
  policy: { ...DEFAULT_POLICY },
  rules: [],
  exempt: new Set(),
  admins: new Set(), // users with role "admin": pass country / allowlist rules once signed in with MFA
  loadedAt: 0,
  warning: null,
  edgeSeenAt: 0,
  urlReady: false, // set by lib/url-security.mjs once its migration is applied
};
let loading = null;
let initial = null;

const missingTable = (error) =>
  error && (error.code === "42P01" || error.code === "PGRST205" || /does not exist|schema cache/i.test(error.message ?? ""));

function setWarning(message) {
  if (message && message !== state.warning) console.warn(`[access] ${message}`);
  state.warning = message;
}

export function accessState() {
  return state;
}

export async function loadAccessState() {
  if (!isSupabaseConfigured()) {
    state.enabled = false;
    setWarning("Supabase is not configured: access control is off.");
    return state;
  }
  loading ??= (async () => {
    try {
      const db = adminClient();
      const [policy, rules, exempt, admins] = await Promise.all([
        db.from("security_policy").select("*").eq("id", 1).maybeSingle(),
        db.from("access_ip_rules").select("*").order("created_at"),
        db.from("access_exempt_users").select("user_id"),
        db.from("profiles").select("id").eq("role", "admin"),
      ]);
      const error = policy.error || rules.error || exempt.error;
      if (error) {
        if (missingTable(error)) {
          state.enabled = false;
          setWarning("Access-control tables are missing: run supabase/migrations/20261130000000_access_control.sql. Access control is off until then.");
        } else {
          // Keep enforcing the last policy that loaded (fail safe, not fail open).
          setWarning(`Could not refresh the access policy (${error.message}); keeping the last one.`);
        }
        return;
      }
      state.enabled = true;
      state.policy = { ...DEFAULT_POLICY, ...(policy.data ?? {}) };
      state.rules = rules.data.map(compileRule).filter(Boolean);
      state.exempt = new Set(exempt.data.map((row) => row.user_id));
      if (admins.error) console.error("[access] could not load the admin list:", admins.error.message); // keep the last one
      else state.admins = new Set(admins.data.map((row) => row.id));
      state.loadedAt = Date.now();
      setWarning(null);
    } catch (error) {
      setWarning(`Could not refresh the access policy (${error.message}); keeping the last one.`);
    } finally {
      loading = null;
    }
  })();
  await loading;
  return state;
}

export function startAccessControl() {
  initial ??= loadAccessState();
  setInterval(() => loadAccessState(), REFRESH_MS).unref();
  setInterval(() => pruneLogs(), 60 * 60_000).unref();
  return initial;
}

export async function ready() {
  await (initial ?? startAccessControl());
}

// --- Decision ---------------------------------------------------------------------

export const DENY_MESSAGES = {
  host_not_allowed: "This address is not an authorized URL for this site.",
  ip_blocked: "Access from your IP address has been blocked.",
  ip_not_allowlisted: "Your IP address is not on the list of allowed addresses.",
  country_blocked: "Access from your country is not allowed.",
  country_unknown: "Your location could not be verified, so access is not allowed.",
  device_revoked: "This device has been revoked by an administrator.",
  device_not_approved: "This device has not been approved by an administrator yet.",
  session_revoked: "Your session was ended by an administrator. Please log in again.",
  origin_not_allowed: "Cross-site request blocked.",
  // URL parameter validation (lib/url-params.mjs)
  query_too_long: "This address is too long.",
  query_too_many: "This address has too many parameters.",
  query_malformed: "This address contains invalid characters or encoding.",
  query_duplicate: "This address repeats a parameter, which is not allowed.",
  query_credentials: "Passwords, tokens and keys must never be put in an address. Change any secret you just sent.",
  query_unexpected: "This address contains a parameter that is not accepted here.",
  query_invalid: "This address contains a parameter with an invalid value.",
  // URL security (per-URL policies, signed links, encrypted parameters)
  login_required: "Please log in to open this address.",
  url_ip_blocked: "Your IP address is not allowed to open this address.",
  url_ip_not_allowlisted: "Your IP address is not on the list allowed to open this address.",
  url_country_blocked: "This address cannot be opened from your country.",
  url_country_unknown: "Your location could not be verified, so this address cannot be opened.",
  device_cert_required: "This address needs a registered client certificate on your device.",
  device_cert_unknown: "Your client certificate is not registered to an approved device.",
  signature_required: "This address can only be opened with a valid signed link.",
  signature_malformed: "This link is damaged or incomplete.",
  signature_invalid: "This link is not valid (it was altered or not issued by this site).",
  signing_not_configured: "Signed links are not available on this server.",
  link_expired: "This link has expired.",
  link_revoked: "This link has been revoked.",
  link_used: "This one-time link has already been used.",
  link_unknown: "This link is not valid.",
  signed_links_disabled: "Signed links are switched off by the administrator.",
  param_required: "A required secure parameter is missing.",
  param_malformed: "A secure parameter in this link is damaged.",
  param_invalid: "A secure parameter in this link is not valid.",
  param_expired: "A secure parameter in this link has expired.",
  param_encryption_disabled: "Encrypted links are switched off by the administrator.",
  encryption_not_configured: "Encrypted links are not available on this server.",
  url_security_unavailable: "This protected address is temporarily unavailable.",
  mac_blocked: "This computer's network card (MAC address) has been blocked by an administrator.",
  session_device_mismatch: "Your session belongs to another device. Please log in again.",
};

// Pure decision function (also used to stop admins from locking themselves out).
// ctx: { ip, country, device: { status } | null, userId, mfa }
//
// Administrators (role "admin") signed in with MFA (aal2) always pass the country
// and IP-allowlist rules, so the admin who sets them can reach the site from any
// device or network. Explicit IP blocks and revoked devices still apply to them,
// and a password alone (no MFA) is not enough.
export function evaluateAccess({ policy, rules, exempt, admins }, ctx, now = Date.now()) {
  const rule = matchIpRule(rules, ctx.ip, now);
  const deny = (reason, extra = {}) => ({ allow: false, reason, status: 403, rule, ...extra });
  if (rule?.action === "block") return deny("ip_blocked");
  if (ctx.device?.status === "revoked") return deny("device_revoked");

  const deviceApproved = ctx.device?.status === "approved";
  const userExempt = Boolean(ctx.userId && exempt.has(ctx.userId));
  const admin = Boolean(ctx.userId && ctx.mfa && admins?.has(ctx.userId));
  const ipAllowed = rule?.action === "allow";
  const trusted = deviceApproved || userExempt || admin;

  if (policy.ip_mode === "allowlist" && !ipAllowed && !trusted) return deny("ip_not_allowlisted", { exemptable: true });

  if (policy.geo_enabled && !ipAllowed && !trusted) {
    if (!ctx.country) {
      if (policy.unknown_country === "deny") return deny("country_unknown", { exemptable: true });
    } else {
      const listed = (policy.countries ?? []).includes(ctx.country);
      if (policy.geo_mode === "allow" ? !listed : listed) return deny("country_blocked", { exemptable: true });
    }
  }

  if (policy.device_mode === "all" && !deviceApproved) return deny("device_not_approved");
  return { allow: true, reason: ipAllowed ? "ip_allowlisted" : trusted ? (deviceApproved || userExempt ? "trusted" : "admin") : "policy", rule, deviceApproved, userExempt, admin };
}

// Does this kind of request need an approved device? level: "member" | "admin"
export function deviceRequired(policy, level) {
  if (policy.device_mode === "all") return true;
  if (policy.device_mode === "members") return true;
  return policy.device_mode === "admins" && level === "admin";
}

// --- Devices ----------------------------------------------------------------------

export const newDeviceToken = () => randomBytes(32).toString("base64url");
export const validDeviceToken = (token) => typeof token === "string" && /^[A-Za-z0-9_-]{40,64}$/.test(token);
export const hashToken = (token) => createHash("sha256").update(token).digest("hex");
export const deviceCodeFor = (hash) => `${hash.slice(0, 4)}-${hash.slice(4, 8)}`.toUpperCase();

const deviceCache = new Map(); // token hash -> { row, at }
const touched = new Map(); // key -> last write time

export function forgetDevice(hash) {
  if (hash) deviceCache.delete(hash);
  else deviceCache.clear();
}

export async function findDevice(hash) {
  if (!state.enabled || !hash) return null;
  const hit = deviceCache.get(hash);
  if (hit && Date.now() - hit.at < DEVICE_CACHE_MS) return hit.row;
  const { data, error } = await adminClient().from("access_devices").select("*").eq("token_hash", hash).maybeSingle();
  if (error) {
    console.error("[access] device lookup failed:", error.message);
    return hit?.row ?? null;
  }
  deviceCache.set(hash, { row: data, at: Date.now() });
  return data;
}

// Creates the device record if needed and refreshes where it was last seen.
export async function registerDevice(hash, { userId = null, ip = null, country = null, userAgent = null } = {}) {
  if (!state.enabled || !hash) return null;
  const db = adminClient();
  const existing = await findDevice(hash);
  const seen = { last_ip: ip, last_country: country, user_agent: userAgent?.slice(0, 300) ?? null, last_seen_at: new Date().toISOString() };
  if (existing) {
    const update = userId && existing.user_id !== userId ? { ...seen, user_id: userId } : seen;
    const { data } = await db.from("access_devices").update(update).eq("id", existing.id).select("*").maybeSingle();
    const row = data ?? existing;
    deviceCache.set(hash, { row, at: Date.now() });
    return row;
  }
  const { data, error } = await db
    .from("access_devices")
    .upsert({ token_hash: hash, code: deviceCodeFor(hash), user_id: userId, first_ip: ip, ...seen }, { onConflict: "token_hash" })
    .select("*")
    .single();
  if (error) {
    console.error("[access] device registration failed:", error.message);
    return null;
  }
  deviceCache.set(hash, { row: data, at: Date.now() });
  return data;
}

// Updates "last seen" at most every two minutes per device.
export function touchDevice(device, ip, country) {
  if (!device || Date.now() - (touched.get(device.id) ?? 0) < TOUCH_MS) return;
  touched.set(device.id, Date.now());
  adminClient()
    .from("access_devices")
    .update({ last_ip: ip, last_country: country, last_seen_at: new Date().toISOString() })
    .eq("id", device.id)
    .then(({ error }) => error && console.error("[access] device touch failed:", error.message));
}

// --- Sessions ---------------------------------------------------------------------

const sessionCache = new Map(); // session id -> { row, at }

export function forgetSession(sessionId) {
  if (sessionId) sessionCache.delete(sessionId);
  else sessionCache.clear();
}

export function sessionIdOf(accessToken) {
  try {
    const claims = JSON.parse(Buffer.from(String(accessToken).split(".")[1], "base64url").toString("utf8"));
    return typeof claims.session_id === "string" ? claims.session_id : null;
  } catch {
    return null;
  }
}

// Records a new login session with its device and location.
export async function recordSession({ sessionId, userId, deviceId, ip, country, userAgent }) {
  if (!state.enabled || !sessionId) return;
  const row = {
    session_id: sessionId,
    user_id: userId,
    device_id: deviceId ?? null,
    ip,
    country,
    user_agent: userAgent?.slice(0, 300) ?? null,
  };
  const { data, error } = await adminClient().from("access_sessions").upsert(row, { onConflict: "session_id" }).select("*").single();
  if (error) console.error("[access] session record failed:", error.message);
  else sessionCache.set(sessionId, { row: data, at: Date.now() });
}

// Returns null when the session may continue, or the reason it must end.
export async function checkSession({ sessionId, userId, deviceId, ip, country, userAgent }) {
  if (!state.enabled || !sessionId) return null;
  let hit = sessionCache.get(sessionId);
  if (!hit || Date.now() - hit.at > SESSION_CACHE_MS) {
    const { data, error } = await adminClient().from("access_sessions").select("*").eq("session_id", sessionId).maybeSingle();
    if (error) return null; // database hiccup: do not log everyone out
    hit = { row: data, at: Date.now() };
    sessionCache.set(sessionId, hit);
  }
  const row = hit.row;
  if (!row) {
    // A session from before access control was installed: start tracking it now.
    await recordSession({ sessionId, userId, deviceId, ip, country, userAgent });
    return null;
  }
  if (row.revoked_at) return "session_revoked";
  // Device-bound sessions: the session cookies only work in the browser (device
  // key) they were issued to, so copied cookies are useless elsewhere.
  if (state.policy.device_binding && row.device_id && deviceId && row.device_id !== deviceId) return "session_device_mismatch";
  const { session_max_hours: maxHours, session_idle_minutes: idle } = state.policy;
  const now = Date.now();
  if (now - Date.parse(row.created_at) > maxHours * 3600_000) return "session_expired";
  if (idle > 0 && now - Date.parse(row.last_seen_at) > idle * 60_000) return "session_idle";
  if (now - Date.parse(row.last_seen_at) > TOUCH_MS) {
    row.last_seen_at = new Date(now).toISOString();
    adminClient()
      .from("access_sessions")
      .update({ last_seen_at: row.last_seen_at, ip, country })
      .eq("session_id", sessionId)
      .then(({ error }) => error && console.error("[access] session touch failed:", error.message));
  }
  return null;
}

// Ends a session everywhere: our record and Supabase Auth (refresh token deleted).
export async function revokeSession(sessionId, reason) {
  if (!sessionId) return;
  forgetSession(sessionId);
  const db = adminClient();
  await db.from("access_sessions").update({ revoked_at: new Date().toISOString(), revoke_reason: reason }).eq("session_id", sessionId).is("revoked_at", null);
  const { error } = await db.rpc("admin_revoke_auth_session", { p_session: sessionId });
  if (error) console.error("[access] could not revoke auth session:", error.message);
}

// New device or new country compared with this user's earlier sessions.
export async function unusualLogin({ userId, deviceId, country }) {
  if (!state.enabled) return [];
  const { data } = await adminClient()
    .from("access_sessions")
    .select("device_id, country")
    .eq("user_id", userId)
    .order("created_at", { ascending: false })
    .limit(50);
  if (!data?.length) return [];
  const reasons = [];
  if (deviceId && !data.some((s) => s.device_id === deviceId)) reasons.push("new device");
  if (country && !data.some((s) => s.country === country)) reasons.push(`new country (${country})`);
  return reasons;
}

// --- Access log -------------------------------------------------------------------

const queue = [];
let flushTimer = null;

export function logAccess(entry) {
  if (!state.enabled) return;
  queue.push({
    ip: entry.ip ?? null,
    country: entry.country ?? null,
    method: String(entry.method ?? "").slice(0, 10),
    host: String(entry.host ?? "").slice(0, 120),
    path: String(entry.path ?? "").slice(0, 300), // pathname only: never query strings or tokens
    user_agent: String(entry.userAgent ?? "").slice(0, 300) || null,
    device_code: entry.deviceCode ?? null,
    user_id: entry.userId ?? null,
    decision: entry.decision,
    reason: entry.reason ?? null,
    status: entry.status ?? null,
    // columns added by the URL-security migration
    ...(state.urlReady
      ? { mechanism: entry.mechanism ?? null, policy_id: entry.policyId ?? null, link_id: entry.linkId ?? null, country_source: entry.countrySource ?? null, mac: entry.mac ?? null }
      : {}),
  });
  if (queue.length > 2000) queue.splice(0, queue.length - 2000);
  flushTimer ??= setTimeout(flushLogs, 3000);
}

async function flushLogs() {
  flushTimer = null;
  while (queue.length) {
    const batch = queue.splice(0, 200);
    const { error } = await adminClient().from("access_logs").insert(batch);
    if (error) {
      console.error("[access] could not write the access log:", error.message);
      return;
    }
  }
}

async function pruneLogs() {
  if (!state.enabled) return;
  const cutoff = new Date(Date.now() - LOG_RETENTION_DAYS * 86400_000).toISOString();
  const { error } = await adminClient().from("access_logs").delete().lt("created_at", cutoff);
  if (error) console.error("[access] log clean-up failed:", error.message);
}

export async function auditLog(userId, event, ip, details) {
  await logSecurityEvent({ userId, event, ip, details: details ? String(details).slice(0, 500) : null });
}

// --- TLS certificate status -------------------------------------------------------

let tlsCache = null;

function probe(host, options) {
  return new Promise((resolve) => {
    let done = false;
    const finish = (value, socket) => {
      if (done) return;
      done = true;
      socket?.destroy();
      resolve(value);
    };
    const socket = tls.connect({ host, port: 443, servername: host, rejectUnauthorized: false, ...options }, () => {
      const cert = socket.getPeerCertificate();
      finish(
        {
          ok: true,
          authorized: socket.authorized,
          authError: socket.authorizationError ? String(socket.authorizationError) : null,
          protocol: socket.getProtocol(),
          cipher: socket.getCipher()?.name ?? null,
          subject: cert?.subject?.CN ?? null,
          issuer: [cert?.issuer?.O, cert?.issuer?.CN].filter(Boolean).join(" · ") || null,
          altNames: cert?.subjectaltname ?? null,
          validFrom: cert?.valid_from ? new Date(cert.valid_from).toISOString() : null,
          validTo: cert?.valid_to ? new Date(cert.valid_to).toISOString() : null,
        },
        socket,
      );
    });
    socket.setTimeout(8000, () => finish({ ok: false, error: "timeout" }, socket));
    socket.on("error", (error) => finish({ ok: false, error: error.code || error.message }, socket));
  });
}

// Connects to the public site like a browser would and reports the certificate
// and which TLS versions the edge accepts. Cached for ten minutes.
export async function tlsStatus(siteUrl, { refresh = false } = {}) {
  const url = new URL(siteUrl);
  if (url.protocol !== "https:") return { applicable: false, host: url.hostname };
  if (!refresh && tlsCache && Date.now() - tlsCache.checkedAt < 10 * 60_000) return tlsCache;
  const host = url.hostname;
  const [main, tls12, tls13, legacy] = await Promise.all([
    probe(host, {}),
    probe(host, { minVersion: "TLSv1.2", maxVersion: "TLSv1.2" }),
    probe(host, { minVersion: "TLSv1.3", maxVersion: "TLSv1.3" }),
    probe(host, { minVersion: "TLSv1", maxVersion: "TLSv1.1", ciphers: "DEFAULT@SECLEVEL=0" }),
  ]);
  const daysLeft = main.validTo ? Math.floor((Date.parse(main.validTo) - Date.now()) / 86400_000) : null;
  tlsCache = {
    applicable: true,
    host,
    checkedAt: Date.now(),
    certificate: main,
    daysLeft,
    valid: Boolean(main.ok && main.authorized && daysLeft !== null && daysLeft > 0),
    protocols: { "TLS 1.3": tls13.ok, "TLS 1.2": tls12.ok, "TLS 1.0/1.1 (legacy)": legacy.ok },
  };
  return tlsCache;
}
