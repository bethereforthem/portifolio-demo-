// Per-URL security, applied by the gate in server.mjs after the site-wide rules:
//
//   1. login required            -> 401
//   2. per-URL IP allow / block  -> 403   (IPv4 / IPv6, single addresses or CIDR)
//   3. per-URL country rules     -> 403   (allowlist or denylist, unknown handling)
//   4. device rules              -> 403   (approved device, or client certificate / mTLS)
//   5. HMAC-signed link          -> 400 / 403 / 410
//   6. AES-GCM encrypted params  -> 400 / 410
//   7. one-time / revocation     -> 410   (checked last so a refused request never uses up a link)
//
// Policies and links live in Supabase (supabase/migrations/20261201000000_url_security.sql);
// keys live in the environment (lib/url-crypto.mjs). Every decision is written to the
// access log with the mechanism that made it.
import { X509Certificate, createHash, timingSafeEqual } from "node:crypto";
import { posix } from "node:path";

import { accessState, edgeCountry, findDevice, forgetDevice, isTrustedProxy, matchIpRule, parseCidr, registerDevice } from "./access-control.mjs";
import { lookupCountry } from "./geoip.mjs";
import { macForIp } from "./mac.mjs";
import { UrlSecurityError, decryptParam, SIGNATURE_PARAMS, verifySignedUrl } from "./url-crypto.mjs";
import { adminClient, isSupabaseConfigured } from "./supabase.mjs";

const REFRESH_MS = 15_000;

// Endpoints that only work through a signed link. Admin policies may add rules
// to them but can never remove these requirements.
export const BUILTIN = Object.freeze({
  "/secure/report": { requireSignature: true, encryptedParams: ["ref"] },
});

// --- Paths -----------------------------------------------------------------------------

// Decoded, dot-segment-free path, so "/a/%2e%2e/b" or "//b" cannot slip past a
// policy written for "/b". Returns null when the path cannot be decoded.
export function canonicalPath(pathname) {
  let p;
  try {
    p = decodeURIComponent(String(pathname ?? "/"));
  } catch {
    return null;
  }
  if (p.includes("\0") || p.includes("\\")) return null;
  p = posix.normalize("/" + p.replace(/^\/+/, ""));
  return p.length > 1 && p.endsWith("/") ? p.slice(0, -1) : p;
}

// Admin input: "/services.html" (exact) or "/api/reports/*" (prefix).
export function validPattern(raw) {
  const value = String(raw ?? "").trim().toLowerCase();
  if (!/^\/[a-z0-9._~\-/]*\*?$/.test(value) || value.length > 200 || value.includes("..") || value.includes("//")) return null;
  return value;
}

export function matchPolicy(policies, path) {
  const key = String(path).toLowerCase();
  let best = null;
  let bestScore = -1;
  for (const p of policies) {
    if (!p.enabled) continue;
    const prefix = p.pattern.endsWith("*");
    const base = prefix ? p.pattern.slice(0, -1) : p.pattern;
    const hit = prefix ? key.startsWith(base) : key === base;
    if (!hit) continue;
    const score = prefix ? base.length : 10_000 + base.length; // exact beats any prefix
    if (score > bestScore) (best = p), (bestScore = score);
  }
  return best;
}

// --- State -----------------------------------------------------------------------------

const urlState = { ready: false, policies: [], macRules: [], warning: null, loadedAt: 0 };

// For tests: [{ id, mac, note, expires_at }]
export function setMacRules(rules) {
  urlState.macRules = rules;
}

// The active block rule for this MAC, or null.
export function macBlocked(mac, now = Date.now()) {
  if (!mac) return null;
  return urlState.macRules.find((r) => r.mac === mac && (!r.expires_at || Date.parse(r.expires_at) > now)) ?? null;
}
let loading = null;

export const urlSecurityState = () => urlState;

export function compilePolicy(row) {
  const rules = [
    ...(row.allow_cidrs ?? []).map((c) => ({ c, action: "allow" })),
    ...(row.block_cidrs ?? []).map((c) => ({ c, action: "block" })),
  ]
    .map(({ c, action }) => {
      const parsed = parseCidr(c);
      return parsed ? { ...parsed, action, expiresAt: null } : null;
    })
    .filter(Boolean);
  return {
    id: row.id,
    name: row.name,
    pattern: row.pattern,
    enabled: row.enabled !== false,
    require_login: Boolean(row.require_login),
    require_signature: Boolean(row.require_signature),
    encrypted_params: row.encrypted_params ?? [],
    ip_mode: row.ip_mode ?? "inherit",
    allow_cidrs: row.allow_cidrs ?? [],
    block_cidrs: row.block_cidrs ?? [],
    geo_mode: row.geo_mode ?? "inherit",
    countries: row.countries ?? [],
    unknown_country: row.unknown_country ?? "deny",
    device_mode: row.device_mode ?? "inherit",
    note: row.note ?? null,
    rules,
  };
}

// For tests and for running without the database.
export function setUrlPolicies(rows, { ready = true } = {}) {
  urlState.policies = rows.map(compilePolicy);
  urlState.ready = ready;
  accessState().urlReady = ready;
}

const missingTable = (error) =>
  error && (error.code === "42P01" || error.code === "PGRST205" || error.code === "42703" || /does not exist|schema cache/i.test(error.message ?? ""));

export async function loadUrlSecurity() {
  if (!isSupabaseConfigured()) {
    urlState.ready = false;
    urlState.warning = "Supabase is not configured: per-URL security and signed links are off.";
    return urlState;
  }
  loading ??= (async () => {
    try {
      const db = adminClient();
      const [{ data, error }, macs] = await Promise.all([
        db.from("url_policies").select("*").order("created_at"),
        db.from("access_mac_rules").select("id, mac, note, expires_at"),
      ]);
      if (error) {
        if (missingTable(error)) {
          urlState.ready = false;
          urlState.warning = "URL-security tables are missing: run supabase/migrations/20261201000000_url_security.sql.";
        } else {
          urlState.warning = `Could not refresh URL policies (${error.message}); keeping the last ones.`;
        }
        return;
      }
      urlState.policies = data.map(compilePolicy);
      if (!macs.error) urlState.macRules = macs.data;
      else if (!missingTable(macs.error)) console.error("[url-security] MAC rules:", macs.error.message);
      urlState.ready = true;
      urlState.loadedAt = Date.now();
      urlState.warning = null;
    } catch (error) {
      urlState.warning = `Could not refresh URL policies (${error.message}); keeping the last ones.`;
    } finally {
      accessState().urlReady = urlState.ready;
      loading = null;
    }
  })();
  await loading;
  return urlState;
}

let started = null;
export function startUrlSecurity() {
  started ??= loadUrlSecurity();
  setInterval(() => loadUrlSecurity(), REFRESH_MS).unref();
  return started;
}

// --- Country ---------------------------------------------------------------------------

// 1. the trusted edge proxy's verified header (ngrok, signed with EDGE_SECRET),
// 2. otherwise the local GeoIP database (GEOIP_DB_PATH), when enabled.
// Never anything the browser sends.
export function resolveCountry(req, ip, { trustProxy }) {
  if (trustProxy > 0 && isTrustedProxy(req.socket?.remoteAddress)) {
    const country = edgeCountry(req);
    if (country) return { country, source: "edge" };
  }
  if (accessState().policy.geo_lookup_enabled !== false) {
    const country = lookupCountry(ip);
    if (country) return { country, source: "geoip" };
  }
  return { country: null, source: null };
}

// --- Client certificates (device identity for mTLS) ------------------------------------

export function fingerprintOf(cert) {
  return cert.fingerprint256.replace(/:/g, "").toLowerCase();
}

// Accepts a SHA-256 fingerprint ("AB:CD:…" or plain hex) or a PEM certificate.
export function normalizeFingerprint(input) {
  const value = String(input ?? "").trim();
  const hex = value.replace(/[:\s]/g, "").toLowerCase();
  if (/^[0-9a-f]{64}$/.test(hex)) return hex;
  const cert = parseCertificate(value);
  return cert ? fingerprintOf(cert) : null;
}

export function parseCertificate(raw) {
  let text = String(raw ?? "");
  if (!text || text.length > 16_384) return null;
  if (text.includes("%")) {
    try {
      text = decodeURIComponent(text);
    } catch {
      return null;
    }
  }
  const body = text
    .replace(/-----BEGIN CERTIFICATE-----/, "")
    .replace(/-----END CERTIFICATE-----[\s\S]*$/, "")
    .replace(/[^A-Za-z0-9+/=]/g, "");
  if (body.length < 100) return null;
  try {
    return new X509Certificate(Buffer.from(body, "base64"));
  } catch {
    return null;
  }
}

function sameSecret(a, b) {
  const x = Buffer.from(String(a ?? ""));
  const y = Buffer.from(String(b ?? ""));
  return x.length === y.length && x.length > 0 && timingSafeEqual(x, y);
}

// The verified client certificate's fingerprint, or null. Either Node terminated
// TLS itself and verified the certificate, or a trusted local proxy (Apache with
// SSLVerifyClient) passed it on together with CLIENT_CERT_PROXY_SECRET.
export function clientCertFingerprint(req, now = Date.now()) {
  let cert = null;
  if (req.socket?.encrypted && req.socket.authorized && typeof req.socket.getPeerX509Certificate === "function") {
    cert = req.socket.getPeerX509Certificate() ?? null;
  } else {
    const secret = process.env.CLIENT_CERT_PROXY_SECRET;
    if (!secret || !isTrustedProxy(req.socket?.remoteAddress)) return null;
    if (!sameSecret(req.headers["x-client-cert-auth"], secret)) return null;
    if (String(req.headers["x-client-verify"] ?? "") !== "SUCCESS") return null;
    cert = parseCertificate(req.headers["x-client-cert"]);
  }
  if (!cert) return null;
  if (Date.parse(cert.validFrom) > now || Date.parse(cert.validTo) <= now) return null;
  return fingerprintOf(cert);
}

// --- Link store (Supabase; replaceable for tests) --------------------------------------

export const sha256 = (value) => createHash("sha256").update(String(value)).digest("hex");

const supabaseStore = {
  // -> "ok" | "not_found" | "revoked" | "expired" | "used"
  async consume({ id, sigHash, path, ip }) {
    const { data, error } = await adminClient().rpc("consume_signed_link", { p_id: id, p_sig_hash: sigHash, p_path: path, p_ip: ip ?? null });
    if (error) throw new UrlSecurityError(503, "url_security_unavailable", error.message);
    return data;
  },
  async findDevice(hash) {
    return findDevice(hash);
  },
  async findDeviceByCert(fingerprint) {
    const { data, error } = await adminClient().from("access_devices").select("*").eq("cert_fingerprint", fingerprint).maybeSingle();
    if (error) throw new UrlSecurityError(503, "url_security_unavailable", error.message);
    return data;
  },
  async registerDevice(hash, info) {
    return registerDevice(hash, info);
  },
};

let store = supabaseStore;
export function setLinkStore(next) {
  store = next ?? supabaseStore;
}

// In-memory store with the same rules as the database function (tests / demos).
export function createMemoryStore({ links = [], devices = [] } = {}) {
  const map = new Map(links.map((l) => [l.id, { use_count: 0, revoked_at: null, max_uses: null, ...l }]));
  return {
    links: map,
    devices,
    async consume({ id, sigHash, path }) {
      const l = map.get(id);
      if (!l || l.sig_hash !== sigHash || l.path !== path) return "not_found";
      if (l.revoked_at) return "revoked";
      if (Date.parse(l.expires_at) <= Date.now()) return "expired";
      if (l.max_uses !== null && l.use_count >= l.max_uses) return "used";
      l.use_count++;
      return "ok";
    },
    async findDevice(hash) {
      return devices.find((d) => d.token_hash === hash) ?? null;
    },
    async findDeviceByCert(fp) {
      return devices.find((d) => d.cert_fingerprint === fp) ?? null;
    },
    async registerDevice() {
      return null;
    },
  };
}

// --- Decision --------------------------------------------------------------------------

const CONSUME_RESULT = {
  not_found: [403, "link_unknown"],
  revoked: [410, "link_revoked"],
  expired: [410, "link_expired"],
  used: [410, "link_used"],
};

// Network / device part of a policy (pure; also used to stop admins locking themselves out).
// ctx: { ip, country, device, certDevice, certFingerprint }
export function evaluatePolicyNetwork(policy, ctx) {
  if (!policy) return null;
  if (policy.rules.length) {
    const rule = matchIpRule(policy.rules, ctx.ip);
    if (rule?.action === "block") return { status: 403, reason: "url_ip_blocked", mechanism: "ip" };
    if (policy.ip_mode === "allowlist" && rule?.action !== "allow") return { status: 403, reason: "url_ip_not_allowlisted", mechanism: "ip" };
  } else if (policy.ip_mode === "allowlist") {
    return { status: 403, reason: "url_ip_not_allowlisted", mechanism: "ip" };
  }
  if (policy.geo_mode === "allow" || policy.geo_mode === "block") {
    if (!ctx.country) {
      if (policy.unknown_country !== "allow") return { status: 403, reason: "url_country_unknown", mechanism: "geo" };
    } else {
      const listed = policy.countries.includes(ctx.country);
      if (policy.geo_mode === "allow" ? !listed : listed) return { status: 403, reason: "url_country_blocked", mechanism: "geo" };
    }
  }
  if (policy.device_mode === "approved") {
    if (ctx.device?.status === "revoked") return { status: 403, reason: "device_revoked", mechanism: "device" };
    if (ctx.device?.status !== "approved") return { status: 403, reason: "device_not_approved", mechanism: "device" };
  }
  if (policy.device_mode === "certificate") {
    if (!ctx.certFingerprint) return { status: 403, reason: "device_cert_required", mechanism: "device" };
    if (ctx.certDevice?.status === "revoked") return { status: 403, reason: "device_revoked", mechanism: "device" };
    if (ctx.certDevice?.status !== "approved") return { status: 403, reason: "device_cert_unknown", mechanism: "device" };
  }
  return null;
}

async function revokeDeviceOfBlockedMac(sec) {
  if (!sec.deviceHash || !accessState().enabled) return;
  const device = sec.device ?? (await findDevice(sec.deviceHash)) ?? (await registerDevice(sec.deviceHash, { ip: sec.ip, country: sec.country }));
  if (!device || device.status === "revoked") return;
  const { error } = await adminClient().from("access_devices").update({ status: "revoked" }).eq("id", device.id);
  if (error) throw error;
  forgetDevice(sec.deviceHash);
  console.warn(`[mac] device ${device.code} revoked: seen with blocked MAC ${sec.mac}`);
}

const denyWith = (sec, status, reason, mechanism) => {
  sec.mechanism = mechanism;
  return { status, reason, mechanism };
};

// Returns null when the request may continue (and may rewrite req.url so handlers
// see decrypted parameter values), or { status, reason, mechanism } to refuse it.
// sec: the gate's request record { ip, country, path, device, deviceHash, ... }
export async function guard(req, sec, { getAuth } = {}) {
  const settings = accessState().policy;
  let url;
  try {
    url = new URL(req.url ?? "/", "http://guard.invalid");
  } catch {
    return denyWith(sec, 400, "signature_malformed", "url");
  }
  const path = canonicalPath(url.pathname);
  if (path === null) return denyWith(sec, 400, "param_malformed", "url");

  const builtin = BUILTIN[path.toLowerCase()] ?? null;
  const policy = urlState.ready && settings.url_policies_enabled !== false ? matchPolicy(urlState.policies, path) : null;
  const hasSignature = url.searchParams.has("sig");

  // 0. MAC address rules (site-wide; only visitors on the server's own LAN have a visible MAC)
  // The MAC is looked up for every LAN visitor (cheap; public IPs are skipped) so the
  // access log links each MAC to its device codes; blocking a MAC then also revokes them.
  sec.mac ??= await macForIp(sec.ip);
  if (urlState.macRules.length) {
    if (macBlocked(sec.mac)) {
      // Also revoke this browser's device key, so it stays blocked when it comes back
      // another way (through ngrok / the internet a MAC address is never visible).
      revokeDeviceOfBlockedMac(sec).catch((error) => console.error("[mac] device revoke failed:", error.message));
      return denyWith(sec, 403, "mac_blocked", "mac");
    }
  }

  if (!builtin && !policy && !hasSignature) return null;
  if (!urlState.ready) return builtin ? denyWith(sec, 503, "url_security_unavailable", "url_policy") : null;
  if (policy) sec.policyId = policy.id;

  // 1. Login
  if (policy?.require_login) {
    const auth = getAuth ? await getAuth() : null;
    if (!auth) return denyWith(sec, 401, "login_required", "authentication");
  }

  // 2-4. IP, country, device
  if (policy) {
    const ctx = { ip: sec.ip, country: sec.country };
    if (policy.device_mode === "approved") {
      ctx.device = sec.device ?? (await store.findDevice(sec.deviceHash));
      if (!ctx.device && sec.deviceHash) {
        // Record the unknown device so an admin can approve it by its code.
        sec.device = await store.registerDevice(sec.deviceHash, { ip: sec.ip, country: sec.country, userAgent: req.headers?.["user-agent"] });
      }
    }
    if (policy.device_mode === "certificate") {
      ctx.certFingerprint = clientCertFingerprint(req);
      if (ctx.certFingerprint) {
        try {
          ctx.certDevice = await store.findDeviceByCert(ctx.certFingerprint);
        } catch (error) {
          return denyWith(sec, error.status ?? 503, error.code ?? "url_security_unavailable", "device");
        }
        if (ctx.certDevice) sec.certDeviceCode = ctx.certDevice.code;
      }
    }
    const problem = evaluatePolicyNetwork(policy, ctx);
    if (problem) return denyWith(sec, problem.status, problem.reason, problem.mechanism);
  }

  // 5. Signed link (cryptography and expiry; the database is checked last)
  const needsSignature = Boolean(builtin?.requireSignature || policy?.require_signature);
  let link = null;
  if (needsSignature || hasSignature) {
    if (settings.signed_urls_enabled === false) {
      if (needsSignature) return denyWith(sec, 403, "signed_links_disabled", "signed_url");
    } else {
      try {
        link = verifySignedUrl(path, url.searchParams);
        sec.linkId = link.linkId;
      } catch (error) {
        if (!(error instanceof UrlSecurityError)) throw error;
        return denyWith(sec, error.status, error.code, "signed_url");
      }
    }
  }

  // 6. Encrypted parameters
  const names = [...new Set([...(builtin?.encryptedParams ?? []), ...(policy?.encrypted_params ?? [])])];
  const plain = {};
  if (names.length) {
    if (settings.param_encryption_enabled === false) return denyWith(sec, 403, "param_encryption_disabled", "encryption");
    for (const name of names) {
      const values = url.searchParams.getAll(name);
      if (values.length === 0) return denyWith(sec, 400, "param_required", "encryption");
      if (values.length > 1) return denyWith(sec, 400, "param_malformed", "encryption");
      try {
        plain[name] = decryptParam(values[0], { purpose: `param:${path}:${name}` });
      } catch (error) {
        if (!(error instanceof UrlSecurityError)) throw error;
        return denyWith(sec, error.status, error.code, "encryption");
      }
    }
  }

  // 7. One-time use / revocation (atomic in the database)
  if (link) {
    let result;
    try {
      result = await store.consume({ id: link.linkId, sigHash: sha256(link.sig), path, ip: sec.ip });
    } catch (error) {
      console.error("[url-security] link check failed:", error.message);
      return denyWith(sec, 503, "url_security_unavailable", "signed_url");
    }
    if (result !== "ok") {
      const [status, reason] = CONSUME_RESULT[result] ?? [403, "link_unknown"];
      return denyWith(sec, status, reason, "signed_url");
    }
  }

  // Allowed. Hand decrypted values to the route and drop the signature parameters.
  sec.mechanism = link ? "signed_url" : names.length ? "encryption" : "url_policy";
  sec.reason = link ? "signed_link" : "url_policy";
  if (link || names.length) {
    const next = new URLSearchParams();
    for (const [key, value] of url.searchParams) {
      if (SIGNATURE_PARAMS.includes(key)) continue;
      if (key in plain) continue;
      next.append(key, value);
    }
    for (const [key, value] of Object.entries(plain)) next.append(key, value);
    sec.params = plain;
    const query = next.toString();
    req.url = url.pathname + (query ? `?${query}` : "");
  }
  return null;
}
