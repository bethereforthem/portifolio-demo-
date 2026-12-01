// Admin API for advanced URL security (the "URL security" tabs of admin-security.html).
// Every route uses the existing "admin" access level: signed in + role "admin" + MFA
// (aal2), plus an approved device when the site policy requires one. Every change
// is written to the security audit log. Secrets (keys, link signatures, parameter
// values) are never returned by a list or written to a log.
import { randomUUID } from "node:crypto";

import { HttpError, log, must, oneOf, optionalText, route, uuid } from "./api.mjs";
import { accessState, forgetDevice, loadAccessState, normalizeIp, parseCidr } from "./access-control.mjs";
import { geoStatus, lookupCountry } from "./geoip.mjs";
import { encryptParam, encryptionConfigured, keyStatus, SIGNATURE_PARAMS, signingConfigured, signUrl } from "./url-crypto.mjs";
import {
  BUILTIN,
  canonicalPath,
  clientCertFingerprint,
  compilePolicy,
  evaluatePolicyNetwork,
  loadUrlSecurity,
  matchPolicy,
  normalizeFingerprint,
  parseCertificate,
  sha256,
  urlSecurityState,
  validPattern,
} from "./url-security.mjs";
import { adminClient } from "./supabase.mjs";
import { macForIp, macTableStatus, normalizeMac } from "./mac.mjs";

const bool = (value) => value === true || value === "true";
const PARAM_KEY = /^[A-Za-z0-9_.-]{1,40}$/;
const COUNTRY = /^[A-Z]{2}$/;
const SETTINGS = ["url_policies_enabled", "signed_urls_enabled", "param_encryption_enabled", "geo_lookup_enabled", "device_binding", "link_default_minutes", "link_max_minutes"];

function requireUrlTables() {
  if (!urlSecurityState().ready) {
    throw new HttpError(503, urlSecurityState().warning ?? "Run supabase/migrations/20261201000000_url_security.sql first.");
  }
}

function intIn(value, min, max, name) {
  const n = Number(value);
  if (!Number.isInteger(n) || n < min || n > max) throw new HttpError(400, `${name} must be a whole number from ${min} to ${max}.`);
  return n;
}

function cidrList(value, name) {
  const items = [...new Set((Array.isArray(value) ? value : String(value ?? "").split(/[\s,]+/)).map((c) => String(c).trim()).filter(Boolean))];
  if (items.length > 200) throw new HttpError(400, `${name}: at most 200 entries.`);
  return items.map((c) => {
    const parsed = parseCidr(c);
    if (!parsed) throw new HttpError(400, `${name}: "${c.slice(0, 60)}" is not a valid IPv4 / IPv6 address or CIDR range.`);
    return parsed.cidr;
  });
}

const linkView = (l, now = Date.now()) => ({
  id: l.id,
  kind: l.kind,
  path: l.path,
  target: l.target,
  paramKeys: l.param_keys,
  encryptedKeys: l.encrypted_keys,
  expiresAt: l.expires_at,
  maxUses: l.max_uses,
  useCount: l.use_count,
  note: l.note,
  createdAt: l.created_at,
  revokedAt: l.revoked_at,
  lastUsedAt: l.last_used_at,
  lastUsedIp: l.last_used_ip,
  status: l.revoked_at
    ? "revoked"
    : Date.parse(l.expires_at) <= now
      ? "expired"
      : l.max_uses !== null && l.use_count >= l.max_uses
        ? "used"
        : "active",
});

// Paths this admin needs to keep reaching the security settings.
const ADMIN_PATHS = ["/admin-security.html", "/api/admin/security/url", "/api/admin/security/url-policies"];

// Would this policy lock the admin out of the security settings?
async function assertAdminNotLockedOut(ctx, policy) {
  const others = urlSecurityState().policies.filter((p) => p.id !== policy.id);
  const all = [...others, policy];
  const sec = ctx.access ?? {};
  const certFingerprint = ctx.request ? clientCertFingerprint(ctx.request) : null;
  const certDevice = certFingerprint
    ? must(await adminClient().from("access_devices").select("status").eq("cert_fingerprint", certFingerprint).maybeSingle())
    : null;
  for (const path of ADMIN_PATHS) {
    const applies = matchPolicy(all, path);
    if (!applies || applies !== policy) continue;
    if (policy.require_signature || policy.encrypted_params.length) {
      throw new HttpError(409, `This policy would require a signed / encrypted link for ${path}, which would lock administrators out.`);
    }
    const problem = evaluatePolicyNetwork(policy, {
      ip: sec.ip,
      country: sec.country,
      device: sec.device,
      certFingerprint,
      certDevice,
    });
    if (problem) {
      throw new HttpError(409, `This policy would block your own access to ${path} (${problem.reason}; your IP ${sec.ip ?? "unknown"}, country ${sec.country ?? "unknown"}).`);
    }
  }
}

// --- Overview ----------------------------------------------------------------------------

route("GET", "/api/admin/security/url", "admin", async (ctx) => {
  await Promise.all([loadUrlSecurity(), loadAccessState()]);
  const state = urlSecurityState();
  const policy = accessState().policy;
  const sec = ctx.access ?? {};
  const base = {
    ready: state.ready,
    warning: state.warning,
    settings: Object.fromEntries(SETTINGS.map((k) => [k, policy[k]])),
    keys: keyStatus(),
    geo: geoStatus(),
    builtin: Object.entries(BUILTIN).map(([path, rule]) => ({ path, ...rule })),
    you: {
      ip: sec.ip,
      country: sec.country,
      countrySource: sec.countrySource ?? null,
      deviceCode: sec.deviceCode,
      certFingerprint: ctx.request ? clientCertFingerprint(ctx.request) : null,
      mac: await macForIp(sec.ip),
    },
    macTable: macTableStatus(),
    trustedProxies: (process.env.TRUSTED_PROXIES ?? "").trim() || "127.0.0.0/8, ::1 (default)",
    clientCertProxy: Boolean(process.env.CLIENT_CERT_PROXY_SECRET),
  };
  if (!state.ready) return { ...base, policies: [], macRules: [] };
  const [rows, macs] = await Promise.all([
    adminClient().from("url_policies").select("*").order("pattern").then(must),
    adminClient().from("access_mac_rules").select("*").order("created_at", { ascending: false }).then(must),
  ]);
  return { ...base, policies: rows, macRules: macs };
});

// --- Mechanism switches --------------------------------------------------------------------

route("POST", "/api/admin/security/url-settings", "admin", async (ctx) => {
  requireUrlTables();
  const body = await ctx.body();
  const next = {
    url_policies_enabled: bool(body.url_policies_enabled),
    signed_urls_enabled: bool(body.signed_urls_enabled),
    param_encryption_enabled: bool(body.param_encryption_enabled),
    geo_lookup_enabled: bool(body.geo_lookup_enabled),
    device_binding: bool(body.device_binding),
    link_default_minutes: intIn(body.link_default_minutes, 1, 525600, "Default link lifetime (minutes)"),
    link_max_minutes: intIn(body.link_max_minutes, 1, 525600, "Maximum link lifetime (minutes)"),
  };
  if (next.link_default_minutes > next.link_max_minutes) throw new HttpError(400, "The default link lifetime cannot be longer than the maximum.");
  const current = accessState().policy;
  must(await adminClient().from("security_policy").update({ ...next, updated_at: new Date().toISOString(), updated_by: ctx.auth.user.id }).eq("id", 1));
  const changed = SETTINGS.filter((k) => JSON.stringify(next[k]) !== JSON.stringify(current[k]));
  await log(ctx, "url_security_settings_updated", changed.map((k) => `${k}=${JSON.stringify(next[k])}`).join("; ") || "no change");
  await loadAccessState();
  return { ok: true };
});

// --- Per-URL policies ------------------------------------------------------------------------

route("POST", "/api/admin/security/url-policies", "admin", async (ctx) => {
  requireUrlTables();
  const body = await ctx.body();
  const id = body.id ? uuid(body.id, "policy") : null;
  const pattern = validPattern(body.pattern);
  if (!pattern) throw new HttpError(400, 'Enter a path such as "/services.html", or a prefix ending in * such as "/api/reports/*".');
  const encrypted = [...new Set((Array.isArray(body.encrypted_params) ? body.encrypted_params : String(body.encrypted_params ?? "").split(/[\s,]+/)).map((p) => String(p).trim()).filter(Boolean))];
  if (encrypted.length > 10 || encrypted.some((p) => !PARAM_KEY.test(p) || SIGNATURE_PARAMS.includes(p))) {
    throw new HttpError(400, "Encrypted parameters: up to 10 names (letters, digits, _ . -), not lid/exp/kid/sig.");
  }
  const countries = [...new Set((Array.isArray(body.countries) ? body.countries : []).map((c) => String(c).trim().toUpperCase()))];
  if (countries.length > 250 || countries.some((c) => !COUNTRY.test(c))) throw new HttpError(400, "Countries must be 2-letter ISO codes such as RW.");
  const row = {
    name: optionalText(body.name, "Name", 80) ?? pattern,
    pattern,
    enabled: body.enabled === undefined ? true : bool(body.enabled),
    require_login: bool(body.require_login),
    require_signature: bool(body.require_signature),
    encrypted_params: encrypted,
    ip_mode: oneOf(body.ip_mode ?? "inherit", ["inherit", "allowlist"], "IP mode"),
    allow_cidrs: cidrList(body.allow_cidrs, "Allowed addresses"),
    block_cidrs: cidrList(body.block_cidrs, "Blocked addresses"),
    geo_mode: oneOf(body.geo_mode ?? "inherit", ["inherit", "allow", "block"], "country mode"),
    countries,
    unknown_country: oneOf(body.unknown_country ?? "deny", ["allow", "deny"], "unknown-country rule"),
    device_mode: oneOf(body.device_mode ?? "inherit", ["inherit", "approved", "certificate"], "device mode"),
    note: optionalText(body.note, "Note", 200),
  };
  if (row.ip_mode === "allowlist" && !row.allow_cidrs.length) throw new HttpError(400, "Allowlist mode needs at least one allowed address or range.");
  if (row.geo_mode === "allow" && !row.countries.length) throw new HttpError(400, "Choose at least one allowed country.");
  await assertAdminNotLockedOut(ctx, compilePolicy({ ...row, id: id ?? "new" }));

  const db = adminClient();
  const stamp = { updated_at: new Date().toISOString(), updated_by: ctx.auth.user.id };
  let saved;
  if (id) {
    saved = must(await db.from("url_policies").update({ ...row, ...stamp }).eq("id", id).select("id").maybeSingle());
    if (!saved) throw new HttpError(404, "Policy not found.");
  } else {
    saved = must(await db.from("url_policies").insert({ ...row, ...stamp, created_by: ctx.auth.user.id }).select("id").single());
  }
  const summary = [
    row.enabled ? "on" : "off",
    row.require_login && "login",
    row.require_signature && "signed",
    row.encrypted_params.length && `encrypted(${row.encrypted_params.join(",")})`,
    row.ip_mode === "allowlist" && `ip-allow(${row.allow_cidrs.length})`,
    row.block_cidrs.length && `ip-block(${row.block_cidrs.length})`,
    row.geo_mode !== "inherit" && `geo-${row.geo_mode}(${row.countries.join(",")}) unknown=${row.unknown_country}`,
    row.device_mode !== "inherit" && `device=${row.device_mode}`,
  ].filter(Boolean);
  await log(ctx, id ? "url_policy_updated" : "url_policy_created", `${pattern}: ${summary.join(" ")}`);
  await loadUrlSecurity();
  return { ok: true, id: saved.id };
});

route("DELETE", "/api/admin/security/url-policies/:id", "admin", async (ctx) => {
  requireUrlTables();
  const id = uuid(ctx.params.id, "policy");
  const row = must(await adminClient().from("url_policies").delete().eq("id", id).select("pattern").maybeSingle());
  if (!row) throw new HttpError(404, "Policy not found.");
  await log(ctx, "url_policy_deleted", row.pattern);
  await loadUrlSecurity();
  return { ok: true };
});

// --- Signed links ------------------------------------------------------------------------------

route("GET", "/api/admin/security/links", "admin", async () => {
  requireUrlTables();
  const rows = must(await adminClient().from("signed_links").select("*").order("created_at", { ascending: false }).limit(300));
  return { links: rows.map((l) => linkView(l)) };
});

// Reports an admin may share through a signed link.
route("GET", "/api/admin/security/reports", "admin", async () => {
  const rows = must(
    await adminClient()
      .from("reports")
      .select("id, created_at, request:service_requests(scope, service:services(name), organization:organizations(name))")
      .order("created_at", { ascending: false })
      .limit(200),
  );
  return {
    reports: rows.map((r) => ({
      id: r.id,
      createdAt: r.created_at,
      service: r.request?.service?.name ?? null,
      organization: r.request?.organization?.name ?? null,
      scope: r.request?.scope ?? null,
    })),
  };
});

route("POST", "/api/admin/security/links", "admin", async (ctx) => {
  requireUrlTables();
  const settings = accessState().policy;
  if (settings.signed_urls_enabled === false) throw new HttpError(409, "Signed links are switched off. Turn them on under URL security → Mechanisms first.");
  if (!signingConfigured()) throw new HttpError(503, "URL_SIGNING_KEYS is not set on the server (see SECURITY.md).");
  const body = await ctx.body();
  const kind = oneOf(body.kind ?? "path", ["path", "report"], "link type");
  const minutes = intIn(body.minutes ?? settings.link_default_minutes, 1, settings.link_max_minutes, "Link lifetime (minutes)");
  const oneTime = bool(body.oneTime);
  const maxUses = oneTime ? 1 : body.maxUses === undefined || body.maxUses === null || body.maxUses === "" ? null : intIn(body.maxUses, 1, 100000, "Maximum uses");
  const note = optionalText(body.note, "Note", 200);
  const expiresAt = Date.now() + minutes * 60_000;

  let path;
  let target = null;
  const params = []; // [key, value, encrypt]
  if (kind === "report") {
    const reportId = uuid(body.reportId, "report");
    const report = must(await adminClient().from("reports").select("id").eq("id", reportId).maybeSingle());
    if (!report) throw new HttpError(404, "Report not found.");
    path = "/secure/report";
    target = reportId;
    params.push(["ref", reportId, true]);
  } else {
    const raw = String(body.path ?? "").trim();
    if (!/^\/[^?#]*$/.test(raw) || raw.length > 300 || raw.startsWith("//")) throw new HttpError(400, 'Enter a path on this site such as "/services.html" (no domain, no "?").');
    path = canonicalPath(raw);
    if (!path || path !== raw) throw new HttpError(400, "Use the plain path, without encoded characters, ./ or ../ segments.");
    if (BUILTIN[path.toLowerCase()]) throw new HttpError(400, "Use the “Share a report” form for this address.");
    const list = Array.isArray(body.params) ? body.params : [];
    if (list.length > 10) throw new HttpError(400, "At most 10 parameters.");
    for (const p of list) {
      const key = String(p?.key ?? "").trim();
      const value = String(p?.value ?? "");
      if (!PARAM_KEY.test(key) || SIGNATURE_PARAMS.includes(key)) throw new HttpError(400, `Parameter names: letters, digits, _ . - (not ${SIGNATURE_PARAMS.join("/")}).`);
      if (value.length > 500) throw new HttpError(400, "Parameter values must be at most 500 characters.");
      params.push([key, value, bool(p?.encrypt)]);
    }
    if (new Set(params.map((p) => p[0])).size !== params.length) throw new HttpError(400, "Each parameter name may appear once.");
  }

  // Parameters the URL policy requires to be encrypted are always encrypted.
  const policy = matchPolicy(urlSecurityState().policies, path);
  for (const p of params) if (policy?.encrypted_params.includes(p[0])) p[2] = true;
  const missing = (policy?.encrypted_params ?? []).filter((name) => !params.some((p) => p[0] === name));
  if (missing.length) throw new HttpError(400, `The policy for ${path} requires these encrypted parameters: ${missing.join(", ")}.`);
  if (params.some((p) => p[2])) {
    if (settings.param_encryption_enabled === false) throw new HttpError(409, "Parameter encryption is switched off.");
    if (!encryptionConfigured()) throw new HttpError(503, "URL_ENCRYPTION_KEYS is not set on the server (see SECURITY.md).");
  }

  const id = randomUUID();
  const ttlSeconds = minutes * 60;
  const finalParams = params.map(([key, value, encrypt]) => [key, encrypt ? encryptParam(value, { purpose: `param:${path}:${key}`, ttlSeconds }) : value]);
  const signed = signUrl(path, finalParams, { linkId: id, expiresAt });
  const sig = new URL(signed, "http://x.invalid").searchParams.get("sig");
  must(
    await adminClient().from("signed_links").insert({
      id,
      kind,
      path,
      target,
      param_keys: params.map((p) => p[0]),
      encrypted_keys: params.filter((p) => p[2]).map((p) => p[0]),
      sig_hash: sha256(sig),
      expires_at: new Date(expiresAt).toISOString(),
      max_uses: maxUses,
      note,
      created_by: ctx.auth.user.id,
    }),
  );
  const protectedPath = Boolean(BUILTIN[path.toLowerCase()]?.requireSignature || policy?.require_signature);
  await log(ctx, "signed_link_created", `${id} ${path} · ${minutes} min${maxUses ? ` · max ${maxUses} use(s)` : ""}${note ? ` · ${note}` : ""}`);
  return {
    ok: true,
    id,
    url: ctx.siteUrl + signed, // shown once; only a hash of its signature is stored
    expiresAt: new Date(expiresAt).toISOString(),
    protected: protectedPath,
  };
});

route("POST", "/api/admin/security/links/:id/revoke", "admin", async (ctx) => {
  requireUrlTables();
  const id = uuid(ctx.params.id, "link");
  const row = must(
    await adminClient()
      .from("signed_links")
      .update({ revoked_at: new Date().toISOString(), revoked_by: ctx.auth.user.id })
      .eq("id", id)
      .is("revoked_at", null)
      .select("path")
      .maybeSingle(),
  );
  if (!row) throw new HttpError(404, "Link not found or already revoked.");
  await log(ctx, "signed_link_revoked", `${id} ${row.path}`);
  return { ok: true };
});

route("POST", "/api/admin/security/links/revoke-all", "admin", async (ctx) => {
  requireUrlTables();
  const rows = must(
    await adminClient()
      .from("signed_links")
      .update({ revoked_at: new Date().toISOString(), revoked_by: ctx.auth.user.id })
      .is("revoked_at", null)
      .gt("expires_at", new Date().toISOString())
      .select("id"),
  );
  await log(ctx, "signed_links_revoked_all", `${rows.length} link(s)`);
  return { ok: true, revoked: rows.length };
});

// --- Geolocation and device certificates ---------------------------------------------------

route("POST", "/api/admin/security/geo-lookup", "admin", async (ctx) => {
  const body = await ctx.body();
  const ip = normalizeIp(body.ip);
  if (!ip) throw new HttpError(400, "Enter a valid IPv4 or IPv6 address.");
  return { ip, country: lookupCountry(ip), geo: geoStatus() };
});

route("POST", "/api/admin/security/devices/:id/certificate", "admin", async (ctx) => {
  requireUrlTables();
  const id = uuid(ctx.params.id, "device");
  const body = await ctx.body();
  const db = adminClient();
  const device = must(await db.from("access_devices").select("id, code, token_hash").eq("id", id).maybeSingle());
  if (!device) throw new HttpError(404, "Device not found.");
  let update = { cert_fingerprint: null, cert_subject: null, cert_expires_at: null };
  const input = String(body.certificate ?? "").trim();
  if (input) {
    const cert = parseCertificate(input);
    const fingerprint = normalizeFingerprint(input);
    if (!fingerprint) throw new HttpError(400, "Paste the device's client certificate (PEM) or its SHA-256 fingerprint.");
    update = {
      cert_fingerprint: fingerprint,
      cert_subject: cert?.subject?.replace(/\n/g, ", ").slice(0, 300) ?? null,
      cert_expires_at: cert ? new Date(cert.validTo).toISOString() : null,
    };
  }
  must(await db.from("access_devices").update(update).eq("id", id));
  forgetDevice(device.token_hash);
  await log(ctx, update.cert_fingerprint ? "device_certificate_bound" : "device_certificate_removed", `${device.code}${update.cert_fingerprint ? ` sha256:${update.cert_fingerprint.slice(0, 16)}…` : ""}`);
  return { ok: true, fingerprint: update.cert_fingerprint };
});

// --- MAC address rules (visitors on the server's own LAN) ----------------------------------

// Device codes that made requests with this MAC address (last 90 days of the access log).
async function devicesSeenWithMac(mac) {
  const since = new Date(Date.now() - 90 * 86_400_000).toISOString();
  const rows = must(await adminClient().from("access_logs").select("device_code").eq("mac", mac).gte("created_at", since).not("device_code", "is", null).limit(1000));
  return [...new Set(rows.map((r) => r.device_code))];
}

route("POST", "/api/admin/security/mac-rules", "admin", async (ctx) => {
  requireUrlTables();
  const body = await ctx.body();
  const mac = normalizeMac(body.mac);
  if (!mac) throw new HttpError(400, "Enter a MAC address such as F4-30-B9-0F-87-02 or 08:00:27:0f:06:8f.");
  const minutes = Number(body.minutes ?? 0);
  if (!Number.isInteger(minutes) || minutes < 0 || minutes > 525600) throw new HttpError(400, "Duration must be 0 (permanent) up to 525600 minutes.");
  if (mac === (await macForIp(ctx.access?.ip))) throw new HttpError(409, "That is the MAC address of the computer you are using right now.");
  const note = optionalText(body.note, "Note", 200);
  const expiresAt = minutes ? new Date(Date.now() + minutes * 60_000).toISOString() : null;
  must(await adminClient().from("access_mac_rules").upsert({ mac, note, expires_at: expiresAt, created_by: ctx.auth.user.id }, { onConflict: "mac" }));
  // Revoke every browser (device key) that has visited with this MAC, so the block
  // also holds when that computer comes through ngrok / the internet, where no MAC is visible.
  const codes = (await devicesSeenWithMac(mac)).filter((code) => code !== ctx.access?.deviceCode);
  const revoked = codes.length
    ? must(await adminClient().from("access_devices").update({ status: "revoked" }).in("code", codes).neq("status", "revoked").select("code, token_hash"))
    : [];
  revoked.forEach((d) => forgetDevice(d.token_hash));
  await log(ctx, "mac_blocked", `${mac}${expiresAt ? ` until ${expiresAt}` : " (permanent)"}${note ? ` — ${note}` : ""}${revoked.length ? `; devices revoked: ${revoked.map((d) => d.code).join(", ")}` : ""}`);
  await loadUrlSecurity();
  return {
    ok: true,
    mac,
    revokedDevices: revoked.map((d) => d.code),
    warnings: codes.length
      ? []
      : [
          "This MAC has not visited the site directly on the server's network yet, so no browser could be linked to it. " +
            "The block applies as soon as that computer opens the site on the LAN (http://<server LAN IP>:<port>). " +
            "Through ngrok / the internet a MAC is never visible: to block it there, revoke its device code (shown on its Access denied page or in the Devices tab).",
        ],
  };
});

route("DELETE", "/api/admin/security/mac-rules/:id", "admin", async (ctx) => {
  requireUrlTables();
  const id = uuid(ctx.params.id, "rule");
  const row = must(await adminClient().from("access_mac_rules").delete().eq("id", id).select("mac").maybeSingle());
  if (!row) throw new HttpError(404, "Rule not found.");
  // Give back access to the browsers that were revoked because of this MAC.
  const codes = await devicesSeenWithMac(row.mac);
  const restored = codes.length
    ? must(await adminClient().from("access_devices").update({ status: "registered" }).in("code", codes).eq("status", "revoked").select("code, token_hash"))
    : [];
  restored.forEach((d) => forgetDevice(d.token_hash));
  await log(ctx, "mac_unblocked", `${row.mac}${restored.length ? `; devices restored: ${restored.map((d) => d.code).join(", ")}` : ""}`);
  await loadUrlSecurity();
  return { ok: true };
});
