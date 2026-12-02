// Admin API for URL access control (admin-security.html).
// All routes need: signed in + role "admin" + MFA (aal2), plus an approved
// device when the policy requires one. Every change is written to the security log.
//
// Changes that would block the admin's own current connection are refused, so an
// administrator cannot lock themselves out by mistake.
import { HttpError, log, must, oneOf, optionalText, route, uuid } from "./api.mjs";
import {
  DEFAULT_POLICY,
  accessState,
  evaluateAccess,
  forgetDevice,
  forgetSession,
  loadAccessState,
  parseCidr,
  registerDevice,
  revokeSession,
  tlsStatus,
} from "./access-control.mjs";
import { geoStatus } from "./geoip.mjs";
import { adminClient } from "./supabase.mjs";

const bool = (value) => value === true || value === "true";
const DEVICE_STATUSES = ["registered", "approved", "revoked"];
const HOSTNAME = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

// --- helpers ----------------------------------------------------------------------

async function userDirectory(ids) {
  const unique = [...new Set(ids.filter(Boolean))];
  if (!unique.length) return {};
  const admin = adminClient();
  const profiles = must(await admin.from("profiles").select("id, full_name, role").in("id", unique));
  const out = Object.fromEntries(profiles.map((p) => [p.id, { name: p.full_name, role: p.role, email: null }]));
  await Promise.all(
    unique.slice(0, 100).map(async (id) => {
      const { data } = await admin.auth.admin.getUserById(id);
      if (data?.user) (out[id] ??= { name: null, role: null }).email = data.user.email;
    }),
  );
  return out;
}

async function findUserByEmail(email) {
  const admin = adminClient();
  for (let page = 1; page <= 20; page++) {
    const { data, error } = await admin.auth.admin.listUsers({ page, perPage: 500 });
    if (error) throw new HttpError(502, "Could not search users.");
    const user = data.users.find((u) => u.email?.toLowerCase() === email);
    if (user) return user;
    if (data.users.length < 500) break;
  }
  return null;
}

// Would the admin's own current request still be allowed under this state?
function assertNotLockedOut(ctx, next, what) {
  const sec = ctx.access ?? {};
  const decision = evaluateAccess(
    {
      policy: next.policy ?? accessState().policy,
      rules: next.rules ?? accessState().rules,
      exempt: next.exempt ?? accessState().exempt,
      admins: accessState().admins,
    },
    { ip: sec.ip, country: sec.country, device: next.device ?? sec.device, userId: ctx.auth.user.id, mfa: ctx.auth.aal === "aal2" },
  );
  if (!decision.allow) {
    throw new HttpError(
      409,
      `${what} would block your own access (${decision.reason}; your IP ${sec.ip ?? "unknown"}, country ${sec.country ?? "unknown"}). ` +
        "Allow your IP, exempt your account or approve this device first.",
    );
  }
}

// Keeps the admin in after a policy / rule change by APPROVING THEIR OWN DEVICE
// (approved devices pass country and allowlist rules), never by allowing their IP:
// behind ngrok or a home router every device on the network shares that public IP,
// so an IP exception would also let in every device the admin is trying to block.
// Returns the device code it approved, or null. Throws 409 when only an IP block
// would lock the admin out (an IP block applies to every device on that IP).
async function protectAdmin(ctx, next, what) {
  const sec = ctx.access ?? {};
  const check = (device) =>
    evaluateAccess(
      { policy: next.policy ?? accessState().policy, rules: next.rules ?? accessState().rules, exempt: accessState().exempt, admins: accessState().admins },
      { ip: sec.ip, country: sec.country, device, userId: ctx.auth.user.id, mfa: ctx.auth.aal === "aal2" },
    );
  const decision = check(next.device ?? sec.device);
  if (decision.allow) return null;
  if (check({ ...(sec.device ?? {}), status: "approved" }).allow) return approveOwnDevice(ctx);
  if (decision.reason === "ip_blocked") {
    throw new HttpError(
      409,
      `${what} would block your own IP address (${sec.ip}). Every computer and phone on your network reaches the site with this same public IP, ` +
        "so blocking it would block you too. To block one computer or phone, use Restrict access → MAC address or device and revoke its device code.",
    );
  }
  assertNotLockedOut(ctx, next, what);
  return null;
}

// Approves the device the admin is using right now (by its cookie), creating its record if needed.
async function approveOwnDevice(ctx) {
  const sec = ctx.access ?? {};
  if (sec.device?.status === "approved") return null;
  const row = sec.device ?? (await registerDevice(sec.deviceHash, { userId: ctx.auth.user.id, ip: sec.ip, country: sec.country }));
  if (!row) throw new HttpError(503, "Could not register your device, so this change was not saved (it would lock you out).");
  must(
    await adminClient()
      .from("access_devices")
      .update({ status: "approved", approved_at: new Date().toISOString(), approved_by: ctx.auth.user.id, label: row.label ?? "Admin device (auto-approved)" })
      .eq("id", row.id),
  );
  forgetDevice(sec.deviceHash);
  await log(ctx, "device_approved", `${row.code} (your own device, approved automatically so the new rule does not lock you out)`);
  return row.code;
}

const isPrivateAddress = (cidr) =>
  /^(10\.|127\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)/.test(cidr) || /^(f[cd]|fe[89ab]|::1(\/|$))/i.test(cidr);

const keptInNote = (code) =>
  code ? `Your device ${code} was approved so you keep access; every other device is still covered by the rule.` : null;

function requireTables() {
  if (!accessState().enabled) {
    throw new HttpError(503, accessState().warning ?? "Access control is not set up yet.");
  }
}

const ruleView = (r, now = Date.now()) => ({
  id: r.id,
  cidr: r.cidr,
  action: r.action,
  note: r.note,
  expiresAt: r.expires_at,
  active: !r.expires_at || Date.parse(r.expires_at) > now,
  createdAt: r.created_at,
});

// --- Overview ---------------------------------------------------------------------

route("GET", "/api/admin/security/overview", "admin", async (ctx) => {
  await loadAccessState();
  const state = accessState();
  const sec = ctx.access ?? {};
  const you = {
    ip: sec.ip,
    country: sec.country,
    deviceCode: sec.deviceCode,
    deviceStatus: sec.device?.status ?? "unregistered",
    userId: ctx.auth.user.id,
    // Admins with MFA pass the country and allowlist rules (lib/access-control.mjs).
    adminBypass: state.admins.has(ctx.auth.user.id) && ctx.auth.aal === "aal2",
  };
  const siteHost = new URL(ctx.siteUrl).hostname;
  const edge = {
    trustProxy: Number(process.env.TRUST_PROXY) || 0,
    secretConfigured: Boolean(process.env.EDGE_SECRET),
    geoSeenAt: state.edgeSeenAt ? new Date(state.edgeSeenAt).toISOString() : null,
    // Local GeoIP database: the country of every visitor even when ngrok sends no header.
    geoDb: (({ loaded, database, builtAt, error }) => ({ loaded, database, builtAt, error }))(geoStatus()),
    yourCountrySource: sec.countrySource ?? null,
    https: ctx.siteUrl.startsWith("https://"),
    siteHost,
    envHosts: (process.env.ALLOWED_HOSTS ?? "").split(",").map((h) => h.trim()).filter(Boolean),
  };
  if (!state.enabled) return { enabled: false, warning: state.warning, policy: { ...DEFAULT_POLICY }, you, edge };

  const db = adminClient();
  const since = new Date(Date.now() - 86400_000).toISOString();
  const count = async (decision) => {
    const { count: n } = await db.from("access_logs").select("id", { count: "exact", head: true }).eq("decision", decision).gte("created_at", since);
    return n ?? 0;
  };
  const [rules, exempt, devices, denied, allowed24, denied24] = await Promise.all([
    db.from("access_ip_rules").select("*").order("created_at", { ascending: false }).then(must),
    db.from("access_exempt_users").select("*").order("created_at", { ascending: false }).then(must),
    db.from("access_devices").select(`id, code, user_id, label, user_agent, status, first_ip, last_ip, last_country, created_at, last_seen_at, approved_at${state.urlReady ? ", cert_fingerprint, cert_subject, cert_expires_at" : ""}`).order("last_seen_at", { ascending: false }).limit(300).then(must),
    db.from("access_logs").select("ip, country, reason").eq("decision", "denied").gte("created_at", since).limit(5000).then(must),
    count("allowed"),
    count("denied"),
  ]);

  const top = (key) =>
    Object.entries(denied.reduce((acc, row) => ((acc[row[key] ?? "unknown"] = (acc[row[key] ?? "unknown"] ?? 0) + 1), acc), {}))
      .sort((a, b) => b[1] - a[1])
      .slice(0, 8)
      .map(([value, n]) => ({ value, count: n }));

  const people = await userDirectory([...exempt.map((e) => e.user_id), ...devices.map((d) => d.user_id)]);
  return {
    enabled: true,
    warning: state.warning,
    policy: state.policy,
    you,
    edge,
    rules: rules.map((r) => ruleView(r)),
    exempt: exempt.map((e) => ({ userId: e.user_id, note: e.note, createdAt: e.created_at, ...people[e.user_id] })),
    devices: devices.map((d) => ({ ...d, owner: people[d.user_id] ?? null, current: d.code === sec.deviceCode })),
    stats: { allowed24, denied24, topIps: top("ip"), topCountries: top("country"), topReasons: top("reason") },
  };
});

// --- Policy -----------------------------------------------------------------------

route("POST", "/api/admin/security/policy", "admin", async (ctx) => {
  requireTables();
  const body = await ctx.body();
  const current = accessState().policy;
  const countries = [...new Set((Array.isArray(body.countries) ? body.countries : []).map((c) => String(c).trim().toUpperCase()))];
  if (countries.length > 250 || countries.some((c) => !/^[A-Z]{2}$/.test(c))) throw new HttpError(400, "Countries must be 2-letter ISO codes such as RW.");
  const hosts = [...new Set((Array.isArray(body.allowed_hosts) ? body.allowed_hosts : []).map((h) => String(h).trim().toLowerCase()).filter(Boolean))];
  if (hosts.length > 20 || hosts.some((h) => !HOSTNAME.test(h))) throw new HttpError(400, "Allowed hosts must be plain domain names, e.g. portal.example.com.");
  const int = (value, min, max, name) => {
    const n = Number(value);
    if (!Number.isInteger(n) || n < min || n > max) throw new HttpError(400, `${name} must be a whole number from ${min} to ${max}.`);
    return n;
  };

  const next = {
    force_https: bool(body.force_https),
    hsts: bool(body.hsts),
    ip_mode: oneOf(body.ip_mode, ["open", "allowlist"], "IP mode"),
    geo_enabled: bool(body.geo_enabled),
    geo_mode: oneOf(body.geo_mode, ["allow", "block"], "country mode"),
    countries,
    unknown_country: oneOf(body.unknown_country, ["allow", "deny"], "unknown-country rule"),
    device_mode: oneOf(body.device_mode, ["off", "admins", "members", "all"], "device mode"),
    allowed_hosts: hosts,
    session_max_hours: int(body.session_max_hours, 1, 720, "Session lifetime (hours)"),
    session_idle_minutes: int(body.session_idle_minutes, 0, 10080, "Idle timeout (minutes)"),
    login_alerts: bool(body.login_alerts),
  };
  if (next.geo_enabled && next.geo_mode === "allow" && !next.countries.length) {
    throw new HttpError(400, "Choose at least one allowed country, or switch the country rule to “block listed countries”.");
  }

  // Requiring approved devices: approve the admin's own current device first.
  let device = ctx.access?.device ?? null;
  if (next.device_mode !== "off" && device?.status !== "approved") {
    device = { ...(device ?? {}), status: "approved" };
  }
  const approvedOwn = await protectAdmin(ctx, { policy: next, device }, "This policy");
  if (next.device_mode !== "off" && ctx.access?.device?.status !== "approved") {
    const row = ctx.access.device ?? (await registerDevice(ctx.access.deviceHash, { userId: ctx.auth.user.id, ip: ctx.access.ip, country: ctx.access.country }));
    if (row) {
      must(await adminClient().from("access_devices").update({ status: "approved", approved_at: new Date().toISOString(), approved_by: ctx.auth.user.id, label: row.label ?? "Admin device (auto-approved)" }).eq("id", row.id));
      forgetDevice(ctx.access.deviceHash);
    }
  }

  must(await adminClient().from("security_policy").update({ ...next, updated_at: new Date().toISOString(), updated_by: ctx.auth.user.id }).eq("id", 1));
  const changed = Object.keys(next).filter((k) => JSON.stringify(next[k]) !== JSON.stringify(current[k]));
  await log(ctx, "security_policy_updated", changed.map((k) => `${k}=${JSON.stringify(next[k])}`).join("; ") || "no change");
  await loadAccessState();
  const warnings = [];
  const allowRules = accessState().rules.filter((r) => r.action === "allow");
  if (next.geo_enabled && allowRules.length) {
    warnings.push(`Allowed IP rules (${allowRules.map((r) => r.cidr).join(", ")}) bypass the country rule for every device using those addresses. Remove them under Restrict access → IP if those devices should be blocked too.`);
  }
  return { ok: true, policy: accessState().policy, note: keptInNote(approvedOwn), warnings };
});

// --- IP rules ---------------------------------------------------------------------

route("POST", "/api/admin/security/ip-rules", "admin", async (ctx) => {
  requireTables();
  const body = await ctx.body();
  const parsed = parseCidr(body.cidr);
  if (!parsed) throw new HttpError(400, "Enter a valid IPv4 / IPv6 address or CIDR range, e.g. 192.168.1.0/24 or 2001:db8::/32.");
  const action = oneOf(body.action, ["allow", "block"], "action");
  const minutes = Number(body.minutes ?? 0);
  if (!Number.isInteger(minutes) || minutes < 0 || minutes > 525600) throw new HttpError(400, "Duration must be 0 (permanent) up to 525600 minutes.");
  const note = optionalText(body.note, "Note", 200);
  const expiresAt = minutes ? new Date(Date.now() + minutes * 60_000).toISOString() : null;

  const state = accessState();
  const others = state.rules.filter((r) => r.cidr !== parsed.cidr);
  const candidate = { ...parsed, id: "new", action, expiresAt: expiresAt ? Date.parse(expiresAt) : null };
  const approvedOwn = await protectAdmin(ctx, { rules: [...others, candidate] }, `Blocking ${parsed.cidr}`);

  const db = adminClient();
  must(await db.from("access_ip_rules").delete().eq("cidr", parsed.cidr)); // one rule per address / range
  must(await db.from("access_ip_rules").insert({ cidr: parsed.cidr, action, note, expires_at: expiresAt, created_by: ctx.auth.user.id }));
  await log(ctx, `ip_rule_${action}`, `${parsed.cidr}${expiresAt ? ` until ${expiresAt}` : " (permanent)"}${note ? ` — ${note}` : ""}`);
  await loadAccessState();
  const warnings = [];
  const ownIp = ctx.access?.ip ?? "";
  if (isPrivateAddress(parsed.cidr) && ownIp && !isPrivateAddress(ownIp)) {
    warnings.push(`${parsed.cidr} is a private (LAN) address. Visitors through ngrok or the internet reach this server with their PUBLIC IP (yours is ${ownIp}), so this rule only matches devices that open the server directly on its own network. To block one device on your network, revoke its device code or block its MAC.`);
  }
  if (action === "allow" && (state.policy.geo_enabled || state.policy.ip_mode === "allowlist")) {
    warnings.push(`${parsed.cidr} now bypasses the country and allowlist rules for EVERY device using this address (all computers and phones behind the same router or ngrok share it).`);
  }
  return { ok: true, cidr: parsed.cidr, note: keptInNote(approvedOwn), warnings };
});

route("DELETE", "/api/admin/security/ip-rules/:id", "admin", async (ctx) => {
  requireTables();
  const id = uuid(ctx.params.id, "rule");
  const state = accessState();
  const rule = state.rules.find((r) => r.id === id);
  const approvedOwn = await protectAdmin(ctx, { rules: state.rules.filter((r) => r.id !== id) }, "Removing this rule");
  must(await adminClient().from("access_ip_rules").delete().eq("id", id));
  await log(ctx, "ip_rule_removed", rule ? `${rule.action} ${rule.cidr}` : id);
  await loadAccessState();
  return { ok: true, note: keptInNote(approvedOwn) };
});

// --- Exempt (authorized) users ----------------------------------------------------

route("POST", "/api/admin/security/exempt", "admin", async (ctx) => {
  requireTables();
  const body = await ctx.body();
  const email = String(body.email ?? "").trim().toLowerCase();
  if (!email) throw new HttpError(400, "Enter the user's email.");
  const user = await findUserByEmail(email);
  if (!user) throw new HttpError(404, "No user with this email.");
  const note = optionalText(body.note, "Note", 200);
  must(await adminClient().from("access_exempt_users").upsert({ user_id: user.id, note, created_by: ctx.auth.user.id }, { onConflict: "user_id" }));
  await log(ctx, "access_exemption_added", email);
  await loadAccessState();
  return { ok: true };
});

route("DELETE", "/api/admin/security/exempt/:id", "admin", async (ctx) => {
  requireTables();
  const id = uuid(ctx.params.id, "user");
  const exempt = new Set(accessState().exempt);
  exempt.delete(id);
  assertNotLockedOut(ctx, { exempt }, "Removing this exemption");
  must(await adminClient().from("access_exempt_users").delete().eq("user_id", id));
  await log(ctx, "access_exemption_removed", id);
  await loadAccessState();
  return { ok: true };
});

// --- Devices ----------------------------------------------------------------------

async function setDeviceStatus(ctx, device, status, label) {
  const sec = ctx.access ?? {};
  const own = device.code === sec.deviceCode;
  if (own && status !== "approved") {
    assertNotLockedOut(ctx, { device: { ...device, status } }, "Changing your own device");
    if (status === "revoked") throw new HttpError(409, "You cannot revoke the device you are using right now.");
  }
  const update = { status };
  if (label !== undefined) update.label = label;
  if (status === "approved") Object.assign(update, { approved_at: new Date().toISOString(), approved_by: ctx.auth.user.id });
  const db = adminClient();
  must(await db.from("access_devices").update(update).eq("id", device.id));
  forgetDevice(device.token_hash);

  // Revoking a device ends every login session that was started on it.
  if (status === "revoked") {
    const sessions = must(await db.from("access_sessions").select("session_id").eq("device_id", device.id).is("revoked_at", null));
    await Promise.all(sessions.map((s) => revokeSession(s.session_id, "device_revoked")));
  }
  await log(ctx, `device_${status}`, `${device.code}${label ? ` (${label})` : ""}`);
}

route("POST", "/api/admin/security/devices/:id", "admin", async (ctx) => {
  requireTables();
  const id = uuid(ctx.params.id, "device");
  const body = await ctx.body();
  const device = must(await adminClient().from("access_devices").select("*").eq("id", id).maybeSingle());
  if (!device) throw new HttpError(404, "Device not found.");
  const status = oneOf(body.status ?? device.status, DEVICE_STATUSES, "device status");
  const label = body.label === undefined ? undefined : optionalText(body.label, "Label", 80);
  await setDeviceStatus(ctx, device, status, label);
  return { ok: true };
});

// Approve a device by the code shown on its "Access denied" page.
route("POST", "/api/admin/security/devices-approve", "admin", async (ctx) => {
  requireTables();
  const body = await ctx.body();
  const code = String(body.code ?? "").trim().toUpperCase().replace(/[^0-9A-F]/g, "");
  if (code.length !== 8) throw new HttpError(400, "Enter the 8-character device code, e.g. 3FA9-0C1D.");
  const formatted = `${code.slice(0, 4)}-${code.slice(4)}`;
  const rows = must(await adminClient().from("access_devices").select("*").eq("code", formatted).limit(2));
  if (!rows.length) throw new HttpError(404, "No device with this code has visited the site yet. Ask the user to open the site first.");
  if (rows.length > 1) throw new HttpError(409, "More than one device has this code; approve it from the device list instead.");
  await setDeviceStatus(ctx, rows[0], "approved", optionalText(body.label, "Label", 80) ?? undefined);
  return { ok: true, code: formatted };
});

route("DELETE", "/api/admin/security/devices/:id", "admin", async (ctx) => {
  requireTables();
  const id = uuid(ctx.params.id, "device");
  const device = must(await adminClient().from("access_devices").select("*").eq("id", id).maybeSingle());
  if (!device) throw new HttpError(404, "Device not found.");
  if (device.code === ctx.access?.deviceCode) throw new HttpError(409, "You cannot delete the device you are using right now.");
  must(await adminClient().from("access_devices").delete().eq("id", id));
  forgetDevice(device.token_hash);
  await log(ctx, "device_deleted", device.code);
  return { ok: true };
});

// --- Sessions ---------------------------------------------------------------------

route("GET", "/api/admin/security/sessions", "admin", async (ctx) => {
  requireTables();
  const db = adminClient();
  const auth = must(await db.rpc("admin_list_auth_sessions", { p_limit: 200 }), "Could not list sessions. Run the access-control migration.");
  const ids = auth.map((s) => s.id);
  const meta = ids.length
    ? must(await db.from("access_sessions").select("session_id, ip, country, user_agent, last_seen_at, device:access_devices(code, label, status)").in("session_id", ids))
    : [];
  const byId = Object.fromEntries(meta.map((m) => [m.session_id, m]));
  return {
    sessions: auth.map((s) => {
      const m = byId[s.id] ?? {};
      return {
        id: s.id,
        userId: s.user_id,
        email: s.email,
        createdAt: s.created_at,
        lastActive: m.last_seen_at ?? s.refreshed_at ?? s.updated_at ?? s.created_at,
        aal: s.aal,
        ip: m.ip ?? null,
        country: m.country ?? null,
        userAgent: m.user_agent ?? s.user_agent ?? null,
        device: m.device ?? null,
        current: s.id === ctx.auth.sessionId,
      };
    }),
  };
});

route("POST", "/api/admin/security/sessions/:id/revoke", "admin", async (ctx) => {
  requireTables();
  const id = uuid(ctx.params.id, "session");
  if (id === ctx.auth.sessionId) throw new HttpError(409, "This is your current session. Use Log out instead.");
  await revokeSession(id, "admin_revoked");
  await log(ctx, "session_revoked", id);
  return { ok: true };
});

route("POST", "/api/admin/security/users/:id/revoke-sessions", "admin", async (ctx) => {
  requireTables();
  const id = uuid(ctx.params.id, "user");
  if (id === ctx.auth.user.id) throw new HttpError(409, "To end your own sessions use “Sign out everywhere” on the Security page.");
  const db = adminClient();
  must(await db.from("access_sessions").update({ revoked_at: new Date().toISOString(), revoke_reason: "admin_revoked_all" }).eq("user_id", id).is("revoked_at", null));
  const n = must(await db.rpc("admin_revoke_user_sessions", { p_user: id }));
  forgetSession();
  await log(ctx, "user_sessions_revoked", `${id} (${n})`);
  return { ok: true, revoked: n };
});

// --- Logs and TLS -----------------------------------------------------------------

route("GET", "/api/admin/security/access-logs", "admin", async (ctx) => {
  requireTables();
  const limit = Math.min(Math.max(Number(ctx.query.get("limit")) || 200, 1), 500);
  let q = adminClient().from("access_logs").select("*").order("created_at", { ascending: false }).limit(limit);
  const decision = ctx.query.get("decision");
  if (decision === "allowed" || decision === "denied") q = q.eq("decision", decision);
  const ip = ctx.query.get("ip")?.trim();
  if (ip) q = q.eq("ip", ip.slice(0, 64));
  const country = ctx.query.get("country")?.trim().toUpperCase();
  if (country && /^[A-Z]{2}$/.test(country)) q = q.eq("country", country);
  // Device access log: every request made with one device key.
  const device = ctx.query.get("device")?.trim().toUpperCase();
  if (device && /^[0-9A-F]{4}-[0-9A-F]{4}$/.test(device)) q = q.eq("device_code", device);
  const mechanism = ctx.query.get("mechanism")?.trim();
  if (mechanism && accessState().urlReady && /^[a-z_]{2,20}$/.test(mechanism)) q = q.eq("mechanism", mechanism);
  const rows = must(await q);
  const people = await userDirectory(rows.map((r) => r.user_id));
  return { logs: rows.map((r) => ({ ...r, user: people[r.user_id]?.email ?? null })) };
});

route("GET", "/api/admin/security/audit", "admin", async () => {
  const rows = must(await adminClient().from("security_logs").select("event, ip_address, details, user_id, created_at").order("created_at", { ascending: false }).limit(200));
  const people = await userDirectory(rows.map((r) => r.user_id));
  return { events: rows.map((r) => ({ ...r, user: people[r.user_id]?.email ?? null })) };
});

route("GET", "/api/admin/security/tls", "admin", async (ctx) => tlsStatus(ctx.siteUrl, { refresh: ctx.query.get("refresh") === "1" }));
