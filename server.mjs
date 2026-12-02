// Server for the ThinkBig Lin Cyber site.
// Serves the HTML pages and exposes server-only routes:
//   - GET  /api/threat-search?q=...      Exa threat-intel search
//   - POST /api/signup | /api/login | /api/logout | GET /api/me
//   - GET  /api/auth/confirm              link from the confirmation email
//   - POST /api/forgot-password | /api/reset-password
//   - POST /api/newsletter
//   - /api/... platform modules (learning, courses, support, services, MFA, admin) in lib/api.mjs
// Accounts, sessions and data live in Supabase (Auth + PostgreSQL with RLS).
// Confirmation and reset emails go out through Gmail SMTP using credentials from .env.
import { createServer } from "node:http";
import { readFile, stat } from "node:fs/promises";
import { extname, join, normalize, sep } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = fileURLToPath(new URL(".", import.meta.url));

// Load a local .env file when present so `npm start` picks up the Supabase keys,
// EXA_API_KEY and the Gmail SMTP credentials. (Loaded before the lib imports run.)
try {
  process.loadEnvFile(join(ROOT, ".env"));
} catch {
  // No local env file: rely on the real environment.
}

const { searchThreatIntel, ThreatSearchError } = await import("./lib/exa-search.mjs");
const { adminClient, authClient, isSupabaseConfigured, logSecurityEvent, userClient } = await import(
  "./lib/supabase.mjs"
);
const { addFailure, clearAttempts, clearFailures, failureCount, isThrottled } = await import("./lib/rate-limit.mjs");
const { isValidEmail, sendConfirmEmail, sendLoginAlertEmail, sendPasswordResetEmail } = await import("./lib/mailer.mjs");
const { HttpError, bodyLimitFor, findRoute, runRoute } = await import("./lib/api.mjs");
await import("./lib/api-content.mjs"); // registers the content, quiz, event and notification routes
const access = await import("./lib/access-control.mjs");
await import("./lib/api-security.mjs"); // registers the /api/admin/security routes
const urlSecurity = await import("./lib/url-security.mjs");
const urlParams = await import("./lib/url-params.mjs");
await import("./lib/api-url-security.mjs"); // registers the URL-policy / signed-link admin routes

const PORT = Number(process.env.PORT) || 3000;
// Address to listen on. Behind a reverse proxy use 127.0.0.1 so the app can only be
// reached through the proxy (and its access rules), never directly on its port.
const HOST = process.env.HOST?.trim() || undefined;
// Links in emails are built from SITE_URL, never from the request's Host header
// (a forged Host header could otherwise send users to an attacker's site).
let SITE_URL = (process.env.SITE_URL || `http://localhost:${PORT}`).replace(/\/+$/, "");
const SECURE_COOKIES = SITE_URL.startsWith("https://");
const MIN_PASSWORD = 12;
const ACCOUNT_LOCK_FAILURES = 10; // failed logins per account (any IP) …
const ACCOUNT_LOCK_MS = 15 * 60 * 1000; // … within this window lock the account

// Host names this site answers to. Anything else (raw IPs, other domains pointed
// at the server, forged Host headers) is refused with 421.
const SITE_HOST = new URL(SITE_URL).hostname.toLowerCase();
const LOCAL_HOSTS = ["localhost", "127.0.0.1", "[::1]", "::1"];
const ENV_HOSTS = (process.env.ALLOWED_HOSTS ?? "")
  .split(",")
  .map((h) => h.trim().toLowerCase())
  .filter(Boolean);
const BASE_HOSTS = new Set([SITE_HOST, ...ENV_HOSTS, ...(LOCAL_HOSTS.includes(SITE_HOST) ? LOCAL_HOSTS : [])]);

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".webp": "image/webp",
  ".svg": "image/svg+xml",
  ".ico": "image/x-icon",
  ".mp4": "video/mp4",
};

// Only these top-level entries are public; server code, manifests and env files are not served.
const PUBLIC_ENTRIES = new Set([
  "index.html",
  "login.html",
  "signup.html",
  "forgot-password.html",
  "reset-password.html",
  "dashboard.html",
  "learn.html",
  "courses.html",
  "course.html",
  "support.html",
  "services.html",
  "security.html",
  "mfa.html",
  "admin.html",
  "legal.html",
  "events.html",
  "admin-security.html",
  "assets",
  "photos",
]);

// Pages for signed-in members only (checked on the server before serving).
const MEMBER_PAGES = new Set(["dashboard", "course", "support", "services", "security", "admin", "admin-security"]);
const ADMIN_PAGES = new Set(["admin", "admin-security"]);

// On HTTPS the "__Host-" prefix makes the browser enforce Secure, Path=/ and no
// Domain attribute, so the cookies cannot be set or overwritten by any other host.
const COOKIE_PREFIX = SECURE_COOKIES ? "__Host-" : "";
const ACCESS_COOKIE = `${COOKIE_PREFIX}tb_access`;
const REFRESH_COOKIE = `${COOKIE_PREFIX}tb_refresh`;
const DEVICE_COOKIE = `${COOKIE_PREFIX}tb_device`;
const DEVICE_MAX_AGE = 400 * 24 * 60 * 60; // browsers cap cookies at 400 days

// While the IP allowlist or country rules block a visitor, only these paths stay
// reachable, so an administrator (or an exempt user) can still log in; everyone
// else is refused by /api/login itself.
const LOGIN_FLOW = new Set(["/login.html", "/mfa.html", "/api/login", "/api/logout", "/api/mfa", "/api/mfa/verify", "/favicon.ico"]);

// Content Security Policy: only this site and the CDNs the pages actually use.
const CSP = [
  "default-src 'self'",
  "script-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com",
  "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
  "font-src 'self' https://fonts.gstatic.com data:",
  "img-src 'self' data: blob: https://images.unsplash.com",
  "media-src 'self' https://assets.mixkit.co",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "frame-ancestors 'none'",
].join("; ");
const REFRESH_MAX_AGE = 7 * 24 * 60 * 60; // 7 days
const MAX_BODY_BYTES = 64 * 1024; // 64 KB is plenty for auth payloads

function sendJson(res, status, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
  });
  res.end(body);
}

function parseCookies(req) {
  const header = req.headers.cookie;
  const jar = {};
  if (!header) return jar;
  for (const part of header.split(";")) {
    const eq = part.indexOf("=");
    if (eq === -1) continue;
    const key = part.slice(0, eq).trim();
    if (key) jar[key] = part.slice(eq + 1).trim();
  }
  return jar;
}

function readJsonBody(req, limit = MAX_BODY_BYTES) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on("data", (chunk) => {
      size += chunk.length;
      if (size > limit) {
        reject(new Error("payload too large"));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      try {
        const raw = Buffer.concat(chunks).toString("utf8");
        resolve(raw ? JSON.parse(raw) : {});
      } catch {
        reject(new Error("invalid json"));
      }
    });
    req.on("error", reject);
  });
}

// Number of reverse proxies in front of this server (e.g. ngrok -> Apache = 2).
// X-Forwarded-For is only read when the connection comes from a trusted proxy
// (TRUSTED_PROXIES, default loopback), and only trusted hops are skipped, so a
// visitor's own X-Forwarded-For entries are never used. 0 = no proxy.
const TRUST_PROXY = Math.max(0, Number(process.env.TRUST_PROXY) || 0);

function clientIp(req) {
  if (req.sec?.ip) return req.sec.ip;
  return access.resolveClientIp({ peer: req.socket.remoteAddress, forwardedFor: req.headers["x-forwarded-for"], trustProxy: TRUST_PROXY });
}

// "https" or "http" as the visitor used it. Behind a proxy, the last
// X-Forwarded-Proto value is the one the nearest trusted proxy saw.
function requestProto(req) {
  if (req.socket.encrypted) return "https";
  if (TRUST_PROXY > 0 && access.isTrustedProxy(req.socket.remoteAddress)) {
    const values = String(req.headers["x-forwarded-proto"] ?? "").split(",").map((v) => v.trim().toLowerCase()).filter(Boolean);
    if (values.length) return values.at(-1) === "https" ? "https" : "http";
  }
  return "http";
}

function hostnameOf(value) {
  const host = String(value ?? "").trim().toLowerCase();
  if (!host || host.length > 255) return "";
  if (host.startsWith("[")) return host.slice(0, host.indexOf("]") + 1);
  return host.replace(/:\d+$/, "");
}

function isAllowedHost(hostname) {
  return Boolean(hostname) && (BASE_HOSTS.has(hostname) || (access.accessState().policy.allowed_hosts ?? []).includes(hostname));
}

function isAllowedOrigin(origin) {
  try {
    const url = new URL(origin);
    if (SECURE_COOKIES && url.protocol !== "https:") return false;
    return isAllowedHost(url.hostname.toLowerCase());
  } catch {
    return false;
  }
}

function setSecurityHeaders(res, https) {
  const policy = access.accessState().policy;
  res.setHeader("content-security-policy", https ? `${CSP}; upgrade-insecure-requests` : CSP);
  res.setHeader("x-content-type-options", "nosniff");
  res.setHeader("x-frame-options", "DENY");
  res.setHeader("referrer-policy", "strict-origin-when-cross-origin");
  res.setHeader("permissions-policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()");
  res.setHeader("cross-origin-opener-policy", "same-origin");
  res.setHeader("x-permitted-cross-domain-policies", "none");
  if (https && policy.hsts) res.setHeader("strict-transport-security", "max-age=31536000; includeSubDomains");
}

// Adds a Set-Cookie header without replacing cookies set earlier in the request.
function appendCookie(res, value) {
  const current = res.getHeader("set-cookie");
  const list = current === undefined ? [] : Array.isArray(current) ? current : [String(current)];
  res.setHeader("set-cookie", [...list.filter((c) => !c.startsWith(value.split("=")[0] + "=")), value]);
}

function resolveStaticPath(pathname) {
  const relative = decodeURIComponent(pathname === "/" ? "/index.html" : pathname);
  const clean = normalize(relative).replace(/^([/\\])+/, "");
  if (!clean || clean.includes("..")) return null;

  const segments = clean.split(/[/\\]/);
  if (!PUBLIC_ENTRIES.has(segments[0])) return null;
  if (segments.some((segment) => segment.startsWith("."))) return null;
  if (segments.length > 1 && !["photos", "assets"].includes(segments[0])) return null;

  const filePath = join(ROOT, ...segments);
  if (!filePath.startsWith(ROOT.endsWith(sep) ? ROOT : ROOT + sep)) return null;
  return filePath;
}

async function serveStatic(res, pathname, method) {
  const filePath = resolveStaticPath(pathname);
  if (!filePath) {
    res.writeHead(404, { "content-type": "text/plain; charset=utf-8" });
    res.end("Not found");
    return;
  }

  try {
    const info = await stat(filePath);
    if (!info.isFile()) throw new Error("not a file");
    const body = await readFile(filePath);
    res.writeHead(200, {
      "content-type": MIME_TYPES[extname(filePath).toLowerCase()] ?? "application/octet-stream",
      "content-length": body.length,
    });
    res.end(method === "HEAD" ? undefined : body);
  } catch {
    res.writeHead(404, { "content-type": "text/plain; charset=utf-8" });
    res.end("Not found");
  }
}

async function handleThreatSearch(res, searchParams) {
  try {
    const { query, results, searchedAt } = await searchThreatIntel(searchParams.get("q"));
    sendJson(res, 200, { query, results, searchedAt });
  } catch (error) {
    const status = error instanceof ThreatSearchError ? error.status : 500;
    const message =
      error instanceof ThreatSearchError
        ? error.message
        : "Threat search failed unexpectedly. Please try again.";
    if (!(error instanceof ThreatSearchError)) console.error("[threat-search]", error);
    sendJson(res, status, { error: message });
  }
}

// --- Sessions (Supabase tokens in HttpOnly cookies) -----------------------

// The access token is short-lived (1 hour); the refresh token renews it.
// HttpOnly: JavaScript cannot read them. SameSite=Lax: blocks cross-site POSTs.
function cookie(name, value, maxAge) {
  return `${name}=${value}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${maxAge}${SECURE_COOKIES ? "; Secure" : ""}`;
}

function setSessionCookies(res, session) {
  appendCookie(res, cookie(ACCESS_COOKIE, session.access_token, session.expires_in ?? 3600));
  appendCookie(res, cookie(REFRESH_COOKIE, session.refresh_token, REFRESH_MAX_AGE));
}

function clearSessionCookies(res) {
  appendCookie(res, cookie(ACCESS_COOKIE, "", 0));
  appendCookie(res, cookie(REFRESH_COOKIE, "", 0));
}

// Reads the "aal" (assurance level) claim from a Supabase access token.
function tokenAal(accessToken) {
  try {
    return JSON.parse(Buffer.from(accessToken.split(".")[1], "base64url").toString("utf8")).aal ?? "aal1";
  } catch {
    return "aal1";
  }
}

function authInfo(user, accessToken, refreshToken) {
  return {
    user,
    accessToken,
    refreshToken,
    aal: tokenAal(accessToken),
    hasMfa: (user.factors ?? []).some((f) => f.status === "verified"),
  };
}

// Returns { user, accessToken, refreshToken, aal, hasMfa, sessionId } for a
// signed-in request, refreshing an expired access token when possible; otherwise
// null. The result is remembered for the rest of the request.
async function getAuth(req, res) {
  if (req.sec && "auth" in req.sec) return req.sec.auth;
  let auth = await readAuth(req, res);
  if (auth && req.sec) auth = await enforceSession(req, res, auth);
  if (req.sec) {
    req.sec.auth = auth;
    req.sec.userId = auth?.user.id ?? null;
  }
  return auth;
}

async function readAuth(req, res) {
  if (!isSupabaseConfigured()) return null;
  const jar = parseCookies(req);
  const accessToken = jar[ACCESS_COOKIE];
  const refreshToken = jar[REFRESH_COOKIE];

  if (accessToken) {
    const { data, error } = await authClient().auth.getUser(accessToken);
    if (!error && data.user) return authInfo(data.user, accessToken, refreshToken);
  }
  if (refreshToken) {
    const { data, error } = await authClient().auth.refreshSession({ refresh_token: refreshToken });
    if (!error && data.session) {
      setSessionCookies(res, data.session);
      return authInfo(data.user, data.session.access_token, data.session.refresh_token);
    }
  }
  return null;
}

// Session rules from the access policy: revoked by an admin, too old, or idle
// for too long ends the session (Supabase refresh token included).
async function enforceSession(req, res, auth) {
  const sec = req.sec;
  auth.sessionId = access.sessionIdOf(auth.accessToken);
  if (!access.accessState().enabled) return auth;
  if (!sec.device || sec.device.user_id !== auth.user.id) {
    sec.device = (await access.registerDevice(sec.deviceHash, deviceInfo(req, auth.user.id))) ?? sec.device;
  }
  const problem = await access.checkSession({
    sessionId: auth.sessionId,
    userId: auth.user.id,
    deviceId: sec.device?.id,
    ip: sec.ip,
    country: sec.country,
    userAgent: req.headers["user-agent"],
  });
  if (!problem) return auth;
  if (problem !== "session_revoked") await access.revokeSession(auth.sessionId, problem);
  clearSessionCookies(res);
  await logSecurityEvent({ userId: auth.user.id, event: problem, ip: sec.ip });
  return null;
}

function deviceInfo(req, userId = null) {
  return { userId, ip: req.sec?.ip, country: req.sec?.country, userAgent: req.headers["user-agent"] };
}

// Approved-device rule for signed-in areas. level: "member" | "admin"
function deviceProblem(req, level) {
  const state = access.accessState();
  if (!state.enabled || !access.deviceRequired(state.policy, level)) return null;
  return req.sec?.device?.status === "approved" ? null : "device_not_approved";
}

function normalizeEmail(email) {
  return String(email ?? "").trim().toLowerCase();
}

function isStrongPassword(password) {
  return typeof password === "string" && password.length >= MIN_PASSWORD && password.length <= 72;
}

function notConfigured(res) {
  return sendJson(res, 503, {
    error: "Accounts are not available yet: the server's Supabase keys are missing from .env.",
  });
}

// --- Auth routes ----------------------------------------------------------

async function handleSignup(req, res) {
  if (!isSupabaseConfigured()) return notConfigured(res);
  let body;
  try {
    body = await readJsonBody(req);
  } catch {
    return sendJson(res, 400, { error: "Invalid request body." });
  }

  const name = String(body.fullName ?? "").trim();
  const email = normalizeEmail(body.email);
  const phone = String(body.phone ?? "").trim();
  const org = String(body.org ?? "").trim();
  const service = String(body.service ?? "").trim();
  const password = String(body.password ?? "");
  const confirm = String(body.confirm ?? "");

  if (name.length < 2 || name.length > 120) return sendJson(res, 400, { error: "Please enter your full name." });
  if (!isValidEmail(email)) return sendJson(res, 400, { error: "Please enter a valid email address." });
  if (phone.length < 6 || phone.length > 30) return sendJson(res, 400, { error: "Please enter your phone number." });
  if (org.length < 2 || org.length > 120) return sendJson(res, 400, { error: "Please enter your organization." });
  if (!/^[a-z]{2,20}$/.test(service)) return sendJson(res, 400, { error: "Please choose a service." });
  if (!isStrongPassword(password)) {
    return sendJson(res, 400, { error: `Password must be at least ${MIN_PASSWORD} characters.` });
  }
  if (password !== confirm) return sendJson(res, 400, { error: "Passwords do not match." });

  const throttleKey = `${clientIp(req)}|signup`;
  if (isThrottled(throttleKey, 5, 15 * 60 * 1000)) {
    return sendJson(res, 429, { error: "Too many sign-ups from this network. Please try again later." });
  }

  // Supabase creates the (unconfirmed) user and a one-time token; we email the
  // link ourselves. The database trigger creates the profile and organization.
  const { data, error } = await adminClient().auth.admin.generateLink({
    type: "signup",
    email,
    password,
    options: { data: { full_name: name, phone, organization: org, service } },
  });
  if (error) {
    if (error.code === "email_exists" || error.status === 422) {
      return sendJson(res, 409, { error: "An account with this email already exists. Try logging in instead." });
    }
    if (error.code === "weak_password") {
      return sendJson(res, 400, { error: "This password is too weak. Please choose a longer, unique password." });
    }
    console.error("[auth] signup failed:", error.message);
    return sendJson(res, 502, { error: "We could not create your account right now. Please try again later." });
  }

  const confirmUrl = `${SITE_URL}/api/auth/confirm?type=signup&token_hash=${encodeURIComponent(data.properties.hashed_token)}`;
  try {
    await sendConfirmEmail({ to: email, confirmUrl, name });
  } catch (mailError) {
    console.error("[auth] failed to send confirmation email:", mailError.message);
    return sendJson(res, 502, { error: "Your account was created, but we could not send the confirmation email. Please contact support." });
  }

  await logSecurityEvent({ userId: data.user?.id, event: "signup", ip: clientIp(req) });
  console.log(`[auth] account created (awaiting confirmation): ${email}`);
  sendJson(res, 201, { ok: true, needsConfirmation: true });
}

// Opened from the confirmation email: verifies the token, signs the user in.
async function handleConfirm(req, res, searchParams) {
  const tokenHash = String(searchParams.get("token_hash") ?? "");
  const redirect = (location) => {
    res.writeHead(302, { location, "cache-control": "no-store" });
    res.end();
  };
  if (!isSupabaseConfigured() || !/^[A-Za-z0-9_-]{10,200}$/.test(tokenHash)) {
    return redirect("/login.html?confirm=invalid");
  }
  const { data, error } = await authClient().auth.verifyOtp({ type: "signup", token_hash: tokenHash });
  if (error || !data.session) return redirect("/login.html?confirm=invalid");

  setSessionCookies(res, data.session);
  await startSession(req, data.user, data.session, { alert: false });
  await logSecurityEvent({ userId: data.user.id, event: "email_confirmed", ip: clientIp(req) });
  redirect("/dashboard.html");
}

// Links a new login session to this device and location, and flags (and emails
// about) sign-ins from a device or country the account has not used before.
async function startSession(req, user, session, { alert = true } = {}) {
  if (!access.accessState().enabled || !req.sec) return;
  const sec = req.sec;
  sec.userId = user.id;
  sec.device = (await access.registerDevice(sec.deviceHash, deviceInfo(req, user.id))) ?? sec.device;
  const policy = access.accessState().policy;
  const unusual = alert && policy.login_alerts ? await access.unusualLogin({ userId: user.id, deviceId: sec.device?.id, country: sec.country }) : [];
  await access.recordSession({
    sessionId: access.sessionIdOf(session.access_token),
    userId: user.id,
    deviceId: sec.device?.id,
    ip: sec.ip,
    country: sec.country,
    userAgent: req.headers["user-agent"],
  });
  if (!unusual.length) return;
  const details = `${unusual.join(", ")} · device ${sec.deviceCode}${sec.country ? ` · ${sec.country}` : ""}`;
  await logSecurityEvent({ userId: user.id, event: "suspicious_login", ip: sec.ip, details });
  sendLoginAlertEmail({
    to: user.email,
    name: user.user_metadata?.full_name,
    reasons: unusual,
    ip: sec.ip,
    country: sec.country,
    userAgent: req.headers["user-agent"],
    when: new Date().toUTCString(),
    securityUrl: `${SITE_URL}/security.html`,
  }).catch((error) => console.error("[auth] login alert email failed:", error.message));
}

async function handleLogin(req, res) {
  if (!isSupabaseConfigured()) return notConfigured(res);
  let body;
  try {
    body = await readJsonBody(req);
  } catch {
    return sendJson(res, 400, { error: "Invalid request body." });
  }

  const email = normalizeEmail(body.email);
  const password = String(body.password ?? "");
  if (!isValidEmail(email) || !password || password.length > 72) {
    return sendJson(res, 400, { error: "Enter your email and password." });
  }

  const throttleKey = `${clientIp(req)}|${email}`;
  if (isThrottled(throttleKey)) {
    return sendJson(res, 429, {
      error: "Too many login attempts. Please wait a few minutes and try again.",
    });
  }
  // Account lockout: too many failures for this account from any IP address.
  const accountKey = `account|${email}`;
  if (failureCount(accountKey) >= ACCOUNT_LOCK_FAILURES) {
    return sendJson(res, 429, {
      error: "This account is temporarily locked after too many failed attempts. Please try again in 15 minutes or reset your password.",
    });
  }

  const { data, error } = await authClient().auth.signInWithPassword({ email, password });
  if (error || !data.session) {
    if (error?.code === "email_not_confirmed") {
      return sendJson(res, 403, { error: "Please confirm your email first — check your inbox for the link we sent." });
    }
    const failures = addFailure(accountKey, ACCOUNT_LOCK_MS);
    await logSecurityEvent({ event: "login_failed", ip: clientIp(req), details: email });
    if (failures === ACCOUNT_LOCK_FAILURES) {
      await logSecurityEvent({ event: "account_locked", ip: clientIp(req), details: email });
    }
    return sendJson(res, 401, { error: "Invalid email or password." });
  }

  // The visitor reached this page only because administrators and exempt users
  // may log in from restricted networks / countries: everyone else is turned away
  // here. An administrator must also finish MFA (next step) before the country
  // and allowlist rules stop applying to them.
  const restricted = req.sec?.restricted;
  const { exempt, admins } = access.accessState();
  const hasMfa = (data.user.factors ?? []).some((f) => f.status === "verified");
  const canPass = exempt.has(data.user.id) || (admins.has(data.user.id) && hasMfa);
  if (restricted && !canPass) {
    await adminClient().auth.admin.signOut(data.session.access_token, "local").catch(() => {});
    await logSecurityEvent({ userId: data.user.id, event: "login_blocked", ip: clientIp(req), details: restricted });
    req.sec.decision = "denied";
    req.sec.reason = restricted;
    const message = admins.has(data.user.id)
      ? "Administrators can sign in from a restricted network or country only with MFA. Turn on MFA from an allowed location first."
      : (access.DENY_MESSAGES[restricted] ?? "Access denied.");
    return sendJson(res, 403, { error: message });
  }

  clearAttempts(throttleKey);
  clearFailures(accountKey);
  setSessionCookies(res, data.session);
  await startSession(req, data.user, data.session);
  await logSecurityEvent({ userId: data.user.id, event: "login", ip: clientIp(req) });
  console.log(`[auth] login: ${email}`);
  sendJson(res, 200, { ok: true, mfaRequired: hasMfa, user: { name: data.user.user_metadata?.full_name ?? "" } });
}

async function handleLogout(req, res) {
  const accessToken = parseCookies(req)[ACCESS_COOKIE];
  if (accessToken && isSupabaseConfigured()) {
    const { data } = await authClient().auth.getUser(accessToken);
    // Revoke this session's refresh token on the Supabase side as well.
    await adminClient().auth.admin.signOut(accessToken, "local").catch(() => {});
    if (access.accessState().enabled) await access.revokeSession(access.sessionIdOf(accessToken), "logout").catch(() => {});
    if (data?.user) await logSecurityEvent({ userId: data.user.id, event: "logout", ip: clientIp(req) });
  }
  clearSessionCookies(res);
  sendJson(res, 200, { ok: true });
}

async function handleForgotPassword(req, res) {
  if (!isSupabaseConfigured()) return notConfigured(res);
  let body;
  try {
    body = await readJsonBody(req);
  } catch {
    return sendJson(res, 400, { error: "Invalid request body." });
  }

  const email = normalizeEmail(body.email);
  if (!isValidEmail(email)) {
    return sendJson(res, 400, { error: "Please enter a valid email address." });
  }

  const throttleKey = `${clientIp(req)}|forgot|${email}`;
  if (isThrottled(throttleKey, 5, 15 * 60 * 1000)) {
    return sendJson(res, 429, {
      error: "Too many reset requests. Please wait a few minutes and try again.",
    });
  }

  // Always answer success so the endpoint cannot be used to probe which
  // emails are registered — but only send an email when the account exists.
  const { data, error } = await adminClient().auth.admin.generateLink({ type: "recovery", email });
  if (!error && data?.properties?.hashed_token) {
    const resetUrl = `${SITE_URL}/reset-password.html?token_hash=${encodeURIComponent(data.properties.hashed_token)}`;
    try {
      await sendPasswordResetEmail({ to: email, resetUrl, name: data.user?.user_metadata?.full_name });
      await logSecurityEvent({ userId: data.user?.id, event: "password_reset_requested", ip: clientIp(req) });
      console.log(`[auth] reset email sent to ${email}`);
    } catch (mailError) {
      console.error("[auth] failed to send reset email:", mailError.message);
      return sendJson(res, 502, {
        error: "We could not send the reset email right now. Please try again later.",
      });
    }
  } else {
    console.log(`[auth] reset requested for unknown address (ignored): ${email}`);
  }
  sendJson(res, 200, { ok: true });
}

async function handleResetPassword(req, res) {
  if (!isSupabaseConfigured()) return notConfigured(res);
  let body;
  try {
    body = await readJsonBody(req);
  } catch {
    return sendJson(res, 400, { error: "Invalid request body." });
  }

  const tokenHash = String(body.token ?? "");
  const password = String(body.password ?? "");
  const confirm = String(body.confirm ?? "");

  if (!isStrongPassword(password)) {
    return sendJson(res, 400, { error: `Password must be at least ${MIN_PASSWORD} characters.` });
  }
  if (password !== confirm) return sendJson(res, 400, { error: "Passwords do not match." });

  const invalid = () =>
    sendJson(res, 400, { error: "This reset link is invalid or has expired. Please request a new one." });
  if (!/^[A-Za-z0-9_-]{10,200}$/.test(tokenHash)) return invalid();

  // The one-time token proves the user owns the email (single use, expires).
  const { data, error } = await authClient().auth.verifyOtp({ type: "recovery", token_hash: tokenHash });
  if (error || !data.user) return invalid();

  const { error: updateError } = await adminClient().auth.admin.updateUserById(data.user.id, { password });
  if (updateError) {
    if (updateError.code === "weak_password" || updateError.code === "same_password") {
      return sendJson(res, 400, { error: "Please choose a new, stronger password." });
    }
    console.error("[auth] password update failed:", updateError.message);
    return sendJson(res, 502, { error: "Could not save the new password. Please try again." });
  }

  // Sign the user out everywhere, including any stolen session.
  if (data.session) await adminClient().auth.admin.signOut(data.session.access_token, "global").catch(() => {});
  await logSecurityEvent({ userId: data.user.id, event: "password_reset", ip: clientIp(req) });
  console.log(`[auth] password reset completed for ${data.user.email}`);
  sendJson(res, 200, { ok: true });
}

async function handleNewsletter(req, res) {
  if (!isSupabaseConfigured()) return notConfigured(res);
  let body;
  try {
    body = await readJsonBody(req);
  } catch {
    return sendJson(res, 400, { error: "Invalid request body." });
  }
  const email = normalizeEmail(body.email);
  if (!isValidEmail(email)) {
    return sendJson(res, 400, { error: "Please enter a valid email address." });
  }
  if (isThrottled(`${clientIp(req)}|newsletter`, 10, 15 * 60 * 1000)) {
    return sendJson(res, 429, { error: "Too many requests. Please try again later." });
  }
  // Public (anon) insert: RLS allows subscribing but never reading the list.
  const { error } = await authClient().from("newsletter_subscribers").insert({ email });
  if (error && error.code !== "23505") {
    console.error("[newsletter]", error.message);
    return sendJson(res, 502, { error: "Could not subscribe right now. Please try again later." });
  }
  sendJson(res, 200, { ok: true, already: error?.code === "23505" });
}

// Runs a route from lib/api.mjs and turns its result (or HttpError) into JSON.
async function handleApi(req, res, url) {
  const found = findRoute(req.method, url.pathname);
  if (!found) return sendJson(res, 404, { error: "Not found." });
  if (found.methodNotAllowed) return sendJson(res, 405, { error: "Method not allowed." });
  if (!isSupabaseConfigured()) return notConfigured(res);

  const auth = await getAuth(req, res);
  const level = found.route.access === "admin" ? "admin" : auth && found.route.access !== "public" ? "member" : null;
  const problem = level && deviceProblem(req, level);
  if (problem) return deny(req, res, problem, 403);

  const ctx = {
    auth,
    ip: clientIp(req),
    access: req.sec,
    request: req,
    siteUrl: SITE_URL,
    query: url.searchParams,
    params: found.params,
    body: async () => {
      try {
        return await readJsonBody(req, bodyLimitFor(found) ?? MAX_BODY_BYTES);
      } catch (error) {
        throw new HttpError(error.message === "payload too large" ? 413 : 400, error.message === "payload too large" ? "The upload is too large." : "Invalid request body.");
      }
    },
    setSession: (session) => setSessionCookies(res, session),
    clearSession: () => clearSessionCookies(res),
  };
  try {
    const result = await runRoute(found, ctx);
    if (result?.redirect) {
      res.writeHead(302, { location: result.redirect, "cache-control": "no-store" });
      return res.end();
    }
    sendJson(res, 200, result ?? { ok: true });
  } catch (error) {
    if (error instanceof HttpError) return sendJson(res, error.status, { error: error.message });
    console.error("[api]", url.pathname, error);
    sendJson(res, 500, { error: "Something went wrong. Please try again." });
  }
}

const POST_ROUTES = {
  "/api/signup": handleSignup,
  "/api/login": handleLogin,
  "/api/logout": handleLogout,
  "/api/forgot-password": handleForgotPassword,
  "/api/reset-password": handleResetPassword,
  "/api/newsletter": handleNewsletter,
};

// --- Access gate: runs before every page, file and API route ----------------

function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
}

// Refuses the request (JSON for the API, a small self-contained page otherwise).
function deny(req, res, reason, status = 403) {
  const sec = req.sec ?? {};
  sec.decision = "denied";
  sec.reason = reason;
  sec.mechanism ??= reason === "host_not_allowed" ? "host" : reason === "origin_not_allowed" ? "origin" : reason.startsWith("device_") ? "device" : reason === "mac_blocked" ? "mac" : null;
  const message = access.DENY_MESSAGES[reason] ?? "Access denied.";
  if (sec.path?.startsWith("/api/")) return sendJson(res, status, { error: message, reason });
  const showDevice = reason.startsWith("device_");
  const adminLogin = ["ip_not_allowlisted", "country_blocked", "country_unknown"].includes(reason);
  if (reason === "login_required") {
    const body = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta http-equiv="refresh" content="0;url=/login.html"><title>Log in</title></head><body><a href="/login.html">Log in</a></body></html>`;
    res.writeHead(401, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" });
    return res.end(req.method === "HEAD" ? undefined : body);
  }
  const body = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex"><title>Access denied | ThinkBig Lin Cyber</title>
<style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0b1220;color:#e2e8f0;font:15px/1.6 system-ui,sans-serif;padding:16px}
main{max-width:30rem;background:#111a2e;border:1px solid #22304d;border-radius:16px;padding:32px}h1{color:#fff;font-size:22px;margin:0 0 8px}
p{color:#cbd5e1;margin:0 0 12px}dl{display:grid;grid-template-columns:auto 1fr;gap:4px 16px;margin:20px 0 0;font:13px ui-monospace,monospace}
dt{color:#94a3b8}dd{margin:0;color:#7dd3fc;word-break:break-all}.k{color:#38bdf8;font-weight:700;letter-spacing:2px;font-size:12px}</style></head>
<body><main><p class="k">THINKBIG LIN CYBER · ${status}</p><h1>Access denied</h1><p>${escapeHtml(message)}</p>
${showDevice ? "<p>Give the device code below to an administrator so they can approve this device, then reload this page.</p>" : "<p>If you believe this is a mistake, contact the site administrator with the details below.</p>"}
<dl><dt>Reason</dt><dd>${escapeHtml(reason)}</dd><dt>Your IP</dt><dd>${escapeHtml(sec.ip ?? "unknown")}</dd>
<dt>Country</dt><dd>${escapeHtml(sec.country ?? "unknown")}</dd>${sec.mac ? `<dt>MAC address</dt><dd>${escapeHtml(sec.mac.toUpperCase())}</dd>` : ""}<dt>Device code</dt><dd>${escapeHtml(sec.deviceCode ?? "—")}</dd>
<dt>Time</dt><dd>${new Date().toISOString()}</dd></dl>${adminLogin ? `<p style="margin:20px 0 0;font-size:13px"><a href="/login.html" style="color:#38bdf8">Site administrator? Log in</a></p>` : ""}</main></body></html>`;
  res.writeHead(status, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" });
  res.end(req.method === "HEAD" ? undefined : body);
}

function isStaticAsset(path) {
  return path.startsWith("/assets/") || path.startsWith("/photos/") || path === "/favicon.ico";
}

// One access-log row per page / API request (and every denied request).
// Only the path is stored: never the query string, cookies or request body.
function logRequest(req, res) {
  const sec = req.sec;
  if (!sec || (sec.decision !== "denied" && isStaticAsset(sec.path))) return;
  access.logAccess({
    ip: sec.ip,
    country: sec.country,
    method: req.method,
    host: sec.host,
    path: sec.path,
    userAgent: req.headers["user-agent"],
    deviceCode: sec.deviceCode,
    userId: sec.userId,
    decision: sec.decision ?? "allowed",
    reason: sec.reason ?? null,
    status: res.statusCode,
    mechanism: sec.mechanism ?? null,
    policyId: sec.policyId ?? null,
    linkId: sec.linkId ?? null,
    countrySource: sec.countrySource ?? null,
    mac: sec.mac ?? null,
  });
}

// Returns true when the request has been answered (redirected or refused).
async function gate(req, res) {
  await access.ready();
  const state = access.accessState();
  let path = "/";
  try {
    path = new URL(req.url ?? "/", "http://gate.invalid").pathname;
  } catch {}

  const jar = parseCookies(req);
  let deviceToken = jar[DEVICE_COOKIE];
  if (!access.validDeviceToken(deviceToken)) {
    deviceToken = access.newDeviceToken();
    appendCookie(res, `${DEVICE_COOKIE}=${deviceToken}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${DEVICE_MAX_AGE}${SECURE_COOKIES ? "; Secure" : ""}`);
  }
  const deviceHash = access.hashToken(deviceToken);
  const proto = requestProto(req);
  const ip = clientIp(req);
  const geo = urlSecurity.resolveCountry(req, ip, { trustProxy: TRUST_PROXY });
  const sec = (req.sec = {
    ip,
    country: geo.country,
    countrySource: geo.source,
    host: hostnameOf(req.headers.host),
    proto,
    path,
    deviceHash,
    deviceCode: access.deviceCodeFor(deviceHash),
    device: null,
    userId: null,
  });
  setSecurityHeaders(res, proto === "https");
  res.on("finish", () => logRequest(req, res));

  // 1. Only the site's own domain names (no raw IPs or foreign domains).
  if (!isAllowedHost(sec.host)) {
    deny(req, res, "host_not_allowed", 421);
    return true;
  }
  // 2. HTTPS only (pages and API alike).
  if (SECURE_COOKIES && state.policy.force_https && proto !== "https") {
    sec.decision = "denied";
    sec.reason = "https_redirect";
    res.writeHead(308, { location: `https://${sec.host}${req.url ?? "/"}`, "cache-control": "no-store" });
    res.end();
    return true;
  }
  // 2b. URL parameter hygiene (lib/url-params.mjs): malformed encoding, duplicates,
  // control characters, over-long queries and credentials in the URL are refused
  // before any rule, database lookup or handler sees them.
  const badQuery = urlParams.inspectQuery(req.url);
  if (badQuery) {
    sec.mechanism = badQuery.mechanism;
    deny(req, res, badQuery.reason, badQuery.status);
    return true;
  }
  if (urlParams.SENSITIVE_URL_PATHS.has(path)) {
    // One-time secrets in this URL: never cache it, never leak it in a Referer.
    res.setHeader("cache-control", "no-store");
    res.setHeader("referrer-policy", "no-referrer");
  }
  // 3. State-changing requests must come from this site's own pages.
  if (!["GET", "HEAD", "OPTIONS"].includes(req.method ?? "GET") && req.headers.origin && !isAllowedOrigin(req.headers.origin)) {
    deny(req, res, "origin_not_allowed", 403);
    return true;
  }
  if (state.enabled) {
    // 4. Site-wide IP, country and device rules.
    sec.device = await access.findDevice(deviceHash);
    let decision = access.evaluateAccess(state, { ip: sec.ip, country: sec.country, device: sec.device });
    if (!decision.allow && decision.exemptable && (state.exempt.size > 0 || state.admins.size > 0)) {
      const auth = await getAuth(req, res);
      if (auth) {
        const who = { ip: sec.ip, country: sec.country, device: sec.device, userId: auth.user.id, mfa: auth.aal === "aal2" };
        decision = access.evaluateAccess(state, who);
      }
      if (!decision.allow && (LOGIN_FLOW.has(path) || path.startsWith("/assets/"))) {
        sec.restricted = decision.reason;
        decision = { allow: true, reason: "login_flow" };
      }
    }
    if (!decision.allow) {
      // Record unknown devices so an admin can approve them by their code.
      if (decision.reason === "device_not_approved" && !sec.device) {
        sec.device = await access.registerDevice(deviceHash, deviceInfo(req));
      }
      sec.mechanism = decision.reason.startsWith("device") ? "device" : decision.reason.startsWith("country") ? "geo" : "ip";
      deny(req, res, decision.reason, decision.status);
      return true;
    }
    sec.reason = decision.reason;
    access.touchDevice(sec.device, sec.ip, sec.country);
  }

  // 5. Per-URL policies, signed links and encrypted parameters (lib/url-security.mjs).
  const refused = await urlSecurity.guard(req, sec, { getAuth: () => getAuth(req, res) });
  if (refused) {
    deny(req, res, refused.reason, refused.status);
    return true;
  }
  // 6. Strict per-endpoint parameter allowlist, on the verified / decrypted URL.
  const finalUrl = new URL(req.url ?? "/", "http://gate.invalid");
  const badParam = urlParams.checkSchema(finalUrl.pathname, finalUrl.searchParams);
  if (badParam) {
    sec.mechanism = badParam.mechanism;
    deny(req, res, badParam.reason, badParam.status);
    return true;
  }
  return false;
}

// GET /secure/report?ref=<encrypted report id>&lid&exp&kid&sig
// Only reachable through a signed link created by an admin: the gate has already
// checked the signature, expiry, revocation / one-time use and the URL policy, and
// decrypted "ref". Redirects to a 60-second private storage URL.
async function handleSecureReport(req, res) {
  if (req.method !== "GET" && req.method !== "HEAD") {
    res.writeHead(405, { "content-type": "text/plain; charset=utf-8", allow: "GET, HEAD" });
    return res.end("Method not allowed");
  }
  const reportId = req.sec?.params?.ref;
  if (!req.sec?.linkId || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(reportId ?? "")) {
    return deny(req, res, "signature_required", 403);
  }
  if (!isSupabaseConfigured()) return notConfigured(res);
  const { data: report } = await adminClient().from("reports").select("file_path").eq("id", reportId).maybeSingle();
  if (!report) {
    res.writeHead(404, { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" });
    return res.end("This report no longer exists.");
  }
  const { data, error } = await adminClient().storage.from("reports").createSignedUrl(report.file_path, 60);
  if (error || !data?.signedUrl) {
    res.writeHead(404, { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" });
    return res.end("The report file is not available.");
  }
  await logSecurityEvent({ event: "report_link_used", ip: req.sec.ip, details: `link ${req.sec.linkId} · report ${reportId}` });
  res.writeHead(302, { location: data.signedUrl, "cache-control": "no-store", "referrer-policy": "no-referrer" });
  res.end();
}

const server = createServer(async (req, res) => {
  try {
    if (await gate(req, res)) return;
    await handleRequest(req, res);
  } catch (error) {
    console.error("[server]", req.method, req.sec?.path ?? "?", error); // path only: queries can carry tokens
    if (!res.headersSent) sendJson(res, 500, { error: "Something went wrong. Please try again." });
    else res.end();
  }
});

async function handleRequest(req, res) {
  const url = new URL(req.url ?? "/", "http://localhost");

  if (url.pathname === "/api/threat-search") {
    if (req.method !== "GET") {
      res.writeHead(405, { "content-type": "application/json; charset=utf-8", allow: "GET" });
      res.end(JSON.stringify({ error: "Use GET for threat search." }));
      return;
    }
    await handleThreatSearch(res, url.searchParams);
    return;
  }

  if (url.pathname === "/secure/report") {
    await handleSecureReport(req, res);
    return;
  }

  if (url.pathname === "/api/auth/confirm") {
    if (req.method !== "GET") {
      res.writeHead(405, { "content-type": "application/json; charset=utf-8", allow: "GET" });
      res.end(JSON.stringify({ error: "Use GET for this route." }));
      return;
    }
    await handleConfirm(req, res, url.searchParams);
    return;
  }

  const postHandler = POST_ROUTES[url.pathname];
  if (postHandler) {
    if (req.method !== "POST") {
      res.writeHead(405, { "content-type": "application/json; charset=utf-8", allow: "POST" });
      res.end(JSON.stringify({ error: "Use POST for this route." }));
      return;
    }
    await postHandler(req, res);
    return;
  }

  if (url.pathname.startsWith("/api/")) {
    await handleApi(req, res, url);
    return;
  }

  // Member pages: log in first, and enter the MFA code when MFA is on.
  const page = url.pathname.replace(/^\//, "").replace(/\.html$/, "");
  if (MEMBER_PAGES.has(page) || page === "mfa") {
    const auth = await getAuth(req, res);
    const next = encodeURIComponent(page === "course" ? "courses" : page);
    const go = (location) => {
      res.writeHead(302, { location, "cache-control": "no-store" });
      res.end();
    };
    if (!auth) return go(`/login.html?next=${next}`);
    if (page !== "mfa" && auth.hasMfa && auth.aal !== "aal2") return go(`/mfa.html?next=${next}`);
    const problem = page !== "mfa" && deviceProblem(req, ADMIN_PAGES.has(page) ? "admin" : "member");
    if (problem) return deny(req, res, problem, 403);
  }

  if (req.method === "GET" || req.method === "HEAD") {
    await serveStatic(res, url.pathname, req.method);
    return;
  }

  res.writeHead(405, { "content-type": "text/plain; charset=utf-8", allow: "GET, HEAD" });
  res.end("Method not allowed");
}

// If the port is busy (e.g. another project's dev server), try the next ones.
// A local SITE_URL follows the port actually used, so email links stay correct.
let currentPort = PORT;
let portTries = 0;

server.on("error", (error) => {
  if (error.code === "EADDRINUSE" && portTries < 20) {
    portTries++;
    console.warn(`[setup] Port ${currentPort} is busy, trying ${currentPort + 1}…`);
    currentPort++;
    server.listen(currentPort, HOST);
    return;
  }
  console.error(`[setup] Could not start the server: ${error.message}`);
  process.exit(1);
});

server.on("listening", () => {
  if (currentPort !== PORT && /^http:\/\/(localhost|127\.0\.0\.1):\d+$/.test(SITE_URL)) {
    SITE_URL = SITE_URL.replace(/:\d+$/, `:${currentPort}`);
  }
  console.log(`ThinkBig Lin Cyber site running at ${SITE_URL} (listening on ${HOST ?? "all interfaces"}:${currentPort})`);
  if (!isSupabaseConfigured()) {
    console.warn("[setup] Supabase keys missing in .env — accounts are disabled until you add them.");
    return;
  }
  adminClient()
    .from("services")
    .select("id")
    .limit(1)
    .then(({ error }) => {
      if (error) console.warn("[setup] Database not ready — run the SQL files in supabase/ (see supabase/README.md), then `npm run check`.");
    });
});

access.startAccessControl();
urlSecurity.startUrlSecurity();
server.listen(currentPort, HOST);
