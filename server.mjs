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
const { clearAttempts, isThrottled } = await import("./lib/rate-limit.mjs");
const { isValidEmail, sendConfirmEmail, sendPasswordResetEmail } = await import("./lib/mailer.mjs");
const { HttpError, bodyLimitFor, findRoute, runRoute } = await import("./lib/api.mjs");
await import("./lib/api-content.mjs"); // registers the content, quiz, event and notification routes

const PORT = Number(process.env.PORT) || 3000;
// Links in emails are built from SITE_URL, never from the request's Host header
// (a forged Host header could otherwise send users to an attacker's site).
let SITE_URL = (process.env.SITE_URL || `http://localhost:${PORT}`).replace(/\/+$/, "");
const SECURE_COOKIES = SITE_URL.startsWith("https://");
const MIN_PASSWORD = 12;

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
  "assets",
  "photos",
]);

// Pages for signed-in members only (checked on the server before serving).
const MEMBER_PAGES = new Set(["dashboard", "course", "support", "services", "security", "admin"]);

const ACCESS_COOKIE = "tb_access";
const REFRESH_COOKIE = "tb_refresh";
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

function clientIp(req) {
  return req.socket.remoteAddress ?? "unknown";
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
  res.setHeader("set-cookie", [
    cookie(ACCESS_COOKIE, session.access_token, session.expires_in ?? 3600),
    cookie(REFRESH_COOKIE, session.refresh_token, REFRESH_MAX_AGE),
  ]);
}

function clearSessionCookies(res) {
  res.setHeader("set-cookie", [cookie(ACCESS_COOKIE, "", 0), cookie(REFRESH_COOKIE, "", 0)]);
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

// Returns { user, accessToken, refreshToken, aal, hasMfa } for a signed-in
// request, refreshing an expired access token when possible; otherwise null.
async function getAuth(req, res) {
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
  await logSecurityEvent({ userId: data.user.id, event: "email_confirmed", ip: clientIp(req) });
  redirect("/dashboard.html");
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

  const { data, error } = await authClient().auth.signInWithPassword({ email, password });
  if (error || !data.session) {
    if (error?.code === "email_not_confirmed") {
      return sendJson(res, 403, { error: "Please confirm your email first — check your inbox for the link we sent." });
    }
    await logSecurityEvent({ event: "login_failed", ip: clientIp(req), details: email });
    return sendJson(res, 401, { error: "Invalid email or password." });
  }

  clearAttempts(throttleKey);
  setSessionCookies(res, data.session);
  await logSecurityEvent({ userId: data.user.id, event: "login", ip: clientIp(req) });
  console.log(`[auth] login: ${email}`);
  const mfaRequired = (data.user.factors ?? []).some((f) => f.status === "verified");
  sendJson(res, 200, { ok: true, mfaRequired, user: { name: data.user.user_metadata?.full_name ?? "" } });
}

async function handleLogout(req, res) {
  const accessToken = parseCookies(req)[ACCESS_COOKIE];
  if (accessToken && isSupabaseConfigured()) {
    const { data } = await authClient().auth.getUser(accessToken);
    // Revoke this session's refresh token on the Supabase side as well.
    await adminClient().auth.admin.signOut(accessToken, "local").catch(() => {});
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

  const ctx = {
    auth: await getAuth(req, res),
    ip: clientIp(req),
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

const server = createServer(async (req, res) => {
  const url = new URL(req.url ?? "/", `http://${req.headers.host ?? "localhost"}`);

  if (url.pathname === "/api/threat-search") {
    if (req.method !== "GET") {
      res.writeHead(405, { "content-type": "application/json; charset=utf-8", allow: "GET" });
      res.end(JSON.stringify({ error: "Use GET for threat search." }));
      return;
    }
    await handleThreatSearch(res, url.searchParams);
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
  }

  if (req.method === "GET" || req.method === "HEAD") {
    await serveStatic(res, url.pathname, req.method);
    return;
  }

  res.writeHead(405, { "content-type": "text/plain; charset=utf-8", allow: "GET, HEAD" });
  res.end("Method not allowed");
});

// If the port is busy (e.g. another project's dev server), try the next ones.
// A local SITE_URL follows the port actually used, so email links stay correct.
let currentPort = PORT;
let portTries = 0;

server.on("error", (error) => {
  if (error.code === "EADDRINUSE" && portTries < 20) {
    portTries++;
    console.warn(`[setup] Port ${currentPort} is busy, trying ${currentPort + 1}…`);
    currentPort++;
    server.listen(currentPort);
    return;
  }
  console.error(`[setup] Could not start the server: ${error.message}`);
  process.exit(1);
});

server.on("listening", () => {
  if (currentPort !== PORT && /^http:\/\/(localhost|127\.0\.0\.1):\d+$/.test(SITE_URL)) {
    SITE_URL = SITE_URL.replace(/:\d+$/, `:${currentPort}`);
  }
  console.log(`ThinkBig Lin Cyber site running at ${SITE_URL}`);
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

server.listen(currentPort);
