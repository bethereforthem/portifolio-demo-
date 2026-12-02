// JSON API for the ThinkBig Lin Cyber platform modules:
// learning, courses, support, company services, MFA, profile and admin.
//
// Access levels
//   public   – anyone; reads public data with the publishable key (RLS applies)
//   optional – like public, but uses the user's token when signed in
//   session  – signed in, MFA not required yet (used by the MFA routes)
//   user     – signed in, and at aal2 when the user has turned on MFA
//   admin    – user + role "admin" + aal2 (admins must use MFA)
//
// User actions run with the user's own token, so Row Level Security decides
// what they can read and write. The secret-key client is used only for trusted
// steps after the server has checked permissions (progress, files, admin work).
import { randomUUID } from "node:crypto";

import { adminClient, authClient, logSecurityEvent, userClient } from "./supabase.mjs";
import { forgetSession, loadAccessState } from "./access-control.mjs";
import { isThrottled } from "./rate-limit.mjs";

export class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

// --- Validation helpers -----------------------------------------------------

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const ROLES = ["learner", "client", "expert", "trainer", "admin"];
const LEVELS = ["beginner", "intermediate", "advanced"];
const CATEGORIES = ["account_hacked", "phishing", "malware", "data_leak", "network", "fraud", "other"];
const SEVERITIES = ["low", "medium", "high"];
const REQUEST_STATUSES = ["new", "quoted", "in_progress", "done"];

function text(value, name, min, max) {
  const v = String(value ?? "").trim();
  if (v.length < min || v.length > max) {
    throw new HttpError(400, `${name} must be ${min}–${max} characters.`);
  }
  return v;
}

function optionalText(value, name, max) {
  const v = String(value ?? "").trim();
  if (v.length > max) throw new HttpError(400, `${name} must be at most ${max} characters.`);
  return v || null;
}

function oneOf(value, list, name) {
  if (!list.includes(value)) throw new HttpError(400, `Please choose a valid ${name}.`);
  return value;
}

function uuid(value, name = "id") {
  if (!UUID.test(String(value ?? ""))) throw new HttpError(400, `Invalid ${name}.`);
  return String(value);
}

function intIn(value, min, max, name) {
  const n = Number(value);
  if (!Number.isInteger(n) || n < min || n > max) throw new HttpError(400, `${name} must be a whole number from ${min} to ${max}.`);
  return n;
}

function must({ data, error }, message = "The request could not be completed.") {
  if (error) {
    if (error.code === "42501") throw new HttpError(403, "You do not have permission to do this.");
    if (error.code === "23505") throw new HttpError(409, "This already exists.");
    // Business-rule errors raised by our database functions carry a readable message.
    if (error.code === "P0001") throw new HttpError(400, error.message);
    if (error.code === "P0002") throw new HttpError(404, error.message);
    console.error("[api]", error.message);
    throw new HttpError(502, message);
  }
  return data;
}

function throttle(ctx, action, max, windowMs) {
  if (isThrottled(`${ctx.auth?.user?.id ?? ctx.ip}|${action}`, max, windowMs)) {
    throw new HttpError(429, "Too many requests. Please wait a few minutes and try again.");
  }
}

// --- Uploads (JSON base64; file type checked from the bytes, not the name) ---

const SIGNATURES = {
  pdf: { type: "application/pdf", bytes: [0x25, 0x50, 0x44, 0x46] },
  png: { type: "image/png", bytes: [0x89, 0x50, 0x4e, 0x47] },
  jpg: { type: "image/jpeg", bytes: [0xff, 0xd8, 0xff] },
};

function parseUpload(file, allowed, maxBytes) {
  if (!file || typeof file.data !== "string") throw new HttpError(400, "File is missing.");
  const base64 = file.data.replace(/^data:[^;]+;base64,/, "");
  if (!/^[A-Za-z0-9+/=\s]+$/.test(base64)) throw new HttpError(400, "File could not be read.");
  const buffer = Buffer.from(base64, "base64");
  if (buffer.length === 0) throw new HttpError(400, "File is empty.");
  if (buffer.length > maxBytes) throw new HttpError(413, `File is too large (max ${Math.round(maxBytes / 1048576)} MB).`);
  for (const ext of allowed) {
    const sig = SIGNATURES[ext];
    if (sig.bytes.every((b, i) => buffer[i] === b)) return { buffer, ext, contentType: sig.type };
  }
  throw new HttpError(415, `Only these file types are allowed: ${allowed.join(", ").toUpperCase()}.`);
}

async function upload(bucket, path, file) {
  const { error } = await adminClient().storage.from(bucket).upload(path, file.buffer, {
    contentType: file.contentType,
    upsert: false,
  });
  if (error) {
    console.error("[upload]", error.message);
    throw new HttpError(502, "The file could not be saved. Please try again.");
  }
  return path;
}

async function signedUrl(bucket, path, seconds = 120) {
  const { data, error } = await adminClient().storage.from(bucket).createSignedUrl(path, seconds);
  if (error || !data?.signedUrl) throw new HttpError(404, "File not found.");
  return data.signedUrl;
}

// --- Context helpers ------------------------------------------------------------

async function myProfile(ctx) {
  ctx._profile ??= must(
    await adminClient()
      .from("profiles")
      .select("id, full_name, phone, role, organization_id, created_at")
      .eq("id", ctx.auth.user.id)
      .maybeSingle(),
  );
  if (!ctx._profile) throw new HttpError(403, "Your profile was not found.");
  return ctx._profile;
}

async function namesFor(ids) {
  const unique = [...new Set(ids.filter(Boolean))];
  if (!unique.length) return {};
  const rows = must(await adminClient().from("profiles").select("id, full_name, role").in("id", unique));
  return Object.fromEntries(rows.map((r) => [r.id, { name: r.full_name, role: r.role }]));
}

// A Supabase client holding the user's session (needed for the MFA calls).
async function sessionClient(ctx) {
  const client = authClient();
  const { error } = await client.auth.setSession({
    access_token: ctx.auth.accessToken,
    refresh_token: ctx.auth.refreshToken,
  });
  if (error) throw new HttpError(401, "Your session has expired. Please log in again.");
  return client;
}

const log = (ctx, event, details = null) =>
  logSecurityEvent({ userId: ctx.auth?.user?.id ?? null, event, ip: ctx.ip, details });

// --- Routes ---------------------------------------------------------------------

const routes = [];
const route = (method, path, access, handler, bodyLimit) => {
  const keys = [];
  const pattern = new RegExp(
    "^" + path.replace(/:(\w+)/g, (_, k) => (keys.push(k), "([^/]+)")) + "$",
  );
  routes.push({ method, pattern, keys, access, handler, bodyLimit });
};

// ===== Profile and account ======================================================

route("GET", "/api/me", "user", async (ctx) => {
  const db = userClient(ctx.auth.accessToken);
  const profile = must(
    await db
      .from("profiles")
      .select("full_name, phone, role, created_at, organization_id, organization:organizations(name)")
      .eq("id", ctx.auth.user.id)
      .maybeSingle(),
    "Could not load your profile.",
  );
  if (!profile) throw new HttpError(403, "Profile not available.");
  const expert = must(await db.from("expert_profiles").select("is_verified").eq("user_id", ctx.auth.user.id).maybeSingle());
  const requests = must(
    await db
      .from("service_requests")
      .select("status, created_at, service:services(name)")
      .order("created_at", { ascending: false })
      .limit(1),
  );
  return {
    user: {
      id: ctx.auth.user.id,
      name: profile.full_name,
      email: ctx.auth.user.email,
      phone: profile.phone,
      org: profile.organization?.name ?? null,
      hasOrg: Boolean(profile.organization_id),
      role: profile.role,
      verifiedExpert: Boolean(expert?.is_verified),
      service: requests[0]?.service?.name ?? null,
      serviceStatus: requests[0]?.status ?? null,
      createdAt: profile.created_at,
      mfa: { enabled: ctx.auth.hasMfa, level: ctx.auth.aal },
    },
  };
});

route("PATCH", "/api/me", "user", async (ctx) => {
  const body = await ctx.body();
  const fullName = text(body.fullName, "Full name", 2, 120);
  const phone = optionalText(body.phone, "Phone", 30);
  const db = userClient(ctx.auth.accessToken);
  must(await db.from("profiles").update({ full_name: fullName, phone }).eq("id", ctx.auth.user.id));

  // Adding an organization (once) turns a learner into a company client.
  const orgName = optionalText(body.organization, "Organization", 120);
  const profile = await myProfile(ctx);
  if (orgName && !profile.organization_id) {
    if (orgName.length < 2) throw new HttpError(400, "Organization must be at least 2 characters.");
    const admin = adminClient();
    const org = must(await admin.from("organizations").insert({ name: orgName }).select("id").single());
    must(
      await admin
        .from("profiles")
        .update({ organization_id: org.id, role: profile.role === "learner" ? "client" : profile.role })
        .eq("id", profile.id),
    );
  }
  await log(ctx, "profile_updated");
  return { ok: true };
});

route("POST", "/api/password", "user", async (ctx) => {
  const body = await ctx.body();
  throttle(ctx, "password", 5, 15 * 60 * 1000);
  const current = String(body.current ?? "");
  const password = String(body.password ?? "");
  if (password.length < 12 || password.length > 72) throw new HttpError(400, "New password must be at least 12 characters.");
  if (password !== String(body.confirm ?? "")) throw new HttpError(400, "Passwords do not match.");

  // Re-check the current password before changing it.
  const { error } = await authClient().auth.signInWithPassword({ email: ctx.auth.user.email, password: current });
  if (error) {
    await log(ctx, "password_change_failed");
    throw new HttpError(400, "Your current password is not correct.");
  }
  // Changing it through the user's own session keeps this device signed in;
  // Supabase signs out all other sessions.
  const client = await sessionClient(ctx);
  const { error: updateError } = await client.auth.updateUser({ password });
  if (updateError) {
    if (updateError.code === "same_password") throw new HttpError(400, "The new password must be different from the current one.");
    if (updateError.code === "reauthentication_needed") throw new HttpError(400, "Please log out and in again, then change your password.");
    throw new HttpError(400, "Please choose a new, stronger password.");
  }
  await log(ctx, "password_changed");
  return { ok: true };
});

route("POST", "/api/logout-all", "session", async (ctx) => {
  await adminClient().auth.admin.signOut(ctx.auth.accessToken, "global").catch(() => {});
  await adminClient()
    .from("access_sessions")
    .update({ revoked_at: new Date().toISOString(), revoke_reason: "logout_all" })
    .eq("user_id", ctx.auth.user.id)
    .is("revoked_at", null);
  forgetSession();
  await log(ctx, "logout_all_devices");
  ctx.clearSession();
  return { ok: true };
});

route("GET", "/api/security-log", "user", async (ctx) => {
  const rows = must(
    await userClient(ctx.auth.accessToken)
      .from("security_logs")
      .select("event, ip_address, created_at")
      .order("created_at", { ascending: false })
      .limit(25),
  );
  return { events: rows };
});

// ===== MFA (TOTP) ===============================================================

route("GET", "/api/mfa", "session", async (ctx) => ({
  enabled: ctx.auth.hasMfa,
  level: ctx.auth.aal,
  factors: (ctx.auth.user.factors ?? [])
    .filter((f) => f.status === "verified" && f.factor_type === "totp")
    .map((f) => ({ id: f.id, name: f.friendly_name, createdAt: f.created_at })),
}));

route("POST", "/api/mfa/enroll", "session", async (ctx) => {
  if (ctx.auth.hasMfa && ctx.auth.aal !== "aal2") throw new HttpError(401, "mfa_required");
  throttle(ctx, "mfa-enroll", 10, 15 * 60 * 1000);
  const client = await sessionClient(ctx);
  // Remove unfinished set-ups before starting a new one.
  for (const f of ctx.auth.user.factors ?? []) {
    if (f.status !== "verified") await client.auth.mfa.unenroll({ factorId: f.id }).catch(() => {});
  }
  const count = (ctx.auth.user.factors ?? []).filter((f) => f.status === "verified").length;
  const { data, error } = await client.auth.mfa.enroll({
    factorType: "totp",
    friendlyName: `Authenticator ${count + 1} (${new Date().toISOString().slice(0, 16)})`,
  });
  if (error) {
    console.error("[mfa] enroll failed:", error.message);
    throw new HttpError(502, "Could not start MFA set-up. Make sure TOTP MFA is enabled in Supabase.");
  }
  return { factorId: data.id, qr: data.totp.qr_code, secret: data.totp.secret };
});

route("POST", "/api/mfa/verify", "session", async (ctx) => {
  const body = await ctx.body();
  throttle(ctx, "mfa-verify", 8, 10 * 60 * 1000);
  const code = String(body.code ?? "").replace(/\s/g, "");
  if (!/^\d{6}$/.test(code)) throw new HttpError(400, "Enter the 6-digit code from your authenticator app.");

  const factors = ctx.auth.user.factors ?? [];
  const factor = body.factorId
    ? factors.find((f) => f.id === body.factorId)
    : factors.find((f) => f.status === "verified" && f.factor_type === "totp");
  if (!factor) throw new HttpError(400, "No authenticator is set up for this account.");

  const client = await sessionClient(ctx);
  const { data, error } = await client.auth.mfa.challengeAndVerify({ factorId: factor.id, code });
  if (error || !data?.access_token) {
    await log(ctx, "mfa_failed");
    throw new HttpError(400, "That code is not correct. Please try again.");
  }
  ctx.setSession(data);
  await log(ctx, factor.status === "verified" ? "mfa_verified" : "mfa_enabled");
  return { ok: true };
});

route("POST", "/api/mfa/unenroll", "session", async (ctx) => {
  const body = await ctx.body();
  if (ctx.auth.aal !== "aal2") throw new HttpError(401, "mfa_required");
  const factorId = uuid(body.factorId, "authenticator");
  if (!(ctx.auth.user.factors ?? []).some((f) => f.id === factorId)) throw new HttpError(404, "Authenticator not found.");
  const client = await sessionClient(ctx);
  const { error } = await client.auth.mfa.unenroll({ factorId });
  if (error) throw new HttpError(400, "Could not remove this authenticator.");
  await log(ctx, "mfa_removed");
  return { ok: true };
});

// ===== Learning =================================================================

route("GET", "/api/articles", "public", async (ctx) => {
  let q = authClient()
    .from("learning_articles")
    .select("id, title, topic, level, body, created_at")
    .eq("is_published", true)
    .order("created_at", { ascending: false })
    .limit(100);
  if (LEVELS.includes(ctx.query.get("level"))) q = q.eq("level", ctx.query.get("level"));
  const rows = must(await q);
  return {
    articles: rows.map(({ body, ...a }) => ({ ...a, excerpt: body.slice(0, 180) + (body.length > 180 ? "…" : "") })),
  };
});

route("GET", "/api/articles/:id", "optional", async (ctx) => {
  const id = uuid(ctx.params.id, "article");
  const db = ctx.auth ? userClient(ctx.auth.accessToken) : authClient();
  const article = must(
    await db.from("learning_articles").select("id, title, topic, level, body, is_published, created_at, author_id").eq("id", id).maybeSingle(),
  );
  if (!article) throw new HttpError(404, "Article not found.");
  const names = await namesFor([article.author_id]);
  return { article: { ...article, author: names[article.author_id]?.name ?? "ThinkBig Lin Cyber" } };
});

route("POST", "/api/articles", "user", async (ctx) => {
  const body = await ctx.body();
  throttle(ctx, "article", 10, 60 * 60 * 1000);
  const row = {
    author_id: ctx.auth.user.id,
    title: text(body.title, "Title", 3, 200),
    topic: text(body.topic, "Topic", 2, 80),
    level: oneOf(body.level, LEVELS, "level"),
    body: text(body.body, "Article text", 50, 50000),
  };
  const result = await userClient(ctx.auth.accessToken).from("learning_articles").insert(row).select("id").single();
  if (result.error?.code === "42501") throw new HttpError(403, "Only experts, trainers and admins can write articles.");
  const article = must(result);
  await log(ctx, "article_submitted");
  return { ok: true, id: article.id, message: "Thank you! An admin will review and publish your article." };
});

route("GET", "/api/alerts", "public", async () => ({
  alerts: must(
    await authClient()
      .from("threat_alerts")
      .select("id, title, severity, summary, source_url, published_at")
      .order("published_at", { ascending: false })
      .limit(20),
  ),
}));

route("GET", "/api/services", "public", async () => ({
  services: must(await authClient().from("services").select("id, slug, name, description").order("id")),
}));

route("GET", "/api/experts", "public", async () => {
  const rows = must(
    await adminClient()
      .from("expert_profiles")
      .select("user_id, skills, bio, rating, profile:profiles(full_name)")
      .eq("is_verified", true)
      .order("rating", { ascending: false, nullsFirst: false }),
  );
  return {
    experts: rows.map((e) => ({ id: e.user_id, name: e.profile?.full_name, skills: e.skills, bio: e.bio, rating: e.rating })),
  };
});

// ===== Courses ==================================================================

route("GET", "/api/courses", "public", async () => {
  const courses = must(
    await authClient()
      .from("courses")
      .select("id, title, description, level, duration_hours, mode, trainer_id, created_at")
      .eq("is_published", true)
      .order("created_at", { ascending: false }),
  );
  const ids = courses.map((c) => c.id);
  const lessons = ids.length ? must(await adminClient().from("lessons").select("course_id").in("course_id", ids)) : [];
  const names = await namesFor(courses.map((c) => c.trainer_id));
  return {
    courses: courses.map(({ trainer_id, ...c }) => ({
      ...c,
      lessons: lessons.filter((l) => l.course_id === c.id).length,
      trainer: names[trainer_id]?.name ?? "ThinkBig Lin Cyber",
    })),
  };
});

route("GET", "/api/certificates/:code", "public", async (ctx) => {
  const code = String(ctx.params.code ?? "").trim();
  if (!/^[A-Za-z0-9]{6,20}$/.test(code)) throw new HttpError(400, "Enter a valid certificate code.");
  throttle(ctx, "cert-verify", 30, 10 * 60 * 1000);
  const rows = must(await authClient().rpc("verify_certificate", { p_code: code }));
  if (!rows?.length) throw new HttpError(404, "No certificate was found with this code.");
  return { certificate: rows[0] };
});

route("GET", "/api/my/courses", "user", async (ctx) => {
  const rows = must(
    await userClient(ctx.auth.accessToken)
      .from("enrollments")
      .select("id, progress, status, enrolled_at, course:courses(id, title, level, duration_hours), certificate:certificates(code, issued_at)")
      .eq("user_id", ctx.auth.user.id)
      .order("enrolled_at", { ascending: false }),
  );
  return {
    enrollments: rows.map((r) => ({ ...r, certificate: Array.isArray(r.certificate) ? r.certificate[0] ?? null : r.certificate })),
  };
});

route("GET", "/api/courses/:id", "user", async (ctx) => {
  const id = uuid(ctx.params.id, "course");
  const db = userClient(ctx.auth.accessToken);
  const course = must(
    await db.from("courses").select("id, title, description, level, duration_hours, mode, is_published, trainer_id").eq("id", id).maybeSingle(),
  );
  if (!course) throw new HttpError(404, "Course not found.");
  const lessons = must(await db.from("lessons").select("id, title, content, file_path, position").eq("course_id", id).order("position"));
  const outline = must(await adminClient().from("lessons").select("id, title, position").eq("course_id", id).order("position"));
  const enrollment = must(
    await db.from("enrollments").select("id, progress, status, certificate:certificates(code, issued_at)").eq("course_id", id).eq("user_id", ctx.auth.user.id).maybeSingle(),
  );
  const done = enrollment ? Math.round((enrollment.progress * outline.length) / 100) : 0;
  const names = await namesFor([course.trainer_id]);
  return {
    course: { ...course, trainer: names[course.trainer_id]?.name ?? "ThinkBig Lin Cyber", isTrainer: course.trainer_id === ctx.auth.user.id },
    lessons: lessons.map(({ file_path, ...l }) => ({ ...l, hasFile: Boolean(file_path), done: l.position <= done })),
    outline,
    enrollment: enrollment
      ? { ...enrollment, certificate: Array.isArray(enrollment.certificate) ? enrollment.certificate[0] ?? null : enrollment.certificate }
      : null,
  };
});

route("POST", "/api/courses/:id/enroll", "user", async (ctx) => {
  const id = uuid(ctx.params.id, "course");
  const { error } = await userClient(ctx.auth.accessToken).from("enrollments").insert({ user_id: ctx.auth.user.id, course_id: id });
  if (error && error.code !== "23505") {
    if (error.code === "42501") throw new HttpError(403, "This course is not open for enrollment.");
    must({ error });
  }
  await log(ctx, "course_enrolled", id);
  return { ok: true };
});

route("DELETE", "/api/courses/:id/enroll", "user", async (ctx) => {
  const id = uuid(ctx.params.id, "course");
  must(await userClient(ctx.auth.accessToken).from("enrollments").delete().eq("course_id", id).eq("user_id", ctx.auth.user.id));
  return { ok: true };
});

route("POST", "/api/courses/:id/lessons/:lessonId/complete", "user", async (ctx) => {
  const courseId = uuid(ctx.params.id, "course");
  const lessonId = uuid(ctx.params.lessonId, "lesson");
  const admin = adminClient();
  const enrollment = must(
    await admin.from("enrollments").select("id, progress, status").eq("course_id", courseId).eq("user_id", ctx.auth.user.id).maybeSingle(),
  );
  if (!enrollment) throw new HttpError(403, "Join the course first.");
  const lessons = must(await admin.from("lessons").select("id, position").eq("course_id", courseId).order("position"));
  const index = lessons.findIndex((l) => l.id === lessonId);
  if (index === -1) throw new HttpError(404, "Lesson not found in this course.");

  const done = Math.round((enrollment.progress * lessons.length) / 100);
  if (index > done) throw new HttpError(400, "Please finish the previous lessons first.");
  const newDone = Math.max(done, index + 1);
  const progress = Math.round((newDone / lessons.length) * 100);
  const status = newDone === lessons.length ? "completed" : "active";
  must(await admin.from("enrollments").update({ progress, status }).eq("id", enrollment.id));

  let certificate = null;
  if (status === "completed") {
    must(await admin.from("certificates").upsert({ enrollment_id: enrollment.id }, { onConflict: "enrollment_id", ignoreDuplicates: true }));
    certificate = must(await admin.from("certificates").select("code, issued_at").eq("enrollment_id", enrollment.id).single());
    if (enrollment.status !== "completed") await log(ctx, "course_completed", courseId);
  }
  return { progress, status, certificate };
});

route("GET", "/api/lessons/:id/file", "user", async (ctx) => {
  const id = uuid(ctx.params.id, "lesson");
  const lesson = must(await userClient(ctx.auth.accessToken).from("lessons").select("file_path").eq("id", id).maybeSingle());
  if (!lesson?.file_path) throw new HttpError(404, "File not found.");
  return { redirect: await signedUrl("course-files", lesson.file_path, 300) };
});

route("GET", "/api/my/certificates", "user", async (ctx) => {
  const rows = must(
    await userClient(ctx.auth.accessToken)
      .from("certificates")
      .select("code, issued_at, enrollment:enrollments(course:courses(title))")
      .order("issued_at", { ascending: false }),
  );
  return { certificates: rows.map((c) => ({ code: c.code, issuedAt: c.issued_at, course: c.enrollment?.course?.title })) };
});

// Trainers
route("GET", "/api/teaching", "user", async (ctx) => {
  const db = userClient(ctx.auth.accessToken);
  const courses = must(
    await db.from("courses").select("id, title, level, duration_hours, mode, is_published, created_at").eq("trainer_id", ctx.auth.user.id).order("created_at", { ascending: false }),
  );
  const ids = courses.map((c) => c.id);
  const lessons = ids.length ? must(await db.from("lessons").select("id, course_id, title, position").in("course_id", ids).order("position")) : [];
  return { courses: courses.map((c) => ({ ...c, lessons: lessons.filter((l) => l.course_id === c.id) })) };
});

route("POST", "/api/courses", "user", async (ctx) => {
  const body = await ctx.body();
  throttle(ctx, "course-create", 10, 60 * 60 * 1000);
  const row = {
    trainer_id: ctx.auth.user.id,
    title: text(body.title, "Title", 3, 200),
    description: optionalText(body.description, "Description", 5000),
    level: oneOf(body.level, LEVELS, "level"),
    duration_hours: intIn(body.durationHours, 1, 500, "Duration (hours)"),
    mode: oneOf(body.mode, ["online", "classroom"], "mode"),
  };
  const result = await userClient(ctx.auth.accessToken).from("courses").insert(row).select("id").single();
  if (result.error?.code === "42501") throw new HttpError(403, "Only trainers and admins can create courses.");
  const course = must(result);
  await log(ctx, "course_created", course.id);
  return { ok: true, id: course.id, message: "Course saved. Add lessons, then an admin will publish it." };
}, 64 * 1024);

route("POST", "/api/courses/:id/lessons", "user", async (ctx) => {
  const courseId = uuid(ctx.params.id, "course");
  const body = await ctx.body();
  const db = userClient(ctx.auth.accessToken);
  const course = must(await db.from("courses").select("id").eq("id", courseId).eq("trainer_id", ctx.auth.user.id).maybeSingle());
  if (!course) throw new HttpError(403, "You can only add lessons to your own courses.");
  const existing = must(await db.from("lessons").select("position").eq("course_id", courseId).order("position", { ascending: false }).limit(1));

  let filePath = null;
  if (body.file) {
    const file = parseUpload(body.file, ["pdf", "png", "jpg"], 5 * 1048576);
    filePath = await upload("course-files", `${ctx.auth.user.id}/${randomUUID()}.${file.ext}`, file);
  }
  must(
    await db.from("lessons").insert({
      course_id: courseId,
      title: text(body.title, "Lesson title", 3, 200),
      content: optionalText(body.content, "Lesson text", 50000),
      file_path: filePath,
      position: (existing[0]?.position ?? 0) + 1,
    }),
  );
  return { ok: true };
}, 8 * 1048576);

// ===== Support (issues) =========================================================

route("GET", "/api/issues", "user", async (ctx) => {
  const scope = ctx.query.get("scope") ?? "public";
  let q = userClient(ctx.auth.accessToken)
    .from("issues")
    .select("id, title, category, severity, visibility, status, created_at, reporter_id, expert_id")
    .order("created_at", { ascending: false })
    .limit(100);
  if (scope === "public") q = q.eq("visibility", "public");
  else if (scope === "mine") q = q.eq("reporter_id", ctx.auth.user.id);
  else if (scope === "assigned") q = q.eq("expert_id", ctx.auth.user.id);
  else throw new HttpError(400, "Unknown list.");
  const rows = must(await q);
  const names = await namesFor(rows.map((r) => r.expert_id));
  return {
    issues: rows.map(({ reporter_id, expert_id, ...i }) => ({
      ...i,
      mine: reporter_id === ctx.auth.user.id,
      expert: expert_id ? names[expert_id]?.name ?? "Expert" : null,
    })),
  };
});

route("POST", "/api/issues", "user", async (ctx) => {
  const body = await ctx.body();
  throttle(ctx, "issue", 10, 60 * 60 * 1000);
  const row = {
    reporter_id: ctx.auth.user.id,
    title: text(body.title, "Title", 5, 150),
    description: text(body.description, "Description", 10, 5000),
    category: oneOf(body.category, CATEGORIES, "category"),
    severity: oneOf(body.severity, SEVERITIES, "severity"),
    visibility: oneOf(body.visibility, ["public", "private"], "visibility"),
  };
  if (body.evidence) {
    const file = parseUpload(body.evidence, ["pdf", "png", "jpg"], 5 * 1048576);
    row.evidence_path = await upload("evidence", `${ctx.auth.user.id}/${randomUUID()}.${file.ext}`, file);
  }
  const result = await userClient(ctx.auth.accessToken).from("issues").insert(row).select("id").single();
  if (result.error && row.evidence_path) await adminClient().storage.from("evidence").remove([row.evidence_path]);
  const issue = must(result);
  await log(ctx, "issue_posted", issue.id);
  return { ok: true, id: issue.id };
}, 8 * 1048576);

route("GET", "/api/issues/:id", "user", async (ctx) => {
  const id = uuid(ctx.params.id, "issue");
  const db = userClient(ctx.auth.accessToken);
  const issue = must(await db.from("issues").select("*").eq("id", id).maybeSingle());
  if (!issue) throw new HttpError(404, "Issue not found, or you do not have access to it.");
  const replies = must(await db.from("issue_replies").select("id, author_id, body, created_at").eq("issue_id", id).order("created_at"));
  const names = await namesFor([issue.reporter_id, issue.expert_id, ...replies.map((r) => r.author_id)]);
  const me = ctx.auth.user.id;
  const myExpert = must(await adminClient().from("expert_profiles").select("is_verified").eq("user_id", me).maybeSingle());
  const isReporter = issue.reporter_id === me;
  const isExpert = issue.expert_id === me;
  return {
    issue: {
      id: issue.id,
      title: issue.title,
      description: issue.description,
      category: issue.category,
      severity: issue.severity,
      visibility: issue.visibility,
      status: issue.status,
      rating: issue.rating,
      createdAt: issue.created_at,
      reporter: isReporter ? "You" : names[issue.reporter_id]?.name ?? "Member",
      expert: issue.expert_id ? names[issue.expert_id]?.name ?? "Expert" : null,
      hasEvidence: Boolean(issue.evidence_path),
      isReporter,
      isExpert,
      canTake: Boolean(myExpert?.is_verified) && !issue.expert_id && issue.status === "open" && issue.visibility === "public" && !isReporter,
      canChangeStatus: isReporter || isExpert,
      canRate: isReporter && issue.status === "solved" && issue.expert_id && !issue.rating,
    },
    replies: replies.map((r) => ({
      id: r.id,
      body: r.body,
      createdAt: r.created_at,
      author: r.author_id === me ? "You" : names[r.author_id]?.name ?? "Member",
      isExpert: r.author_id === issue.expert_id || names[r.author_id]?.role === "expert",
    })),
  };
});

route("GET", "/api/issues/:id/evidence", "user", async (ctx) => {
  const id = uuid(ctx.params.id, "issue");
  const issue = must(await userClient(ctx.auth.accessToken).from("issues").select("evidence_path").eq("id", id).maybeSingle());
  if (!issue?.evidence_path) throw new HttpError(404, "No evidence file.");
  return { redirect: await signedUrl("evidence", issue.evidence_path) };
});

route("POST", "/api/issues/:id/replies", "user", async (ctx) => {
  const id = uuid(ctx.params.id, "issue");
  const body = await ctx.body();
  throttle(ctx, "reply", 30, 10 * 60 * 1000);
  const result = await userClient(ctx.auth.accessToken)
    .from("issue_replies")
    .insert({ issue_id: id, author_id: ctx.auth.user.id, body: text(body.body, "Reply", 1, 5000) });
  if (result.error?.code === "42501") throw new HttpError(403, "You cannot reply to this issue.");
  must(result);
  return { ok: true };
});

route("POST", "/api/issues/:id/status", "user", async (ctx) => {
  const id = uuid(ctx.params.id, "issue");
  const body = await ctx.body();
  const status = oneOf(body.status, ["open", "solved"], "status");
  const db = userClient(ctx.auth.accessToken);
  const issue = must(await db.from("issues").select("expert_id").eq("id", id).maybeSingle());
  if (!issue) throw new HttpError(404, "Issue not found.");
  const next = status === "open" && issue.expert_id ? "assigned" : status;
  const rows = must(await db.from("issues").update({ status: next }).eq("id", id).select("id"));
  if (!rows.length) throw new HttpError(403, "Only the reporter or the assigned expert can change the status.");
  await log(ctx, `issue_${next}`, id);
  return { ok: true };
});

route("POST", "/api/issues/:id/take", "user", async (ctx) => {
  const id = uuid(ctx.params.id, "issue");
  const admin = adminClient();
  const expert = must(await admin.from("expert_profiles").select("is_verified").eq("user_id", ctx.auth.user.id).maybeSingle());
  if (!expert?.is_verified) throw new HttpError(403, "Only verified experts can take a case.");
  const issue = must(await userClient(ctx.auth.accessToken).from("issues").select("visibility, status, expert_id, reporter_id").eq("id", id).maybeSingle());
  if (!issue || issue.visibility !== "public" || issue.status !== "open" || issue.expert_id) {
    throw new HttpError(409, "This case is no longer open.");
  }
  if (issue.reporter_id === ctx.auth.user.id) throw new HttpError(400, "You cannot take your own case.");
  must(await admin.from("issues").update({ expert_id: ctx.auth.user.id, status: "assigned" }).eq("id", id).is("expert_id", null));
  await log(ctx, "issue_taken", id);
  return { ok: true };
});

route("POST", "/api/issues/:id/rate", "user", async (ctx) => {
  const id = uuid(ctx.params.id, "issue");
  const body = await ctx.body();
  const rating = intIn(body.rating, 1, 5, "Rating");
  const issue = must(await userClient(ctx.auth.accessToken).from("issues").select("reporter_id, status, expert_id, rating").eq("id", id).maybeSingle());
  if (!issue || issue.reporter_id !== ctx.auth.user.id) throw new HttpError(403, "Only the reporter can rate the expert.");
  if (issue.status !== "solved" || !issue.expert_id || issue.rating) throw new HttpError(400, "This issue cannot be rated.");
  must(await adminClient().from("issues").update({ rating }).eq("id", id));
  return { ok: true };
});

route("GET", "/api/experts/me", "user", async (ctx) => ({
  expert: must(
    await userClient(ctx.auth.accessToken).from("expert_profiles").select("skills, bio, is_verified, rating").eq("user_id", ctx.auth.user.id).maybeSingle(),
  ),
}));

route("POST", "/api/experts/apply", "user", async (ctx) => {
  const body = await ctx.body();
  const skills = String(body.skills ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean)
    .slice(0, 15);
  if (!skills.length || skills.some((s) => s.length > 40)) throw new HttpError(400, "List 1–15 skills, separated by commas.");
  const bio = text(body.bio, "About you", 20, 2000);
  const db = userClient(ctx.auth.accessToken);
  const existing = must(await db.from("expert_profiles").select("user_id").eq("user_id", ctx.auth.user.id).maybeSingle());
  if (existing) must(await db.from("expert_profiles").update({ skills, bio }).eq("user_id", ctx.auth.user.id));
  else must(await db.from("expert_profiles").insert({ user_id: ctx.auth.user.id, skills, bio }));
  await log(ctx, existing ? "expert_profile_updated" : "expert_applied");
  return { ok: true };
});

// ===== Company services =========================================================

route("GET", "/api/service-requests", "user", async (ctx) => {
  const rows = must(
    await userClient(ctx.auth.accessToken)
      .from("service_requests")
      .select("id, scope, status, created_at, service:services(name), reports(id, created_at)")
      .order("created_at", { ascending: false }),
  );
  return { requests: rows };
});

route("POST", "/api/service-requests", "user", async (ctx) => {
  const body = await ctx.body();
  throttle(ctx, "service-request", 10, 60 * 60 * 1000);
  const profile = await myProfile(ctx);
  if (!profile.organization_id) {
    throw new HttpError(400, "Add your organization in Security & profile first — service requests belong to a company.");
  }
  let serviceId = Number(body.serviceId);
  if (!Number.isInteger(serviceId) && body.serviceSlug) {
    const svc = must(await authClient().from("services").select("id").eq("slug", String(body.serviceSlug)).maybeSingle());
    serviceId = svc?.id;
  }
  if (!Number.isInteger(serviceId)) throw new HttpError(400, "Please choose a service.");
  const result = await userClient(ctx.auth.accessToken).from("service_requests").insert({
    organization_id: profile.organization_id,
    requested_by: ctx.auth.user.id,
    service_id: serviceId,
    scope: text(body.scope, "Scope", 5, 5000),
  });
  if (result.error?.code === "23503") throw new HttpError(400, "Please choose a valid service.");
  must(result);
  await log(ctx, "service_requested", String(serviceId));
  return { ok: true };
});

route("GET", "/api/reports/:id/download", "user", async (ctx) => {
  const id = uuid(ctx.params.id, "report");
  const report = must(await userClient(ctx.auth.accessToken).from("reports").select("file_path").eq("id", id).maybeSingle());
  if (!report) throw new HttpError(404, "Report not found, or you do not have access to it.");
  await log(ctx, "report_downloaded", id);
  return { redirect: await signedUrl("reports", report.file_path, 120) };
});

// ===== Admin ====================================================================

route("GET", "/api/admin/overview", "admin", async () => {
  const admin = adminClient();
  const count = async (table, filter) => {
    let q = admin.from(table).select("*", { count: "exact", head: true });
    if (filter) q = filter(q);
    const { count: n } = await q;
    return n ?? 0;
  };
  const [pendingExperts, verifiedExperts, articles, courses, issues, requests, alerts] = await Promise.all([
    admin.from("expert_profiles").select("user_id, skills, bio, created_at, profile:profiles(full_name)").eq("is_verified", false).order("created_at"),
    admin.from("expert_profiles").select("user_id, rating, profile:profiles(full_name)").eq("is_verified", true),
    admin.from("learning_articles").select("id, title, topic, level, is_published, created_at, author_id").order("created_at", { ascending: false }).limit(50),
    admin.from("courses").select("id, title, level, is_published, created_at, trainer_id").order("created_at", { ascending: false }).limit(50),
    admin.from("issues").select("id, title, severity, visibility, status, created_at").is("expert_id", null).eq("status", "open").order("created_at").limit(50),
    admin.from("service_requests").select("id, scope, status, created_at, assigned_to, service:services(name), organization:organizations(name), reports(id)").order("created_at", { ascending: false }).limit(100),
    admin.from("threat_alerts").select("id, title, severity, published_at").order("published_at", { ascending: false }).limit(20),
  ].map((p) => p.then(must)));
  const names = await namesFor([...articles.map((a) => a.author_id), ...courses.map((c) => c.trainer_id)]);
  return {
    stats: {
      users: await count("profiles"),
      courses: await count("courses"),
      openIssues: await count("issues", (q) => q.neq("status", "solved")),
      newRequests: await count("service_requests", (q) => q.eq("status", "new")),
      newMessages: await count("contact_messages", (q) => q.eq("status", "new")),
    },
    pendingExperts: pendingExperts.map((e) => ({ id: e.user_id, name: e.profile?.full_name, skills: e.skills, bio: e.bio })),
    experts: verifiedExperts.map((e) => ({ id: e.user_id, name: e.profile?.full_name, rating: e.rating })),
    articles: articles.map((a) => ({ ...a, author: names[a.author_id]?.name ?? "Platform" })),
    courses: courses.map((c) => ({ ...c, trainer: names[c.trainer_id]?.name ?? "Platform" })),
    issues,
    requests,
    alerts,
  };
});

route("POST", "/api/admin/experts/:id/verify", "admin", async (ctx) => {
  const id = uuid(ctx.params.id, "expert");
  const verified = Boolean((await ctx.body()).verified);
  const admin = adminClient();
  must(await admin.from("expert_profiles").update({ is_verified: verified }).eq("user_id", id));
  if (verified) must(await admin.from("profiles").update({ role: "expert" }).eq("id", id).eq("role", "learner"));
  await log(ctx, verified ? "admin_expert_verified" : "admin_expert_unverified", id);
  return { ok: true };
});

route("POST", "/api/admin/users/role", "admin", async (ctx) => {
  const body = await ctx.body();
  const email = String(body.email ?? "").trim().toLowerCase();
  const role = oneOf(body.role, ROLES, "role");
  if (!email) throw new HttpError(400, "Enter the user's email.");
  const admin = adminClient();
  let user = null;
  for (let page = 1; page <= 20 && !user; page++) {
    const { data, error } = await admin.auth.admin.listUsers({ page, perPage: 500 });
    if (error) throw new HttpError(502, "Could not search users.");
    user = data.users.find((u) => u.email?.toLowerCase() === email) ?? null;
    if (data.users.length < 500) break;
  }
  if (!user) throw new HttpError(404, "No user with this email.");
  if (user.id === ctx.auth.user.id && role !== "admin") throw new HttpError(400, "You cannot remove your own admin role.");
  must(await admin.from("profiles").update({ role }).eq("id", user.id));
  await log(ctx, "admin_role_changed", `${email} → ${role}`);
  await loadAccessState(); // admins pass country / allowlist rules: apply the new role now
  return { ok: true };
});

for (const [table, label] of [["learning_articles", "articles"], ["courses", "courses"]]) {
  route("POST", `/api/admin/${label}/:id/publish`, "admin", async (ctx) => {
    const id = uuid(ctx.params.id);
    const published = Boolean((await ctx.body()).published);
    must(await adminClient().from(table).update({ is_published: published }).eq("id", id));
    await log(ctx, `admin_${label}_${published ? "published" : "unpublished"}`, id);
    return { ok: true };
  });
}

route("POST", "/api/admin/issues/:id/assign", "admin", async (ctx) => {
  const id = uuid(ctx.params.id, "issue");
  const expertId = uuid((await ctx.body()).expertId, "expert");
  const admin = adminClient();
  const expert = must(await admin.from("expert_profiles").select("is_verified").eq("user_id", expertId).maybeSingle());
  if (!expert?.is_verified) throw new HttpError(400, "Choose a verified expert.");
  must(await admin.from("issues").update({ expert_id: expertId, status: "assigned" }).eq("id", id));
  await log(ctx, "admin_issue_assigned", id);
  return { ok: true };
});

route("POST", "/api/admin/service-requests/:id", "admin", async (ctx) => {
  const id = uuid(ctx.params.id, "request");
  const status = oneOf((await ctx.body()).status, REQUEST_STATUSES, "status");
  must(await adminClient().from("service_requests").update({ status }).eq("id", id));
  await log(ctx, "admin_request_status", `${id} → ${status}`);
  return { ok: true };
});

route("POST", "/api/admin/service-requests/:id/report", "admin", async (ctx) => {
  const id = uuid(ctx.params.id, "request");
  const file = parseUpload((await ctx.body()).file, ["pdf"], 15 * 1048576);
  const path = await upload("reports", `${id}/${randomUUID()}.pdf`, file);
  const admin = adminClient();
  must(await admin.from("reports").insert({ request_id: id, file_path: path, uploaded_by: ctx.auth.user.id }));
  must(await admin.from("service_requests").update({ status: "done" }).eq("id", id));
  await log(ctx, "admin_report_uploaded", id);
  return { ok: true };
}, 21 * 1048576);

route("POST", "/api/admin/alerts", "admin", async (ctx) => {
  const body = await ctx.body();
  const sourceUrl = optionalText(body.sourceUrl, "Source link", 500);
  if (sourceUrl && !/^https:\/\/[^\s]+$/.test(sourceUrl)) throw new HttpError(400, "Source link must start with https://");
  must(
    await adminClient().from("threat_alerts").insert({
      title: text(body.title, "Title", 5, 200),
      severity: oneOf(body.severity, SEVERITIES, "severity"),
      summary: optionalText(body.summary, "Summary", 2000),
      source_url: sourceUrl,
    }),
  );
  await log(ctx, "admin_alert_posted");
  return { ok: true };
});

route("DELETE", "/api/admin/alerts/:id", "admin", async (ctx) => {
  const id = intIn(ctx.params.id, 1, Number.MAX_SAFE_INTEGER, "Alert id");
  must(await adminClient().from("threat_alerts").delete().eq("id", id));
  await log(ctx, "admin_alert_deleted", String(id));
  return { ok: true };
});

// Helpers shared with lib/api-content.mjs (website content, quizzes, events…).
export { route, must, text, optionalText, oneOf, uuid, intIn, throttle, log };

// --- Dispatcher -----------------------------------------------------------------

export function findRoute(method, pathname) {
  let pathMatched = false;
  for (const r of routes) {
    const m = r.pattern.exec(pathname);
    if (!m) continue;
    pathMatched = true;
    if (r.method === method) {
      const params = Object.fromEntries(r.keys.map((k, i) => [k, decodeURIComponent(m[i + 1])]));
      return { route: r, params };
    }
  }
  return pathMatched ? { methodNotAllowed: true } : null;
}

// ctx: { auth, ip, query, params, body(), setSession(), clearSession() }
export async function runRoute(found, ctx) {
  const { route: r } = found;
  if (r.access !== "public" && r.access !== "optional") {
    if (!ctx.auth) throw new HttpError(401, "Please log in first.");
    if (r.access !== "session" && ctx.auth.hasMfa && ctx.auth.aal !== "aal2") throw new HttpError(401, "mfa_required");
    if (r.access === "admin") {
      const profile = await myProfile(ctx);
      if (profile.role !== "admin") throw new HttpError(403, "Admins only.");
      if (ctx.auth.aal !== "aal2") throw new HttpError(403, "Turn on MFA in Security & profile to use the admin panel.");
    }
  }
  return r.handler(ctx);
}

export function bodyLimitFor(found) {
  return found.route.bodyLimit;
}
