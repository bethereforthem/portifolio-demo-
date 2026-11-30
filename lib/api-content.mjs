// JSON API, part 2: website content stored in the database, contact inbox,
// notifications, quizzes and events. Business rules that must hold for every
// client (quiz grading, event capacity, notifications) live in the database
// as functions and triggers; these routes call them.
import { adminClient, authClient, userClient } from "./supabase.mjs";
import { HttpError, intIn, log, must, oneOf, optionalText, route, text, throttle, uuid } from "./api.mjs";

const SETTING_KEYS = ["company", "contact", "hero_words", "stats", "why_points", "response_time"];
const EVENT_KINDS = ["webinar", "workshop", "training", "conference"];

// ===== Website content (everything shown on the landing page) ====================

route("GET", "/api/site", "public", async () => {
  const db = authClient();
  const [settings, services, testimonials, faqs, events, seats, stats] = await Promise.all(
    [
      db.from("site_settings").select("key, value"),
      db.from("services").select("id, slug, name, description, image_url, features, sort_order").eq("is_active", true).order("sort_order").order("id"),
      db.from("testimonials").select("author_name, author_title, quote, rating").order("sort_order"),
      db.from("faqs").select("question, answer, category").order("sort_order"),
      db.from("events").select("id, title, kind, starts_at, duration_minutes, location").gte("starts_at", new Date().toISOString()).order("starts_at").limit(3),
      db.rpc("event_seats"),
      db.rpc("platform_stats"),
    ].map((p) => p.then(must)),
  );
  const seatMap = Object.fromEntries((seats ?? []).map((x) => [x.event_id, x.seats_left]));
  return {
    settings: Object.fromEntries(settings.map((r) => [r.key, r.value])),
    services,
    testimonials,
    faqs,
    events: events.map((e) => ({ ...e, seatsLeft: seatMap[e.id] ?? null })),
    stats,
  };
});

route("POST", "/api/contact", "public", async (ctx) => {
  const body = await ctx.body();
  throttle(ctx, "contact", 5, 60 * 60 * 1000);
  const email = String(body.email ?? "").trim().toLowerCase();
  if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw new HttpError(400, "Please enter a valid email address.");
  must(
    await authClient().from("contact_messages").insert({
      name: text(body.name, "Name", 2, 120),
      email,
      phone: optionalText(body.phone, "Phone", 30),
      subject: text(body.subject, "Subject", 3, 150),
      message: text(body.message, "Message", 10, 5000),
    }),
  );
  await log(ctx, "contact_message", email);
  return { ok: true };
});

// ===== Notifications (created by database triggers) =============================

route("GET", "/api/notifications", "user", async (ctx) => {
  const rows = must(
    await userClient(ctx.auth.accessToken)
      .from("notifications")
      .select("id, title, body, link, is_read, created_at")
      .order("created_at", { ascending: false })
      .limit(30),
  );
  return { notifications: rows, unread: rows.filter((n) => !n.is_read).length };
});

route("POST", "/api/notifications/read", "user", async (ctx) => {
  const body = await ctx.body();
  const id = body.id ? uuid(body.id, "notification") : null;
  must(await userClient(ctx.auth.accessToken).rpc("mark_notifications_read", { p_id: id }));
  return { ok: true };
});

// ===== Quizzes (graded inside the database by submit_quiz) ======================

route("GET", "/api/courses/:id/quiz", "user", async (ctx) => {
  const id = uuid(ctx.params.id, "course");
  const db = userClient(ctx.auth.accessToken);
  // correct_index is not granted to users, so answers can never be sent to the browser.
  const questions = must(await db.from("quiz_questions").select("id, question, options, position").eq("course_id", id).order("position"));
  const attempts = must(
    await db
      .from("quiz_attempts")
      .select("score, total, passed, created_at")
      .eq("course_id", id)
      .eq("user_id", ctx.auth.user.id)
      .order("created_at", { ascending: false })
      .limit(5),
  );
  return { questions, attempts };
});

route("POST", "/api/courses/:id/quiz", "user", async (ctx) => {
  const id = uuid(ctx.params.id, "course");
  const body = await ctx.body();
  throttle(ctx, "quiz", 20, 60 * 60 * 1000);
  if (!Array.isArray(body.answers) || body.answers.length > 100) throw new HttpError(400, "Answers are missing.");
  const answers = body.answers.map((a) => (Number.isInteger(a) && a >= 0 && a < 10 ? a : null));
  const { data, error } = await userClient(ctx.auth.accessToken).rpc("submit_quiz", { p_course_id: id, p_answers: answers });
  if (error?.code === "42501") throw new HttpError(403, "Join the course first.");
  const result = must({ data, error });
  await log(ctx, result.passed ? "quiz_passed" : "quiz_failed", id);
  return result;
});

route("POST", "/api/courses/:id/quiz-questions", "user", async (ctx) => {
  const id = uuid(ctx.params.id, "course");
  const body = await ctx.body();
  const options = (Array.isArray(body.options) ? body.options : []).map((o) => String(o ?? "").trim()).filter(Boolean);
  if (options.length < 2 || options.length > 6 || options.some((o) => o.length > 200)) throw new HttpError(400, "Give 2 to 6 answer options.");
  const correctIndex = intIn(body.correctIndex, 0, options.length - 1, "Correct answer");
  const db = userClient(ctx.auth.accessToken);
  const course = must(await db.from("courses").select("id").eq("id", id).eq("trainer_id", ctx.auth.user.id).maybeSingle());
  if (!course) throw new HttpError(403, "Only the course trainer can add quiz questions.");
  const existing = must(await db.from("quiz_questions").select("id").eq("course_id", id));
  must(
    await db.from("quiz_questions").insert({
      course_id: id,
      question: text(body.question, "Question", 5, 500),
      options,
      correct_index: correctIndex,
      explanation: optionalText(body.explanation, "Explanation", 1000),
      position: existing.length + 1,
    }),
  );
  return { ok: true };
});

// ===== Events (capacity enforced by register_for_event in the database) =========

route("GET", "/api/events", "optional", async (ctx) => {
  const db = authClient();
  const [events, seats] = await Promise.all(
    [
      db
        .from("events")
        .select("id, title, description, kind, starts_at, duration_minutes, location, capacity")
        .gte("starts_at", new Date(Date.now() - 86400000).toISOString())
        .order("starts_at"),
      db.rpc("event_seats"),
    ].map((p) => p.then(must)),
  );
  let mine = new Set();
  if (ctx.auth && !(ctx.auth.hasMfa && ctx.auth.aal !== "aal2")) {
    const regs = must(await userClient(ctx.auth.accessToken).from("event_registrations").select("event_id").eq("user_id", ctx.auth.user.id));
    mine = new Set(regs.map((r) => r.event_id));
  }
  const seatMap = Object.fromEntries((seats ?? []).map((x) => [x.event_id, x.seats_left]));
  return {
    signedIn: Boolean(ctx.auth),
    events: events.map((e) => ({ ...e, seatsLeft: seatMap[e.id] ?? e.capacity, registered: mine.has(e.id) })),
  };
});

route("POST", "/api/events/:id/register", "user", async (ctx) => {
  const id = uuid(ctx.params.id, "event");
  const status = must(await userClient(ctx.auth.accessToken).rpc("register_for_event", { p_event_id: id }));
  if (status === "registered") await log(ctx, "event_registered", id);
  return { ok: true, status };
});

route("DELETE", "/api/events/:id/register", "user", async (ctx) => {
  const id = uuid(ctx.params.id, "event");
  must(await userClient(ctx.auth.accessToken).from("event_registrations").delete().eq("event_id", id).eq("user_id", ctx.auth.user.id));
  await log(ctx, "event_cancelled", id);
  return { ok: true };
});

route("GET", "/api/my/events", "user", async (ctx) => {
  const rows = must(
    await userClient(ctx.auth.accessToken)
      .from("event_registrations")
      .select("created_at, event:events(id, title, kind, starts_at, location)")
      .eq("user_id", ctx.auth.user.id),
  );
  return { events: rows.map((r) => r.event).filter(Boolean).sort((a, b) => a.starts_at.localeCompare(b.starts_at)) };
});

// ===== Admin: website content, contact inbox, events, services ==================

route("GET", "/api/admin/content", "admin", async () => {
  const admin = adminClient();
  const [settings, faqs, testimonials, events, messages, services, seats] = await Promise.all(
    [
      admin.from("site_settings").select("key, value, updated_at"),
      admin.from("faqs").select("*").order("sort_order"),
      admin.from("testimonials").select("*").order("sort_order"),
      admin.from("events").select("*").order("starts_at", { ascending: false }).limit(50),
      admin.from("contact_messages").select("*").order("created_at", { ascending: false }).limit(100),
      admin.from("services").select("*").order("sort_order").order("id"),
      admin.rpc("event_seats"),
    ].map((p) => p.then(must)),
  );
  const regMap = Object.fromEntries((seats ?? []).map((x) => [x.event_id, x.registered]));
  return { settings, faqs, testimonials, events: events.map((e) => ({ ...e, registered: regMap[e.id] ?? 0 })), messages, services };
});

route("POST", "/api/admin/settings/:key", "admin", async (ctx) => {
  const key = oneOf(ctx.params.key, SETTING_KEYS, "setting");
  const { value } = await ctx.body();
  if (value === undefined || value === null || JSON.stringify(value).length > 10000) throw new HttpError(400, "Value is missing or too large.");
  const lists = { hero_words: "string", stats: "object", why_points: "object" };
  if (lists[key] && (!Array.isArray(value) || value.some((v) => typeof v !== lists[key] || v === null))) {
    throw new HttpError(400, `"${key}" must be a list of ${lists[key] === "string" ? "texts" : "objects"}.`);
  }
  if ((key === "company" || key === "contact") && (typeof value !== "object" || Array.isArray(value))) {
    throw new HttpError(400, `"${key}" must be an object.`);
  }
  must(await adminClient().from("site_settings").upsert({ key, value, updated_at: new Date().toISOString() }));
  await log(ctx, "admin_setting_changed", key);
  return { ok: true };
});

route("POST", "/api/admin/faqs", "admin", async (ctx) => {
  const body = await ctx.body();
  must(
    await adminClient().from("faqs").insert({
      question: text(body.question, "Question", 5, 300),
      answer: text(body.answer, "Answer", 5, 3000),
      category: text(body.category || "General", "Category", 2, 40),
    }),
  );
  await log(ctx, "admin_faq_added");
  return { ok: true };
});

route("POST", "/api/admin/testimonials", "admin", async (ctx) => {
  const body = await ctx.body();
  must(
    await adminClient().from("testimonials").insert({
      author_name: text(body.authorName, "Name", 2, 80),
      author_title: optionalText(body.authorTitle, "Title", 120),
      quote: text(body.quote, "Quote", 10, 600),
      rating: intIn(body.rating ?? 5, 1, 5, "Rating"),
    }),
  );
  await log(ctx, "admin_testimonial_added");
  return { ok: true };
});

route("POST", "/api/admin/events", "admin", async (ctx) => {
  const body = await ctx.body();
  const startsAt = new Date(body.startsAt);
  if (Number.isNaN(startsAt.getTime()) || startsAt < new Date()) throw new HttpError(400, "Choose a future date and time.");
  must(
    await adminClient().from("events").insert({
      title: text(body.title, "Title", 3, 200),
      description: optionalText(body.description, "Description", 5000),
      kind: oneOf(body.kind, EVENT_KINDS, "type"),
      starts_at: startsAt.toISOString(),
      duration_minutes: intIn(body.durationMinutes, 15, 1440, "Duration (minutes)"),
      location: text(body.location || "Online", "Location", 2, 200),
      capacity: intIn(body.capacity, 1, 10000, "Capacity"),
      created_by: ctx.auth.user.id,
    }),
  );
  await log(ctx, "admin_event_created");
  return { ok: true };
});

for (const table of ["faqs", "testimonials", "events"]) {
  route("DELETE", `/api/admin/${table}/:id`, "admin", async (ctx) => {
    const id = uuid(ctx.params.id);
    must(await adminClient().from(table).delete().eq("id", id));
    await log(ctx, `admin_${table}_deleted`, id);
    return { ok: true };
  });
}

route("POST", "/api/admin/contact/:id", "admin", async (ctx) => {
  const id = uuid(ctx.params.id, "message");
  const status = oneOf((await ctx.body()).status, ["new", "read", "replied"], "status");
  must(await adminClient().from("contact_messages").update({ status }).eq("id", id));
  return { ok: true };
});

route("POST", "/api/admin/services", "admin", async (ctx) => {
  const body = await ctx.body();
  const imageUrl = optionalText(body.imageUrl, "Image link", 500);
  if (imageUrl && !/^https:\/\/\S+$/.test(imageUrl)) throw new HttpError(400, "Image link must start with https://");
  const row = {
    name: text(body.name, "Name", 3, 120),
    description: text(body.description, "Description", 10, 1000),
    image_url: imageUrl,
    features: String(body.features ?? "").split(",").map((f) => f.trim()).filter(Boolean).slice(0, 8),
    is_active: body.isActive !== false,
  };
  const admin = adminClient();
  if (body.id) {
    must(await admin.from("services").update(row).eq("id", intIn(body.id, 1, 1e9, "Service")));
  } else {
    const slug = String(body.slug ?? "").trim().toLowerCase();
    if (!/^[a-z]{2,20}$/.test(slug)) throw new HttpError(400, "Short code must be 2–20 lowercase letters.");
    must(await admin.from("services").insert({ ...row, slug, sort_order: 50 }));
  }
  await log(ctx, "admin_service_saved", row.name);
  return { ok: true };
});
