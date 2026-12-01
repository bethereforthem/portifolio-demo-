// Setup checker: `npm run check`
// Read-only. It sends no email and changes no data. It tells you what is
// missing before you run `npm start`.
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
try {
  process.loadEnvFile(join(ROOT, ".env"));
} catch {
  console.log("✗ No .env file found. Copy .env.example to .env and fill it in.");
  process.exit(1);
}

const { createClient } = await import("@supabase/supabase-js");
const nodemailer = (await import("nodemailer")).default;

let problems = 0;
const ok = (msg) => console.log("  ✓ " + msg);
const bad = (msg, fix) => {
  problems++;
  console.log("  ✗ " + msg + (fix ? "\n      → " + fix : ""));
};

console.log("\n1. .env values");
const url = process.env.SUPABASE_URL?.trim().replace(/\/(rest|auth|storage)\/v1\/?.*$/, "").replace(/\/+$/, "");
for (const key of ["SUPABASE_URL", "SUPABASE_PUBLISHABLE_KEY", "SUPABASE_SECRET_KEY", "SITE_URL", "GMAIL_USER", "GMAIL_APP_PASSWORD"]) {
  if (process.env[key]?.trim()) ok(`${key} is set`);
  else bad(`${key} is empty`, "Fill it in .env (see supabase/README.md, step 4).");
}
if (url && !/^https:\/\/[a-z0-9-]+\.supabase\.co$/.test(url)) bad("SUPABASE_URL does not look like https://<project>.supabase.co");
if (process.env.SUPABASE_SECRET_KEY?.startsWith("sb_publishable_")) bad("SUPABASE_SECRET_KEY contains the publishable key", "Use the secret key (sb_secret_…) or the service_role key.");
if (!process.env.EXA_API_KEY) console.log("  · EXA_API_KEY is empty (optional: only the live threat-intelligence search needs it)");

if (!url || !process.env.SUPABASE_PUBLISHABLE_KEY || !process.env.SUPABASE_SECRET_KEY) {
  console.log(`\n${problems} problem(s). Fix the .env values first.`);
  process.exit(1);
}

const opts = { auth: { persistSession: false, autoRefreshToken: false } };
const pub = createClient(url, process.env.SUPABASE_PUBLISHABLE_KEY, opts);
const admin = createClient(url, process.env.SUPABASE_SECRET_KEY, opts);

console.log("\n2. Supabase connection and Auth");
const users = await admin.auth.admin.listUsers({ page: 1, perPage: 1 });
if (users.error) bad("Secret key rejected: " + users.error.message, "Copy the secret key again from Project Settings → API Keys.");
else ok("Secret key works");
try {
  const res = await fetch(`${url}/auth/v1/settings`, { headers: { apikey: process.env.SUPABASE_PUBLISHABLE_KEY } });
  const settings = await res.json();
  if (!res.ok) bad("Publishable key rejected by Auth", "Copy the publishable key again from Project Settings → API Keys.");
  else {
    ok("Publishable key works");
    if (settings.disable_signup) bad("Sign-ups are disabled in Supabase", "Authentication → Sign In / Providers: allow new users to sign up.");
    else ok("Sign-ups are allowed");
    if (settings.external?.email === false) bad("Email provider is disabled", "Authentication → Sign In / Providers → Email: enable it.");
    else ok("Email login is enabled");
  }
} catch (error) {
  bad("Could not reach Supabase: " + error.message, "Check SUPABASE_URL and your internet connection.");
}

console.log("\n3. Database (migrations and seed)");
const tables = ["profiles", "organizations", "expert_profiles", "learning_articles", "courses", "lessons", "enrollments",
  "certificates", "issues", "issue_replies", "services", "service_requests", "reports", "security_logs", "threat_alerts", "newsletter_subscribers",
  "site_settings", "testimonials", "faqs", "contact_messages", "notifications", "quiz_questions", "quiz_attempts", "events", "event_registrations"];
let missing = 0;
for (const t of tables) {
  // A normal query (not head/count-only): only that reports a missing table reliably.
  const { error } = await admin.from(t).select("*").limit(1);
  if (error) missing++;
}
if (missing) bad(`${missing} of ${tables.length} tables are missing`, "Run the 3 files in supabase/migrations/ (27, 28, 29) in the SQL Editor.");
else ok(`All ${tables.length} tables exist`);
if (!missing) {
  const rating = await admin.from("issues").select("rating").limit(1);
  if (rating.error) bad("Second migration not run", "Run supabase/migrations/20261128000000_features.sql in the SQL Editor.");
  else ok("Second migration (features) is applied");
  const stats = await pub.rpc("platform_stats");
  if (stats.error) bad("Database functions missing", "Run supabase/migrations/20261129000000_platform.sql in the SQL Editor.");
  else ok("Database functions work (live stats: " + stats.data.courses + " courses, " + stats.data.articles + " articles)");
  const { data: settings } = await pub.from("site_settings").select("key");
  if ((settings?.length ?? 0) < 6) bad("Website content (settings) missing", "Run supabase/seed.sql in the SQL Editor.");
  else ok("Website content present");
  const { data: services } = await pub.from("services").select("slug");
  if ((services?.length ?? 0) < 7) bad("Starter data missing", "Run supabase/seed.sql in the SQL Editor.");
  else ok(`Starter data present (${services.length} services)`);
  const leak = await pub.from("profiles").select("id").limit(1);
  if (!leak.error && leak.data?.length) bad("Profiles are readable without login!", "Re-run the init migration on a fresh project.");
  else ok("Row Level Security blocks anonymous access to profiles");
}

console.log("\n4. Private file storage");
const { data: buckets, error: bucketError } = await admin.storage.listBuckets();
if (bucketError) bad("Could not list buckets: " + bucketError.message);
else
  for (const id of ["evidence", "course-files", "reports"]) {
    const b = buckets.find((x) => x.id === id);
    if (!b) bad(`Bucket "${id}" is missing`, "It is created by the init migration.");
    else if (b.public) bad(`Bucket "${id}" is PUBLIC`, "Storage → bucket settings: make it private.");
    else ok(`Bucket "${id}" exists and is private`);
  }

console.log("\n5. Email sending (connects to Gmail, sends nothing)");
if (process.env.SMTP_HOST) console.log(`  · SMTP_HOST is set (${process.env.SMTP_HOST}): emails go to that test server, not Gmail. Remove it for real use.`);
else if (process.env.GMAIL_USER && process.env.GMAIL_APP_PASSWORD) {
  try {
    await nodemailer
      .createTransport({ host: "smtp.gmail.com", port: 587, secure: false, auth: { user: process.env.GMAIL_USER, pass: process.env.GMAIL_APP_PASSWORD } })
      .verify();
    ok(`Gmail accepts the login for ${process.env.GMAIL_USER}`);
  } catch (error) {
    bad("Gmail refused the login: " + error.message.split("\n")[0],
      "GMAIL_APP_PASSWORD must be an App Password of the SAME Google account as GMAIL_USER (myaccount.google.com/apppasswords).");
  }
}

console.log("\n6. Advanced URL security");
const { keyStatus } = await import("../lib/url-crypto.mjs");
const ks = keyStatus();
if (ks.error) bad(ks.error, "Run `npm run keys` and paste the output into .env.");
else {
  if (ks.encryption.configured) ok(`URL_ENCRYPTION_KEYS: ${ks.encryption.keyIds.length} key(s), active ${ks.encryption.active}`);
  else bad("URL_ENCRYPTION_KEYS is empty (encrypted links are refused)", "Run `npm run keys`.");
  if (ks.signing.configured) ok(`URL_SIGNING_KEYS: ${ks.signing.keyIds.length} key(s), active ${ks.signing.active}`);
  else bad("URL_SIGNING_KEYS is empty (signed links are refused)", "Run `npm run keys`.");
}
const urlTables = await admin.from("signed_links").select("id").limit(1);
if (urlTables.error) bad("URL-security migration not run", "Run supabase/migrations/20261201000000_url_security.sql in the SQL Editor.");
else ok("URL-security tables exist");
if (process.env.GEOIP_DB_PATH) {
  const { geoStatus } = await import("../lib/geoip.mjs");
  const g = geoStatus();
  if (g.loaded) ok(`GeoIP database loaded (${g.database})`);
  else bad("GeoIP database could not be loaded: " + g.error, "Run `npm run geoip:update`.");
} else console.log("  · GEOIP_DB_PATH is empty (optional: countries then come only from the ngrok edge)");

console.log("\nAlso check by hand in the Supabase dashboard:");
console.log("  · Authentication → Multi-Factor: TOTP enabled (needed for the MFA buttons and the admin panel)");
console.log(problems ? `\n${problems} problem(s) to fix.` : "\nAll good — run `npm start` and open the site.");
process.exit(problems ? 1 : 0);
