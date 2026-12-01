// Emergency "break glass": switches off the IP allowlist, country rules and the
// device requirement, in case an administrator is locked out.
// Run on the server:  sudo -u www-data node scripts/security-reset.mjs
// The running site picks the change up within 15 seconds (no restart needed).
// IP block rules are kept; remove them in the dashboard once you are back in.
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
try {
  process.loadEnvFile(join(ROOT, ".env"));
} catch {}
const { adminClient } = await import("../lib/supabase.mjs");

const { error } = await adminClient()
  .from("security_policy")
  .update({ ip_mode: "open", geo_enabled: false, device_mode: "off", updated_at: new Date().toISOString(), updated_by: null })
  .eq("id", 1);
if (error) {
  console.error("Reset failed:", error.message);
  process.exit(1);
}
await adminClient().from("security_logs").insert({ event: "security_policy_emergency_reset", details: "scripts/security-reset.mjs" });
console.log("Access policy reset: IP mode open, country rules off, device requirement off.");
