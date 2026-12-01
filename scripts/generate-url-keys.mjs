// Prints fresh keys for URL encryption (AES-256-GCM) and URL signing (HMAC-SHA256).
//
//   npm run keys                 -> new key lists for a first setup
//   npm run keys -- --rotate     -> new key PREPENDED to the current .env lists, so links
//                                   made with the old key keep working until they expire;
//                                   remove the old entry later (see SECURITY.md)
//
// Nothing is written to disk: copy the lines into .env (or your secrets manager).
import { randomBytes } from "node:crypto";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
try {
  process.loadEnvFile(join(ROOT, ".env"));
} catch {}

const rotate = process.argv.includes("--rotate");
const stamp = new Date().toISOString().slice(2, 10).replace(/-/g, ""); // e.g. 261201
const kid = (prefix, existing) => {
  let id = `${prefix}${stamp}`;
  for (let n = 2; existing.includes(id); n++) id = `${prefix}${stamp}${n}`.slice(0, 8);
  return id;
};
const ids = (raw) => String(raw ?? "").split(",").map((p) => p.split(":")[0].trim()).filter(Boolean);

const encOld = rotate ? (process.env.URL_ENCRYPTION_KEYS ?? "").trim() : "";
const sigOld = rotate ? (process.env.URL_SIGNING_KEYS ?? "").trim() : "";
const enc = `${kid("e", ids(encOld))}:${randomBytes(32).toString("base64")}`;
const sig = `${kid("s", ids(sigOld))}:${randomBytes(48).toString("base64")}`;

console.log("# Add to .env (server only, never commit):");
console.log(`URL_ENCRYPTION_KEYS=${[enc, encOld].filter(Boolean).join(",")}`);
console.log(`URL_SIGNING_KEYS=${[sig, sigOld].filter(Boolean).join(",")}`);
if (rotate) console.log("# The first key signs/encrypts new links; older keys only verify existing ones.");
