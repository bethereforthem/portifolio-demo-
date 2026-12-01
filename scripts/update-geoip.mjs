// Downloads the free DB-IP "IP to Country Lite" database (MaxMind .mmdb format,
// CC BY 4.0 — attribution: "IP Geolocation by DB-IP", https://db-ip.com) and
// installs it atomically, so the running server picks it up within 10 minutes.
//
//   npm run geoip:update                 -> data/geoip-country.mmdb
//   node scripts/update-geoip.mjs <file> -> custom location
//
// Then set GEOIP_DB_PATH to the file in .env. Run monthly (e.g. a systemd timer
// or cron). For MaxMind GeoLite2-Country instead, download it with your licence
// key and point GEOIP_DB_PATH at the .mmdb file: the same reader handles both.
import { mkdirSync, renameSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { gunzipSync } from "node:zlib";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const { MmdbReader } = await import("../lib/geoip.mjs");

const out = resolve(process.argv[2] ?? join(ROOT, "data", "geoip-country.mmdb"));

async function download(month) {
  const url = `https://download.db-ip.com/free/dbip-country-lite-${month}.mmdb.gz`;
  const res = await fetch(url, { headers: { "user-agent": "url-security-geoip-updater" } });
  if (!res.ok) return null;
  return gunzipSync(Buffer.from(await res.arrayBuffer()));
}

const now = new Date();
const months = [0, 1].map((back) => {
  const d = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - back, 1));
  return `${d.getUTCFullYear()}-${String(d.getUTCMonth() + 1).padStart(2, "0")}`;
});

let data = null;
for (const month of months) {
  data = await download(month);
  if (data) {
    console.log(`Downloaded DB-IP country lite ${month} (${(data.length / 1048576).toFixed(1)} MB).`);
    break;
  }
}
if (!data) {
  console.error(`Could not download the database for ${months.join(" or ")}.`);
  process.exit(1);
}

// Validate before installing: a broken file must never replace a working one.
const reader = new MmdbReader(data);
const probe = reader.get("8.8.8.8")?.country?.iso_code;
if (!probe) {
  console.error("Downloaded file failed validation (no country for 8.8.8.8); not installed.");
  process.exit(1);
}
mkdirSync(dirname(out), { recursive: true });
writeFileSync(out + ".tmp", data, { mode: 0o644 });
renameSync(out + ".tmp", out);
console.log(`Installed ${reader.meta.database_type} at ${out} (8.8.8.8 -> ${probe}).`);
console.log(`Set GEOIP_DB_PATH=${out} in .env if it is not set yet.`);
