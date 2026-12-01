// MAC address restrictions for computers on the SAME local network as the server.
//
// A MAC address never crosses a router, and browsers never send it, so it cannot
// be known for visitors coming from the internet (or through ngrok). For a visitor
// on the server's own LAN, the operating system's ARP / neighbour table maps the
// visitor's IP to the MAC address of the network card that actually sent the
// packets. That comes from the network itself, not from anything the visitor
// sends in HTTP, so it is read here and checked against the admin's MAC rules.
// (A determined attacker on the LAN can still change their card's MAC; see SECURITY.md.)
import { execFile } from "node:child_process";
import { readFile } from "node:fs/promises";
import { isIP } from "node:net";

// Accepts F4-30-B9-0F-87-02, 08:00:27:0f:06:8f, f430.b90f.8702, f430b90f8702.
// Returns "f4:30:b9:0f:87:02" or null.
export function normalizeMac(input) {
  const hex = String(input ?? "").trim().toLowerCase().replace(/[\s:.-]/g, "");
  if (!/^[0-9a-f]{12}$/.test(hex) || hex === "000000000000" || hex === "ffffffffffff") return null;
  if (!/^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$|^[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}$|^[0-9a-f]{12}$/i.test(String(input).trim())) return null;
  return hex.match(/../g).join(":");
}

// --- Neighbour-table parsers (exported for tests) -------------------------------------

// Linux /proc/net/arp
export function parseProcArp(text) {
  const map = new Map();
  for (const line of String(text).split("\n").slice(1)) {
    const [ip, , flags, mac] = line.trim().split(/\s+/);
    const m = normalizeMac(mac);
    if (isIP(ip) && m && flags !== "0x0") map.set(ip, m);
  }
  return map;
}

// Windows "arp -a" and macOS / BSD "arp -an"
export function parseArpCommand(text) {
  const map = new Map();
  for (const line of String(text).split("\n")) {
    const win = /^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-f]{2}(?:-[0-9a-f]{2}){5})\s+\w+/i.exec(line);
    const bsd = /\((\d{1,3}(?:\.\d{1,3}){3})\)\s+at\s+([0-9a-f]{1,2}(?::[0-9a-f]{1,2}){5})/i.exec(line);
    const hit = win ?? bsd;
    if (!hit) continue;
    const mac = normalizeMac(hit[2].split(/[:-]/).map((p) => p.padStart(2, "0")).join(":"));
    if (mac) map.set(hit[1], mac);
  }
  return map;
}

// --- Lookup with a short cache -----------------------------------------------------------

const table = { map: new Map(), at: 0, loading: null };
const FRESH_MS = 10_000; // normal refresh
const MISS_RETRY_MS = 2_000; // a new LAN visitor appears in ARP as soon as they connect

const run = (cmd, args) =>
  new Promise((resolve) => execFile(cmd, args, { timeout: 3000, windowsHide: true }, (error, stdout) => resolve(error ? "" : stdout)));

async function readTable() {
  if (process.platform === "linux") {
    try {
      return parseProcArp(await readFile("/proc/net/arp", "utf8"));
    } catch {
      return new Map();
    }
  }
  return parseArpCommand(await run("arp", process.platform === "win32" ? ["-a"] : ["-an"]));
}

async function refresh() {
  table.loading ??= readTable()
    .then((map) => {
      table.map = map;
      table.at = Date.now();
    })
    .finally(() => (table.loading = null));
  await table.loading;
}

const PRIVATE_V4 = /^(10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)/;

let resolver = null; // replaced in tests

export function setMacResolver(fn) {
  resolver = fn;
}

// MAC of a visitor on the local network, or null (internet visitor, loopback, IPv6, unknown).
export async function macForIp(ip) {
  if (resolver) return resolver(ip);
  // Only a visitor on the server's own network can have a visible MAC: skip public
  // addresses without touching the ARP table.
  if (isIP(ip) !== 4 || !PRIVATE_V4.test(ip)) return null;
  const age = Date.now() - table.at;
  if (age > FRESH_MS) await refresh();
  else if (!table.map.has(ip) && age > MISS_RETRY_MS) await refresh();
  return table.map.get(ip) ?? null;
}

export function macTableStatus() {
  return { entries: table.map.size, refreshedAt: table.at ? new Date(table.at).toISOString() : null, platform: process.platform };
}
