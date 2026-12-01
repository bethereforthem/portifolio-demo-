// IP -> country lookup from a local MaxMind-format database (.mmdb).
//
// Works with the free, reputable country databases that use this format:
//   - DB-IP "IP to Country Lite" (CC BY 4.0, no account)   -> `npm run geoip:update`
//   - MaxMind GeoLite2-Country (free account + licence key)
// Set GEOIP_DB_PATH to the file. Lookups run locally (no visitor IP is sent to a
// third party), are cached, and the file is reloaded automatically when replaced.
//
// The reader implements the MaxMind DB format v2 spec
// (https://maxmind.github.io/MaxMind-DB/) without any extra dependency.
import { readFileSync, statSync } from "node:fs";
import { isIP } from "node:net";

const METADATA_MARKER = Buffer.from("abcdef4d61784d696e642e636f6d", "hex"); // \xAB\xCD\xEF MaxMind.com
const CACHE_MAX = 50_000;
const CACHE_TTL_MS = 6 * 3600_000;
const RECHECK_MS = 10 * 60_000;

export class MmdbReader {
  constructor(buffer) {
    this.buf = buffer;
    const marker = buffer.lastIndexOf(METADATA_MARKER);
    if (marker === -1) throw new Error("not a MaxMind DB file (metadata marker missing)");
    const metaStart = marker + METADATA_MARKER.length;
    this.meta = this.#decode(metaStart, metaStart)[0];
    const { node_count: nodes, record_size: size, ip_version: version } = this.meta;
    if (![24, 28, 32].includes(size)) throw new Error(`unsupported record size ${size}`);
    if (!Number.isInteger(nodes) || nodes <= 0) throw new Error("invalid node count");
    this.nodeCount = nodes;
    this.recordSize = size;
    this.nodeBytes = (size * 2) / 8;
    this.treeSize = this.nodeBytes * nodes;
    this.dataStart = this.treeSize + 16;
    this.ipVersion = version;
    if (this.dataStart > marker) throw new Error("corrupt database (tree larger than file)");
    // IPv4 addresses live under ::/96 in an IPv6 tree.
    this.ipv4Start = 0;
    if (version === 6) {
      let node = 0;
      for (let i = 0; i < 96 && node < nodes; i++) node = this.#record(node, 0);
      this.ipv4Start = node;
    }
  }

  #record(node, bit) {
    const b = this.buf;
    const o = node * this.nodeBytes;
    if (this.recordSize === 24) return bit ? b.readUIntBE(o + 3, 3) : b.readUIntBE(o, 3);
    if (this.recordSize === 32) return bit ? b.readUInt32BE(o + 4) : b.readUInt32BE(o);
    // 28-bit: the middle byte holds the high nibble of each record
    return bit ? ((b[o + 3] & 0x0f) << 24) | b.readUIntBE(o + 4, 3) : ((b[o + 3] & 0xf0) << 20) | b.readUIntBE(o, 3);
  }

  // Returns the stored record for this IP, or null.
  get(ip) {
    const family = isIP(ip);
    if (!family) return null;
    const bytes = family === 4 ? ipv4Bytes(ip) : ipv6Bytes(ip);
    if (family === 6 && this.ipVersion === 4) return null;
    let node = family === 4 ? this.ipv4Start : 0;
    const bits = bytes.length * 8;
    for (let i = 0; i < bits && node < this.nodeCount; i++) {
      node = this.#record(node, (bytes[i >> 3] >> (7 - (i & 7))) & 1);
    }
    if (node === this.nodeCount || node < this.nodeCount) return null; // empty / not found
    const offset = this.treeSize + (node - this.nodeCount);
    if (offset >= this.buf.length) throw new Error("corrupt database (bad data pointer)");
    return this.#decode(offset, this.dataStart)[0];
  }

  // Decodes one value. Returns [value, nextOffset]. `base` is where pointers start.
  #decode(offset, base, depth = 0) {
    if (depth > 64) throw new Error("corrupt database (nesting too deep)");
    const b = this.buf;
    const ctrl = b[offset++];
    let type = ctrl >> 5;
    if (type === 1) {
      const ss = (ctrl >> 3) & 3;
      const v = ctrl & 7;
      let ptr;
      if (ss === 0) ptr = (v << 8) | b[offset];
      else if (ss === 1) ptr = ((v << 16) | b.readUInt16BE(offset)) + 2048;
      else if (ss === 2) ptr = ((v << 24) | b.readUIntBE(offset, 3)) + 526336;
      else ptr = b.readUInt32BE(offset);
      const [value] = this.#decode(base + ptr, base, depth + 1);
      return [value, offset + ss + 1];
    }
    if (type === 0) type = 7 + b[offset++];
    let size = ctrl & 0x1f;
    if (size === 29) size = 29 + b[offset++];
    else if (size === 30) (size = 285 + b.readUInt16BE(offset)), (offset += 2);
    else if (size === 31) (size = 65821 + b.readUIntBE(offset, 3)), (offset += 3);

    switch (type) {
      case 2:
        return [b.toString("utf8", offset, offset + size), offset + size];
      case 3:
        return [b.readDoubleBE(offset), offset + 8];
      case 4:
        return [Buffer.from(b.subarray(offset, offset + size)), offset + size];
      case 5:
      case 6:
        return [size ? b.readUIntBE(offset, size) : 0, offset + size];
      case 8:
        return [size ? b.readIntBE(offset, size) : 0, offset + size];
      case 9:
      case 10: {
        let n = 0n;
        for (let i = 0; i < size; i++) n = (n << 8n) | BigInt(b[offset + i]);
        return [n <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(n) : n, offset + size];
      }
      case 7: {
        const out = {};
        for (let i = 0; i < size; i++) {
          const [key, afterKey] = this.#decode(offset, base, depth + 1);
          const [value, afterValue] = this.#decode(afterKey, base, depth + 1);
          out[key] = value;
          offset = afterValue;
        }
        return [out, offset];
      }
      case 11: {
        const out = [];
        for (let i = 0; i < size; i++) {
          const [value, next] = this.#decode(offset, base, depth + 1);
          out.push(value);
          offset = next;
        }
        return [out, offset];
      }
      case 14:
        return [size !== 0, offset];
      case 15:
        return [b.readFloatBE(offset), offset + 4];
      default:
        throw new Error(`corrupt database (unknown type ${type})`);
    }
  }
}

function ipv4Bytes(ip) {
  return Uint8Array.from(ip.split(".").map(Number));
}

export function ipv6Bytes(ip) {
  let text = ip.toLowerCase();
  const v4 = /(\d+\.\d+\.\d+\.\d+)$/.exec(text);
  let tail = [];
  if (v4) {
    const b = ipv4Bytes(v4[1]);
    tail = [(b[0] << 8) | b[1], (b[2] << 8) | b[3]];
    text = text.slice(0, -v4[1].length);
    if (!text.endsWith("::")) text = text.replace(/:$/, "");
  }
  const [head, rest] = text.includes("::") ? text.split("::") : [text, null];
  const parse = (s) => (s ? s.split(":").filter((x) => x !== "").map((h) => parseInt(h, 16)) : []);
  const left = parse(head);
  const right = rest === null ? [] : parse(rest);
  const groups = rest === null ? [...left, ...tail] : [...left, ...new Array(8 - left.length - right.length - tail.length).fill(0), ...right, ...tail];
  const out = new Uint8Array(16);
  groups.slice(0, 8).forEach((g, i) => {
    out[i * 2] = g >> 8;
    out[i * 2 + 1] = g & 0xff;
  });
  return out;
}

// --- Country lookup service ----------------------------------------------------------

const service = {
  path: null,
  reader: null,
  mtime: 0,
  checkedAt: 0,
  error: null,
  cache: new Map(), // ip -> { country, at }
  hits: 0,
  misses: 0,
};

function load() {
  const path = process.env.GEOIP_DB_PATH?.trim() || null;
  if (path !== service.path) {
    Object.assign(service, { path, reader: null, mtime: 0, checkedAt: 0, error: null });
    service.cache.clear();
  }
  if (!path) return null;
  if (service.reader && Date.now() - service.checkedAt < RECHECK_MS) return service.reader;
  service.checkedAt = Date.now();
  try {
    const mtime = statSync(path).mtimeMs;
    if (!service.reader || mtime !== service.mtime) {
      service.reader = new MmdbReader(readFileSync(path));
      service.mtime = mtime;
      service.error = null;
      service.cache.clear();
      console.log(`[geoip] loaded ${service.reader.meta.database_type} (${new Date(service.reader.meta.build_epoch * 1000).toISOString().slice(0, 10)})`);
    }
  } catch (error) {
    if (service.error !== error.message) console.error(`[geoip] cannot use ${path}: ${error.message}`);
    service.error = error.message;
    // keep a previously loaded database if the new file is unreadable
  }
  return service.reader;
}

// ISO 3166-1 alpha-2 code, or null (private / reserved / unknown address, or no database).
export function lookupCountry(ip) {
  const reader = load();
  if (!reader || !ip || !isIP(ip)) return null;
  const hit = service.cache.get(ip);
  if (hit && Date.now() - hit.at < CACHE_TTL_MS) {
    service.hits++;
    return hit.country;
  }
  service.misses++;
  let country = null;
  try {
    const record = reader.get(ip);
    const code = record?.country?.iso_code ?? record?.registered_country?.iso_code ?? null;
    country = typeof code === "string" && /^[A-Z]{2}$/.test(code) ? code : null;
  } catch (error) {
    console.error(`[geoip] lookup failed: ${error.message}`);
  }
  if (service.cache.size >= CACHE_MAX) service.cache.delete(service.cache.keys().next().value); // oldest first
  service.cache.set(ip, { country, at: Date.now() });
  return country;
}

export function geoStatus() {
  const reader = load();
  return {
    configured: Boolean(service.path),
    loaded: Boolean(reader),
    error: service.error,
    database: reader ? reader.meta.database_type : null,
    builtAt: reader?.meta.build_epoch ? new Date(reader.meta.build_epoch * 1000).toISOString() : null,
    cacheEntries: service.cache.size,
    cacheHits: service.hits,
    cacheMisses: service.misses,
  };
}

export function clearGeoCache() {
  service.cache.clear();
}
