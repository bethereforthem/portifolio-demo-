// Minimal MaxMind DB writer used only by the tests, so lib/geoip.mjs is tested
// against a real binary file in the official format without shipping a database.
import { isIP } from "node:net";

import { ipv6Bytes } from "../../lib/geoip.mjs";

function sizeHeader(type, size) {
  const extended = type > 7;
  const first = (extended ? 0 : type) << 5;
  const out = [];
  if (size < 29) out.push(first | size);
  else if (size < 285) out.push(first | 29);
  else if (size < 65821) out.push(first | 30);
  else out.push(first | 31);
  if (extended) out.push(type - 7);
  if (size >= 29 && size < 285) out.push(size - 29);
  else if (size >= 285 && size < 65821) out.push((size - 285) >> 8, (size - 285) & 0xff);
  else if (size >= 65821) {
    const n = size - 65821;
    out.push((n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff);
  }
  return Buffer.from(out);
}

function uintBytes(n) {
  const out = [];
  while (n > 0) {
    out.unshift(n & 0xff);
    n = Math.floor(n / 256);
  }
  return Buffer.from(out);
}

export function encode(value) {
  if (value && typeof value === "object" && "pointer" in value) {
    const p = value.pointer;
    return Buffer.from([(1 << 5) | ((p >> 8) & 7), p & 0xff]); // 11-bit pointer
  }
  if (typeof value === "string") {
    const b = Buffer.from(value, "utf8");
    return Buffer.concat([sizeHeader(2, b.length), b]);
  }
  if (typeof value === "boolean") return sizeHeader(14, value ? 1 : 0);
  if (typeof value === "number") {
    const b = uintBytes(value);
    const type = value < 2 ** 16 ? 5 : value < 2 ** 32 ? 6 : 9;
    return Buffer.concat([sizeHeader(type, b.length), b]);
  }
  if (Array.isArray(value)) return Buffer.concat([sizeHeader(11, value.length), ...value.map(encode)]);
  const entries = Object.entries(value);
  return Buffer.concat([sizeHeader(7, entries.length), ...entries.flatMap(([k, v]) => [encode(k), encode(v)])]);
}

function prefixBits(cidr) {
  const [addr, len] = cidr.split("/");
  const bytes = isIP(addr) === 4 ? [...new Uint8Array(12), ...addr.split(".").map(Number)] : [...ipv6Bytes(addr)];
  const prefix = (isIP(addr) === 4 ? 96 : 0) + Number(len);
  const bits = [];
  for (let i = 0; i < prefix; i++) bits.push((bytes[i >> 3] >> (7 - (i & 7))) & 1);
  return bits;
}

// entries: [{ cidr, data }] or [{ cidr, pointerTo: index of an earlier entry }]
export function buildMmdb(entries, { databaseType = "Test-Country" } = {}) {
  const data = [];
  const offsets = [];
  let size = 0;
  for (const e of entries) {
    const buf = encode(e.pointerTo !== undefined ? { pointer: offsets[e.pointerTo] } : e.data);
    offsets.push(size);
    data.push(buf);
    size += buf.length;
  }
  const nodes = [[null, null]];
  entries.forEach((e, idx) => {
    const bits = prefixBits(e.cidr);
    let node = 0;
    bits.forEach((bit, i) => {
      if (i === bits.length - 1) {
        nodes[node][bit] = { data: offsets[idx] };
        return;
      }
      const next = nodes[node][bit];
      if (next?.node !== undefined) node = next.node;
      else {
        nodes.push([null, null]);
        nodes[node][bit] = { node: nodes.length - 1 };
        node = nodes.length - 1;
      }
    });
  });
  const count = nodes.length;
  const value = (r) => (r === null ? count : r.node !== undefined ? r.node : count + 16 + r.data);
  const tree = Buffer.alloc(count * 6);
  nodes.forEach(([l, r], i) => {
    tree.writeUIntBE(value(l), i * 6, 3);
    tree.writeUIntBE(value(r), i * 6 + 3, 3);
  });
  const meta = encode({
    node_count: count,
    record_size: 24,
    ip_version: 6,
    database_type: databaseType,
    languages: ["en"],
    binary_format_major_version: 2,
    binary_format_minor_version: 0,
    build_epoch: 1764547200,
    description: { en: "test database" },
  });
  return Buffer.concat([tree, Buffer.alloc(16), ...data, Buffer.from("abcdef4d61784d696e642e636f6d", "hex"), meta]);
}
