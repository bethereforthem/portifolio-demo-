// GeoIP country lookup (MaxMind DB format), caching and unknown / private addresses.
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, describe, test } from "node:test";

import { MmdbReader, clearGeoCache, geoStatus, ipv6Bytes, lookupCountry } from "../lib/geoip.mjs";
import { buildMmdb } from "./helpers/mmdb-writer.mjs";

const country = (iso) => ({ continent: { code: "AF" }, country: { iso_code: iso, names: { en: iso } } });
const DB = buildMmdb([
  { cidr: "41.186.0.0/16", data: country("RW") },
  { cidr: "102.22.128.0/18", data: country("RW") },
  { cidr: "8.8.8.0/24", data: country("US") },
  { cidr: "2001:db8::/32", data: country("DE") },
  { cidr: "196.0.0.0/8", pointerTo: 0 }, // shared record through a data-section pointer
  { cidr: "100.64.0.0/10", data: { registered_country: { iso_code: "KE" } } },
  { cidr: "45.0.0.0/8", data: { country: { iso_code: "not-a-code" } } },
]);

describe("MmdbReader", () => {
  const reader = new MmdbReader(DB);
  test("reads metadata", () => {
    assert.equal(reader.meta.database_type, "Test-Country");
    assert.equal(reader.ipVersion, 6);
    assert.equal(reader.recordSize, 24);
  });
  test("IPv4 lookups, including range boundaries", () => {
    assert.equal(reader.get("41.186.0.0").country.iso_code, "RW");
    assert.equal(reader.get("41.186.255.255").country.iso_code, "RW");
    assert.equal(reader.get("41.187.0.0"), null);
    assert.equal(reader.get("8.8.8.8").country.iso_code, "US");
    assert.equal(reader.get("102.22.191.1").country.iso_code, "RW");
    assert.equal(reader.get("102.22.192.1"), null);
  });
  test("IPv6 lookups", () => {
    assert.equal(reader.get("2001:db8:1234::1").country.iso_code, "DE");
    assert.equal(reader.get("2001:db9::1"), null);
  });
  test("follows data pointers", () => {
    assert.equal(reader.get("196.12.0.1").country.iso_code, "RW");
  });
  test("invalid input", () => {
    assert.equal(reader.get("not an ip"), null);
    assert.equal(reader.get(""), null);
  });
  test("rejects files that are not MaxMind databases", () => {
    assert.throws(() => new MmdbReader(Buffer.from("hello world")), /not a MaxMind DB/);
  });
  test("ipv6Bytes handles compressed and embedded-IPv4 forms", () => {
    assert.deepEqual([...ipv6Bytes("::1")], [...new Array(15).fill(0), 1]);
    assert.deepEqual([...ipv6Bytes("::ffff:1.2.3.4")].slice(10), [0xff, 0xff, 1, 2, 3, 4]);
    assert.deepEqual([...ipv6Bytes("::1.2.3.4")].slice(12), [1, 2, 3, 4]);
    assert.deepEqual([...ipv6Bytes("2001:db8::")].slice(0, 4), [0x20, 0x01, 0x0d, 0xb8]);
  });
});

describe("lookupCountry service", () => {
  let previous;
  before(() => {
    previous = process.env.GEOIP_DB_PATH;
    const dir = mkdtempSync(join(tmpdir(), "geoip-test-"));
    const file = join(dir, "test.mmdb");
    writeFileSync(file, DB);
    process.env.GEOIP_DB_PATH = file;
    clearGeoCache();
  });
  after(() => {
    if (previous === undefined) delete process.env.GEOIP_DB_PATH;
    else process.env.GEOIP_DB_PATH = previous;
  });

  test("returns ISO codes, falls back to registered_country, rejects bad codes", () => {
    assert.equal(lookupCountry("41.186.10.10"), "RW");
    assert.equal(lookupCountry("100.64.1.1"), "KE");
    assert.equal(lookupCountry("45.1.1.1"), null);
  });
  test("private, reserved and unknown addresses are unknown (null)", () => {
    for (const ip of ["10.0.0.1", "192.168.1.1", "127.0.0.1", "::1", "fe80::1", "unknown"]) assert.equal(lookupCountry(ip), null, ip);
  });
  test("caches lookups", () => {
    clearGeoCache();
    const before = geoStatus();
    lookupCountry("8.8.8.8");
    lookupCountry("8.8.8.8");
    lookupCountry("8.8.8.8");
    const now = geoStatus();
    assert.equal(now.cacheMisses - before.cacheMisses, 1);
    assert.equal(now.cacheHits - before.cacheHits, 2);
    assert.equal(now.loaded, true);
  });
  test("a missing database file means 'unknown', never a crash", () => {
    process.env.GEOIP_DB_PATH = join(tmpdir(), "does-not-exist.mmdb");
    assert.equal(lookupCountry("8.8.8.8"), null);
    assert.ok(geoStatus().error);
  });
});
