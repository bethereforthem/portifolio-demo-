// AES-256-GCM parameter encryption and HMAC-SHA256 URL signatures.
import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { beforeEach, describe, test } from "node:test";

import {
  UrlSecurityError,
  canonicalString,
  decryptParam,
  encryptParam,
  keyStatus,
  parseKeyList,
  signUrl,
  verifySignedUrl,
} from "../lib/url-crypto.mjs";

const key = (bytes = 32) => randomBytes(bytes).toString("base64");
const K1 = key();
const K2 = key();
const S1 = key(48);
const S2 = key(48);

const rejects = (fn, status, code) =>
  assert.throws(fn, (e) => e instanceof UrlSecurityError && e.status === status && e.code === code, `expected ${status} ${code}`);

function flip(token, at = -5) {
  const chars = token.split("");
  const i = at < 0 ? chars.length + at : at;
  chars[i] = chars[i] === "A" ? "B" : "A";
  return chars.join("");
}

beforeEach(() => {
  process.env.URL_ENCRYPTION_KEYS = `k1:${K1}`;
  process.env.URL_SIGNING_KEYS = `s1:${S1}`;
});

describe("key configuration", () => {
  test("parses key lists and picks the first key as active", () => {
    const parsed = parseKeyList(`k2:${K2},k1:${K1}`, { exactBytes: 32, name: "X" });
    assert.equal(parsed.active, "k2");
    assert.deepEqual([...parsed.keys.keys()], ["k2", "k1"]);
  });
  test("rejects short, malformed and duplicate keys", () => {
    assert.throws(() => parseKeyList(`k1:${key(16)}`, { exactBytes: 32, name: "X" }), /exactly 32 bytes/);
    assert.throws(() => parseKeyList(`k1:${key(16)}`, { minBytes: 32, name: "X" }), /at least 32 bytes/);
    assert.throws(() => parseKeyList(`bad id:${K1}`, { exactBytes: 32, name: "X" }), /kid:base64key/);
    assert.throws(() => parseKeyList(`k1:${K1},k1:${K2}`, { exactBytes: 32, name: "X" }), /used twice/);
  });
  test("status never exposes key material", () => {
    const status = JSON.stringify(keyStatus());
    assert.ok(!status.includes(K1) && !status.includes(S1));
    assert.equal(keyStatus().encryption.active, "k1");
  });
  test("refuses to work without keys (fails closed)", () => {
    process.env.URL_ENCRYPTION_KEYS = "";
    process.env.URL_SIGNING_KEYS = "";
    rejects(() => encryptParam("x", { purpose: "p" }), 503, "encryption_not_configured");
    rejects(() => decryptParam("e1.k1.abc", { purpose: "p" }), 503, "encryption_not_configured");
    rejects(() => signUrl("/a", [], { linkId: randomUUID(), expiresAt: Date.now() + 1000 }), 503, "signing_not_configured");
  });
});

describe("parameter encryption (AES-256-GCM)", () => {
  test("round-trips and hides the value", () => {
    const token = encryptParam("report-42", { purpose: "param:/x:ref" });
    assert.match(token, /^e1\.k1\.[A-Za-z0-9_-]+$/);
    assert.ok(!token.includes("report-42"));
    assert.equal(decryptParam(token, { purpose: "param:/x:ref" }), "report-42");
  });
  test("uses a fresh random IV every time", () => {
    const a = encryptParam("same", { purpose: "p" });
    const b = encryptParam("same", { purpose: "p" });
    assert.notEqual(a, b);
    assert.notEqual(a.split(".")[2].slice(0, 16), b.split(".")[2].slice(0, 16));
  });
  test("detects tampering anywhere in the token", () => {
    const token = encryptParam("value", { purpose: "p" });
    const body = token.split(".")[2];
    for (const pos of [0, 5, 16, Math.floor(body.length / 2), body.length - 2]) {
      rejects(() => decryptParam(flip(token, "e1.k1.".length + pos), { purpose: "p" }), 400, "param_invalid");
    }
  });
  test("is bound to its purpose (URL + parameter name)", () => {
    const token = encryptParam("value", { purpose: "param:/secure/report:ref" });
    rejects(() => decryptParam(token, { purpose: "param:/secure/report:other" }), 400, "param_invalid");
    rejects(() => decryptParam(token, { purpose: "param:/elsewhere:ref" }), 400, "param_invalid");
  });
  test("rejects malformed tokens", () => {
    for (const bad of ["", "plain", "e1.k1.", "e1..abc", "e1.k1.short", "e2.k1." + "A".repeat(60), "e1.k1." + "A".repeat(60) + "=", "e1.k1." + "*".repeat(60)]) {
      rejects(() => decryptParam(bad, { purpose: "p" }), 400, "param_malformed");
    }
  });
  test("rejects a token from an unknown key id", () => {
    const token = encryptParam("value", { purpose: "p" }).replace("e1.k1.", "e1.k9.");
    rejects(() => decryptParam(token, { purpose: "p" }), 400, "param_invalid");
  });
  test("expires", () => {
    const now = Date.now();
    const token = encryptParam("value", { purpose: "p", ttlSeconds: 60, now });
    assert.equal(decryptParam(token, { purpose: "p", now: now + 59_000 }), "value");
    rejects(() => decryptParam(token, { purpose: "p", now: now + 61_000 }), 410, "param_expired");
  });
  test("supports key rotation", () => {
    const old = encryptParam("value", { purpose: "p" });
    process.env.URL_ENCRYPTION_KEYS = `k2:${K2},k1:${K1}`; // new key first, old key still accepted
    assert.equal(decryptParam(old, { purpose: "p" }), "value");
    const fresh = encryptParam("value", { purpose: "p" });
    assert.match(fresh, /^e1\.k2\./);
    process.env.URL_ENCRYPTION_KEYS = `k2:${K2}`; // old key retired
    rejects(() => decryptParam(old, { purpose: "p" }), 400, "param_invalid");
    assert.equal(decryptParam(fresh, { purpose: "p" }), "value");
  });
});

describe("signed URLs (HMAC-SHA256)", () => {
  const sign = (path, params = [], ms = 60_000, linkId = randomUUID()) => {
    const signed = signUrl(path, params, { linkId, expiresAt: Date.now() + ms });
    const url = new URL(signed, "http://x.invalid");
    return { signed, url, linkId };
  };

  test("verifies an untouched link", () => {
    const { url, linkId } = sign("/secure/report", [["ref", "abc"]]);
    const result = verifySignedUrl(url.pathname, url.searchParams);
    assert.equal(result.linkId, linkId);
  });
  test("parameter order does not matter, content does", () => {
    const { url } = sign("/p", [["b", "2"], ["a", "1"]]);
    const reordered = new URLSearchParams([...url.searchParams].reverse());
    assert.ok(verifySignedUrl("/p", reordered));
  });
  test("rejects a changed, added or removed parameter", () => {
    const { url } = sign("/p", [["user", "alice"], ["role", "viewer"]]);
    const changed = new URLSearchParams(url.searchParams);
    changed.set("role", "admin");
    rejects(() => verifySignedUrl("/p", changed), 403, "signature_invalid");
    const added = new URLSearchParams(url.searchParams);
    added.append("debug", "1");
    rejects(() => verifySignedUrl("/p", added), 403, "signature_invalid");
    const duplicated = new URLSearchParams(url.searchParams);
    duplicated.append("role", "admin");
    rejects(() => verifySignedUrl("/p", duplicated), 403, "signature_invalid");
    const removed = new URLSearchParams(url.searchParams);
    removed.delete("user");
    rejects(() => verifySignedUrl("/p", removed), 403, "signature_invalid");
  });
  test("rejects a different path", () => {
    const { url } = sign("/p");
    rejects(() => verifySignedUrl("/q", url.searchParams), 403, "signature_invalid");
    rejects(() => verifySignedUrl("/P", url.searchParams), 403, "signature_invalid");
  });
  test("rejects a pushed-back expiry", () => {
    const { url } = sign("/p", [], 1000);
    url.searchParams.set("exp", String(Math.floor(Date.now() / 1000) + 86400 * 365));
    rejects(() => verifySignedUrl("/p", url.searchParams), 403, "signature_invalid");
  });
  test("rejects an expired link with 410", () => {
    const { url } = sign("/p", [], 1000);
    rejects(() => verifySignedUrl("/p", url.searchParams, { now: Date.now() + 5000 }), 410, "link_expired");
  });
  test("rejects a forged signature, a missing signature and malformed fields", () => {
    const { url } = sign("/p");
    const forged = new URLSearchParams(url.searchParams);
    forged.set("sig", flip(forged.get("sig"), 3));
    rejects(() => verifySignedUrl("/p", forged), 403, "signature_invalid");
    const missing = new URLSearchParams(url.searchParams);
    missing.delete("sig");
    rejects(() => verifySignedUrl("/p", missing), 403, "signature_required");
    for (const [k, v] of [["sig", "short"], ["exp", "soon"], ["lid", "not-a-uuid"], ["kid", "bad kid!"]]) {
      const bad = new URLSearchParams(url.searchParams);
      bad.set(k, v);
      rejects(() => verifySignedUrl("/p", bad), 400, "signature_malformed");
    }
    const twoSigs = new URLSearchParams(url.searchParams);
    twoSigs.append("sig", url.searchParams.get("sig"));
    rejects(() => verifySignedUrl("/p", twoSigs), 400, "signature_malformed");
  });
  test("a link signed with another key is rejected; rotation keeps old links valid", () => {
    const { url } = sign("/p");
    process.env.URL_SIGNING_KEYS = `s2:${S2},s1:${S1}`;
    assert.ok(verifySignedUrl("/p", url.searchParams));
    process.env.URL_SIGNING_KEYS = `s2:${S2}`;
    rejects(() => verifySignedUrl("/p", url.searchParams), 403, "signature_invalid");
    process.env.URL_SIGNING_KEYS = `s1:${key(48)}`; // same key id, different secret
    rejects(() => verifySignedUrl("/p", url.searchParams), 403, "signature_invalid");
  });
  test("refuses reserved parameter names when signing", () => {
    assert.throws(() => signUrl("/p", [["sig", "x"]], { linkId: randomUUID(), expiresAt: Date.now() + 1000 }), /reserved/);
  });
  test("canonical form escapes separators so values cannot be shifted between keys", () => {
    const a = canonicalString("/p", new URLSearchParams([["a", "1&b=2"]]));
    const b = canonicalString("/p", new URLSearchParams([["a", "1"], ["b", "2"]]));
    assert.notEqual(a, b);
  });
});
