// The per-URL security middleware over real HTTP: signed links, encrypted parameters,
// per-URL IP / country / device rules, one-time links, revocation, status codes.
//
// A small HTTP server runs the same guard() the site's gate runs. Instead of the
// database it uses the in-memory store, which follows the same rules as the
// consume_signed_link() database function. The "x-test-*" headers stand in for the
// values the gate resolves (client IP, country, device key) and are only read by
// this test server, never by server.mjs.
import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { after, before, beforeEach, describe, test } from "node:test";

import { DEFAULT_POLICY, accessState } from "../lib/access-control.mjs";
import { encryptParam, signUrl } from "../lib/url-crypto.mjs";
import {
  canonicalPath,
  clientCertFingerprint,
  createMemoryStore,
  guard,
  matchPolicy,
  normalizeFingerprint,
  setLinkStore,
  setUrlPolicies,
  sha256,
  validPattern,
  compilePolicy,
} from "../lib/url-security.mjs";

process.env.URL_ENCRYPTION_KEYS = `k1:${randomBytes(32).toString("base64")}`;
process.env.URL_SIGNING_KEYS = `s1:${randomBytes(48).toString("base64")}`;

const CERT_PEM = readFileSync(new URL("./fixtures/client-cert.pem", import.meta.url), "utf8");
const CERT_FP = normalizeFingerprint(CERT_PEM);

let store;
let server;
let base;

before(async () => {
  server = createServer(async (req, res) => {
    const sec = {
      ip: req.headers["x-test-ip"] ?? "198.51.100.10",
      country: req.headers["x-test-country"] || null,
      deviceHash: req.headers["x-test-device"] || null,
      device: null,
      path: new URL(req.url, "http://t").pathname,
    };
    const refused = await guard(req, sec, { getAuth: async () => (req.headers["x-test-user"] ? { user: { id: req.headers["x-test-user"] } } : null) });
    res.setHeader("content-type", "application/json");
    if (refused) {
      res.writeHead(refused.status);
      return res.end(JSON.stringify(refused));
    }
    res.writeHead(200);
    res.end(JSON.stringify({ url: req.url, params: sec.params ?? null, linkId: sec.linkId ?? null, mechanism: sec.mechanism ?? null }));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => server.close());

beforeEach(() => {
  accessState().policy = { ...DEFAULT_POLICY };
  store = createMemoryStore({
    devices: [
      { id: "d1", token_hash: "hash-approved", code: "AAAA-0001", status: "approved", cert_fingerprint: CERT_FP },
      { id: "d2", token_hash: "hash-revoked", code: "AAAA-0002", status: "revoked", cert_fingerprint: null },
      { id: "d3", token_hash: "hash-new", code: "AAAA-0003", status: "registered", cert_fingerprint: null },
    ],
  });
  setLinkStore(store);
  setUrlPolicies([]);
});

const get = async (path, headers = {}) => {
  const res = await fetch(base + path, { headers, redirect: "manual" });
  return { status: res.status, body: await res.json() };
};

// Issues a signed link the way the admin API does and records it in the store.
function issue(path, params = [], { minutes = 10, maxUses = null, encrypt = [], revoked = false } = {}) {
  const id = randomUUID();
  const expiresAt = Date.now() + minutes * 60_000;
  const final = params.map(([k, v]) => [k, encrypt.includes(k) ? encryptParam(v, { purpose: `param:${path}:${k}`, ttlSeconds: minutes * 60 }) : v]);
  const signed = signUrl(path, final, { linkId: id, expiresAt });
  const sig = new URL(signed, "http://x").searchParams.get("sig");
  store.links.set(id, { id, path, sig_hash: sha256(sig), expires_at: new Date(expiresAt).toISOString(), max_uses: maxUses, use_count: 0, revoked_at: revoked ? new Date().toISOString() : null });
  return { url: signed, id };
}

const policy = (fields) => ({ id: randomUUID(), name: "p", enabled: true, ...fields });

describe("paths and policy matching", () => {
  test("canonicalPath defeats encoding and dot-segment tricks", () => {
    assert.equal(canonicalPath("/secure/%72eport"), "/secure/report");
    assert.equal(canonicalPath("/x/../secure/report"), "/secure/report");
    assert.equal(canonicalPath("//secure//report/"), "/secure/report");
    assert.equal(canonicalPath("/a/%2e%2e/b"), "/b");
    assert.equal(canonicalPath("/%E0%A4%A"), null);
    assert.equal(canonicalPath("/a%00b"), null);
  });
  test("patterns: exact beats prefix, longest prefix wins, case-insensitive", () => {
    const list = [
      compilePolicy(policy({ pattern: "/api/*" })),
      compilePolicy(policy({ pattern: "/api/reports/*" })),
      compilePolicy(policy({ pattern: "/api/reports/special" })),
      compilePolicy(policy({ pattern: "/off.html", enabled: false })),
    ];
    assert.equal(matchPolicy(list, "/api/reports/special").pattern, "/api/reports/special");
    assert.equal(matchPolicy(list, "/API/Reports/x").pattern, "/api/reports/*");
    assert.equal(matchPolicy(list, "/api/me").pattern, "/api/*");
    assert.equal(matchPolicy(list, "/off.html"), null);
    assert.equal(matchPolicy(list, "/index.html"), null);
  });
  test("validPattern", () => {
    assert.equal(validPattern("/Services.html"), "/services.html");
    assert.equal(validPattern("/api/reports/*"), "/api/reports/*");
    for (const bad of ["services.html", "/a/../b", "//a", "/a*b", "/a?b=1", "/<script>"]) assert.equal(validPattern(bad), null, bad);
  });
});

describe("pages without a policy", () => {
  test("are untouched", async () => {
    const r = await get("/index.html?utm=1");
    assert.equal(r.status, 200);
    assert.equal(r.body.url, "/index.html?utm=1");
  });
});

describe("signed links (built-in /secure/report)", () => {
  const report = () => issue("/secure/report", [["ref", "6f1c1b70-6b71-4d2a-9f3e-0a1b2c3d4e5f"]], { encrypt: ["ref"] });

  test("a valid link is accepted and the route receives the decrypted value", async () => {
    const { url, id } = report();
    const r = await get(url);
    assert.equal(r.status, 200);
    assert.equal(r.body.params.ref, "6f1c1b70-6b71-4d2a-9f3e-0a1b2c3d4e5f");
    assert.equal(r.body.linkId, id);
    assert.equal(r.body.url, "/secure/report?ref=6f1c1b70-6b71-4d2a-9f3e-0a1b2c3d4e5f"); // signature params removed
  });
  test("without a signature: 403", async () => {
    const r = await get("/secure/report?ref=" + encryptParam("x", { purpose: "param:/secure/report:ref" }));
    assert.equal(r.status, 403);
    assert.equal(r.body.reason, "signature_required");
  });
  test("plain (unencrypted) parameter: refused", async () => {
    const { url } = issue("/secure/report", [["ref", "6f1c1b70-6b71-4d2a-9f3e-0a1b2c3d4e5f"]]); // signed but not encrypted
    const r = await get(url);
    assert.equal(r.status, 400);
    assert.equal(r.body.reason, "param_malformed");
  });
  test("tampered encrypted parameter: 403 (signature catches it first)", async () => {
    const { url } = report();
    const u = new URL(url, "http://x");
    const ref = u.searchParams.get("ref");
    u.searchParams.set("ref", ref.slice(0, -3) + (ref.at(-3) === "A" ? "B" : "A") + ref.slice(-2));
    const r = await get(u.pathname + u.search);
    assert.equal(r.status, 403);
    assert.equal(r.body.reason, "signature_invalid");
  });
  test("encrypted value moved from another link: rejected", async () => {
    const a = new URL(report().url, "http://x");
    const b = new URL(issue("/secure/report", [["ref", "00000000-0000-4000-8000-000000000000"]], { encrypt: ["ref"] }).url, "http://x");
    b.searchParams.set("ref", a.searchParams.get("ref"));
    assert.equal((await get(b.pathname + b.search)).status, 403);
  });
  test("added parameter: 403", async () => {
    const { url } = report();
    const r = await get(url + "&admin=1");
    assert.equal(r.status, 403);
    assert.equal(r.body.reason, "signature_invalid");
  });
  test("path changed through encoding still checked against the canonical path", async () => {
    const { url } = report();
    const r = await get(url.replace("/secure/report", "/secure/%72eport"));
    assert.equal(r.status, 200); // same canonical path, same signature
    const r2 = await get(url.replace("/secure/report", "/SECURE/report"));
    assert.equal(r2.status, 403); // built-in still enforced; signature is case-sensitive
  });
  test("expired link: 410", async () => {
    const { url } = issue("/secure/report", [["ref", "x"]], { encrypt: ["ref"], minutes: 10 });
    const u = new URL(url, "http://x");
    // re-sign an already-expired link (as an admin could have done long ago)
    const id = randomUUID();
    const old = signUrl("/secure/report", [["ref", u.searchParams.get("ref")]], { linkId: id, expiresAt: Date.now() - 1000 });
    const r = await get(old);
    assert.equal(r.status, 410);
    assert.equal(r.body.reason, "link_expired");
  });
  test("one-time link: second use (replay) is 410", async () => {
    const { url } = issue("/secure/report", [["ref", "x"]], { encrypt: ["ref"], maxUses: 1 });
    assert.equal((await get(url)).status, 200);
    const replay = await get(url);
    assert.equal(replay.status, 410);
    assert.equal(replay.body.reason, "link_used");
  });
  test("concurrent replays of a one-time link: exactly one succeeds", async () => {
    const { url } = issue("/secure/report", [["ref", "x"]], { encrypt: ["ref"], maxUses: 1 });
    const results = await Promise.all(Array.from({ length: 8 }, () => get(url)));
    assert.equal(results.filter((r) => r.status === 200).length, 1);
  });
  test("max uses", async () => {
    const { url } = issue("/secure/report", [["ref", "x"]], { encrypt: ["ref"], maxUses: 3 });
    const codes = [];
    for (let i = 0; i < 4; i++) codes.push((await get(url)).status);
    assert.deepEqual(codes, [200, 200, 200, 410]);
  });
  test("revoked link: 410", async () => {
    const { url, id } = report();
    assert.equal((await get(url)).status, 200);
    store.links.get(id).revoked_at = new Date().toISOString();
    const r = await get(url);
    assert.equal(r.status, 410);
    assert.equal(r.body.reason, "link_revoked");
  });
  test("validly signed but never recorded (or deleted) link: 403", async () => {
    const { url, id } = report();
    store.links.delete(id);
    const r = await get(url);
    assert.equal(r.status, 403);
    assert.equal(r.body.reason, "link_unknown");
  });
  test("signature switched off: links refused (fail closed)", async () => {
    accessState().policy.signed_urls_enabled = false;
    const { url } = report();
    const r = await get(url);
    assert.equal(r.status, 403);
    assert.equal(r.body.reason, "signed_links_disabled");
  });
  test("encryption switched off: encrypted links refused (fail closed)", async () => {
    accessState().policy.param_encryption_enabled = false;
    const { url } = report();
    const r = await get(url);
    assert.equal(r.status, 403);
    assert.equal(r.body.reason, "param_encryption_disabled");
  });
  test("a refused request does not use up a one-time link", async () => {
    setUrlPolicies([policy({ pattern: "/secure/*", block_cidrs: ["203.0.113.0/24"] })]);
    const { url } = issue("/secure/report", [["ref", "x"]], { encrypt: ["ref"], maxUses: 1 });
    assert.equal((await get(url, { "x-test-ip": "203.0.113.5" })).status, 403);
    assert.equal((await get(url, { "x-test-ip": "198.51.100.10" })).status, 200);
  });
  test("database unavailable: built-in signed endpoints are refused (503), other pages keep working", async () => {
    setUrlPolicies([], { ready: false });
    const { url } = report();
    assert.equal((await get(url)).status, 503);
    assert.equal((await get("/index.html")).status, 200);
  });
});

describe("per-URL policies", () => {
  test("require_login: 401 when signed out", async () => {
    setUrlPolicies([policy({ pattern: "/members/*", require_login: true })]);
    assert.equal((await get("/members/area")).status, 401);
    assert.equal((await get("/members/area", { "x-test-user": "u1" })).status, 200);
  });
  test("signature required on an ordinary page", async () => {
    setUrlPolicies([policy({ pattern: "/services.html", require_signature: true })]);
    assert.equal((await get("/services.html")).status, 403);
    const { url } = issue("/services.html", [["ref", "campaign-7"]]);
    const ok = await get(url);
    assert.equal(ok.status, 200);
    assert.equal(ok.body.url, "/services.html?ref=campaign-7");
  });
  test("policy-required encrypted parameters", async () => {
    setUrlPolicies([policy({ pattern: "/api/x", encrypted_params: ["account"] })]);
    assert.equal((await get("/api/x")).body.reason, "param_required");
    assert.equal((await get("/api/x?account=12345")).body.reason, "param_malformed");
    const token = encryptParam("12345", { purpose: "param:/api/x:account" });
    const ok = await get(`/api/x?account=${token}&page=2`);
    assert.equal(ok.status, 200);
    assert.equal(ok.body.params.account, "12345");
    assert.equal(ok.body.url, "/api/x?page=2&account=12345");
    const twice = await get(`/api/x?account=${token}&account=${token}`);
    assert.equal(twice.body.reason, "param_malformed");
    const expired = encryptParam("12345", { purpose: "param:/api/x:account", ttlSeconds: 1, now: Date.now() - 5000 });
    assert.equal((await get(`/api/x?account=${expired}`)).status, 410);
  });
  test("IP allowlist and blocklist (IPv4 and IPv6, CIDR)", async () => {
    setUrlPolicies([
      policy({ pattern: "/office/*", ip_mode: "allowlist", allow_cidrs: ["192.0.2.0/24", "2001:db8:1::/48"], block_cidrs: ["192.0.2.66"] }),
    ]);
    const at = (ip) => get("/office/files", { "x-test-ip": ip }).then((r) => [r.status, r.body.reason ?? null]);
    assert.deepEqual(await at("192.0.2.10"), [200, null]);
    assert.deepEqual(await at("192.0.2.66"), [403, "url_ip_blocked"]);
    assert.deepEqual(await at("192.0.3.1"), [403, "url_ip_not_allowlisted"]);
    assert.deepEqual(await at("2001:db8:1:ffff::1"), [200, null]);
    assert.deepEqual(await at("2001:db8:2::1"), [403, "url_ip_not_allowlisted"]);
    assert.deepEqual(await at("unknown"), [403, "url_ip_not_allowlisted"]);
  });
  test("country allowlist, denylist and unknown handling", async () => {
    setUrlPolicies([
      policy({ pattern: "/rw-only", geo_mode: "allow", countries: ["RW"], unknown_country: "deny" }),
      policy({ pattern: "/not-xx", geo_mode: "block", countries: ["KP", "IR"], unknown_country: "allow" }),
    ]);
    const at = (path, country) => get(path, { "x-test-country": country ?? "" }).then((r) => [r.status, r.body.reason ?? null]);
    assert.deepEqual(await at("/rw-only", "RW"), [200, null]);
    assert.deepEqual(await at("/rw-only", "KE"), [403, "url_country_blocked"]);
    assert.deepEqual(await at("/rw-only", null), [403, "url_country_unknown"]);
    assert.deepEqual(await at("/not-xx", "KP"), [403, "url_country_blocked"]);
    assert.deepEqual(await at("/not-xx", "RW"), [200, null]);
    assert.deepEqual(await at("/not-xx", null), [200, null]);
  });
  test("approved devices: unknown, registered, revoked, approved", async () => {
    setUrlPolicies([policy({ pattern: "/devices-only", device_mode: "approved" })]);
    const at = (hash) => get("/devices-only", hash ? { "x-test-device": hash } : {}).then((r) => [r.status, r.body.reason ?? null]);
    assert.deepEqual(await at(null), [403, "device_not_approved"]);
    assert.deepEqual(await at("hash-new"), [403, "device_not_approved"]);
    assert.deepEqual(await at("hash-revoked"), [403, "device_revoked"]);
    assert.deepEqual(await at("hash-approved"), [200, null]);
  });
  test("disabled policy and switched-off per-URL policies are not applied", async () => {
    setUrlPolicies([policy({ pattern: "/x", ip_mode: "allowlist", allow_cidrs: ["192.0.2.1"], enabled: false })]);
    assert.equal((await get("/x")).status, 200);
    setUrlPolicies([policy({ pattern: "/x", ip_mode: "allowlist", allow_cidrs: ["192.0.2.1"] })]);
    assert.equal((await get("/x")).status, 403);
    accessState().policy.url_policies_enabled = false;
    assert.equal((await get("/x")).status, 200);
  });
  test("a signature on an unprotected path is still verified (expiry, revocation)", async () => {
    const { url, id } = issue("/learn.html", [["a", "1"]]);
    assert.equal((await get(url)).status, 200);
    store.links.get(id).revoked_at = new Date().toISOString();
    assert.equal((await get(url)).status, 410);
    assert.equal((await get(url.replace("a=1", "a=2"))).status, 403);
  });
});

describe("client certificates (mTLS device identity)", () => {
  const headers = (extra = {}) => ({ "x-client-cert-auth": "proxy-secret-123", "x-client-verify": "SUCCESS", "x-client-cert": encodeURIComponent(CERT_PEM), ...extra });
  const fakeReq = (h, peer = "127.0.0.1") => ({ socket: { remoteAddress: peer }, headers: h });

  before(() => {
    process.env.CLIENT_CERT_PROXY_SECRET = "proxy-secret-123";
  });
  after(() => {
    delete process.env.CLIENT_CERT_PROXY_SECRET;
  });

  test("fingerprint formats", () => {
    assert.match(CERT_FP, /^[0-9a-f]{64}$/);
    assert.equal(normalizeFingerprint(CERT_FP.toUpperCase().match(/../g).join(":")), CERT_FP);
    assert.equal(normalizeFingerprint("nonsense"), null);
  });
  test("accepted only from a trusted proxy with the shared secret and a verified certificate", () => {
    assert.equal(clientCertFingerprint(fakeReq(headers())), CERT_FP);
    assert.equal(clientCertFingerprint(fakeReq(headers({ "x-client-cert": CERT_PEM.replace(/\n/g, " ") }))), CERT_FP); // Apache style
    assert.equal(clientCertFingerprint(fakeReq(headers(), "203.0.113.9")), null); // not from the local proxy
    assert.equal(clientCertFingerprint(fakeReq(headers({ "x-client-cert-auth": "guess" }))), null);
    assert.equal(clientCertFingerprint(fakeReq(headers({ "x-client-verify": "FAILED:unable to verify" }))), null);
    assert.equal(clientCertFingerprint(fakeReq(headers({ "x-client-cert": "garbage" }))), null);
    assert.equal(clientCertFingerprint(fakeReq(headers()), Date.parse("2100-01-01")), null); // expired certificate
  });
  test("certificate policy over HTTP", async () => {
    setUrlPolicies([policy({ pattern: "/mtls/*", device_mode: "certificate" })]);
    assert.equal((await get("/mtls/a")).body.reason, "device_cert_required");
    assert.equal((await get("/mtls/a", headers())).status, 200);
    store.devices[0].status = "revoked";
    assert.equal((await get("/mtls/a", headers())).body.reason, "device_revoked");
    store.devices[0].cert_fingerprint = null;
    assert.equal((await get("/mtls/a", headers())).body.reason, "device_cert_unknown");
  });
});
