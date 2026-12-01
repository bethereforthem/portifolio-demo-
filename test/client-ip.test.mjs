// Client IP behind reverse proxies, X-Forwarded-For spoofing, and IPv4 / IPv6 / CIDR edge cases.
import assert from "node:assert/strict";
import { describe, test } from "node:test";

import { isTrustedProxy, matchIpRule, normalizeIp, parseCidr, resolveClientIp } from "../lib/access-control.mjs";

const LOOPBACK = ["127.0.0.0/8", "::1"].map(parseCidr);

describe("resolveClientIp", () => {
  test("no proxy configured: the socket address, X-Forwarded-For ignored", () => {
    assert.equal(resolveClientIp({ peer: "203.0.113.9", forwardedFor: "1.1.1.1", trustProxy: 0, trusted: LOOPBACK }), "203.0.113.9");
  });
  test("ngrok -> Apache -> Node (TRUST_PROXY=2): the visitor's address", () => {
    assert.equal(resolveClientIp({ peer: "127.0.0.1", forwardedFor: "198.51.100.7, 127.0.0.1", trustProxy: 2, trusted: LOOPBACK }), "198.51.100.7");
  });
  test("a visitor's forged X-Forwarded-For entries are skipped", () => {
    // visitor sent "X-Forwarded-For: 10.0.0.1, 127.0.0.1"; ngrok and Apache appended the real hops
    const ip = resolveClientIp({ peer: "127.0.0.1", forwardedFor: "10.0.0.1, 127.0.0.1, 198.51.100.7, 127.0.0.1", trustProxy: 2, trusted: LOOPBACK });
    assert.equal(ip, "198.51.100.7");
  });
  test("forged header from a direct (non-proxy) connection is ignored entirely", () => {
    // someone reaches the Node port directly and claims to be an allowlisted address
    const ip = resolveClientIp({ peer: "192.0.2.50", forwardedFor: "10.1.1.1, 127.0.0.1", trustProxy: 2, trusted: LOOPBACK });
    assert.equal(ip, "192.0.2.50");
  });
  test("never skips more hops than configured", () => {
    const ip = resolveClientIp({ peer: "127.0.0.1", forwardedFor: "127.0.0.5, 127.0.0.1, 127.0.0.1", trustProxy: 2, trusted: LOOPBACK });
    assert.equal(ip, "127.0.0.1");
  });
  test("stops at the first untrusted hop even if more hops are allowed", () => {
    const ip = resolveClientIp({ peer: "127.0.0.1", forwardedFor: "6.6.6.6, 198.51.100.7", trustProxy: 5, trusted: LOOPBACK });
    assert.equal(ip, "198.51.100.7");
  });
  test("garbage entries cannot become the client address", () => {
    const ip = resolveClientIp({ peer: "127.0.0.1", forwardedFor: "not-an-ip, 127.0.0.1", trustProxy: 2, trusted: LOOPBACK });
    assert.equal(ip, "127.0.0.1");
    const huge = Array.from({ length: 60 }, () => "1.2.3.4").join(",");
    assert.equal(resolveClientIp({ peer: "127.0.0.1", forwardedFor: huge, trustProxy: 2, trusted: LOOPBACK }), "127.0.0.1");
  });
  test("IPv6 and IPv4-mapped peers", () => {
    assert.equal(resolveClientIp({ peer: "::ffff:127.0.0.1", forwardedFor: "2001:db8::1", trustProxy: 1, trusted: LOOPBACK }), "2001:db8::1");
    assert.equal(resolveClientIp({ peer: "::1", forwardedFor: "[2001:db8::2]:443", trustProxy: 1, trusted: LOOPBACK }), "2001:db8::2");
  });
  test("custom TRUSTED_PROXIES list", () => {
    const trusted = ["10.0.0.0/8"].map(parseCidr);
    assert.ok(isTrustedProxy("10.2.3.4", trusted));
    assert.ok(!isTrustedProxy("127.0.0.1", trusted));
    assert.equal(resolveClientIp({ peer: "10.2.3.4", forwardedFor: "203.0.113.1", trustProxy: 1, trusted }), "203.0.113.1");
    assert.equal(resolveClientIp({ peer: "127.0.0.1", forwardedFor: "203.0.113.1", trustProxy: 1, trusted }), "127.0.0.1");
  });
});

describe("IP normalisation and CIDR matching", () => {
  test("normalizeIp edge cases", () => {
    assert.equal(normalizeIp("::ffff:192.0.2.1"), "192.0.2.1");
    assert.equal(normalizeIp("[2001:DB8::1]:8443"), "2001:db8::1");
    assert.equal(normalizeIp("fe80::1%eth0"), "fe80::1");
    assert.equal(normalizeIp("192.0.2.1:5000"), "192.0.2.1");
    for (const bad of ["", "999.1.1.1", "1.2.3", "abc", "1.2.3.4.5", "::g", null, undefined]) assert.equal(normalizeIp(bad), null, String(bad));
  });
  test("parseCidr accepts addresses and ranges, rejects nonsense", () => {
    assert.equal(parseCidr("192.168.1.7").cidr, "192.168.1.7/32");
    assert.equal(parseCidr("2001:db8::/32").cidr, "2001:db8::/32");
    assert.equal(parseCidr("0.0.0.0/0").prefix, 0);
    assert.equal(parseCidr("::/0").prefix, 0);
    for (const bad of ["10.0.0.0/33", "2001:db8::/129", "10.0.0.0/-1", "10.0.0.0/8/8", "10.0.0.0/abc", "10.0.0/8", ""]) assert.equal(parseCidr(bad), null, bad);
  });
  const rules = (list) => list.map(([c, action]) => ({ ...parseCidr(c), action, expiresAt: null }));
  test("most specific rule wins; block wins a tie", () => {
    const set = rules([["10.0.0.0/8", "block"], ["10.1.2.3", "allow"], ["10.9.0.0/16", "allow"], ["10.9.0.0/16", "block"]]);
    assert.equal(matchIpRule(set, "10.1.2.3").action, "allow");
    assert.equal(matchIpRule(set, "10.1.2.4").action, "block");
    assert.equal(matchIpRule(set, "10.9.1.1").action, "block");
    assert.equal(matchIpRule(set, "11.0.0.1"), null);
  });
  test("range boundaries (IPv4 and IPv6)", () => {
    const set = rules([["192.168.1.0/24", "allow"], ["2001:db8:abcd::/48", "allow"]]);
    assert.ok(matchIpRule(set, "192.168.1.0"));
    assert.ok(matchIpRule(set, "192.168.1.255"));
    assert.equal(matchIpRule(set, "192.168.2.0"), null);
    assert.equal(matchIpRule(set, "192.168.0.255"), null);
    assert.ok(matchIpRule(set, "2001:db8:abcd:ffff:ffff:ffff:ffff:ffff"));
    assert.equal(matchIpRule(set, "2001:db8:abce::"), null);
  });
  test("IPv4 rules never match IPv6 addresses and vice versa", () => {
    const set = rules([["0.0.0.0/0", "block"]]);
    assert.equal(matchIpRule(set, "2001:db8::1"), null);
    const v6 = rules([["::/0", "block"]]);
    assert.equal(matchIpRule(v6, "1.2.3.4"), null);
  });
  test("expired temporary rules are ignored", () => {
    const set = [{ ...parseCidr("1.2.3.4"), action: "block", expiresAt: Date.now() - 1 }];
    assert.equal(matchIpRule(set, "1.2.3.4"), null);
  });
});
