// Blocking when every device shares one public IP (home router / ngrok): the admin
// keeps access through their approved DEVICE, while the other devices on the same IP
// are blocked by the country rule. An allow rule for the shared IP lets them all in,
// which is why the admin is protected by device approval instead.
import assert from "node:assert/strict";
import { describe, test } from "node:test";

import { DEFAULT_POLICY, evaluateAccess, parseCidr } from "../lib/access-control.mjs";
import { macForIp } from "../lib/mac.mjs";

const SHARED_IP = "154.68.64.86";
const policy = { ...DEFAULT_POLICY, geo_enabled: true, geo_mode: "block", countries: ["RW"], unknown_country: "allow" };
const rule = (cidr, action) => ({ ...parseCidr(cidr), id: cidr, action, expiresAt: null });
const state = (rules = []) => ({ policy, rules, exempt: new Set() });

describe("shared public IP", () => {
  test("country block: the admin's approved device passes, other devices on the same IP are blocked", () => {
    const admin = evaluateAccess(state(), { ip: SHARED_IP, country: "RW", device: { status: "approved" } });
    const phone = evaluateAccess(state(), { ip: SHARED_IP, country: "RW", device: { status: "registered" } });
    const vm = evaluateAccess(state(), { ip: SHARED_IP, country: "RW", device: null });
    assert.equal(admin.allow, true);
    assert.equal(phone.reason, "country_blocked");
    assert.equal(vm.reason, "country_blocked");
  });

  test("an allow rule for the shared IP lets EVERY device through the country block (the reported bug)", () => {
    const phone = evaluateAccess(state([rule(`${SHARED_IP}/32`, "allow")]), { ip: SHARED_IP, country: "RW", device: null });
    assert.equal(phone.allow, true);
    assert.equal(phone.reason, "ip_allowlisted");
  });

  test("a revoked device is blocked even on an allowed IP", () => {
    const d = evaluateAccess(state([rule(`${SHARED_IP}/32`, "allow")]), { ip: SHARED_IP, country: "RW", device: { status: "revoked" } });
    assert.equal(d.reason, "device_revoked");
  });

  test("an IP block applies to every device on that IP, approved or not", () => {
    const d = evaluateAccess(state([rule(SHARED_IP, "block")]), { ip: SHARED_IP, country: "US", device: { status: "approved" } });
    assert.equal(d.reason, "ip_blocked");
  });
});

describe("MAC lookup", () => {
  test("public and loopback addresses never touch the ARP table", async () => {
    for (const ip of [SHARED_IP, "8.8.8.8", "127.0.0.1", "::1", "2001:db8::1", "172.32.0.1"]) {
      assert.equal(await macForIp(ip), null, ip);
    }
  });
});
