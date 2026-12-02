// Administrators keep access to the site while country and IP rules restrict
// everyone else: an admin signed in with MFA passes the country and allowlist
// rules from any device or network, but an explicit IP block or a revoked device
// still applies, and a password alone (no MFA) is not enough.
import assert from "node:assert/strict";
import { describe, test } from "node:test";

import { DEFAULT_POLICY, evaluateAccess, parseCidr } from "../lib/access-control.mjs";

const ADMIN = "9d49861f-cabc-44b3-8dd5-876149695951";
const MEMBER = "11111111-2222-3333-4444-555555555555";
const rule = (cidr, action) => ({ ...parseCidr(cidr), id: cidr, action, expiresAt: null });
const state = (policy, rules = []) => ({ policy: { ...DEFAULT_POLICY, ...policy }, rules, exempt: new Set(), admins: new Set([ADMIN]) });

const onlyRwanda = state({ geo_enabled: true, geo_mode: "allow", countries: ["RW"] });
const blockKenya = state({ geo_enabled: true, geo_mode: "block", countries: ["KE"] });
const allowlist = state({ ip_mode: "allowlist" }, [rule("10.0.0.0/8", "allow")]);

describe("admin access under country and IP restrictions", () => {
  test("country rules block visitors and members but not an admin with MFA", () => {
    const visitor = evaluateAccess(blockKenya, { ip: "41.90.1.1", country: "KE", device: null });
    const member = evaluateAccess(blockKenya, { ip: "41.90.1.1", country: "KE", device: null, userId: MEMBER, mfa: true });
    const admin = evaluateAccess(blockKenya, { ip: "41.90.1.1", country: "KE", device: null, userId: ADMIN, mfa: true });
    assert.equal(visitor.reason, "country_blocked");
    assert.equal(visitor.exemptable, true); // so the gate lets the login page through
    assert.equal(member.reason, "country_blocked");
    assert.equal(admin.allow, true);
    assert.equal(admin.reason, "admin");
  });

  test("allow-only countries: an admin travelling abroad on a new device still gets in", () => {
    const admin = evaluateAccess(onlyRwanda, { ip: "8.8.8.8", country: "US", device: null, userId: ADMIN, mfa: true });
    const unknown = evaluateAccess({ ...onlyRwanda, policy: { ...onlyRwanda.policy, unknown_country: "deny" } }, { ip: "8.8.8.8", country: null, device: null, userId: ADMIN, mfa: true });
    assert.equal(admin.allow, true);
    assert.equal(unknown.allow, true);
  });

  test("IP allowlist: an admin outside the allowed ranges still gets in, others do not", () => {
    assert.equal(evaluateAccess(allowlist, { ip: "8.8.8.8", country: "RW", device: null }).reason, "ip_not_allowlisted");
    assert.equal(evaluateAccess(allowlist, { ip: "8.8.8.8", country: "RW", device: null, userId: ADMIN, mfa: true }).allow, true);
    assert.equal(evaluateAccess(allowlist, { ip: "10.1.2.3", country: "RW", device: null }).allow, true);
  });

  test("a password without MFA is not enough", () => {
    const d = evaluateAccess(blockKenya, { ip: "41.90.1.1", country: "KE", device: null, userId: ADMIN, mfa: false });
    assert.equal(d.reason, "country_blocked");
  });

  test("an explicit IP block and a revoked device still apply to admins", () => {
    const blocked = state({}, [rule("41.90.1.1", "block")]);
    assert.equal(evaluateAccess(blocked, { ip: "41.90.1.1", country: "RW", device: null, userId: ADMIN, mfa: true }).reason, "ip_blocked");
    assert.equal(evaluateAccess(blockKenya, { ip: "41.90.1.1", country: "RW", device: { status: "revoked" }, userId: ADMIN, mfa: true }).reason, "device_revoked");
  });

  test("a non-admin is unaffected by the admin list (state without admins still works)", () => {
    const legacy = { ...blockKenya, admins: undefined };
    assert.equal(evaluateAccess(legacy, { ip: "41.90.1.1", country: "KE", device: null, userId: ADMIN, mfa: true }).reason, "country_blocked");
  });
});
