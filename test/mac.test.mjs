// MAC address restrictions: input formats, ARP/neighbour-table parsing, enforcement.
import assert from "node:assert/strict";
import { after, describe, test } from "node:test";

import { DEFAULT_POLICY, accessState } from "../lib/access-control.mjs";
import { normalizeMac, parseArpCommand, parseProcArp, setMacResolver } from "../lib/mac.mjs";
import { guard, macBlocked, setMacRules, setUrlPolicies } from "../lib/url-security.mjs";

describe("normalizeMac", () => {
  test("accepts the common formats", () => {
    assert.equal(normalizeMac("F4-30-B9-0F-87-02"), "f4:30:b9:0f:87:02");
    assert.equal(normalizeMac("08:00:27:0f:06:8f"), "08:00:27:0f:06:8f");
    assert.equal(normalizeMac("f430.b90f.8702"), "f4:30:b9:0f:87:02");
    assert.equal(normalizeMac("F430B90F8702"), "f4:30:b9:0f:87:02");
    assert.equal(normalizeMac("  08-00-27-0F-06-8F "), "08:00:27:0f:06:8f");
  });
  test("rejects invalid, broadcast and empty addresses", () => {
    for (const bad of ["", "3FA9-0C1D", "F4-30-B9-0F-87", "F4-30-B9-0F-87-02-11", "G4-30-B9-0F-87-02", "ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00", "f4:30-b9:0f-87:02x"]) {
      assert.equal(normalizeMac(bad), null, bad);
    }
  });
});

describe("neighbour tables", () => {
  test("Linux /proc/net/arp (incomplete entries skipped)", () => {
    const text = `IP address       HW type     Flags       HW address            Mask     Device
192.168.1.20     0x1         0x2         08:00:27:0f:06:8f     *        eth0
192.168.1.1      0x1         0x2         f4:30:b9:0f:87:02     *        eth0
192.168.1.99     0x1         0x0         00:00:00:00:00:00     *        eth0`;
    const map = parseProcArp(text);
    assert.equal(map.get("192.168.1.20"), "08:00:27:0f:06:8f");
    assert.equal(map.get("192.168.1.1"), "f4:30:b9:0f:87:02");
    assert.equal(map.has("192.168.1.99"), false);
  });
  test("Windows arp -a", () => {
    const text = `
Interface: 192.168.1.10 --- 0x5
  Internet Address      Physical Address      Type
  192.168.1.1           f4-30-b9-0f-87-02     dynamic
  192.168.1.20          08-00-27-0f-06-8f     dynamic
  192.168.1.255         ff-ff-ff-ff-ff-ff     static`;
    const map = parseArpCommand(text);
    assert.equal(map.get("192.168.1.1"), "f4:30:b9:0f:87:02");
    assert.equal(map.get("192.168.1.20"), "08:00:27:0f:06:8f");
    assert.equal(map.has("192.168.1.255"), false);
  });
  test("macOS arp -an (unpadded octets)", () => {
    const map = parseArpCommand("? (192.168.1.20) at 8:0:27:f:6:8f on en0 ifscope [ethernet]");
    assert.equal(map.get("192.168.1.20"), "08:00:27:0f:06:8f");
  });
});

describe("enforcement", () => {
  const LAN = { "192.168.1.20": "08:00:27:0f:06:8f", "192.168.1.1": "f4:30:b9:0f:87:02" };
  setMacResolver(async (ip) => LAN[ip] ?? null);
  after(() => {
    setMacResolver(null);
    setMacRules([]);
  });
  const check = async (ip) => {
    const sec = { ip, path: "/index.html" };
    const result = await guard({ url: "/index.html", headers: {} }, sec, {});
    return { result, sec };
  };

  test("blocked MACs are refused with 403 on every page; others pass", async () => {
    accessState().policy = { ...DEFAULT_POLICY };
    setUrlPolicies([]);
    setMacRules([{ id: "r1", mac: "f4:30:b9:0f:87:02", expires_at: null }, { id: "r2", mac: "08:00:27:0f:06:8f", expires_at: null }]);
    for (const ip of ["192.168.1.1", "192.168.1.20"]) {
      const { result, sec } = await check(ip);
      assert.deepEqual(result, { status: 403, reason: "mac_blocked", mechanism: "mac" });
      assert.equal(sec.mac, LAN[ip]);
    }
    assert.equal((await check("192.168.1.30")).result, null); // other LAN computer
    assert.equal((await check("203.0.113.5")).result, null); // internet visitor: no MAC
  });
  test("unblocking restores access; expired blocks stop applying", async () => {
    setMacRules([{ id: "r1", mac: "f4:30:b9:0f:87:02", expires_at: new Date(Date.now() - 1000).toISOString() }]);
    assert.equal((await check("192.168.1.1")).result, null);
    assert.equal(macBlocked("f4:30:b9:0f:87:02"), null);
    setMacRules([]);
    assert.equal((await check("192.168.1.20")).result, null);
  });
});
