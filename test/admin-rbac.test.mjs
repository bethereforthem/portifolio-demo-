// Every security-management route is admin-only: signed out -> 401, MFA pending -> 401,
// not an admin -> 403, admin without MFA -> 403. Uses the real router (lib/api.mjs);
// the user's profile is supplied on the context so no database is needed.
import assert from "node:assert/strict";
import { describe, test } from "node:test";

import { HttpError, findRoute, runRoute } from "../lib/api.mjs";
import "../lib/api-security.mjs";
import "../lib/api-url-security.mjs";

const ID = "6f1c1b70-6b71-4d2a-9f3e-0a1b2c3d4e5f";
const ROUTES = [
  ["GET", "/api/admin/security/overview"],
  ["POST", "/api/admin/security/policy"],
  ["POST", "/api/admin/security/ip-rules"],
  ["DELETE", `/api/admin/security/ip-rules/${ID}`],
  ["POST", `/api/admin/security/devices/${ID}`],
  ["POST", "/api/admin/security/devices-approve"],
  ["GET", "/api/admin/security/access-logs"],
  ["GET", "/api/admin/security/url"],
  ["POST", "/api/admin/security/url-settings"],
  ["POST", "/api/admin/security/url-policies"],
  ["DELETE", `/api/admin/security/url-policies/${ID}`],
  ["GET", "/api/admin/security/links"],
  ["POST", "/api/admin/security/links"],
  ["POST", `/api/admin/security/links/${ID}/revoke`],
  ["POST", "/api/admin/security/links/revoke-all"],
  ["GET", "/api/admin/security/reports"],
  ["POST", "/api/admin/security/geo-lookup"],
  ["POST", `/api/admin/security/devices/${ID}/certificate`],
  ["POST", "/api/admin/security/mac-rules"],
  ["DELETE", `/api/admin/security/mac-rules/${ID}`],
];

const user = (fields = {}) => ({ user: { id: ID, email: "u@example.com" }, aal: "aal1", hasMfa: false, ...fields });
const ctx = (auth, role) => ({
  auth,
  _profile: role ? { id: ID, role } : undefined,
  access: {},
  query: new URLSearchParams(),
  params: {},
  body: async () => ({}),
});

async function status(found, context) {
  try {
    await runRoute(found, context);
    return 200;
  } catch (error) {
    if (error instanceof HttpError) return error.status;
    return "reached-handler"; // a non-HTTP error means the permission checks were passed
  }
}

describe("admin security routes", () => {
  for (const [method, path] of ROUTES) {
    test(`${method} ${path}`, async () => {
      const found = findRoute(method, path);
      assert.ok(found?.route, "route is registered");
      assert.equal(found.route.access, "admin");
      assert.equal(await status(found, ctx(null)), 401, "signed out");
      assert.equal(await status(found, ctx(user({ hasMfa: true, aal: "aal1" }), "admin")), 401, "MFA code not entered yet");
      assert.equal(await status(found, ctx(user({ hasMfa: true, aal: "aal2" }), "learner")), 403, "not an admin");
      assert.equal(await status(found, ctx(user({ hasMfa: true, aal: "aal2" }), "expert")), 403, "not an admin");
      assert.equal(await status(found, ctx(user({ hasMfa: false, aal: "aal1" }), "admin")), 403, "admin without MFA");
    });
  }
  test("wrong method is not routed to a handler", () => {
    assert.deepEqual(findRoute("GET", "/api/admin/security/url-settings"), { methodNotAllowed: true });
  });
});
