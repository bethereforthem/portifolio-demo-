// URL parameter validation: hygiene for every request (phase 1) and strict
// per-endpoint allowlists (phase 2). Attack cases: parameter pollution, broken
// encoding, null bytes / CRLF / bidi tricks, oversize input, credentials in URLs,
// unexpected parameters, injection payloads in known parameters.
import assert from "node:assert/strict";
import { describe, test } from "node:test";

import { MAX_PARAMS, MAX_QUERY_BYTES, SCHEMAS, checkSchema, inspectQuery, parseQuery } from "../lib/url-params.mjs";

const reason = (url) => inspectQuery(url)?.reason ?? null;
const schema = (url) => {
  const u = new URL(url, "http://x.invalid");
  return checkSchema(u.pathname, u.searchParams)?.reason ?? null;
};

describe("phase 1: every request", () => {
  test("normal addresses pass", () => {
    for (const url of [
      "/",
      "/index.html",
      "/course.html?id=6f1c1b70-6b71-4d2a-9f3e-0a1b2c3d4e5f",
      "/login.html?next=dashboard",
      "/api/threat-search?q=ransomware%20healthcare",
      "/api/threat-search?q=CVE-2024+1234",
      "/services.html?service=pentest&utm_source=newsletter",
      "/api/threat-search?q=%E2%9C%93%20r%C3%A9seau", // valid UTF-8
      "/page.html?a=1&&b=2&",
      "/page.html?flag",
      "/page.html?",
    ]) assert.equal(reason(url), null, url);
  });

  test("broken percent-encoding and invalid UTF-8 -> 400", () => {
    for (const url of ["/x?q=%", "/x?q=%zz", "/x?q=%E0%A4%A", "/x?q=%C0%AF", "/x?q=%ED%A0%80", "/x?%zz=1"]) {
      assert.deepEqual(inspectQuery(url), { status: 400, reason: "query_malformed", mechanism: "params" }, url);
    }
  });

  test("null bytes, CRLF injection, control and bidi characters -> 400", () => {
    for (const url of ["/x?q=a%00b", "/x?next=a%0d%0aSet-Cookie:%20x=1", "/x?q=%1b[31m", "/x?q=%C2%85", "/x?q=invoice%E2%80%AEfdp.exe", "/x?q=%7F"]) {
      assert.equal(reason(url), "query_malformed", url);
    }
  });

  test("bad parameter names -> 400", () => {
    for (const url of ["/x?a%20b=1", "/x?a[]=1", "/x?__proto__%00=1", `/x?${"n".repeat(65)}=1`, "/x?=value", "/x?a%3Cb=1"]) {
      assert.equal(reason(url), "query_malformed", url);
    }
  });

  test("HTTP parameter pollution: repeated parameters -> 400 (case-insensitive)", () => {
    assert.equal(reason("/api/issues?scope=public&scope=assigned"), "query_duplicate");
    assert.equal(reason("/api/issues?scope=public&SCOPE=assigned"), "query_duplicate");
    assert.equal(reason("/x?q=a&q="), "query_duplicate");
    assert.equal(reason("/x?q=a&q%3D=b"), "query_malformed"); // "q=" is not a valid name
  });

  test("oversize queries -> 414 / 400", () => {
    assert.equal(inspectQuery(`/x?q=${"a".repeat(MAX_QUERY_BYTES)}`).status, 414);
    assert.equal(reason(`/x?q=${"a".repeat(1025)}`), "query_malformed");
    assert.equal(reason(`/x?q=${"a".repeat(1024)}`), null);
    const many = Array.from({ length: MAX_PARAMS + 1 }, (_, i) => `p${i}=1`).join("&");
    assert.equal(reason(`/x?${many}`), "query_too_many");
    assert.equal(reason(`/x?${many.split("&").slice(0, MAX_PARAMS).join("&")}`), null);
  });

  test("credentials in the URL -> 400", () => {
    for (const name of ["password", "PASSWORD", "passwd", "pwd", "access_token", "accessToken", "refresh_token", "api_key", "apikey", "secret", "client_secret", "jwt", "session", "sid", "authorization", "otp", "totp", "mfa_code"]) {
      assert.equal(reason(`/x?${name}=abc`), "query_credentials", name);
    }
    // One-time e-mail tokens and signed-link fields are designed for URLs.
    assert.equal(reason("/reset-password.html?token_hash=abcdef123456"), null);
    assert.equal(reason("/secure/report?ref=e1.k1.abc&lid=1&exp=2&kid=k1&sig=xyz"), null);
  });

  test("the fragment is not part of the query", () => {
    assert.deepEqual(parseQuery("/x?a=1#a=2"), [["a", "1"]]);
  });

  test("'+' decodes to a space", () => {
    assert.deepEqual(parseQuery("/x?q=a+b%2Bc"), [["q", "a b+c"]]);
  });
});

describe("phase 2: strict per-endpoint allowlists", () => {
  test("every endpoint accepts what its page sends", () => {
    for (const url of [
      "/api/threat-search?q=ransomware",
      "/api/auth/confirm?type=signup&token_hash=pkce_0123456789abcdef",
      "/api/articles?level=beginner",
      "/api/articles",
      "/api/issues?scope=mine",
      "/api/admin/security/access-logs?limit=300&decision=denied&ip=203.0.113.5&country=rw",
      "/api/admin/security/access-logs?limit=200&device=3FA9-0C1D&mechanism=signed_url",
      "/api/admin/security/access-logs?ip=2001:db8::/32",
      "/api/admin/security/tls?refresh=1",
      "/secure/report?ref=6f1c1b70-6b71-4d2a-9f3e-0a1b2c3d4e5f",
      "/api/courses",
    ]) assert.equal(schema(url), null, url);
  });

  test("unknown parameters on API routes -> 400", () => {
    assert.equal(schema("/api/issues?scope=public&admin=true"), "query_unexpected");
    assert.equal(schema("/api/courses?select=*"), "query_unexpected");
    assert.equal(schema("/api/me?role=admin"), "query_unexpected");
    assert.equal(schema("/api/threat-search?q=x&numResults=1000"), "query_unexpected");
    assert.equal(schema("/secure/report?ref=6f1c1b70-6b71-4d2a-9f3e-0a1b2c3d4e5f&path=../../etc/passwd"), "query_unexpected");
  });

  test("injection payloads in known parameters -> 400", () => {
    for (const url of [
      "/api/issues?scope=public' OR '1'='1",
      "/api/issues?scope=all",
      "/api/articles?level=beginner,advanced",
      "/api/articles?level=<script>alert(1)</script>",
      "/api/auth/confirm?type=recovery&token_hash=pkce_0123456789abcdef",
      "/api/auth/confirm?type=signup&token_hash=abc'--",
      "/api/admin/security/access-logs?limit=1e9",
      "/api/admin/security/access-logs?country=RW;drop",
      "/api/admin/security/access-logs?ip=1.2.3.4)or(1=1",
      "/api/admin/security/access-logs?decision=allowed,denied",
      "/api/admin/security/tls?refresh=true",
      "/api/threat-search?q=" + "a".repeat(201),
      "/api/threat-search?q=%20%20",
      "/secure/report?ref=not-a-uuid",
    ]) assert.equal(schema(url), "query_invalid", url);
  });

  test("schema keys are exact names (no prototype tricks)", () => {
    assert.equal(schema("/api/issues?constructor=x"), "query_unexpected");
    assert.equal(schema("/api/issues?toString=x"), "query_unexpected");
    assert.equal(schema("/api/issues?__proto__=x"), "query_unexpected");
  });

  test("static pages keep their own (well-formed) parameters", () => {
    assert.equal(schema("/services.html?service=pentest&utm_source=x"), null);
    assert.equal(schema("/course.html?id=anything"), null);
  });

  test("schemas cover every query parameter the server reads", () => {
    // If a handler starts reading a new parameter, add it to SCHEMAS (this test
    // lists the ones read today so a removal is noticed too).
    assert.deepEqual(Object.keys(SCHEMAS).sort(), [
      "/api/admin/security/access-logs",
      "/api/admin/security/tls",
      "/api/articles",
      "/api/auth/confirm",
      "/api/issues",
      "/api/threat-search",
      "/secure/report",
    ]);
  });
});
