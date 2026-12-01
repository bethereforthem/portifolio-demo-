# URL security — implementation report and operator guide

This covers the advanced URL-security features added on top of the existing access
control (site-wide IP rules, country rules, approved devices, sessions, access log).
Everything is enforced **on the server**, in the request gate in `server.mjs`, before any page, file or API route runs.

## 1. What was built

| Feature | Where | How |
|---|---|---|
| **URL parameter encryption** | `lib/url-crypto.mjs` | AES-256-GCM, random 96-bit IV per value, 128-bit auth tag. The token (`e1.<kid>.<base64url>`) is bound to the path and parameter name (AAD), so it can't be moved to another URL. It can carry an expiry. Unknown, tampered or malformed tokens are rejected. |
| **URL parameter validation** | `lib/url-params.mjs`, gate in `server.mjs` | **Every request:** queries over 2 KB (414), more than 30 parameters, broken %-encoding or invalid UTF-8, control characters (NUL, CR/LF, C1, bidi overrides), bad names, values over 1 KB, a repeated parameter (HTTP parameter pollution) and credentials in the URL (`password`, `access_token`, `api_key`…) are refused with 400 before any rule or handler runs. **Every server endpoint that reads parameters** has a strict allowlist with a pattern per value (`SCHEMAS`), checked after signed links are verified and parameters decrypted. API routes without a schema accept no parameters. One-time e-mail tokens (`reset-password.html`, `/api/auth/confirm`) are sent with `no-store` and `no-referrer`, and the page removes the token from the address bar. Server error logs record the path, never the query. |
| **Signed URLs** | `lib/url-crypto.mjs`, `lib/url-security.mjs` | HMAC-SHA256 over `GET`, the canonical path and **every** query parameter (sorted), plus `lid` (link id), `exp` and `kid`. Signatures are compared in constant time. Expired links return 410. Each link is stored in `signed_links` (only a SHA-256 of its signature, never the URL). It is checked and used atomically by `consume_signed_link()` for one-time / max-use links and revocation. |
| **IP restrictions** | `lib/access-control.mjs`, per URL in `url_policies` | IPv4/IPv6 addresses and CIDR ranges, allow and block, most-specific-wins, temporary or permanent. Applies site-wide (Restrict access / IP rules tabs) or per URL (URL policies tab). |
| **Trusted proxies** | `resolveClientIp()` | `X-Forwarded-For` is read only when the TCP peer is in `TRUSTED_PROXIES` (default loopback). At most `TRUST_PROXY` hops are skipped, and only trusted ones, so anything a visitor puts in the header is ignored. `X-Forwarded-Proto` and the edge country header get the same check. |
| **Device restrictions** (instead of MAC) | `access_devices`, `lib/url-security.mjs` | A random 256-bit device key in an HttpOnly cookie (only its hash is stored) and a short device code. Admins approve, revoke, restore or delete devices. **Device-bound sessions** (optional) reject session cookies used from a different device. **mTLS**: a client certificate verified by Apache (or by Node TLS) is matched by SHA-256 fingerprint to an approved device. |
| **MAC address blocking** | `lib/mac.mjs`, `access_mac_rules` | Admin enters a MAC in any format (`F4-30-B9-0F-87-02`, `08:00:27:0f:06:8f`, `f430.b90f.8702`). For visitors on the **server's own LAN**, the server reads their MAC from its ARP table (`/proc/net/arp`, `arp -a`) and refuses blocked MACs on every request (403 `mac_blocked`). Permanent or timed, with one-click Unblock. The MAC is shown on the denied page and in the access log. |
| **Country restrictions** | `lib/geoip.mjs`, `resolveCountry()` | The country comes from the signed ngrok edge header (`EDGE_SECRET`) first. Otherwise it comes from a local MaxMind-format database (DB-IP Country Lite or GeoLite2) read by a built-in reader, with a 50k-entry, 6-hour cache. Site-wide and per-URL allowlist and denylist, with a configurable decision for unknown countries. |
| **Admin interface** | `admin-security.html`, `lib/api-url-security.mjs` | Tabs: **Restrict access** (IP or range, country and device, with one-click unblock or restore), URL policies, Signed links (share a report, sign any page, revoke one or all), Mechanisms (on/off switches, link lifetimes, key and GeoIP status, GeoIP lookup), and the existing Policy, IP rules, Devices, Sessions, Access log and Audit tabs. |
| **Logging** | `access_logs`, `security_logs` | For each request the log stores the path only (never the query string, tokens or cookies), time, IP, country and its source, user, device code, decision, reason, **mechanism**, policy id and link id. Admin changes go to the audit log, and secrets are never logged. |

### Request decision order

1. Host allowed → 2. HTTPS → 2b. URL parameter hygiene (400/414) → 3. same-origin for writes → 4. site-wide IP, country and device rules →
5. per-URL: login (401) → IP (403) → country (403) → device or certificate (403) → signature (400/403/410) → encrypted parameters (400/410) → one-time use and revocation (410) → 6. per-endpoint parameter allowlist (400).

A one-time link is used up only after all the other checks pass, so a refused request never uses it up.

### Status codes

| Code | When |
|---|---|
| 400 | Invalid query parameters (malformed, duplicated, unexpected, invalid value, credentials in the URL), malformed signature fields, malformed/tampered/missing encrypted parameter, undecodable path |
| 401 | Policy requires login; admin API without login / MFA |
| 403 | IP, country or device refused; signature missing or invalid; unknown link; non-admin on admin API; mechanism switched off |
| 410 | Link expired, revoked or already used; encrypted parameter expired |
| 414 | Query string longer than 2 KB |
| 503 | URL-security tables or keys missing for an endpoint that needs them (fails closed) |

### Mechanism switches (Mechanisms tab)

Turning off **signed links** or **encrypted parameters** acts as a kill switch: links that need them are refused. It never opens access. Turning off **per-URL policies** stops applying the URL policies tab. The site-wide IP, country and device switches are on the Policy tab.

## 2. Environment variables

| Variable | Purpose |
|---|---|
| `URL_ENCRYPTION_KEYS` | `kid:base64` list of 32-byte AES keys. The first key is active. |
| `URL_SIGNING_KEYS` | `kid:base64` list of HMAC keys (32 or more bytes). The first key is active. |
| `TRUSTED_PROXIES` | CIDR list of proxies allowed to set forwarding headers (default `127.0.0.0/8,::1`) |
| `TRUST_PROXY` | Number of proxy hops (ngrok → Apache = 2), as before |
| `GEOIP_DB_PATH` | Path to the `.mmdb` country database |
| `CLIENT_CERT_PROXY_SECRET` | Shared secret Apache adds next to a verified client certificate |
| `EDGE_SECRET` | As before, it authenticates the ngrok country header |

Keys live only in `.env` or your secrets manager. They are never stored in the database or sent to the browser.

**Key rotation:** run `npm run keys -- --rotate` and replace both lines in `.env` (the new key is put first), then restart. New links use the new key and old links keep working. When the longest link lifetime has passed, remove the old entry and restart.

## 3. Installation and deployment

1. In the Supabase SQL Editor, run `supabase/migrations/20261201000000_url_security.sql` (after `20261130000000_access_control.sql`). It is safe to run again.
2. `npm run keys` → paste `URL_ENCRYPTION_KEYS` and `URL_SIGNING_KEYS` into `.env`.
3. Optional geolocation: `npm run geoip:update` → set `GEOIP_DB_PATH=<path printed>`. Refresh it monthly (cron or a systemd timer). DB-IP Lite requires attribution: “IP Geolocation by DB-IP”.
4. Optional mTLS: see the end of `deploy/apache/portfolio-own-domain-ssl.conf.example`, and set `CLIENT_CERT_PROXY_SECRET`.
5. `npm run check`, then `npm test`, then restart (`systemctl restart portfolio` on the server).

On the WSL/Apache server: rsync the code, `npm ci --omit=dev`, add the new `.env` lines to `/var/www/portfolio/.env`, then restart. No new npm dependencies were added.

## 4. Admin API (all routes: role `admin` + MFA)

| Method & path | Body / query | Purpose |
|---|---|---|
| `GET /api/admin/security/url` | — | Settings, key status (no key material), GeoIP status, policies, your IP/country/certificate |
| `POST /api/admin/security/url-settings` | `url_policies_enabled, signed_urls_enabled, param_encryption_enabled, geo_lookup_enabled, device_binding, link_default_minutes, link_max_minutes` | Mechanism switches |
| `POST /api/admin/security/url-policies` | `id?, pattern, name, enabled, require_login, require_signature, encrypted_params[], ip_mode, allow_cidrs[], block_cidrs[], geo_mode, countries[], unknown_country, device_mode, note` | Create or update a policy. Refused with 409 if it would lock you out of the admin pages. |
| `DELETE /api/admin/security/url-policies/:id` | — | Delete policy |
| `GET /api/admin/security/links` | — | List links (status, uses, last IP; never the URL) |
| `POST /api/admin/security/links` | `kind: "report", reportId` or `kind: "path", path, params[{key,value,encrypt}]`; `minutes, oneTime, maxUses, note` | Create a link. The full URL is returned **once**. |
| `POST /api/admin/security/links/:id/revoke` | — | Revoke one link |
| `POST /api/admin/security/links/revoke-all` | — | Revoke every active link |
| `GET /api/admin/security/reports` | — | Reports that can be shared |
| `POST /api/admin/security/geo-lookup` | `ip` | Country for an IP |
| `POST /api/admin/security/devices/:id/certificate` | `certificate` (PEM or SHA-256, empty = remove) | Bind an mTLS certificate to a device |
| `GET /api/admin/security/access-logs` | `decision, ip, country, device, mechanism, limit` | Access log, now filterable by device code and mechanism |

Existing routes (`/policy`, `/ip-rules`, `/devices…`, `/exempt`, `/sessions…`) are unchanged.

Public endpoint: `GET /secure/report?ref=<encrypted>&lid&exp&kid&sig`. It works only through a signed link and redirects to a 60-second private storage URL.

## 5. Tests

`npm test` runs the suite with Node's built-in runner (no extra dependencies):

- `test/url-params.test.mjs`: parameter pollution, broken encoding and overlong UTF-8, NUL/CRLF/bidi injection, oversize queries, credentials in URLs, unknown parameters on API routes, SQL/XSS/path payloads in known parameters, prototype-name tricks.
- `test/url-crypto.test.mjs`: encryption round trip, random IVs, tampering at every position, purpose binding, malformed tokens, expiry, key rotation; signature tampering (changed, added, duplicated or removed parameters, path, pushed-back expiry), forged or missing signatures, expired links, retired keys.
- `test/url-security.test.mjs`: real HTTP requests through `guard()` covering signed and encrypted links, replay of one-time links (including 8 concurrent replays), max uses, revocation, unknown links, kill switches, IPv4/IPv6/CIDR per-URL rules, country allow/deny/unknown, approved and revoked devices, mTLS certificates, login 401, encoding and dot-segment path tricks.
- `test/client-ip.test.mjs`: X-Forwarded-For spoofing, direct connections, hop limits, IPv6 and mapped addresses, CIDR boundaries.
- `test/geoip.test.mjs`: the MMDB reader against a generated database (IPv4, IPv6, pointers, boundaries), cache, private addresses, missing file.
- `test/admin-rbac.test.mjs`: each of the 18 admin security routes returns 401 when signed out or MFA is pending, and 403 for non-admins and for admins without MFA.

The GeoIP reader was also checked against the real DB-IP Country Lite file (8.8.8.8 → US, 41.186.1.1 → RW, 10.0.0.1 → unknown).

## 6. Remaining limitations

- **Static pages read their own parameters in the browser** (`course.html?id`, `services.html?service`, `login.html?next`). The server checks these for hygiene only. Each page validates its own values (`next` is allowlisted, `id` is URL-encoded, `service` must match a known service). When a handler starts reading a new query parameter, add it to `SCHEMAS` in `lib/url-params.mjs`, or the server will refuse it with 400.

- **MAC blocking only works on the server's local network.** A MAC never crosses a router, so internet visitors (including everyone through ngrok) have no visible MAC: block them by IP, country or device code. MAC blocking is also IPv4-only, and someone on the LAN can change their network card's MAC address (spoofing), so treat it as a deterrent and combine it with device approval.
- **Browsers never send a MAC address.** The device key is a cookie: clearing cookies or using another browser creates a new device that needs approval, and anyone who steals both the device and session cookies (for example with malware on the machine) can use them. Use mTLS with managed certificates when a stronger device identity is needed.
- **mTLS needs your own domain with Apache terminating TLS.** ngrok's free edge terminates TLS itself, so client certificates can't reach Apache in the current ngrok setup.
- **Geolocation is approximate.** VPNs, proxies and Tor change the apparent country. Treat country rules as risk reduction, not authentication. The GeoIP database must be refreshed monthly.
- **Signed links are bearer tokens.** Anyone who has the URL can use it until it expires, is used up or is revoked. Keep lifetimes short and prefer one-time links. The URL may appear in browser history and in the `ngrok`/Apache access logs, but the encrypted values stay unreadable.
- **AES-GCM with random IVs** is safe up to about 2³² encryptions per key. Rotate keys long before that.
- Per-URL policies are matched on the decoded, normalised path. Static HTML pages can't read encrypted parameters (they are decrypted only on the server), so use encryption for server routes such as `/secure/report`.
- Until the migration is applied, the new tabs show a warning and `/secure/report` returns 503. Existing features keep working.
