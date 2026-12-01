# portifolio-demo-

ThinkBig Lin Cyber marketing site: static HTML pages (`index.html`, `login.html`, `signup.html`, `forgot-password.html`) styled with Tailwind via CDN, plus a small Node server that hosts them and powers the live threat-intel search.

## Run locally

```bash
npm install
npm start        # http://localhost:3000
```

`npm start` serves the pages and the API routes from `server.mjs`. Open the site through that server (not as a `file://` page) so the pages can reach the routes.

## Accounts and database (Supabase)

Accounts, sessions and all data live in [Supabase](https://supabase.com): Supabase Auth for sign-up, login and password reset, and PostgreSQL with Row Level Security for the data. Follow **[supabase/README.md](supabase/README.md)** to create the project, run the SQL and fill in `.env`.

- `supabase/migrations/20261127000000_init.sql` – tables, security functions, RLS policies and private storage buckets
- `supabase/migrations/20261128000000_features.sql` – expert ratings; articles by verified experts
- `supabase/migrations/20261129000000_platform.sql` – website content, contact inbox, notifications, quizzes, events, database functions and triggers
- `supabase/seed.sql` – services, learning articles, sample courses and threat alerts
- `lib/supabase.mjs` – server-side Supabase clients (the secret key never reaches the browser)

Confirmation and reset links are created by Supabase and emailed through Gmail SMTP (`lib/mailer.mjs`). Sessions are kept in HttpOnly cookies and renewed automatically.

## Pages and API

| Page | Purpose |
|---|---|
| `index.html` | Landing page |
| `signup.html`, `login.html`, `mfa.html`, `forgot-password.html`, `reset-password.html` | Accounts, MFA code at login, password reset |
| `dashboard.html` | Member home: membership, service status, book an assessment, links to every module |
| `learn.html` | Learning articles, threat alerts, verified experts |
| `events.html` | Webinars, workshops and trainings with registration (seat limits) |
| `courses.html`, `course.html` | Short courses, lessons, progress, certificates, trainer studio |
| `support.html` | Report cyber issues (public/private, with evidence), replies, expert cases, expert applications |
| `services.html` | Company service requests (pen testing etc.) and report downloads |
| `security.html` | Profile, MFA set-up, password change, sign out everywhere, security log |
| `admin.html` | Admin panel (admins must use MFA) |
| `legal.html` | Privacy, terms and security |

All website content (services, statistics, contact details, FAQ, testimonials, events) is stored in the database and edited in the admin panel. The JSON API is in `lib/api.mjs` and `lib/api-content.mjs`; shared front-end code is in `assets/app.js` and `assets/app.css`.

## URL security and access control

Site-wide and per-URL restrictions (IP/CIDR, country, approved devices and mTLS), HMAC-signed links, AES-256-GCM encrypted parameters, and the admin page `admin-security.html`. Setup, environment variables, API and limitations are in **[SECURITY.md](SECURITY.md)**. Run `npm test` for the security test suite.

## Live threat intelligence (Exa)

The "Live Threat Intelligence" section on the landing page searches the web through [Exa](https://exa.ai) and renders the top sources with their highlights. The search runs on the server in `lib/exa-search.mjs`: `exa-js` is imported there only, the client is created from `EXA_API_KEY`, and results are returned as JSON by `server.mjs`.

1. Copy `.env.example` to `.env` and set `EXA_API_KEY` from https://dashboard.exa.ai/api-keys.
2. Restart `npm start`.

The key is server-side only. It is never referenced in the HTML/JS the browser loads, and `.env` is gitignored. Missing key, invalid key (401), exhausted credits (402) and rate limits (429) are all surfaced in the section's status line instead of an empty list.
