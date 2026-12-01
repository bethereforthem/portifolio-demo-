# Supabase setup – ThinkBig Lin Cyber

Follow these steps once. They take about 15 minutes.
Dashboard menu names can change a little between Supabase versions. If a label looks different, look for the closest match.

## 1. Create the project

1. Go to <https://supabase.com>, sign in and click **New project**.
2. Name: `thinkbig-lin-cyber`. Create a **strong database password** and save it in a password manager.
3. Region: choose the one closest to your users. Click **Create new project** and wait until it is ready.

## 2. Create the database

1. Open **SQL Editor** → **New query**.
2. Open [`migrations/20261127000000_init.sql`](migrations/20261127000000_init.sql), copy **all** of it, paste it and click **Run**.
   You should see *Success. No rows returned*.
3. Click **New query** again, paste all of [`migrations/20261128000000_features.sql`](migrations/20261128000000_features.sql) and click **Run** (expert ratings, and articles by verified experts).
4. Click **New query** again, paste all of [`migrations/20261129000000_platform.sql`](migrations/20261129000000_platform.sql) and click **Run** (website content, contact inbox, notifications, quizzes, events, and the database functions and triggers).
5. Click **New query** again, paste all of [`seed.sql`](seed.sql) and click **Run**. This fills the website content, 7 services, 15 articles, 6 courses with lessons and quizzes, 10 threat alerts, 10 FAQs, 6 testimonials and 5 upcoming events. This adds the services, three learning articles, two sample courses and three threat alerts.
6. Then run [`migrations/20261130000000_access_control.sql`](migrations/20261130000000_access_control.sql) and [`migrations/20261201000000_url_security.sql`](migrations/20261201000000_url_security.sql) the same way (access control and URL security, see ../SECURITY.md).
7. Check **Table Editor**: you should see 25 tables, each marked with RLS enabled.

Always run them in this order: `…27…_init.sql`, `…28…_features.sql`, `…29…_platform.sql`, then `seed.sql`. All three are safe to run again: they skip what already exists and create what is missing. If a run stops with an error, fix it and run the same file again. Paste the **whole** file each time. If you need to start again, create a new project.

## 3. Auth settings

**Authentication → Sign In / Providers → Email**

- Email provider: **enabled**
- Confirm email: **on**
- Minimum password length: **12**
- Email OTP expiration: **1800** seconds (30 minutes, as the emails say)

**Authentication → URL Configuration**

- Site URL: `http://localhost:3000` (change it to your real domain when you deploy)

**Authentication → Multi-Factor**

- TOTP (authenticator app): **enabled**, for both enrolling and verifying. Check this: if it is off, the "Turn on two-step verification" button shows an error.

You do **not** need to change the Supabase email templates or SMTP settings. The app creates the secure links with Supabase and sends the emails itself through your Gmail account.

## 4. Copy the keys into `.env`

| `.env` line | Where to find it |
|---|---|
| `SUPABASE_URL` | **Project Settings → Data API** → Project URL (also under the **Connect** button) |
| `SUPABASE_PUBLISHABLE_KEY` | **Project Settings → API Keys** → Publishable key (`sb_publishable_…`), or the legacy `anon` key |
| `SUPABASE_SECRET_KEY` | **Project Settings → API Keys** → Secret key (`sb_secret_…`; click *Create secret key* if there is none), or the legacy `service_role` key |
| `SITE_URL` | `http://localhost:3000` for now |
| `GMAIL_USER` | The Gmail address that sends the emails |
| `GMAIL_APP_PASSWORD` | <https://myaccount.google.com/apppasswords> (2-Step Verification must be on) – 16 letters, no spaces |
| `EXA_API_KEY` | <https://dashboard.exa.ai/api-keys> (only for the threat-intelligence search) |

The **secret key bypasses all security rules**. Keep it only in `.env` on the server. Never put it in HTML, the mobile app, a screenshot or Git.

## 5. Run and test

```bash
npm install
npm run check      # checks keys, tables, storage and Gmail (sends nothing)
npm start          # http://localhost:3000
```

Fix anything `npm run check` marks with ✗ before you start.

1. Open **Register**, create an account (password of 12+ characters).
2. Open the email from your Gmail sender and click **Confirm My Email**. You land on the dashboard.
3. In Supabase **Table Editor**, check `profiles`, `organizations`, `service_requests` and `security_logs`: your new rows are there.
4. Log out, then try **Forgot password**. The reset link works once and expires after 30 minutes.

## 6. Make yourself an admin

In **SQL Editor**, run (with your email):

```sql
update public.profiles set role = 'admin'
where id = (select id from auth.users where email = 'you@example.com');
```

Roles can only be changed like this (or by the server). Users can never change their own role.

## 7. Try every part of the app

| Page | What to try |
|---|---|
| `learn.html` | Read articles, filter by level, see threat alerts and experts |
| `courses.html` | Join a course, verify a certificate code; trainers see the course studio |
| `course.html` | Open lessons, **Mark as complete** one by one, print the certificate |
| `support.html` | **Report an issue** (public or private, with a screenshot), reply, mark solved, rate the expert, **Apply as expert** |
| `services.html` | Request a service for your company, download reports |
| `security.html` | Edit profile, **turn on MFA** (scan the QR code), change password, sign out of all devices, see the security log |
| `admin.html` | (admins with MFA) verify experts, change roles, publish articles and courses, assign issues, update request status, upload pen-test reports, post alerts |

Admins must turn on MFA first. The admin panel stays locked until they log in with the 6-digit code.

## 8. Final security check

- **Advisors → Security Advisor**: run it and make sure there are no errors.
- `.env` is listed in `.gitignore`. Never commit it.
- Old accounts from the earlier JSON version (`.data/` folder) are **not** moved to Supabase. Users register again. You can delete the `.data/` folder afterwards.

## Business rules inside the database

| Function / trigger | What it does |
|---|---|
| `submit_quiz()` | Grades a quiz (answers are never sent to the browser), saves the attempt, pass mark 70% |
| `register_for_event()` | Registers a user and refuses when the event is full or has started |
| `event_seats()`, `platform_stats()` | Seats left per event; live numbers for the landing page |
| `mark_notifications_read()` | Marks a user's notifications as read |
| Notification triggers | New reply, case assigned/solved, request status, report ready, certificate earned, expert verified, event registration |
| `handle_new_user()` | Creates the profile, organization and first service request at sign-up |
| `verify_certificate()` | Public certificate check by code |

## What the database contains

| Area | Tables |
|---|---|
| Accounts | `profiles`, `organizations` (+ Supabase `auth.users`, `auth.mfa_factors`) |
| Learning and courses | `learning_articles`, `courses`, `lessons`, `enrollments`, `certificates` |
| Support | `issues`, `issue_replies`, `expert_profiles` |
| Company services | `services`, `service_requests`, `reports` |
| Platform | `security_logs`, `threat_alerts`, `newsletter_subscribers`, `notifications` |
| Website content | `site_settings`, `testimonials`, `faqs`, `contact_messages` |
| Quizzes and events | `quiz_questions`, `quiz_attempts`, `events`, `event_registrations` |
| Private file storage | buckets `evidence`, `course-files`, `reports` |

Main security rules:

- Row Level Security is on for every table.
- Users can only edit safe columns. Roles, verification, course progress, certificates and statuses are changed only by the server.
- Private issues are visible only to the reporter, the assigned expert and admins.
- Company requests and pen-test reports are visible only to that company, the assigned person and admins.
- After a user turns on MFA, their sensitive data needs the MFA code (aal2).
- New users always start as `learner`, or as `client` when they give an organization name.
