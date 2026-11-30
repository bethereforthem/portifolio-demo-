// Supabase clients for the ThinkBig Lin Cyber server.
// Keys come from .env and never reach the browser:
//   SUPABASE_URL              project URL
//   SUPABASE_PUBLISHABLE_KEY  public key (anon) – user requests, checked by RLS
//   SUPABASE_SECRET_KEY       secret key (service_role) – bypasses RLS, server only
import { createClient } from "@supabase/supabase-js";

const NO_SESSION = { persistSession: false, autoRefreshToken: false, detectSessionInUrl: false };

export class SupabaseConfigError extends Error {}

function config() {
  // Accept a pasted API URL such as https://x.supabase.co/rest/v1/ by keeping only the base.
  const url = process.env.SUPABASE_URL?.trim().replace(/\/(rest|auth|storage)\/v1\/?.*$/, "").replace(/\/+$/, "");
  const publishable = process.env.SUPABASE_PUBLISHABLE_KEY;
  const secret = process.env.SUPABASE_SECRET_KEY;
  if (!url || !publishable || !secret) {
    throw new SupabaseConfigError(
      "Supabase is not configured: set SUPABASE_URL, SUPABASE_PUBLISHABLE_KEY and SUPABASE_SECRET_KEY in .env.",
    );
  }
  return { url, publishable, secret };
}

export function isSupabaseConfigured() {
  try {
    config();
    return true;
  } catch {
    return false;
  }
}

// A fresh client for each auth call (sign in, verify, refresh), so one user's
// session can never be kept in memory and reused for another request.
export function authClient() {
  const { url, publishable } = config();
  return createClient(url, publishable, { auth: NO_SESSION });
}

// Acts as the signed-in user: every query is filtered by Row Level Security.
export function userClient(accessToken) {
  const { url, publishable } = config();
  return createClient(url, publishable, {
    auth: NO_SESSION,
    global: { headers: { Authorization: `Bearer ${accessToken}` } },
  });
}

// Secret-key client: bypasses RLS. Use only for trusted server work
// (creating auth links, security logs, admin actions).
let admin;
export function adminClient() {
  const { url, secret } = config();
  admin ??= createClient(url, secret, { auth: NO_SESSION });
  return admin;
}

// Best-effort security log; never blocks or breaks the request.
export async function logSecurityEvent({ userId = null, event, ip = null, details = null }) {
  try {
    const { error } = await adminClient()
      .from("security_logs")
      .insert({ user_id: userId, event, ip_address: ip, details });
    if (error) console.error("[security-log]", error.message);
  } catch (error) {
    console.error("[security-log]", error.message);
  }
}
