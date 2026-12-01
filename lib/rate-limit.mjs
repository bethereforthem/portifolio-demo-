// In-memory request throttling (best effort, per server process).

const attempts = new Map(); // key -> { count, resetAt }

export function isThrottled(key, max = 8, windowMs = 10 * 60 * 1000) {
  const now = Date.now();
  const entry = attempts.get(key);
  if (!entry || entry.resetAt < now) {
    attempts.set(key, { count: 1, resetAt: now + windowMs });
    return false;
  }
  entry.count += 1;
  return entry.count > max;
}

export function clearAttempts(key) {
  attempts.delete(key);
}

// Failure counter for account lockout: only failed attempts count, across all IPs.
const failures = new Map(); // key -> { count, resetAt }

export function failureCount(key) {
  const entry = failures.get(key);
  if (!entry || entry.resetAt < Date.now()) return 0;
  return entry.count;
}

export function addFailure(key, windowMs = 15 * 60 * 1000) {
  const now = Date.now();
  const entry = failures.get(key);
  if (!entry || entry.resetAt < now) {
    failures.set(key, { count: 1, resetAt: now + windowMs });
    return 1;
  }
  entry.count += 1;
  return entry.count;
}

export function clearFailures(key) {
  failures.delete(key);
}
