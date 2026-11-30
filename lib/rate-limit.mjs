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
