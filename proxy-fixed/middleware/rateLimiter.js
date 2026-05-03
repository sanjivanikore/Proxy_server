/**
 * rateLimiter.js
 * Member 2: Security & Rate Limiting Lead
 *
 * Implements a Sliding Window Rate Limiter.
 * Works in-memory by default; swap store to Redis for distributed setups.
 *
 * Sliding Window Logic:
 *   - Each request is timestamped
 *   - On each request, discard timestamps older than `windowMs`
 *   - If count of remaining timestamps >= limit → 429
 *   - Otherwise push current timestamp and allow
 */

// ─── In-Memory Store ──────────────────────────────────────────────────────────
// Structure: { "ip::path": [timestamp, timestamp, ...] }
const configManager = require("../configManager");
const logger        = require("../logger");

const memoryStore = new Map();

// Cleanup stale IP entries every 5 minutes to avoid memory bloat
setInterval(() => {
  const now = Date.now();
  for (const [key, timestamps] of memoryStore.entries()) {
    // Remove entries with no recent activity (last 10 min)
    const recent = timestamps.filter((t) => now - t < 600_000);
    if (recent.length === 0) memoryStore.delete(key);
    else memoryStore.set(key, recent);
  }
}, 5 * 60 * 1000);

// ─── Optional Redis Store ─────────────────────────────────────────────────────
// Uncomment and install `ioredis` if you want distributed rate limiting:
//
// const Redis = require("ioredis");
// const redis = new Redis({ host: "localhost", port: 6379 });
//
// async function redisGetTimestamps(key) {
//   const data = await redis.get(key);
//   return data ? JSON.parse(data) : [];
// }
// async function redisSetTimestamps(key, timestamps, windowMs) {
//   await redis.set(key, JSON.stringify(timestamps), "PX", windowMs);
// }

// ─── Core Sliding Window Function ─────────────────────────────────────────────

/**
 * @param {string} key    - Unique key (e.g., "ip::endpoint")
 * @param {number} limit  - Max requests allowed in the window
 * @param {number} windowMs - Time window in milliseconds
 * @returns {{ allowed: boolean, remaining: number, resetInMs: number }}
 */
function slidingWindow(key, limit, windowMs) {
  const now = Date.now();
  const windowStart = now - windowMs;

  // Get existing timestamps for this key
  let timestamps = memoryStore.get(key) || [];

  // Slide: discard requests outside the current window
  timestamps = timestamps.filter((t) => t > windowStart);

  const count = timestamps.length;

  if (count >= limit) {
    // Oldest timestamp tells us when the window resets
    const oldestInWindow = timestamps[0];
    const resetInMs = oldestInWindow + windowMs - now;
    return { allowed: false, remaining: 0, resetInMs: Math.max(0, resetInMs) };
  }

  // Allow: record this request
  timestamps.push(now);
  memoryStore.set(key, timestamps);

  return {
    allowed: true,
    remaining: limit - timestamps.length,
    resetInMs: windowMs,
  };
}

// ─── Endpoint-Specific Rate Limit Configs ─────────────────────────────────────

const RATE_LIMIT_POLICIES = {
  "/login": {
    limit: 5,           // Only 5 attempts
    windowMs: 60_000,   // Per 1 minute
    label: "STRICT",
  },
  "/auth": {
    limit: 10,
    windowMs: 60_000,
    label: "STRICT",
  },
  "/users": {
    limit: 100,         // Relaxed — normal API usage
    windowMs: 60_000,
    label: "RELAXED",
  },
  "/api": {
    limit: 60,
    windowMs: 60_000,
    label: "STANDARD",
  },
  "default": {
    limit: 200,
    windowMs: 60_000,
    label: "DEFAULT",
  },
};

/**
 * Get the policy for a given path.
 * Matches exact paths first, then prefix, then falls back to default.
 */
function getPolicyForPath(path) {
  // ── Member 4: check config.json limits first (hot-reloadable) ──────────────
  const configEndpoints = configManager.get("rateLimits.endpoints") || {};
  const configGlobal    = configManager.get("rateLimits.global")    || {};

  // Exact match in config.json
  if (configEndpoints[path]) {
    const c = configEndpoints[path];
    return { path, limit: c.maxRequests, windowMs: c.windowMs, label: "CONFIG" };
  }

  // Prefix match in config.json
  const configPrefix = Object.keys(configEndpoints)
    .filter((k) => path.startsWith(k))
    .sort((a, b) => b.length - a.length)[0];

  if (configPrefix) {
    const c = configEndpoints[configPrefix];
    return { path: configPrefix, limit: c.maxRequests, windowMs: c.windowMs, label: "CONFIG" };
  }

  // ── Fall back to hardcoded RATE_LIMIT_POLICIES ──────────────────────────────
  if (RATE_LIMIT_POLICIES[path]) return { path, ...RATE_LIMIT_POLICIES[path] };

  const prefixMatch = Object.keys(RATE_LIMIT_POLICIES)
    .filter((k) => k !== "default" && path.startsWith(k))
    .sort((a, b) => b.length - a.length)[0];

  if (prefixMatch) return { path: prefixMatch, ...RATE_LIMIT_POLICIES[prefixMatch] };

  // ── Fall back to config.json global limit ───────────────────────────────────
  if (configGlobal.maxRequests) {
    return { path: "default", limit: configGlobal.maxRequests, windowMs: configGlobal.windowMs, label: "GLOBAL" };
  }

  return { path: "default", ...RATE_LIMIT_POLICIES["default"] };
}

// ─── Rate Limiter Middleware ───────────────────────────────────────────────────

function rateLimiterMiddleware(req, res, next) {
  const ip = getClientIP(req);
  const path = req.path;

  const policy = getPolicyForPath(path);
  const key = `rl::${ip}::${policy.path}`;

  const result = slidingWindow(key, policy.limit, policy.windowMs);

  // Always attach rate limit headers (like industry standard)
  res.setHeader("X-RateLimit-Limit", policy.limit);
  res.setHeader("X-RateLimit-Remaining", result.remaining);
  res.setHeader("X-RateLimit-Window-Ms", policy.windowMs);
  res.setHeader("X-RateLimit-Policy", policy.label);

  if (!result.allowed) {
  const retryAfterSec = Math.ceil(result.resetInMs / 1000);
  res.setHeader("Retry-After", retryAfterSec);

  console.warn(
    `[RATE LIMIT] 429 — IP: ${ip} | Path: ${path} | Policy: ${policy.label} ` +
    `(${policy.limit} req/${policy.windowMs / 1000}s) | Retry in: ${retryAfterSec}s`
  );

  // ── Member 4: log to dashboard ──────────────────────────────────────────────
  logger.blocked(req, "RATE_LIMIT", {
    ip,
    policy: policy.label,
    path: policy.path,
    limit: policy.limit,
    windowMs: policy.windowMs,
    retryAfterSec,
  });

  return res.status(429).json({
    error: "Too Many Requests",
    message: `Rate limit exceeded. Max ${policy.limit} requests per ${policy.windowMs / 1000}s on this endpoint.`,
    policy: policy.label,
    retryAfterSeconds: retryAfterSec,
    timestamp: new Date().toISOString(),
  });
}

  next();
}

// ─── Helper: Extract Real Client IP ──────────────────────────────────────────
function getClientIP(req) {
  return (
    req.headers["x-forwarded-for"]?.split(",")[0].trim() ||
    req.headers["x-real-ip"] ||
    req.connection?.remoteAddress ||
    req.socket?.remoteAddress ||
    "unknown"
  );
}

module.exports = { rateLimiterMiddleware, slidingWindow, getPolicyForPath, getClientIP };
