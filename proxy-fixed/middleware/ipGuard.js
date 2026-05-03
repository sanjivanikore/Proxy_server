/**
 * ipGuard.js
 * Member 2: Security & Rate Limiting Lead
 *
 * Features:
 *  - Permanent IP blocklist (manual + auto-ban)
 *  - Temporary IP ban (auto-expires)
 *  - Suspicious activity scoring
 *  - Auto-ban trigger: too many 429s from same IP
 *  - Admin endpoints to manage blocklist
 */

const { getClientIP } = require("./rateLimiter");

// ─── Member 4: Logging & Config ───────────────────────────────────────────────
const logger        = require("../logger");
const configManager = require("../configManager");

// ─── Stores ───────────────────────────────────────────────────────────────────

// Permanent blocklist: Set of IPs (load from DB/file in production)
const permanentBlocklist = new Set([
  // Add known malicious IPs here:
  // "192.168.1.100",
]);

// Temporary bans: Map<ip, { bannedUntil: timestamp, reason: string }>
const temporaryBans = new Map();

// Offense counter: Map<ip, { count: number, firstSeen: timestamp }>
// Tracks how many times an IP has been rate-limited (429s)
const offenseTracker = new Map();

// Config
const AUTO_BAN_CONFIG = {
  maxOffenses: 10,          // Auto-ban after 10 rate-limit violations
  offenseWindowMs: 300_000, // Within 5 minutes
  banDurationMs: 3_600_000, // Ban for 1 hour
};

// ─── Core IP Guard Middleware ─────────────────────────────────────────────────

function ipGuardMiddleware(req, res, next) {
  const ip = getClientIP(req);

  // 1. Check permanent blocklist (local Set) + config.json blocklist (Member 4)
if (permanentBlocklist.has(ip) || configManager.isBlacklisted(ip)) {
  console.warn(`[IP GUARD] 403 PERMANENT BLOCK — IP: ${ip} | Path: ${req.path}`);
  logger.blocked(req, "IP_BLACKLISTED", { ip, source: "permanentBlocklist" }); // ← ADD
  return res.status(403).json({
    error: "Forbidden",
    message: "Your IP address has been permanently blocked.",
    ip,
    timestamp: new Date().toISOString(),
  });
}
  // 2. Check temporary ban
 const ban = temporaryBans.get(ip);
if (ban) {
  const now = Date.now();
  if (now < ban.bannedUntil) {
    const remainingSec = Math.ceil((ban.bannedUntil - now) / 1000);
    console.warn(
      `[IP GUARD] 403 TEMP BAN — IP: ${ip} | Reason: ${ban.reason} | ` +
      `Expires in: ${remainingSec}s`
    );
    logger.blocked(req, "IP_TEMP_BANNED", {   // ← ADD
      ip,
      reason: ban.reason,
      remainingSec,
      bannedUntil: new Date(ban.bannedUntil).toISOString(),
    });
    res.setHeader("Retry-After", remainingSec);
    return res.status(403).json({
      error: "Forbidden",
      message: `Your IP is temporarily banned. Reason: ${ban.reason}`,
      bannedUntilUtc: new Date(ban.bannedUntil).toISOString(),
      retryAfterSeconds: remainingSec,
      timestamp: new Date().toISOString(),
    });

    } else {
      // Ban expired — lift it
      temporaryBans.delete(ip);
      console.info(`[IP GUARD] Temporary ban LIFTED for IP: ${ip}`);
    }
  }

  // 3. Listen for downstream 429s to track offenses
  // We hook into res.json to intercept rate-limit responses
  const originalJson = res.json.bind(res);
  res.json = function (body) {
    if (res.statusCode === 429) {
      recordOffense(ip);
    }
    return originalJson(body);
  };

  next();
}

// ─── Offense Tracking & Auto-Ban ─────────────────────────────────────────────

function recordOffense(ip) {
  const now = Date.now();
  const windowStart = now - AUTO_BAN_CONFIG.offenseWindowMs;

  let record = offenseTracker.get(ip) || { offenses: [], totalLifetime: 0 };

  // Slide the window
  record.offenses = record.offenses.filter((t) => t > windowStart);
  record.offenses.push(now);
  record.totalLifetime += 1;

  offenseTracker.set(ip, record);

  console.warn(
    `[IP GUARD] Offense #${record.offenses.length} (window) / ` +
    `#${record.totalLifetime} (lifetime) — IP: ${ip}`
  );

  // Trigger auto-ban if threshold exceeded
  if (record.offenses.length >= AUTO_BAN_CONFIG.maxOffenses) {
    banIP(ip, AUTO_BAN_CONFIG.banDurationMs, "Auto-banned: exceeded rate limit threshold");
    offenseTracker.delete(ip); // Reset after ban
  }
}

// ─── IP Management Functions ──────────────────────────────────────────────────

/**
 * Temporarily ban an IP for a duration.
 * @param {string} ip
 * @param {number} durationMs
 * @param {string} reason
 */
function banIP(ip, durationMs, reason = "Manual ban") {
  const bannedUntil = Date.now() + durationMs;
  temporaryBans.set(ip, { bannedUntil, reason, bannedAt: new Date().toISOString() });
  console.warn(
    `[IP GUARD] 🔴 AUTO-BAN — IP: ${ip} | Reason: ${reason} | ` +
    `Duration: ${durationMs / 60000} min`
  );

  // ── Member 4: persist to config.json so dashboard shows it ──
  configManager.blacklistIP(ip); // writes to config.json + fires SSE to dashboard
  logger.configEvent("IP auto-banned", { ip, reason, durationMs });
}

/**
 * Permanently block an IP.
 */
function blockIP(ip) {
  permanentBlocklist.add(ip);
  temporaryBans.delete(ip);
  console.warn(`[IP GUARD] 🔴 PERMANENT BLOCK — IP: ${ip}`);

  // ── Member 4: persist to config.json + notify dashboard ──
  configManager.blacklistIP(ip);
  logger.configEvent("IP permanently blocked", { ip });
}
/**
 * Unblock an IP from permanent blocklist.
 */
function unblockIP(ip) {
  permanentBlocklist.delete(ip);
  temporaryBans.delete(ip);
  console.info(`[IP GUARD] ✅ UNBLOCKED — IP: ${ip}`);

  // ── Member 4: remove from config.json + notify dashboard ──
  configManager.unblacklistIP(ip);
  logger.configEvent("IP unblocked", { ip });
}

/**
 * Get full status of all blocked/banned IPs.
 */
function getBlocklistStatus() {
  return {
    permanentlyBlocked: [...permanentBlocklist],
    temporarilyBanned: Object.fromEntries(
      [...temporaryBans.entries()].map(([ip, ban]) => [ip, ban])
    ),
    offenseTracking: Object.fromEntries(
      [...offenseTracker.entries()].map(([ip, rec]) => [
        ip,
        { recentOffenses: rec.offenses.length, lifetime: rec.totalLifetime },
      ])
    ),
  };
}

// ─── Admin Router (attach to Express app) ────────────────────────────────────
const express = require("express");
const adminRouter = express.Router();

// Simple token-based admin auth (replace with proper auth in production)
const ADMIN_TOKEN = process.env.ADMIN_TOKEN || "changeme-admin-token";

adminRouter.use((req, res, next) => {
  const token = req.headers["x-admin-token"];
  if (token !== ADMIN_TOKEN) {
    return res.status(401).json({ error: "Unauthorized", message: "Invalid admin token." });
  }
  next();
});

// GET /security/status — view all blocked IPs
adminRouter.get("/status", (req, res) => {
  res.json(getBlocklistStatus());
});

// POST /security/ban — temporarily ban an IP
adminRouter.post("/ban", express.json(), (req, res) => {
  const { ip, durationMinutes = 60, reason = "Manual ban" } = req.body;
  if (!ip) return res.status(400).json({ error: "ip is required" });
  banIP(ip, durationMinutes * 60_000, reason);
  res.json({ success: true, message: `${ip} banned for ${durationMinutes} minutes.` });
});

// POST /security/block — permanently block an IP
adminRouter.post("/block", express.json(), (req, res) => {
  const { ip } = req.body;
  if (!ip) return res.status(400).json({ error: "ip is required" });
  blockIP(ip);
  res.json({ success: true, message: `${ip} permanently blocked.` });
});

// POST /security/unblock — unblock an IP
adminRouter.post("/unblock", express.json(), (req, res) => {
  const { ip } = req.body;
  if (!ip) return res.status(400).json({ error: "ip is required" });
  unblockIP(ip);
  res.json({ success: true, message: `${ip} unblocked.` });
});

module.exports = {
  ipGuardMiddleware,
  banIP,
  blockIP,
  unblockIP,
  getBlocklistStatus,
  adminRouter,
};
