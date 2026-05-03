/**
 * security/index.js
 * Member 2: Security & Rate Limiting Lead
 *
 * Central export for all security middleware.
 * Member 1 (server.js) imports from here.
 *
 * Middleware execution order (important!):
 *  1. ipGuardMiddleware   — Block banned IPs before anything runs
 *  2. wafMiddleware       — Filter malicious payloads
 *  3. rateLimiterMiddleware — Throttle remaining requests
 */

const { rateLimiterMiddleware } = require("../rateLimiter");
const { ipGuardMiddleware, adminRouter } = require("../ipGuard");
const { wafMiddleware, getThreatLog } = require("../waf");

/**
 * Apply all security middleware to an Express app.
 * Call this BEFORE your routing middleware in server.js.
 *
 * Usage in server.js:
 *   const { applySecurityMiddleware } = require("./middleware/security");
 *   applySecurityMiddleware(app);
 */
function applySecurityMiddleware(app) {
  // ── Step 1: IP Guard (block banned IPs immediately) ──
  app.use(ipGuardMiddleware);

  // ── Step 2: WAF (reject malicious payloads) ──
  // Parse body for WAF inspection (must come before wafMiddleware)
  const express = require("express");
  app.use(express.json({ limit: "1mb" }));
  app.use(express.urlencoded({ extended: true, limit: "1mb" }));
  app.use(wafMiddleware);

  // ── Step 3: Rate Limiter (sliding window per IP per endpoint) ──
  app.use(rateLimiterMiddleware);

  // ── Security Admin Routes ──
  // Mount at /security/* — protected by X-Admin-Token header
  app.use("/security", adminRouter);

  // ── Threat Log Endpoint ──
  const ADMIN_TOKEN = process.env.ADMIN_TOKEN || "changeme-admin-token";
  app.get("/security/threats", (req, res) => {
    if (req.headers["x-admin-token"] !== ADMIN_TOKEN) {
      return res.status(401).json({ error: "Unauthorized" });
    }
    const limit = parseInt(req.query.limit) || 50;
    res.json({ threats: getThreatLog(limit), count: getThreatLog(limit).length });
  });

  console.log("[SECURITY] ✅ Middleware stack loaded: IPGuard → WAF → RateLimiter");
}

module.exports = {
  applySecurityMiddleware,
  // Also export individually for granular use
  rateLimiterMiddleware,
  ipGuardMiddleware,
  wafMiddleware,
  adminRouter,
  getThreatLog,
};
