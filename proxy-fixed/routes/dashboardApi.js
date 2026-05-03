// routes/dashboardApi.js
// Member 4 — Dashboard REST API (15 endpoints)
// Mounted in server.js as: app.use('/api', require('./routes/dashboardApi'))

const express    = require("express");
const router     = express.Router();
const logger     = require("../logger");
const config     = require("../configManager");
const sseStream  = require("../sseStream");

router.use(express.json());

// ═══════════════════════════════════════════════════════════════════
//  REAL-TIME STREAM
// ═══════════════════════════════════════════════════════════════════

// GET /api/stream  ← Member 3 connects here with EventSource
router.get("/stream", sseStream.handler);

// ═══════════════════════════════════════════════════════════════════
//  STATS & HEALTH
// ═══════════════════════════════════════════════════════════════════

// GET /api/stats — all metrics for charts and counters
router.get("/stats", (req, res) => {
  res.json({
    ok: true,
    timestamp: new Date().toISOString(),
    stats:  logger.getStats(),
    config: config.meta(),
  });
});

// GET /api/health — lightweight ping
router.get("/health", (req, res) => {
  res.json({
    ok: true,
    status: "healthy",
    uptime: process.uptime(),
    memory: process.memoryUsage(),
    timestamp: new Date().toISOString(),
  });
});

// ═══════════════════════════════════════════════════════════════════
//  LOGS
// ═══════════════════════════════════════════════════════════════════

// GET /api/logs              — all recent (mixed)
// GET /api/logs/requests     — proxied requests
// GET /api/logs/blocks       — blocked requests
// GET /api/logs/errors       — errors

router.get("/logs", (req, res) => {
  const limit = Math.min(+req.query.limit || 200, 500);
  res.json({ ok: true, logs: logger.getAllRecent(limit) });
});

router.get("/logs/requests", (req, res) => {
  const limit = Math.min(+req.query.limit || 100, 500);
  res.json({ ok: true, logs: logger.getRecentRequests(limit) });
});

router.get("/logs/blocks", (req, res) => {
  const limit = Math.min(+req.query.limit || 100, 500);
  res.json({ ok: true, logs: logger.getRecentBlocks(limit) });
});

router.get("/logs/errors", (req, res) => {
  const limit = Math.min(+req.query.limit || 50, 200);
  res.json({ ok: true, logs: logger.getRecentErrors(limit) });
});

// ═══════════════════════════════════════════════════════════════════
//  CONFIG — READ
// ═══════════════════════════════════════════════════════════════════

router.get("/config",            (req, res) => res.json({ ok: true, config: config.get() }));
router.get("/config/routes",     (req, res) => res.json({ ok: true, routes: config.get("routes") }));
router.get("/config/ratelimits", (req, res) => res.json({ ok: true, rateLimits: config.get("rateLimits") }));
router.get("/config/security",   (req, res) => res.json({ ok: true, security: config.get("security") }));

// ═══════════════════════════════════════════════════════════════════
//  CONFIG — WRITE
// ═══════════════════════════════════════════════════════════════════

// POST /api/config/routes — add a route
router.post("/config/routes", (req, res) => {
  try {
    const { id, path, target, methods, description } = req.body;
    if (!id || !path || !target)
      return res.status(400).json({ ok: false, error: "id, path, and target are required" });
    config.addRoute({ id, path, target, methods: methods || ["GET"], description });
    logger.configEvent("Route added via API", { id, path, target });
    res.status(201).json({ ok: true, message: `Route '${id}' added` });
  } catch (err) {
    res.status(400).json({ ok: false, error: err.message });
  }
});

// DELETE /api/config/routes/:id — remove a route
router.delete("/config/routes/:id", (req, res) => {
  config.removeRoute(req.params.id);
  logger.configEvent("Route removed via API", { id: req.params.id });
  res.json({ ok: true, message: `Route '${req.params.id}' removed` });
});

// PATCH /api/config — update any config key (dot notation)
router.patch("/config", (req, res) => {
  const { key, value } = req.body;
  if (!key || value === undefined)
    return res.status(400).json({ ok: false, error: "key and value required" });
  if (["server.port", "dashboard.port"].includes(key))
    return res.status(403).json({ ok: false, error: `'${key}' is protected` });
  config.set(key, value);
  logger.configEvent(`Config updated: ${key}`, { value });
  res.json({ ok: true, message: `${key} updated` });
});

// POST /api/config/reload — manual reload (hot-reload handles it automatically)
router.post("/config/reload", (req, res) => {
  try {
    config.load();
    logger.configEvent("Manual config reload via API");
    res.json({ ok: true, message: "Reloaded", meta: config.meta() });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

// ═══════════════════════════════════════════════════════════════════
//  BLACKLIST / IP MANAGEMENT
// ═══════════════════════════════════════════════════════════════════

// GET /api/blacklist
router.get("/blacklist", (req, res) => {
  const ips = config.get("security.blacklist.ips") || [];
  res.json({ ok: true, blacklist: ips, count: ips.length });
});

// POST /api/blacklist  { "ip": "1.2.3.4" }
router.post("/blacklist", (req, res) => {
  const { ip } = req.body;
  if (!ip) return res.status(400).json({ ok: false, error: "ip required" });
  if (!/^(\d{1,3}\.){3}\d{1,3}$/.test(ip))
    return res.status(400).json({ ok: false, error: "Invalid IP" });
  config.blacklistIP(ip);
  logger.blocked(
    { ip, method: "MANUAL", path: "N/A", query: {}, headers: {} },
    "MANUAL_BLOCK",
    { addedBy: "admin-dashboard" }
  );
  res.json({ ok: true, message: `${ip} blacklisted` });
});

// DELETE /api/blacklist/:ip
router.delete("/blacklist/:ip", (req, res) => {
  config.unblacklistIP(req.params.ip);
  logger.configEvent("IP removed from blacklist", { ip: req.params.ip });
  res.json({ ok: true, message: `${req.params.ip} removed` });
});

module.exports = router;
