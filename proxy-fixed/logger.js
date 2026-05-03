// logger.js
// Member 4 — Structured Logging System
// Lives at root, next to server.js
// Used by: server.js, middleware/security/*, routes/dashboardApi.js

const fs = require("fs");
const path = require("path");

// logs/ folder is created at project root
const LOG_DIR = path.resolve(__dirname, "logs");
if (!fs.existsSync(LOG_DIR)) fs.mkdirSync(LOG_DIR, { recursive: true });

// ─── In-memory ring buffer (last 500 entries per type) ────────────────────────
// No database needed — dashboard reads from here
const RING_SIZE = 500;
const ring = { requests: [], blocks: [], errors: [], all: [] };

function push(type, entry) {
  ring[type].push(entry);
  ring.all.push({ ...entry, _type: type });
  if (ring[type].length > RING_SIZE) ring[type].shift();
  if (ring.all.length > RING_SIZE * 3) ring.all.shift();
}

// ─── File streams ─────────────────────────────────────────────────────────────
const streams = {};
function stream(filename) {
  if (!streams[filename])
    streams[filename] = fs.createWriteStream(path.join(LOG_DIR, filename), { flags: "a" });
  return streams[filename];
}
function toFile(file, entry) {
  try { stream(file).write(JSON.stringify(entry) + "\n"); } catch {}
}

// ─── Console colors ───────────────────────────────────────────────────────────
const COLORS = { INFO: "\x1b[32m", WARN: "\x1b[33m", ERROR: "\x1b[31m", DEBUG: "\x1b[36m" };
const RESET = "\x1b[0m";

// ─── Core writer ──────────────────────────────────────────────────────────────
function write(level, category, message, meta = {}) {
  const entry = {
    timestamp: new Date().toISOString(),
    level,
    category,
    message,
    ...meta,
  };

  // Console
  const c = COLORS[level] || "";
  console.log(`${c}[${entry.timestamp}] [${level}] [${category}]${RESET} ${message}`);

  // Files
  toFile("combined.log", entry);
  if (level === "ERROR") toFile("error.log", entry);

  return entry;
}

// ─── Public API ───────────────────────────────────────────────────────────────
const logger = {

  // General logs
  info:  (msg, meta) => write("INFO",  "APP", msg, meta),
  warn:  (msg, meta) => write("WARN",  "APP", msg, meta),
  error: (msg, meta) => write("ERROR", "APP", msg, meta),
  debug: (msg, meta) => write("DEBUG", "APP", msg, meta),

  // ── Called from server.js (Member 1) after each proxied request ────────────
  // Usage: logger.request(req, 200, 42, 'http://localhost:3002')
  request(req, statusCode, responseTimeMs, target) {
    const entry = write("INFO", "REQUEST", `${req.method} ${req.path} → ${statusCode}`, {
      ip: req.ip || req.socket?.remoteAddress,
      method: req.method,
      path: req.path,
      query: req.query,
      statusCode,
      responseTimeMs,
      target,
      userAgent: req.headers?.["user-agent"] || null,
    });
    push("requests", entry);
    toFile("requests.log", entry);
    return entry;
  },

  // ── Called from middleware/security/* (Member 2) when blocking ─────────────
  // Usage: logger.blocked(req, 'RATE_LIMIT', { endpoint: '/login' })
  // Usage: logger.blocked(req, 'WAF_SQL_INJECTION', { payload: '...' })
  // Usage: logger.blocked(req, 'IP_BLACKLISTED')
  blocked(req, reason, details = {}) {
    const entry = write("WARN", "BLOCKED", `BLOCKED ${req.method} ${req.path} — ${reason}`, {
      ip: req.ip || req.socket?.remoteAddress,
      method: req.method,
      path: req.path,
      reason,
      ...details,
    });
    push("blocks", entry);
    toFile("blocks.log", entry);
    return entry;
  },

  // ── Called on unhandled errors ──────────────────────────────────────────────
  failure(context, err, meta = {}) {
    const entry = write("ERROR", "ERROR", `${context}: ${err.message}`, {
      stack: err.stack,
      ...meta,
    });
    push("errors", entry);
    return entry;
  },

  // ── Config events ────────────────────────────────────────────────────────────
  configEvent(event, details = {}) {
    return write("INFO", "CONFIG", event, details);
  },

  // ─── Dashboard data accessors ──────────────────────────────────────────────
  getRecentRequests: (n = 100) => ring.requests.slice(-n).reverse(),
  getRecentBlocks:   (n = 100) => ring.blocks.slice(-n).reverse(),
  getRecentErrors:   (n = 50)  => ring.errors.slice(-n).reverse(),
  getAllRecent:       (n = 200) => ring.all.slice(-n).reverse(),

  // ── Stats object consumed by /api/stats and SSE stream ─────────────────────
  getStats() {
    const now = Date.now();
    const min1 = now - 60_000;
    const min5 = now - 300_000;

    const reqsLastMin = ring.requests.filter(r => new Date(r.timestamp).getTime() > min1);
    const blocksLast5 = ring.blocks.filter(r => new Date(r.timestamp).getTime() > min5);

    // Status code buckets
    const statusCodes = {};
    ring.requests.forEach(r => {
      const b = `${Math.floor(r.statusCode / 100)}xx`;
      statusCodes[b] = (statusCodes[b] || 0) + 1;
    });

    // Top blocked IPs
    const ipCount = {};
    ring.blocks.forEach(b => { if (b.ip) ipCount[b.ip] = (ipCount[b.ip] || 0) + 1; });
    const topBlockedIPs = Object.entries(ipCount)
      .sort((a, b) => b[1] - a[1]).slice(0, 10)
      .map(([ip, count]) => ({ ip, count }));

    // Block reason breakdown
    const blockReasons = {};
    ring.blocks.forEach(b => {
      if (b.reason) blockReasons[b.reason] = (blockReasons[b.reason] || 0) + 1;
    });

    // Avg response time
    const times = ring.requests.filter(r => r.responseTimeMs != null).map(r => r.responseTimeMs);
    const avgResponseTime = times.length
      ? +(times.reduce((a, b) => a + b, 0) / times.length).toFixed(1) : 0;

    // Per-second traffic (last 60s) — used by Chart.js in dashboard
    const trafficTimeline = [];
    for (let i = 59; i >= 0; i--) {
      const s = now - (i + 1) * 1000, e = now - i * 1000;
      trafficTimeline.push({
        second: 60 - i,
        count: ring.requests.filter(r => {
          const t = new Date(r.timestamp).getTime();
          return t >= s && t < e;
        }).length,
      });
    }

    return {
      totalRequests:    ring.requests.length,
      totalBlocks:      ring.blocks.length,
      totalErrors:      ring.errors.length,
      requestsPerSec:   +(reqsLastMin.length / 60).toFixed(2),
      blocksLast5Min:   blocksLast5.length,
      avgResponseTime,
      statusCodes,
      topBlockedIPs,
      blockReasons,
      trafficTimeline,
    };
  },
};

module.exports = logger;
