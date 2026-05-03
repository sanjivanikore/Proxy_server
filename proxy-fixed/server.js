/**
 * Reverse Proxy Server
 * Member 1: Core Proxy & Routing Lead
 *
 * Features:
 *  - Express.js server on port 9090 (or 443 via env)
 *  - Dynamic routing loaded from config.json
 *  - Request forwarding via http-proxy
 *  - Full request/response flow with logging
 *  - Error handling & graceful shutdown
 */

const express = require("express");
const httpProxy = require("http-proxy");
const fs = require("fs");
const path = require("path");
const http = require("http");

// ─── Member 4: Logging, Config & Integration ──────────────────────────────────
const configManager = require("./configManager");
const logger        = require("./logger");
const sseStream     = require("./sseStream");
const dashboardApi  = require("./routes/dashboardApi");
// ─── Security Layer (Member 2) ────────────────────────────────────────────────
const { applySecurityMiddleware } = require("./middleware/security/index");

// ─── Get config reference ────────────────────────────────────────────────────
const config = configManager.get();
const CONFIG_PATH = configManager.CONFIG_PATH;

// ─── Member 4: Boot dashboard services ───────────────────────────────────────
sseStream.attachConfigEvents();
sseStream.startBroadcastLoop(2000);
// ─── Member 4: Re-read routes when config hot-reloads ────────────────────────
configManager.on("hot-reload", () => {
  console.log("[SERVER] Config hot-reloaded — routes updated automatically.");
  // No action needed: config is a Proxy getter, always reads fresh values
});

// ─── Create Proxy ────────────────────────────────────────────────────────────

const proxy = httpProxy.createProxyServer({
  changeOrigin: true,           // Rewrites Host header to match target
  timeout: config.options?.timeout || 10000,
  proxyTimeout: config.options?.timeout || 10000,
});

// ─── Proxy Event Handlers ────────────────────────────────────────────────────

proxy.on("proxyRes", (proxyRes, req, res) => {
  const target = proxyRes.req.host;
  const responseTimeMs = req._startTime ? Date.now() - req._startTime : null;

  console.log(
    `[PROXY] ${req.method} ${req.originalUrl} → ${target} | Status: ${proxyRes.statusCode}`
  );

  // ── Member 4: log to dashboard ──
  logger.request(req, proxyRes.statusCode, responseTimeMs, target);
});

proxy.on("error", (err, req, res) => {
  console.error(`[PROXY ERROR] ${req.method} ${req.originalUrl} — ${err.message}`);

  // ── Member 4: log error to dashboard ──
  logger.failure(`${req.method} ${req.originalUrl}`, err, { ip: req.ip });

  if (!res.headersSent) {
    res.status(502).json({
      error: "Bad Gateway",
      message: `Upstream service unavailable: ${err.message}`,
      path: req.originalUrl,
      timestamp: new Date().toISOString(),
    });
  }
});

// ─── Express App ─────────────────────────────────────────────────────────────

const app = express();
const cors = require("cors");
app.use(cors({ origin: "*", methods: ["GET","POST","PUT","DELETE","PATCH","OPTIONS"], allowedHeaders: ["Content-Type","Authorization","X-Admin-Token"] }));

// ── Security Middleware (IPGuard → WAF → RateLimiter) ──
applySecurityMiddleware(app);

// ── Member 4: Dashboard API routes ──
app.use("/api", dashboardApi);

// Health check — must be BEFORE the proxy routing middleware
app.get("/proxy-health", (req, res) => {
  res.json({
    status: "ok",
    uptime: process.uptime(),
    routes: (config.routes || []).map((r) => ({
      path: r.path,
      target: r.target,
      description: r.description,
    })),
    timestamp: new Date().toISOString(),
  });
});


// ── Member 4: Stamp start time for response timing ──
app.use((req, res, next) => {
  req._startTime = Date.now();
  next();
});

// ── Middleware: Request Logger ──
app.use((req, res, next) => {
  if (config.options?.logRequests) {
    const start = Date.now();
    res.on("finish", () => {
      const duration = Date.now() - start;
      console.log(
        `[${new Date().toISOString()}] ${req.method} ${req.originalUrl} ` +
        `→ ${res.statusCode} (${duration}ms) [${req.ip}]`
      );
    });
  }
  next();
});

// ── Core Routing Logic ──
app.use((req, res, next) => {
  const routes = config.routes || [];

  // Sort routes: longer/more-specific paths first to avoid catch-all hijack
  const sorted = [...routes].sort(
    (a, b) => b.path.length - a.path.length
  );

  // Find the first matching route
  const match = sorted.find((route) =>
    req.path === route.path ||
    req.path.startsWith(route.path === "/" ? "/" : route.path + "/") ||
    req.path.startsWith(route.path)
  );

  if (!match) {
    return res.status(404).json({
      error: "No Route Found",
      message: `No proxy rule configured for path: ${req.originalUrl}`,
      availableRoutes: routes.map((r) => r.path),
      timestamp: new Date().toISOString(),
    });
  }

  console.log(
    `[ROUTE] Matched: "${req.originalUrl}" → "${match.target}" (${match.description || "unnamed"})`
  );

  // Forward the request to the matched target
  proxy.web(req, res, {
    target: match.target,
    // Optional: strip the route prefix before forwarding
    // e.g., /api/users → /users on the target service
    ...(config.options?.stripPath && match.path !== "/"
      ? {
          pathRewrite: {
            [`^${match.path}`]: "",
          },
        }
      : {}),
  });
});

// ─── Health Check Endpoint ───────────────────────────────────────────────────
// Available at GET /proxy-health — useful for load balancers & monitoring
app.get("/proxy-health", (req, res) => {
  res.json({
    status: "ok",
    uptime: process.uptime(),
    routes: (config.routes || []).map((r) => ({
      path: r.path,
      target: r.target,
      description: r.description,
    })),
    timestamp: new Date().toISOString(),
  });
});

// ─── Serve Dashboard Static Files ──────────────────────────────────────────
const publicPath = path.join(__dirname, "public");
if (fs.existsSync(publicPath)) {
  app.use("/dashboard", express.static(publicPath));
  app.get("/dashboard/*", (req, res) => {
    res.sendFile(path.join(publicPath, "index.html"));
  });
  console.log("[SERVER] Dashboard UI served at /dashboard");
}

// ─── Start Server ─────────────────────────────────────────────────────────────

const PORT = process.env.PORT || config.server?.port || 9090;
const HOST = config.server?.host || "0.0.0.0";

const server = http.createServer(app);

// Support WebSocket proxying (upgrade requests)
server.on("upgrade", (req, socket, head) => {
  const routes = config.routes || [];
  const sorted = [...routes].sort((a, b) => b.path.length - a.path.length);
  const match = sorted.find((r) =>
    req.url.startsWith(r.path === "/" ? "/" : r.path)
  );

  if (match) {
    console.log(`[WS] Upgrading WebSocket: ${req.url} → ${match.target}`);
    proxy.ws(req, socket, head, { target: match.target });
  } else {
    socket.destroy();
  }
});

server.listen(PORT, HOST, () => {
  console.log("╔══════════════════════════════════════════════╗");
  console.log("║         Reverse Proxy Server Started         ║");
  console.log("╠══════════════════════════════════════════════╣");
  console.log(`║  Listening : http://${HOST}:${PORT}          `);
  console.log(`║  Config    : ${CONFIG_PATH}  `);
  console.log(`║  Routes    : ${config.routes?.length || 0} configured   `);
  console.log("╚══════════════════════════════════════════════╝");

  config.routes?.forEach((r) => {
    console.log(`  [ROUTE] ${r.path.padEnd(12)} → ${r.target}  (${r.description || ""})`);
  });
});

// ─── Graceful Shutdown ────────────────────────────────────────────────────────

function shutdown(signal) {
  console.log(`\n[SERVER] Received ${signal}. Shutting down gracefully...`);
  server.close(() => {
    console.log("[SERVER] All connections closed. Exiting.");
    process.exit(0);
  });

  // Force exit after 5s if connections hang
  setTimeout(() => {
    console.error("[SERVER] Forced shutdown after timeout.");
    process.exit(1);
  }, 5000);
}

process.on("SIGINT", () => shutdown("SIGINT"));
process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("uncaughtException", (err) => {
  console.error("[UNCAUGHT EXCEPTION]", err);
});
process.on("unhandledRejection", (reason) => {
  console.error("[UNHANDLED REJECTION]", reason);
});

module.exports = { app, server }; // Export for testing
