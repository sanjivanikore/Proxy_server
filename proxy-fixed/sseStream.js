// sseStream.js
// Member 4 — Real-time Server-Sent Events (SSE)
// Lives at root, next to server.js
// Member 3's React dashboard connects to GET /api/stream

const logger = require("./logger");
const configManager = require("./configManager");

const clients = new Set(); // active dashboard connections

// ─── SSE Route Handler ─────────────────────────────────────────────────────────
// Mount in dashboardApi.js as: router.get('/stream', sseStream.handler)
function handler(req, res) {
  res.setHeader("Content-Type", "text/event-stream");
  res.setHeader("Cache-Control", "no-cache");
  res.setHeader("Connection", "keep-alive");
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.flushHeaders();

  // Push full initial state so dashboard has data immediately
  const init = {
    type: "init",
    stats:        logger.getStats(),
    config:       configManager.meta(),
    blacklist:    configManager.get("security.blacklist.ips") || [],
    recentLogs:   logger.getRecentRequests(20),
    recentBlocks: logger.getRecentBlocks(20),
  };
  res.write(`data: ${JSON.stringify(init)}\n\n`);

  const client = { res, connectedAt: Date.now() };
  clients.add(client);
  console.log(`[SSE] Client connected — total: ${clients.size}`);

  // Keep-alive heartbeat every 15s
  const hb = setInterval(() => { try { res.write(": ping\n\n"); } catch {} }, 15000);

  req.on("close", () => {
    clearInterval(hb);
    clients.delete(client);
    console.log(`[SSE] Client disconnected — total: ${clients.size}`);
  });
}

// ─── Broadcast to all connected dashboard clients ─────────────────────────────
function broadcast(type, payload) {
  if (!clients.size) return;
  const msg = `data: ${JSON.stringify({ type, ...payload })}\n\n`;
  const dead = [];
  for (const c of clients) {
    try { c.res.write(msg); }
    catch { dead.push(c); }
  }
  dead.forEach(c => clients.delete(c));
}

// ─── Periodic stats push every N ms ───────────────────────────────────────────
function startBroadcastLoop(ms = 2000) {
  setInterval(() => {
    broadcast("stats", { stats: logger.getStats(), config: configManager.meta() });
  }, ms);
  console.log(`[SSE] Broadcast loop started (every ${ms}ms)`);
}

// ─── Wire up config events so dashboard gets instant push ─────────────────────
function attachConfigEvents() {
  configManager.on("hot-reload",       (cfg)  => broadcast("config-reload",  { message: "Config reloaded 🔥", config: cfg }));
  configManager.on("ip-blacklisted",   (ip)   => broadcast("ip-blocked",     { ip, blacklist: configManager.get("security.blacklist.ips") }));
  configManager.on("ip-unblacklisted", (ip)   => broadcast("ip-unblocked",   { ip, blacklist: configManager.get("security.blacklist.ips") }));
  configManager.on("route-added",      (route)=> broadcast("route-added",    { route }));
  configManager.on("route-removed",    (id)   => broadcast("route-removed",  { routeId: id }));
}

module.exports = { handler, broadcast, startBroadcastLoop, attachConfigEvents };
