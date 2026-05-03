// configManager.js
// Member 4 — Config Manager with Hot Reload 🔥
// Lives at root, next to server.js and config.json
// Used by: server.js, middleware/security/*, logger.js, routes/dashboardApi.js

const fs = require("fs");
const path = require("path");
const EventEmitter = require("events");

// config.json is in the same directory as this file
const CONFIG_PATH = path.resolve(__dirname, "config.json");

class ConfigManager extends EventEmitter {
  constructor() {
    super();
    this._config = null;
    this._watcher = null;
    this._debounceTimer = null;
    this._reloadCount = 0;
    this._lastReloadAt = null;
  }

  // ─── Load config from disk ─────────────────────────────────────────────────
  load() {
    try {
      const raw = fs.readFileSync(CONFIG_PATH, "utf-8");
      const parsed = JSON.parse(raw);
      this._validate(parsed);
      this._config = parsed;
      console.log("[ConfigManager] config.json loaded ✓");
      return this._config;
    } catch (err) {
      if (this._config) {
        // On hot-reload failure, keep current config running
        console.error(`[ConfigManager] Reload failed — keeping previous config: ${err.message}`);
        return this._config;
      }
      throw new Error(`[ConfigManager] Fatal — could not load config.json: ${err.message}`);
    }
  }

  // ─── Get value by dot-notation key ────────────────────────────────────────
  // configManager.get()                   → full config object
  // configManager.get("server.port")      → 9090
  // configManager.get("rateLimits.global") → { windowMs, maxRequests, ... }
  get(keyPath = null) {
    if (!this._config) this.load();
    if (!keyPath) return this._config;
    return keyPath.split(".").reduce((obj, key) => {
      return obj && obj[key] !== undefined ? obj[key] : null;
    }, this._config);
  }

  // ─── Set a value at runtime and persist to disk ────────────────────────────
  set(keyPath, value) {
    if (!this._config) this.load();
    const keys = keyPath.split(".");
    let obj = this._config;
    for (let i = 0; i < keys.length - 1; i++) {
      if (!obj[keys[i]]) obj[keys[i]] = {};
      obj = obj[keys[i]];
    }
    obj[keys[keys.length - 1]] = value;
    this._persist();
    this.emit("updated", { key: keyPath, value });
  }

  // ─── IP Blacklist helpers ──────────────────────────────────────────────────
  blacklistIP(ip) {
    const list = this.get("security.blacklist.ips") || [];
    if (!list.includes(ip)) {
      list.push(ip);
      this.set("security.blacklist.ips", list);
      console.log(`[ConfigManager] IP blacklisted: ${ip}`);
      this.emit("ip-blacklisted", ip);
    }
  }

  unblacklistIP(ip) {
    const list = this.get("security.blacklist.ips") || [];
    this.set("security.blacklist.ips", list.filter((x) => x !== ip));
    console.log(`[ConfigManager] IP removed from blacklist: ${ip}`);
    this.emit("ip-unblacklisted", ip);
  }

  isBlacklisted(ip) {
    const list = this.get("security.blacklist.ips") || [];
    return list.includes(ip);
  }

  // ─── Route management ──────────────────────────────────────────────────────
  addRoute(route) {
    const routes = this.get("routes") || [];
    if (routes.find((r) => r.id === route.id))
      throw new Error(`Route '${route.id}' already exists`);
    routes.push(route);
    this.set("routes", routes);
    this.emit("route-added", route);
  }

  removeRoute(routeId) {
    const routes = this.get("routes") || [];
    this.set("routes", routes.filter((r) => r.id !== routeId));
    this.emit("route-removed", routeId);
  }

  // ─── Hot Reload 🔥 ────────────────────────────────────────────────────────
  // Watches config.json for file changes — no server restart needed
  enableHotReload() {
    if (this._watcher) return;
    this._watcher = fs.watch(CONFIG_PATH, (eventType) => {
      if (eventType === "change") {
        clearTimeout(this._debounceTimer);
        this._debounceTimer = setTimeout(() => {
          console.log("[ConfigManager] 🔥 Hot reload triggered!");
          const prev = JSON.stringify(this._config);
          this.load();
          if (JSON.stringify(this._config) !== prev) {
            this._reloadCount++;
            this._lastReloadAt = new Date().toISOString();
            this.emit("hot-reload", this._config);
            console.log(`[ConfigManager] ✓ Reloaded (reload #${this._reloadCount})`);
          }
        }, 300); // debounce 300ms — some editors write twice
      }
    });
    this._watcher.on("error", (err) =>
      console.error(`[ConfigManager] Watcher error: ${err.message}`)
    );
    console.log("[ConfigManager] 🔥 Hot reload watching config.json");
  }

  disableHotReload() {
    if (this._watcher) {
      this._watcher.close();
      this._watcher = null;
    }
  }

  // ─── Meta info for dashboard ───────────────────────────────────────────────
  meta() {
    return {
      configPath: CONFIG_PATH,
      hotReloadEnabled: !!this._watcher,
      reloadCount: this._reloadCount,
      lastReloadAt: this._lastReloadAt,
      routeCount: (this._config?.routes || []).length,
      blacklistedIPCount: (this._config?.security?.blacklist?.ips || []).length,
    };
  }

  // ─── Internal ──────────────────────────────────────────────────────────────
  _persist() {
    fs.writeFileSync(CONFIG_PATH, JSON.stringify(this._config, null, 2), "utf-8");
  }

  _validate(config) {
    if (!config.server) throw new Error("Missing 'server' in config.json");
    if (!config.routes) throw new Error("Missing 'routes' in config.json");
    if (!config.rateLimits) throw new Error("Missing 'rateLimits' in config.json");
    if (!config.security) throw new Error("Missing 'security' in config.json");
  }
}

const instance = new ConfigManager();
instance.CONFIG_PATH = path.resolve(__dirname, "config.json");
module.exports = instance; // singleton
