/**
 * Dashboard.jsx
 * Member 3: Dashboard & Frontend Lead
 *
 * Admin dashboard for the reverse proxy system.
 * Features:
 *  - Real-time requests/sec line chart (Chart.js)
 *  - Threat type doughnut chart
 *  - Route traffic bar chart
 *  - Live request log with badge types
 *  - Blocked IP table with unblock action
 *  - Alert banners for high-threat conditions
 *  - Auto-updates every 2s via /proxy-health + /security/status + /security/threats
 *
 * Setup:
 *   npm install react react-dom chart.js react-chartjs-2
 *
 * Usage in App.jsx:
 *   import Dashboard from './Dashboard';
 *   <Dashboard adminToken="changeme-admin-token" baseUrl="http://localhost:9090" />
 */



import { useState, useEffect, useRef, useCallback } from "react";
// API base is passed via props (baseUrl) - see useProxyData hook

import {
  Chart as ChartJS,
  CategoryScale, LinearScale, PointElement, LineElement,
  BarElement, ArcElement, Tooltip, Legend, Filler,
} from "chart.js";
import { Line, Doughnut, Bar } from "react-chartjs-2";

ChartJS.register(
  CategoryScale, LinearScale, PointElement, LineElement,
  BarElement, ArcElement, Tooltip, Legend, Filler
);

// ─── Config ───────────────────────────────────────────────────────────────────

const POLL_INTERVAL_MS = 2000;
const MAX_CHART_POINTS = 30;
const ROUTES = ["/api", "/login", "/auth", "/users", "/static", "/"];

// ─── Helpers ──────────────────────────────────────────────────────────────────

function pad(n) {
  return String(n).padStart(2, "0");
}
function fmtTime(d = new Date()) {
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}
function fmtCountdown(s) {
  if (!s) return "∞ perm";
  const m = Math.floor(s / 60);
  const sec = s % 60;
  return `${pad(m)}:${pad(sec)}`;
}
function fmtUptime(s) {
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const sec = s % 60;
  return `${pad(h)}:${pad(m)}:${pad(sec)}`;
}

// ─── Custom hook: fetch proxy data ────────────────────────────────────────────

function useProxyData(baseUrl, adminToken) {
  const [health, setHealth]     = useState(null);
  const [security, setSecurity] = useState(null);
  const [threats, setThreats]   = useState([]);
  const [stats, setStats]       = useState(null);   // Member 4 real stats
  const [blacklist, setBlacklist] = useState([]);   // Member 4 real blacklist
  const [error, setError]       = useState(null);

  useEffect(() => {
    // ── Member 4: SSE real-time stream ───────────────────────────────────────
    const es = new EventSource(`${baseUrl}/api/stream`);

    es.onmessage = (e) => {
      const data = JSON.parse(e.data);

      switch (data.type) {
        case "init":
          setStats(data.stats);
          setBlacklist(data.blacklist || []);
          setThreats(data.recentBlocks || []);
          setError(null);
          break;

        case "stats":
          setStats(data.stats);
          setError(null);
          break;

        case "block":
          setThreats(prev => [data.log, ...prev].slice(0, 100));
          break;

        case "ip-blocked":
        case "ip-unblocked":
          setBlacklist(data.blacklist || []);
          break;

        case "config-reload":
          console.log("[Dashboard] Config hot-reloaded 🔥");
          break;
      }
    };

    es.onerror = () => setError("SSE connection lost — retrying...");
    es.onopen  = () => setError(null);

    // ── Keep /proxy-health for uptime + route list (Member 1's endpoint) ─────
    const fetchHealth = async () => {
      try {
        const r = await fetch(`${baseUrl}/proxy-health`);
        if (r.ok) setHealth(await r.json());
      } catch {}
    };
    fetchHealth();
    const healthId = setInterval(fetchHealth, 10000); // every 10s is enough

    // ── Keep /security/status for temp bans (Member 2's endpoint) ────────────
    const fetchSecurity = async () => {
      try {
        const r = await fetch(`${baseUrl}/security/status`, {
          headers: { "X-Admin-Token": adminToken },
        });
        if (r.ok) setSecurity(await r.json());
      } catch {}
    };
    fetchSecurity();
    const secId = setInterval(fetchSecurity, 5000);

    return () => {
      es.close();
      clearInterval(healthId);
      clearInterval(secId);
    };
  }, [baseUrl, adminToken]);

  return { health, security, threats, stats, blacklist, error };
}
// ─── Sub-components ───────────────────────────────────────────────────────────

function KPICard({ label, value, sub, color = "#378add", fill = 60 }) {
  return (
    <div style={styles.kpi}>
      <div style={styles.kpiLabel}>{label}</div>
      <div style={{ ...styles.kpiVal, color }}>{value}</div>
      <div style={styles.kpiDelta}>{sub}</div>
      <div style={{ ...styles.kpiBar, width: `${fill}%`, background: color }} />
    </div>
  );
}

function AlertBar({ type, message }) {
  const colors = {
    danger: { bg: "#fcebeb", border: "#f09595", text: "#a32d2d" },
    warn:   { bg: "#faeeda", border: "#fac775", text: "#854f0b" },
  };
  const c = colors[type] || colors.warn;
  return (
    <div style={{ ...styles.alertBar, background: c.bg, border: `0.5px solid ${c.border}`, color: c.text }}>
      <div style={{ ...styles.alertDot, background: c.text }} />
      {message}
    </div>
  );
}

function LogBadge({ type }) {
  const map = {
    BLOCKED: { bg: "#fcebeb", color: "#a32d2d" },
    "429":   { bg: "#faeeda", color: "#854f0b" },
    "200":   { bg: "#eaf3de", color: "#3b6d11" },
    BOOT:    { bg: "#e6f1fb", color: "#185fa5" },
    INFO:    { bg: "#e6f1fb", color: "#185fa5" },
    WAF:     { bg: "#fcebeb", color: "#a32d2d" },
    ROUTE:   { bg: "#eeedfe", color: "#534ab7" },
  };
  const c = map[type] || map["INFO"];
  return (
    <span style={{ ...styles.logBadge, background: c.bg, color: c.color }}>
      {type}
    </span>
  );
}

function RequestLog({ entries }) {
  return (
    <div style={styles.logList}>
      {entries.length === 0 && (
        <div style={styles.logEmpty}>No log entries yet…</div>
      )}
      {entries.map((e, i) => (
        <div key={i} style={styles.logEntry}>
          <span style={styles.logTime}>{e.time}</span>
          <LogBadge type={e.badge} />
          <span style={styles.logIp}>{e.ip}</span>
          <span style={styles.logMsg}>{e.msg}</span>
        </div>
      ))}
    </div>
  );
}

function BlockedIPTable({ ips, onUnblock }) {
  return (
    <table style={styles.table}>
      <thead>
        <tr>
          {["IP Address", "Reason", "Expires", ""].map((h) => (
            <th key={h} style={styles.th}>{h}</th>
          ))}
        </tr>
      </thead>
      <tbody>
        {ips.length === 0 && (
          <tr>
            <td colSpan={4} style={styles.emptyTd}>No blocked IPs</td>
          </tr>
        )}
        {ips.map((row, i) => (
          <tr key={row.ip}>
            <td style={styles.td}><span style={styles.ipAddr}>{row.ip}</span></td>
            <td style={styles.td}><span style={styles.banReason}>{row.reason}</span></td>
            <td style={styles.td}><span style={styles.banTimer}>{fmtCountdown(row.expiresIn)}</span></td>
            <td style={styles.td}>
              <button style={styles.btnUnblock} onClick={() => onUnblock(row.ip)}>
                unblock
              </button>
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

// ─── Chart configs ────────────────────────────────────────────────────────────

function buildRpsChartData(allowed, blocked, labels) {
  return {
    labels,
    datasets: [
      {
        label: "Allowed",
        data: allowed,
        borderColor: "#378add",
        backgroundColor: "rgba(55,138,221,0.08)",
        borderWidth: 2,
        pointRadius: 0,
        fill: true,
        tension: 0.4,
      },
      {
        label: "Blocked",
        data: blocked,
        borderColor: "#e24b4a",
        backgroundColor: "rgba(226,75,74,0.08)",
        borderWidth: 2,
        pointRadius: 0,
        fill: true,
        tension: 0.4,
      },
    ],
  };
}

const rpsChartOptions = {
  responsive: true,
  maintainAspectRatio: false,
  animation: { duration: 200 },
  plugins: { legend: { display: false } },
  scales: {
    x: { display: false },
    y: {
      min: 0,
      grid: { color: "rgba(128,128,128,0.1)" },
      ticks: { color: "#888", font: { size: 10, family: "monospace" } },
    },
  },
};

function buildThreatChartData(counts) {
  return {
    labels: ["SQL Inject", "XSS", "Rate Limit", "Path Trav.", "Scanner"],
    datasets: [{
      data: counts,
      backgroundColor: ["#e24b4a", "#ef9f27", "#378add", "#534ab7", "#1d9e75"],
      borderWidth: 0,
    }],
  };
}

const threatChartOptions = {
  responsive: true,
  maintainAspectRatio: false,
  cutout: "68%",
  plugins: {
    legend: {
      position: "bottom",
      labels: { color: "#888", font: { size: 10, family: "monospace" }, padding: 10, boxWidth: 10, boxHeight: 10 },
    },
  },
};

function buildRouteChartData(routeCounts, routeBlocked) {
  return {
    labels: ROUTES,
    datasets: [
      { label: "Allowed", data: ROUTES.map(r => routeCounts[r] || 0), backgroundColor: "rgba(55,138,221,0.7)", borderRadius: 4 },
      { label: "Blocked", data: ROUTES.map(r => routeBlocked[r] || 0), backgroundColor: "rgba(226,75,74,0.7)", borderRadius: 4 },
    ],
  };
}

const routeChartOptions = {
  responsive: true,
  maintainAspectRatio: false,
  animation: { duration: 300 },
  plugins: { legend: { display: false } },
  scales: {
    x: { grid: { display: false }, ticks: { color: "#888", font: { size: 11, family: "monospace" } } },
    y: { min: 0, grid: { color: "rgba(128,128,128,0.1)" }, ticks: { color: "#888", font: { size: 10, family: "monospace" } } },
  },
};

// ─── Main Dashboard Component ─────────────────────────────────────────────────

export default function Dashboard({
  baseUrl = "http://localhost:9090",
  adminToken = "changeme-admin-token",
}) {
  const { health, security, threats, stats, blacklist, error } = useProxyData(baseUrl, adminToken);

  // Chart history state
  const [rpsAllowed, setRpsAllowed] = useState(Array(MAX_CHART_POINTS).fill(0));
  const [rpsBlocked, setRpsBlocked] = useState(Array(MAX_CHART_POINTS).fill(0));
  const [chartLabels, setChartLabels]= useState(Array(MAX_CHART_POINTS).fill(""));

  // Route counters
  const [routeCounts, setRouteCounts] = useState(Object.fromEntries(ROUTES.map(r => [r, 0])));
  const [routeBlocked, setRouteBlocked] = useState(Object.fromEntries(ROUTES.map(r => [r, 0])));

  // Threat type counts
  const [threatCounts, setThreatCounts] = useState([0, 0, 0, 0, 0]);

  // Log entries
  const [logEntries, setLogEntries] = useState([
    { time: fmtTime(), badge: "BOOT", ip: "system", msg: "Dashboard initialized" },
  ]);

  // Blocked IPs (from security API, or local state for demo)
  const [blockedIPs, setBlockedIPs] = useState([]);

  // Uptime counter
  const [uptime, setUptime] = useState(0);
  useEffect(() => {
    const id = setInterval(() => setUptime(s => s + 1), 1000);
    return () => clearInterval(id);
  }, []);

  // Sync blocked IPs from security API
 // Sync blocked IPs — merge Member 2's temp bans + Member 4's config blacklist
useEffect(() => {
  const bans = Object.entries(security?.temporarilyBanned || {}).map(([ip, ban]) => ({
    ip,
    reason: ban.reason,
    expiresIn: Math.max(0, Math.floor((new Date(ban.bannedUntil) - Date.now()) / 1000)),
  }));
  const perms = (security?.permanentlyBlocked || []).map(ip => ({
    ip, reason: "Permanent block", expiresIn: null,
  }));
  // Member 4's config.json blacklist (SSE-pushed)
  const configPerms = blacklist
    .filter(ip => ![...bans, ...perms].find(b => b.ip === ip))
    .map(ip => ({ ip, reason: "Config blacklist", expiresIn: null }));

  setBlockedIPs([...bans, ...perms, ...configPerms]);
}, [security, blacklist]);

  // Sync threats from API
  useEffect(() => {
    if (!threats.length) return;
    const counts = [0, 0, 0, 0, 0];
    const keyMap = { SQL_INJECTION: 0, XSS: 1, RATE_LIMIT: 2, PATH_TRAVERSAL: 3, SCANNER: 4 };
    threats.forEach(t => {
      const idx = keyMap[t.type] ?? 1;
      counts[idx]++;
    });
    setThreatCounts(counts);

    // Build log from threat data
    const newEntries = threats.slice(0, 20).map(t => ({
      time: fmtTime(new Date(t.timestamp)),
      badge: "BLOCKED",
      ip: t.ip,
      msg: `${t.type} — ${t.path}`,
    }));
    setLogEntries(prev => {
      const merged = [...newEntries, ...prev];
      const seen = new Set();
      return merged.filter(e => {
        const key = e.time + e.ip + e.msg;
        if (seen.has(key)) return false;
        seen.add(key);
        return true;
      }).slice(0, 50);
    });
  }, [threats]);

  // Simulate RPS ticks (replace with real WebSocket in production)
 // ── Member 4: populate charts from real SSE stats ─────────────────────────────
useEffect(() => {
  if (!stats) return;

  const now = fmtTime();

  // Real requests/sec from trafficTimeline (last 60 points, 1 per second)
  // We take the most recent point as "current" allowed count
  const timeline = stats.trafficTimeline || [];
  const latestAllowed = timeline.length ? timeline[timeline.length - 1].count : 0;
  const latestBlocked = stats.blocksLast5Min
    ? Math.floor(stats.blocksLast5Min / 5) : 0;

  setRpsAllowed(prev => [...prev.slice(1), latestAllowed]);
  setRpsBlocked(prev => [...prev.slice(1), latestBlocked]);
  setChartLabels(prev => [...prev.slice(1), now]);

  // Real route counts from topBlockedIPs + statusCodes
  // Update threat counts from real blockReasons
  if (stats.blockReasons) {
    const keyMap = {
      WAF_SQL_INJECTION: 0,
      WAF_XSS:           1,
      RATE_LIMIT:        2,
      WAF_PATH_TRAVERSAL:3,
      WAF_SCANNER:       4,
    };
    const counts = [0, 0, 0, 0, 0];
    Object.entries(stats.blockReasons).forEach(([reason, count]) => {
      const idx = keyMap[reason];
      if (idx !== undefined) counts[idx] += count;
    });
    setThreatCounts(counts);
  }
}, [stats]);

  // Unblock IP via admin API
   async function unblockIP(ip) {
  try {
    // Member 2's endpoint — removes temp ban
    await fetch(`${baseUrl}/security/unblock`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Admin-Token": adminToken },
      body: JSON.stringify({ ip }),
    });
    // Member 4's endpoint — removes from config.json blacklist
    await fetch(`${baseUrl}/api/blacklist/${ip}`, { method: "DELETE" });

    setBlockedIPs(prev => prev.filter(b => b.ip !== ip));
    setLogEntries(prev => [
      { time: fmtTime(), badge: "INFO", ip: "admin", msg: `Unblocked ${ip}` },
      ...prev,
    ].slice(0, 50));
  } catch {
    setBlockedIPs(prev => prev.filter(b => b.ip !== ip));
  }
}

  const totalBlocked = stats?.totalBlocks  || rpsBlocked.reduce((a, b) => a + b, 0);
  const currentRps   = stats?.requestsPerSec || rpsAllowed[rpsAllowed.length - 1] || 0;
  const avgRespTime  = stats?.avgResponseTime || 0;
 
  return (
    <div style={styles.root}>

      {/* Top bar */}
      <div style={styles.topbar}>
        <div style={styles.topbarLeft}>
          <div style={{ ...styles.statusDot, background: error ? "#e24b4a" : "#2ecc71" }} />
          <div>
            <div style={styles.logoTitle}>ProxyGuard</div>
            <div style={styles.logoSub}>Admin Dashboard · {baseUrl}</div>
          </div>
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
          {error && <span style={styles.errorChip}>⚠ {error}</span>}
          <span style={styles.liveBadge}>● LIVE</span>
        </div>
      </div>

      {/* Alerts */}
      {totalBlocked > 15 && (
        <AlertBar type="danger" message={`High threat activity — ${totalBlocked} requests blocked recently`} />
      )}
      {blockedIPs.length > 2 && (
        <AlertBar type="warn" message={`${blockedIPs.length} IPs currently banned — review blocklist below`} />
      )}

      {/* KPI row */}
      <div style={styles.kpiGrid}>
        <KPICard label="Requests / sec"   value={currentRps}         sub="↑ live from SSE"      color="#378add" fill={Math.min(100,(currentRps / 80) * 100)} />
<KPICard label="Blocked (total)"  value={totalBlocked}        sub="WAF + Rate Limit"      color="#e24b4a" fill={Math.min(100,(totalBlocked / 50) * 100)} />
<KPICard label="Avg Response"     value={`${avgRespTime}ms`}  sub="proxy latency"         color="#ef9f27" fill={Math.min(100,(avgRespTime / 500) * 100)} />
<KPICard label="Banned IPs"       value={blockedIPs.length}   sub="active bans"           color="#1d9e75" fill={Math.min(100, blockedIPs.length * 15)} /></div>

      {/* Charts row */}
      <div style={styles.grid3}>
        <div style={styles.panel}>
          <div style={styles.panelHdr}>
            <span style={styles.panelTitle}>Requests / sec — live</span>
          </div>
          <div style={styles.legend}>
            {[["#378add","Allowed"],["#e24b4a","Blocked"]].map(([c,l]) => (
              <span key={l} style={styles.legendItem}><span style={{ ...styles.legendSq, background: c }} />{l}</span>
            ))}
          </div>
          <div style={{ position: "relative", height: 200 }}>
            <Line data={buildRpsChartData(rpsAllowed, rpsBlocked, chartLabels)} options={rpsChartOptions} />
          </div>
        </div>
        <div style={styles.panel}>
          <div style={styles.panelHdr}>
            <span style={styles.panelTitle}>Threat types</span>
          </div>
          <div style={{ position: "relative", height: 220 }}>
            <Doughnut data={buildThreatChartData(threatCounts)} options={threatChartOptions} />
          </div>
        </div>
      </div>

      {/* Log + Blocked IPs */}
      <div style={styles.grid2}>
        <div style={styles.panel}>
          <div style={styles.panelHdr}>
            <span style={styles.panelTitle}>Request log</span>
            <button style={styles.clearBtn} onClick={() => setLogEntries([])}>clear</button>
          </div>
          <RequestLog entries={logEntries} />
        </div>
        <div style={styles.panel}>
          <div style={styles.panelHdr}>
            <span style={styles.panelTitle}>Blocked IPs</span>
            <span style={styles.countChip}>{blockedIPs.length}</span>
          </div>
          <BlockedIPTable ips={blockedIPs} onUnblock={unblockIP} />
        </div>
      </div>

      {/* Route traffic */}
      <div style={styles.panel}>
        <div style={styles.panelHdr}>
          <span style={styles.panelTitle}>Route traffic — cumulative</span>
          <div style={styles.legend}>
            {[["#378add","Allowed"],["#e24b4a","Blocked"]].map(([c,l]) => (
              <span key={l} style={styles.legendItem}><span style={{ ...styles.legendSq, background: c }} />{l}</span>
            ))}
          </div>
        </div>
        <div style={{ position: "relative", height: 200 }}>
          <Bar data={buildRouteChartData(routeCounts, routeBlocked)} options={routeChartOptions} />
        </div>
      </div>

    </div>
  );
}

// ─── Styles ───────────────────────────────────────────────────────────────────

const styles = {
  root: { fontFamily: "'Syne', 'Segoe UI', sans-serif", padding: "1.5rem", maxWidth: 1200, margin: "0 auto" },
  topbar: { display: "flex", alignItems: "center", justifyContent: "space-between", paddingBottom: "1rem", borderBottom: "0.5px solid #ddd", marginBottom: "1.25rem" },
  topbarLeft: { display: "flex", alignItems: "center", gap: 10 },
  statusDot: { width: 10, height: 10, borderRadius: "50%", transition: "background 0.3s" },
  logoTitle: { fontSize: 15, fontWeight: 700, letterSpacing: "0.04em", textTransform: "uppercase" },
  logoSub: { fontSize: 11, fontFamily: "monospace", color: "#888" },
  liveBadge: { fontSize: 11, fontFamily: "monospace", background: "#eaf3de", color: "#3b6d11", padding: "3px 10px", borderRadius: 20, fontWeight: 500 },
  errorChip: { fontSize: 11, fontFamily: "monospace", background: "#fcebeb", color: "#a32d2d", padding: "3px 10px", borderRadius: 20 },

  alertBar: { display: "flex", alignItems: "center", gap: 10, padding: "10px 14px", borderRadius: 8, marginBottom: 10, fontSize: 12, fontFamily: "monospace" },
  alertDot: { width: 7, height: 7, borderRadius: "50%", flexShrink: 0 },

  kpiGrid: { display: "grid", gridTemplateColumns: "repeat(4,1fr)", gap: 10, marginBottom: "1.25rem" },
  kpi: { background: "#f5f5f4", borderRadius: 8, padding: "14px 16px", position: "relative", overflow: "hidden" },
  kpiLabel: { fontSize: 11, fontFamily: "monospace", color: "#888", textTransform: "uppercase", letterSpacing: "0.06em", marginBottom: 6 },
  kpiVal: { fontSize: 26, fontWeight: 700, lineHeight: 1 },
  kpiDelta: { fontSize: 11, fontFamily: "monospace", color: "#888", marginTop: 4 },
  kpiBar: { position: "absolute", bottom: 0, left: 0, height: 3, borderRadius: "0 0 8px 8px", transition: "width 0.6s ease" },

  grid2: { display: "grid", gridTemplateColumns: "1fr 1fr", gap: 12, marginBottom: 12 },
  grid3: { display: "grid", gridTemplateColumns: "2fr 1fr", gap: 12, marginBottom: 12 },
  panel: { background: "#fff", border: "0.5px solid #e0e0e0", borderRadius: 12, padding: 16, marginBottom: 0 },
  panelHdr: { display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 12 },
  panelTitle: { fontSize: 12, fontWeight: 600, textTransform: "uppercase", letterSpacing: "0.08em", color: "#888" },
  clearBtn: { fontSize: 11, fontFamily: "monospace", background: "transparent", border: "0.5px solid #ddd", borderRadius: 10, padding: "2px 10px", cursor: "pointer", color: "#888" },
  countChip: { fontSize: 11, fontFamily: "monospace", background: "#faeeda", color: "#854f0b", padding: "2px 8px", borderRadius: 10 },

  legend: { display: "flex", gap: 14, marginBottom: 10, flexWrap: "wrap" },
  legendItem: { display: "flex", alignItems: "center", gap: 5, fontSize: 11, color: "#888" },
  legendSq: { width: 10, height: 10, borderRadius: 2 },

  logList: { display: "flex", flexDirection: "column", gap: 4, maxHeight: 260, overflowY: "auto" },
  logEmpty: { fontSize: 12, fontFamily: "monospace", color: "#aaa", padding: "12px 0" },
  logEntry: { display: "flex", alignItems: "flex-start", gap: 8, fontSize: 12, fontFamily: "monospace", padding: "6px 8px", borderRadius: 6, background: "#f9f9f8" },
  logTime: { color: "#aaa", whiteSpace: "nowrap", minWidth: 54 },
  logBadge: { fontSize: 10, padding: "1px 6px", borderRadius: 10, whiteSpace: "nowrap", fontWeight: 600 },
  logIp: { color: "#888", minWidth: 100 },
  logMsg: { color: "#333", flex: 1 },

  table: { width: "100%", borderCollapse: "collapse", fontSize: 12 },
  th: { fontSize: 10, textTransform: "uppercase", letterSpacing: "0.06em", color: "#888", padding: "0 0 8px 0", textAlign: "left", borderBottom: "0.5px solid #eee", fontFamily: "monospace" },
  td: { padding: "7px 0", borderBottom: "0.5px solid #eee", fontFamily: "monospace", verticalAlign: "middle" },
  emptyTd: { color: "#aaa", fontSize: 12, padding: "12px 0", fontFamily: "monospace" },
  ipAddr: { fontWeight: 500 },
  banReason: { color: "#888", fontSize: 11 },
  banTimer: { color: "#854f0b", fontSize: 11 },
  btnUnblock: { fontSize: 10, padding: "2px 8px", borderRadius: 10, cursor: "pointer", background: "transparent", border: "0.5px solid #ddd", color: "#888", fontFamily: "monospace" },
};
