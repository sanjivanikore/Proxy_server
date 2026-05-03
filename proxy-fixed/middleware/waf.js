/**
 * waf.js
 * Member 2: Security & Rate Limiting Lead
 *
 * Web Application Firewall (WAF)
 *
 * Protects against:
 *  1. SQL Injection attacks
 *  2. Cross-Site Scripting (XSS)
 *  3. Path traversal attacks
 *  4. Shell injection / command injection
 *  5. Malicious User-Agent / Scanner detection
 *
 * Inspects: URL params, query strings, request body, headers
 */

const { getClientIP } = require("./rateLimiter");
// ─── Member 4: Logging & Config ───────────────────────────────────────────────
const logger        = require("../logger");
const configManager = require("../configManager");

// ─── Threat Patterns ──────────────────────────────────────────────────────────

const SQLI_PATTERNS = [
  /(\%27)|(\')|(\-\-)|(\%23)|(#)/i,                      // Comment sequences
  /((\%3D)|(=))[^\n]*((\%27)|(\')|(\-\-)|(\%3B)|(;))/i,  // = followed by quote/semicolon
  /\w*((\%27)|(\'))((\%6F)|o|(\%4F))((\%72)|r|(\%52))/i, // ' OR '
  /((\%27)|(\'))union/i,                                   // ' UNION
  /exec(\s|\+)+(s|x)p\w+/i,                               // exec sp_
  /UNION(\s+)SELECT/i,                                     // UNION SELECT
  /INSERT(\s+)INTO/i,                                      // INSERT INTO
  /DROP(\s+)(TABLE|DATABASE)/i,                            // DROP TABLE/DB
  /DELETE(\s+)FROM/i,                                      // DELETE FROM
  /UPDATE(\s+)\w+(\s+)SET/i,                               // UPDATE SET
  /SELECT.+FROM/i,                                         // SELECT FROM
  /(\bOR\b|\bAND\b)\s+\d+=\d+/i,                          // OR 1=1 / AND 1=1
  /(\bOR\b|\bAND\b)\s+['"]?\w+['"]?\s*=\s*['"]?\w+['"]?/i, // OR 'a'='a'
  /SLEEP\s*\(\s*\d+\s*\)/i,                                // SLEEP(n) — blind injection
  /BENCHMARK\s*\(/i,                                       // BENCHMARK()
  /LOAD_FILE\s*\(/i,                                       // LOAD_FILE()
  /INTO\s+(OUTFILE|DUMPFILE)/i,                            // INTO OUTFILE
];

const XSS_PATTERNS = [
  /<script[\s\S]*?>[\s\S]*?<\/script>/gi,          // <script> tags
  /<script[\s\S]*?>/gi,                             // unclosed <script>
  /javascript\s*:/gi,                               // javascript: protocol
  /on\w+\s*=\s*["']?[^"'>]*/gi,                    // onerror=, onclick=, etc.
  /<iframe[\s\S]*?>/gi,                             // iframes
  /<img[^>]+src\s*=\s*["']?javascript:/gi,         // img src=javascript:
  /expression\s*\(/gi,                              // CSS expression()
  /vbscript\s*:/gi,                                 // vbscript: protocol
  /data\s*:\s*text\/html/gi,                        // data:text/html
  /&#x[0-9a-f]+;/gi,                               // Hex HTML entities (obfuscation)
  /&#\d+;/gi,                                       // Decimal HTML entities
  /%3Cscript/gi,                                    // URL-encoded <script
  /\+ADw-script/gi,                                 // UTF-7 encoded <script
  /<\s*\/?\s*(applet|object|embed|form|meta|link|style|base)[^>]*>/gi, // Dangerous tags
];

const PATH_TRAVERSAL_PATTERNS = [
  /\.\.[\/\\]/,                // ../
  /\.\.[\/\\].*passwd/i,       // ../../etc/passwd
  /%2e%2e[\/\\%]/i,            // URL-encoded ../
  /\.\.%2f/i,                  // ..%2f
  /%2e%2e%2f/i,                // %2e%2e%2f
];

const SHELL_INJECTION_PATTERNS = [
  /[;&|`$].*?(ls|cat|wget|curl|bash|sh|python|perl|ruby|php|nc|netcat)/i,
  /\$\(.*\)/,                   // $(command)
  /`[^`]+`/,                    // `command`
  /\|\s*(bash|sh|cmd)/i,        // | bash
];

const MALICIOUS_USER_AGENTS = [
  /sqlmap/i,
  /nikto/i,
  /nessus/i,
  /masscan/i,
  /zgrab/i,
  /nuclei/i,
  /dirbuster/i,
  /gobuster/i,
  /wfuzz/i,
  /burpsuite/i,
  /havij/i,
  /acunetix/i,
  /nmap/i,
];

// ─── Detection Engine ─────────────────────────────────────────────────────────

/**
 * Scan a single string value against a set of patterns.
 * @returns {{ detected: boolean, type: string, pattern: string } | null}
 */
function scanValue(value, patterns, type) {
  if (typeof value !== "string") return null;
  const decoded = safeDecodeURIComponent(value);
  for (const pattern of patterns) {
    if (pattern.test(decoded) || pattern.test(value)) {
      return { detected: true, type, pattern: pattern.toString() };
    }
  }
  return null;
}

function safeDecodeURIComponent(str) {
  try {
    return decodeURIComponent(str);
  } catch {
    return str;
  }
}

/**
 * Recursively extract all string values from an object.
 */
function flattenValues(obj, depth = 0) {
  if (depth > 5) return []; // Prevent deep recursion attacks
  if (typeof obj === "string") return [obj];
  if (Array.isArray(obj)) return obj.flatMap((v) => flattenValues(v, depth + 1));
  if (obj && typeof obj === "object") {
    return Object.values(obj).flatMap((v) => flattenValues(v, depth + 1));
  }
  return [];
}

/**
 * Run all WAF checks on a request.
 * @returns {{ blocked: boolean, reason: string, type: string } | null}
 */
function runWAFChecks(req) {
  const userAgent = req.headers["user-agent"] || "";

  // 1. Malicious scanner/tool detection
  for (const pattern of MALICIOUS_USER_AGENTS) {
    if (pattern.test(userAgent)) {
      return { blocked: true, reason: "Malicious scanner detected", type: "SCANNER", detail: pattern.toString() };
    }
  }

  // 2. Collect all values to scan: URL, query params, headers, body
  const urlFull = req.originalUrl || "";
  const queryValues = flattenValues(req.query);
  const bodyValues = flattenValues(req.body);
  const headerValues = [
    req.headers["referer"] || "",
    req.headers["x-forwarded-for"] || "",
    req.headers["cookie"] || "",
  ];

  const allValues = [urlFull, ...queryValues, ...bodyValues, ...headerValues];

  for (const value of allValues) {
    // SQL Injection
    const sqli = scanValue(value, SQLI_PATTERNS, "SQL_INJECTION");
    if (sqli) return { blocked: true, reason: "SQL Injection pattern detected", ...sqli };

    // XSS
    const xss = scanValue(value, XSS_PATTERNS, "XSS");
    if (xss) return { blocked: true, reason: "XSS pattern detected", ...xss };

    // Path Traversal
    const pt = scanValue(value, PATH_TRAVERSAL_PATTERNS, "PATH_TRAVERSAL");
    if (pt) return { blocked: true, reason: "Path traversal attempt detected", ...pt };

    // Shell Injection
    const shell = scanValue(value, SHELL_INJECTION_PATTERNS, "SHELL_INJECTION");
    if (shell) return { blocked: true, reason: "Shell injection pattern detected", ...shell };
  }

  return null; // All clear
}

// ─── Threat Log ──────────────────────────────────────────────────────────────
// In-memory threat log (last 500 events) — swap to DB/file in production
const threatLog = [];
const MAX_LOG_SIZE = 500;

function logThreat(ip, method, path, threat) {
  const entry = {
    timestamp: new Date().toISOString(),
    ip,
    method,
    path,
    type: threat.type,
    reason: threat.reason,
  };
  threatLog.unshift(entry);
  if (threatLog.length > MAX_LOG_SIZE) threatLog.pop();
  return entry;
}

function getThreatLog(limit = 50) {
  return threatLog.slice(0, limit);
}

// ─── WAF Middleware ───────────────────────────────────────────────────────────

function wafMiddleware(req, res, next) {
  // ── Member 4: respect config.json WAF toggle (hot-reloadable) ───────────────
  if (!configManager.get("security.waf.enabled")) return next();

  const ip = getClientIP(req);

  const threat = runWAFChecks(req);

  if (threat) {
    const entry = logThreat(ip, req.method, req.path, threat);

    console.error(
      `[WAF] 🚨 BLOCKED — IP: ${ip} | Type: ${threat.type} | ` +
      `Reason: ${threat.reason} | Path: ${req.path}`
    );

    // ── Member 4: send to dashboard ─────────────────────────────────────────
    logger.blocked(req, `WAF_${threat.type}`, {
      ip,
      reason: threat.reason,
      pattern: threat.pattern || null,
    });

    return res.status(403).json({
      error: "Forbidden",
      message: "Request blocked by Web Application Firewall.",
      threatType: threat.type,
      timestamp: entry.timestamp,
    });
  }

  next();
}

module.exports = { wafMiddleware, getThreatLog, runWAFChecks };
