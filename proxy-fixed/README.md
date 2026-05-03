# Next-Gen Reverse Proxy & API Gateway

A dynamic reverse proxy with WAF, rate limiting, IP guard, and a real-time React dashboard.

## 🚀 Deploy to Render (Free — ~2 min)

1. Push this folder to a GitHub repo
2. Go to [render.com](https://render.com) → New → Web Service
3. Connect your GitHub repo
4. Render auto-detects `render.yaml` — just click **Deploy**
5. Your live URL: `https://your-app.onrender.com`
   - Dashboard: `https://your-app.onrender.com/dashboard`
   - Health:    `https://your-app.onrender.com/proxy-health`
   - API:       `https://your-app.onrender.com/api/stats`

### Environment Variables (set in Render dashboard)
| Key | Default | Description |
|-----|---------|-------------|
| `PORT` | 10000 | Auto-set by Render |
| `ADMIN_TOKEN` | auto-generated | Protects `/security/*` endpoints |
| `VITE_API_URL` | (same origin) | Backend URL for dashboard |

## 🏃 Run Locally

```bash
npm install
npm run build:dashboard   # builds React → public/
npm start                 # starts on port 9090
```

Dev mode (hot reload):
```bash
npm run dev               # backend with nodemon
cd dashboard && npm run dev  # frontend on :5173 with proxy
```

## Fixes Applied
- ✅ Removed `127.0.0.1` from IP blacklist (was blocking health check self-route)
- ✅ Added CORS middleware (required for dashboard ↔ backend)
- ✅ Fixed `CONFIG_PATH` export on configManager (was showing `undefined` in logs)
- ✅ Fixed hardcoded `API` constant in `Dashboard.jsx` (now uses `baseUrl` prop)
- ✅ Updated `vite.config.js` to build into `public/` + added dev proxy
- ✅ Updated `package.json` with `build` and `postinstall` scripts
- ✅ Added `render.yaml` for one-click deployment
- ✅ Express now serves built dashboard at `/dashboard`

## Endpoints
| Path | Description |
|------|-------------|
| `GET /proxy-health` | Health check + route list |
| `GET /dashboard` | Admin dashboard UI |
| `GET /api/stats` | Live metrics |
| `GET /api/stream` | SSE real-time stream |
| `GET /api/logs` | Recent request logs |
| `GET /security/status` | Blocked IPs (requires X-Admin-Token) |
| `POST /security/block` | Block an IP (requires X-Admin-Token) |
