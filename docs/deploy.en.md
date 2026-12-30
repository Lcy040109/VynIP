# VynIP Deployment & Configuration Guide

[Back to README](../README.en.md) · [中文](deploy.md)

VynIP uses a **single-repository, dual-native architecture** (without Docker):

1. **Option A: VPS Native Deployment** (Primary — Node.js + pnpm + systemd + Nginx + Let's Encrypt)
2. **Option B: Cloudflare Workers / Pages Deployment** (Edge serverless deployment)

---

## Option A: VPS Native Deployment (Debian / Ubuntu, AMD64 / ARM64)

### 1. One-Click Install & Interactive Management Script (Recommended)

Run as `root` or with `sudo` on Debian / Ubuntu:

```bash
curl -fsSL https://raw.githubusercontent.com/Lcy040109/VynIP/main/scripts/vynip.sh -o /tmp/vynip.sh && sudo bash /tmp/vynip.sh
```

Once installed, invoke `sudo vynip` at any time to open the interactive menu:

- Install / start / stop / restart / service status / live journald logs
- Update to latest `main` or switch to any tag / commit (atomic release symlinks under `/opt/vynip/releases/` with automatic health-check rollback)
- Change listening port & configure domain (`ip.xltx4430.top` or custom)
- Issue and auto-renew Let's Encrypt HTTPS certificates via Certbot
- Backup / restore configuration & clean uninstall

> **Non-destructive isolation**: The script only manages `/etc/nginx/sites-available/vynip.conf`, `/etc/systemd/system/vynip.service`, and `/etc/vynip/vynip.env`. It never modifies existing websites (such as `ip.040130.xyz`), firewall rules, or other running services, and validates Nginx with `nginx -t` before reloading.

### 2. Manual Deployment

```bash
# Requires Node.js >= 24 and pnpm 10.32.1
git clone https://github.com/Lcy040109/VynIP.git /opt/vynip/current
cd /opt/vynip/current
pnpm install --frozen-lockfile
pnpm build:vps

sudo mkdir -p /etc/vynip
sudo cp deploy/vps/vynip.env.example /etc/vynip/vynip.env
sudo nano /etc/vynip/vynip.env
```

Reference templates are provided in:
- [`deploy/vps/vynip.service.template`](../deploy/vps/vynip.service.template)
- [`deploy/vps/nginx.conf.template`](../deploy/vps/nginx.conf.template)
- [`deploy/vps/vynip.env.example`](../deploy/vps/vynip.env.example)

---

## Option B: Cloudflare Workers / Pages Deployment

### 1. Deploy to Cloudflare Workers

Use the **Deploy to Cloudflare** button in the README, or connect `Lcy040109/VynIP` in **Workers & Pages**:

- Production branch: `main`
- Build command: `pnpm build`
- Deploy command: `pnpm deploy`
- Runtime: Node.js 24, pnpm 10.32.1

Or deploy via Wrangler CLI:

```bash
pnpm install --frozen-lockfile
pnpm build
pnpm exec wrangler login
pnpm deploy
```

### 2. Cloudflare Pages (Optional)

```bash
pnpm install --frozen-lockfile
pnpm build:pages
pnpm exec wrangler pages project create vynip --production-branch main
pnpm deploy:pages --branch main
```

### 3. GitHub Actions Auto-Deploy to Cloudflare (Optional)

Configure in **Settings → Secrets and variables → Actions**:

| Kind | Name | Purpose |
| --- | --- | --- |
| Variable | `ENABLE_CF_DEPLOY` | Set to `true` to enable auto-deploy |
| Variable | `CF_DEPLOY_TARGET` | `workers` (default) or `pages` |
| Variable | `CF_DEPLOY_BRANCH` | Deploy branch (defaults to `main`) |
| Secret | `CLOUDFLARE_API_TOKEN` | Cloudflare API token |
| Secret | `CLOUDFLARE_ACCOUNT_ID` | Cloudflare account ID |

---

## Optional Settings

- **Map tiles (`TIANDITU_TOKEN`)**: Defaults to OpenStreetMap without any API key. Configure `TIANDITU_TOKEN` to prefer Tianditu with automatic fallback to OpenStreetMap.
- **Global Ping verification (`TURNSTILE_SITE_KEY`, `TURNSTILE_SECRET`, `TURNSTILE_HOSTNAMES`)**: Configure Cloudflare Turnstile to enable initiating new Global Ping measurements.
