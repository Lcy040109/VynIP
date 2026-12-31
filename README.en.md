<div align="center">

<img src="docs/assets/vynip-logo.png" alt="VynIP Logo" width="112" height="112" />

# VynIP

**All-in-One IP Lookup & Network Environment Diagnostics**

<p align="center">
  <a href="https://ip.040130.xyz/"><img src="https://img.shields.io/badge/Website-ip.040130.xyz-115FFB?style=flat-square" alt="Website" /></a>
  <a href="https://github.com/Lcy040109/VynIP/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/Lcy040109/VynIP/ci.yml?style=flat-square&label=CI" alt="CI" /></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-AGPL--3.0-01BDDA?style=flat-square" alt="AGPL-3.0" /></a>
  <img src="https://img.shields.io/badge/VPS-Node.js%2024%20%2B%20systemd%20%2B%20Nginx-1F2937?style=flat-square" alt="VPS Native" />
  <img src="https://img.shields.io/badge/Cloudflare-Workers%20%2F%20Pages-F38020?style=flat-square&logo=cloudflareworkers&logoColor=white" alt="Cloudflare Workers" />
</p>

[中文](README.md) · **English** · [Website](https://ip.040130.xyz/) · [Deployment Guide](docs/deploy.en.md) · [VynBox API](docs/vynbox-api.md) · [Changelog](CHANGELOG.md) · [Third-Party Notices](THIRD_PARTY_NOTICES.md)

</div>

---

![VynIP Desktop Home (Redacted)](docs/screenshots/desktop-home-redacted.png)

<table align="center">
  <tr>
    <th>Mobile · Light</th>
    <th>Mobile · Dark</th>
  </tr>
  <tr>
    <td><img src="docs/screenshots/mobile-home-light-redacted.png" alt="VynIP Mobile Light Home (Redacted)" width="360" /></td>
    <td><img src="docs/screenshots/mobile-home-dark-redacted.png" alt="VynIP Mobile Dark Home (Redacted)" width="360" /></td>
  </tr>
</table>

## VynIP 2.0 Features

- **IP & Domain Deep Checkup**: Public IPv4/IPv6 & domain resolution lookup, multi-source GeoIP cross-verification, RDAP Native vs Broadcast IP analysis, Single/Dual-ISP classification, usage type, RIR/CIDR/BGP/RPKI/PTR, 6-source DNSBL, Tor exit check, transparent **VynIP 2.0 Purity & Risk Score (0–100)** with itemized factors, Batch IP check (up to 20 IPs), and privacy-safe Markdown/JSON report export.
- **Split-Exit & Dual-Stack Egress**: Domestic/overseas IPv4 & IPv6 exit probes, multi-site split-routing egress table, and real-time latency checks.
- **14-Platform AI Diagnostics Center**: Covers ChatGPT, Codex, Claude, Claude Code, Gemini, Antigravity, Grok, Perplexity, Cursor, GitHub Copilot, DeepSeek, Kimi, Qwen, and WorkBuddy—clearly separating network reachability, official service status, official region policy, and account eligibility.
- **Browser Fingerprint & Privacy Portrait**: Local Canvas, WebGL, AudioContext, Font & FingerprintJS analysis (zero long-term storage), high-entropy Client Hints (`Accept-CH`), JA3/JA4 TLS, DNS/WebRTC/IPv6 EUI-64 leak detection, and browser-vs-IP contradiction checks.
- **Streaming & Network Diagnostic Suite**: Streaming reachability (Netflix, Disney+, YouTube, TikTok, Spotify, Prime Video, Max, Twitch), Cloudflare/CDN edge radar, IPv6 dual-stack test, DoH DNS query & resolver speed benchmark, Global Ping, Global MTR Traceroute, TCPing, ASN Lookup, WHOIS/RDAP, Speedtest, and 44 official service statuses.
- **Resilient Multi-Source Backend & VynBox API**: Parallel multi-source queries with automatic failover, source health monitoring (`/api/health/sources`), and standardized **[VynBox Integration API](docs/vynbox-api.md)** (`/api/v1/vynbox/*`).
- **Ad-Free & Responsive**: Clean blue-cyan VynIP design across desktop, tablet, and mobile; Chinese & English i18n; light/dark/system themes; native WebMCP support.

> Diagnostic results rely on real network probes and third-party public services and are provided for reference only. No mock or fabricated data is used.

## Deployment

VynIP maintains a **single codebase supporting two native deployment targets** (without Docker): **VPS Native** and **Cloudflare Workers / Pages**.

### Option A: VPS Native Deployment (Primary — Debian / Ubuntu, AMD64 / ARM64)

Runs natively on Node.js 24 + pnpm + systemd + Nginx + Let's Encrypt (no Docker required):

```bash
curl -fsSL https://raw.githubusercontent.com/Lcy040109/VynIP/main/scripts/vynip.sh -o /tmp/vynip.sh && sudo bash /tmp/vynip.sh
```

The interactive management script (`sudo vynip`) handles installation, service control, logs, atomic updates with automatic health-check rollback, version switching, custom port/domain, Let's Encrypt HTTPS certificates, config backup/restore, and clean uninstallation without touching other websites or firewall rules on the server.

### Option B: Cloudflare Workers One-Click Deploy

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https%3A%2F%2Fgithub.com%2FLcy040109%2FVynIP)

Or deploy via Wrangler CLI:

```bash
pnpm install --frozen-lockfile
pnpm build
pnpm exec wrangler login
pnpm deploy
```

See the full **[Deployment & Configuration Guide](docs/deploy.en.md)** for manual VPS setup, Cloudflare Pages, GitHub Actions auto-deploy, Turnstile, and Tianditu map tiles.

## Local Development

```bash
pnpm install --frozen-lockfile
pnpm worker:dev
pnpm lint && pnpm build && pnpm test
pnpm build:vps && pnpm start
```

## License

Licensed under **[AGPL-3.0](./LICENSE)**.

## Star History

<a href="https://www.star-history.com/#Lcy040109/VynIP&Date">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=Lcy040109/VynIP&type=Date&theme=dark" />
    <img src="https://api.star-history.com/svg?repos=Lcy040109/VynIP&type=Date" alt="VynIP Star History Chart" width="640" />
  </picture>
</a>
