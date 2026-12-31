# Changelog

All notable changes to **VynIP** are documented in this file.

## [2.0.1] - 2026-12-31

### Fixed
- **Homepage UI Cleanup**: Removed the duplicate VynIP 2.0 hero query banner so the homepage starts cleanly from the Network Overview and current IP cards while retaining the original top search bar and all tool shortcuts.
- **Same-Origin Verification behind Reverse Proxies & Cloudflare**: Fixed `403 仅支持同源调用` on POST diagnostic APIs (`/api/tools/trace/start`, `/api/tools/tcping`, `/api/ip/batch`, `/api/ping/start`) behind Nginx / Cloudflare Flexible SSL / reverse proxies by honoring trusted `CF-Visitor`, multi-hop `X-Forwarded-Proto`, `X-Forwarded-Host`, and `ALLOWED_ORIGINS` without weakening cross-origin CSRF protection; updated Nginx templates in `scripts/vynip.sh` and `deploy/vps/nginx.conf.template`.
- **Cloudflare Turnstile Setup & Diagnostics**: Added interactive Turnstile configuration (`sudo vynip turnstile` / Menu #12) and status indicator to `scripts/vynip.sh`, normalized case-insensitive hostname matching in `worker/challenges.js`, and surfaced exact missing env variable names (`TURNSTILE_SITE_KEY`, `TURNSTILE_SECRET`, `TURNSTILE_HOSTNAMES`) in `/api/browser/challenges` and UI error notices.
- **IP Purity Scoring & Attribute Accuracy**:
  - Fixed `worker/sources/ip-intel.js` to read top-level `ipbot` profile fields (`company_type`, `asn_kind`, `network_type`, `registered_country_code`, `is_datacenter`, `is_residential_proxy`, `is_vpn`, `is_proxy`, `is_tor`, `is_abuser`) and ARIN RDAP vCard postal addresses for accurate Native/Broadcast, Single/Dual-ISP, and Usage Type classification.
  - Replaced naive scoring with an 8-dimension verification matrix (`clean` / `risk` / `unavailable` / `timeout` / `insufficient`), exposing `validSourceCount`, `completionRate`, `dataCompleteness`, `confidence`, and `scorable` status (`complete` / `partial` / `unscorable`). Never awards 100/Grade A when key data is missing or unverified.
  - Unified Batch IP check with `fullIpCheckup` so Homepage, IP Details, Batch Check, Exported Reports, and VynBox API produce 100% consistent results.

## [2.0.0] - 2026-12-31

### Added
- **Independent Multi-Source Architecture (`worker/sources/`)**:
  - Unified parallel multi-source adapter, failover, and real-time health monitoring (`/api/health/sources`).
  - Replaced all partner-gated upstream routes with direct official public APIs: 44-service Official Status APIs, Official RDAP WHOIS (with SSRF redirect guard), RIPE NCC RIPEstat BGP/RPKI + DoH PTR, and Globalping REST API v1.
- **IP Deep Checkup & Transparent VynIP 2.0 Scoring (`/ip`, `/api/ip/checkup/:target`, `/tools/batch`)**:
  - Supports IPv4, IPv6, and Domain lookup (DoH A/AAAA resolution with clickable IP switching).
  - Multi-source GeoIP cross-verification (`ipwho.is`, `ip.sb`, `ipbot`), RDAP RIR/country Native vs Broadcast IP analysis, Single-ISP vs Dual-ISP classification, Network Usage Type analysis, 6-source DNSBL checks, and local Tor Exit List check.
  - Transparent 0–100 Purity & Risk Score with itemized evidence factors (`score.factors`), JSON & Markdown export (honoring IP privacy mask), and Batch IP Checkup (up to 20 IPs with CSV export).
- **14-Platform AI Diagnostics Center (`/tools/ai`)**:
  - Covers ChatGPT, Codex, Claude, Claude Code, Gemini, Antigravity, Grok, Perplexity, Cursor, GitHub Copilot, DeepSeek, Kimi, Qwen, and WorkBuddy with real browser reachability, exit IP trace, and official service status.
- **Expanded Network & Streaming Diagnostics Suite (`/tools/*`)**:
  - `/tools/suite`: Streaming reachability (Netflix, Disney+, YouTube, TikTok, Spotify, Prime Video, Max, Twitch), Cloudflare/CDN Edge Radar, and IPv6 Dual-Stack + EUI-64 MAC exposure test.
  - `/tools/dns`: DoH DNS record query (`A/AAAA/CNAME/MX/TXT/NS/SOA/CAA/PTR`) + browser multi-resolver DoH speed benchmark.
  - `/tools/trace`: Global MTR Traceroute (Globalping) + real TCPing (`node:net` on VPS native, Globalping TCP on Cloudflare Workers).
  - `/tools/asn`: Official RIPEstat + RDAP ASN intelligence lookup (prefixes, upstreams, peers).
- **Deep Browser Fingerprint & Privacy Portrait (`/browser/fingerprint`, `/browser/checks`)**:
  - Local Canvas, WebGL, AudioContext, Font detection, high-entropy `Accept-CH` Client Hints echo (`/api/browser/headers`), HTTP/TLS/Tor check, and browser-vs-IP timezone/header contradiction diagnostics.
- **Unified VynIP 2.0 Homepage & Brand Visuals**:
  - Blue-cyan brand palette matching the VynIP Logo; clean 10-section homepage hierarchy with top IP/domain lookup bar, domestic/overseas egress, IPv4/IPv6 dual-stack, purity summary, AI overview, connectivity, split-exit summary, privacy portrait, service status, and expanded tools directory.
- **Standardized VynBox API (`/api/v1/vynbox/*`) & Documentation**:
  - Added `/api/v1/vynbox/health`, `/api/v1/vynbox/egress`, `/api/v1/vynbox/inspect/:target` and full documentation in `docs/vynbox-api.md`.

## [1.0.0] - 2026-12-30

### Added
- Initial VynIP release with brand identity, official Logo/Favicon/PWA manifest, bilingual zh-CN/en UI, light/dark/system themes, VPS native deployment (`scripts/vynip.sh`, systemd, Nginx), and Cloudflare Workers/Pages deployment.
