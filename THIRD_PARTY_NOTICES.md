# Third-Party Open Source & Data Source Notices

VynIP is licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)**.
This project complies with all applicable open-source licenses and public data provider terms.

## Open Source Libraries & Inspired Techniques

- **React, Vite, Tailwind CSS, shadcn/ui, Radix UI, TanStack Query & Table, ECharts, Leaflet, Lucide Icons, FingerprintJS, @cloudflare/speedtest** — MIT / BSD / Apache-2.0 licensed dependencies (see `package.json` and `pnpm-lock.yaml`).
- **Browser Privacy Portrait & Contradiction Analysis Concepts** — Inspired by MIT-licensed browser privacy self-check methodologies (`who-are-you`, MIT License): high-entropy `Accept-CH` Client Hints inspection, local Canvas/WebGL/Audio/Font checks, IPv6 EUI-64 (`ff:fe`) detection, local Tor exit list matching, and timezone/header contradiction checks.

## Public Network & Status Data Sources

VynIP 2.0 queries official public endpoints directly without unauthorized partner-origin spoofing:

- **Service Status**: Official public status APIs and RSS/JSON feeds of each listed provider (Statuspage.io v2 endpoints, Google Cloud Status JSON, AWS Health Current Events, Azure Status RSS, xAI/DeepSeek RSS, Aliyun/Tencent Cloud Status APIs, etc.).
- **WHOIS / RDAP**: Official RDAP bootstrap (`https://rdap.org`) redirecting to authoritative RIRs (ARIN, RIPE NCC, APNIC, LACNIC, AFRINIC) and domain registries.
- **BGP / RPKI / ASN**: RIPE NCC RIPEstat Data API (`https://stat.ripe.net/data/`).
- **Global Ping & Traceroute (MTR)**: Globalping Public REST API v1 (`https://api.globalping.io/v1/`).
- **DNS & DNSBL**: Public DNS-over-HTTPS resolvers (Cloudflare `1.1.1.1`, Google `8.8.8.8`, Quad9 `9.9.9.9`, AliDNS `223.5.5.5`) and public IPv4 DNSBL zones.
- **Tor Exit List**: Tor Project official bulk exit list (`https://check.torproject.org/torbulkexitlist`), cached server-side so visitor IPs are never transmitted to Tor Project.
- **Multi-Source GeoIP**: `ipwho.is`, `api.ip.sb`, and public keyless `api.ipbot.net` geolocation endpoints.
