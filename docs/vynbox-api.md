# VynIP 2.0 — VynBox Standardized API Documentation

VynIP runs completely independently and exposes standardized, read-only & diagnostic HTTP JSON APIs under `/api/v1/vynbox/*` and `/api/tools/*` for VynBox and other client integrations.

- **Base URL**: `https://ip.040130.xyz` (or any self-hosted VPS / Cloudflare Workers instance)
- **Protocol**: HTTPS, UTF-8 JSON
- **Authentication**: Public keyless endpoints with per-IP rate limiting (optional `GLOBALPING_TOKEN` server-side for higher Global Ping / MTR quotas)

---

## 1. Unified Response Envelope

### Success
```json
{
  "ok": true,
  "version": "2.0",
  "timestamp": "2026-12-31T04:00:00.000Z",
  "data": { ... },
  "meta": {
    "sources": [
      { "id": "ipwhois", "label": "ipwho.is", "ok": true, "latencyMs": 320 }
    ]
  }
}
```

### Error
```json
{
  "ok": false,
  "version": "2.0",
  "timestamp": "2026-12-31T04:00:00.000Z",
  "error": {
    "code": "NO_PUBLIC_EGRESS_OBSERVED",
    "message": "当前请求来自本地或内网环境，未观测到公网出口 IP"
  }
}
```

---

## 2. Rate Limits & Error Codes

| Category | Limit | HTTP Status |
| --- | --- | --- |
| `GET` endpoints (`/api/v1/vynbox/*`, `/api/tools/dns`, `/api/tools/asn/*`, `/api/status/*`) | 180 req / 60s per IP (/64 for IPv6) | `429` when exceeded |
| `POST` action endpoints (`/api/ip/batch`, `/api/tools/trace/start`, `/api/tools/tcping`, `/api/ping/start`) | 5 req / 60s per IP | `429` when exceeded |

| Error Code / HTTP Status | Meaning |
| --- | --- |
| `400` / `NON_PUBLIC_IP` | Target is private, loopback, reserved, or malformed |
| `400` / `NO_PUBLIC_EGRESS_OBSERVED` | Request arrived from local/private network without a trusted public client IP |
| `403` | Cross-origin browser request rejected (non-browser native clients omitting `Origin` are allowed) |
| `405` | Unsupported HTTP method |
| `429` | Rate limit exceeded |
| `502` | Upstream public data source temporarily unreachable |

---

## 3. Endpoints

### `GET /api/v1/vynbox/health`
Returns server runtime (`vps-native` or `cloudflare-workers`), supported capabilities, and live upstream source health metrics.

### `GET /api/v1/vynbox/egress`
Returns the **actual observed public egress IP** of the incoming TCP/HTTPS connection, plus multi-source geolocation, ASN, ISP, RIR, CIDR, PTR, RPKI, Native/Broadcast classification, Dual/Single ISP classification, 6-source DNSBL status, and transparent VynIP 2.0 Purity & Risk score (`0–100`).

> **VynBox Integration Rule (Strict Truthfulness)**
> - **Proxy OFF / Direct Egress**: Call `GET /api/v1/vynbox/egress` over direct socket (bypassing proxy) -> returns real local ISP egress.
> - **Proxy ON (Active Global/Rule Egress)**: Call `GET /api/v1/vynbox/egress` through the active local proxy port -> returns real active proxy egress.
> - **Specific Node Test**: Only report node egress after routing the HTTP request through that specific node's outbound tunnel. **Never** substitute node configuration metadata when the proxy is disconnected!
> - **IPv4 / IPv6 Separation**: Force IPv4 socket vs IPv6 socket respectively to test dual-stack egress independently.

### `GET /api/v1/vynbox/inspect/:target`
Performs a full multi-source VynIP 2.0 deep checkup on any public IPv4, IPv6, or domain name (`example.com` is automatically resolved via DoH).

### `POST /api/ip/batch`
Batch check up to 20 public IPs in parallel.
```json
{ "ips": ["1.1.1.1", "8.8.8.8", "223.5.5.5"] }
```

### `GET /api/tools/dns?name=example.com&type=A&resolver=cloudflare`
Queries real DNS records (`A`, `AAAA`, `CNAME`, `MX`, `TXT`, `NS`, `SOA`, `CAA`, `PTR`, `SRV`) via DoH (`cloudflare`, `google`, `quad9`, `alidns`) with DNSSEC `AD` flag and latency.

### `GET /api/tools/asn/:asn`
Queries official RIPEstat + RDAP for ASN holder, announced IPv4/IPv6 prefix counts, sample prefixes, and BGP upstreams/peers.

### `POST /api/tools/trace/start` & `GET /api/tools/trace/result/:id`
Starts and polls a real global MTR traceroute via Globalping API v1.
```json
{ "host": "1.1.1.1", "protocol": "ICMP", "location": "Tokyo" }
```

### `POST /api/tools/tcping`
Measures real TCP handshake RTT on allowed service ports (`21, 22, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995, 1080, 1883, 3306, 3389, 5432, 6379, 8000, 8080, 8443, 8888, 9000`).
- **VPS Native**: direct `node:net` TCP connect handshake (with public IP SSRF check).
- **Cloudflare Workers**: Globalping TCP ping measurement.

### `GET /api/status/:id`
Returns live status from official platform APIs/feeds for all 44 services.

### `GET /api/health/sources`
Returns real-time upstream data source health, latency, and consecutive failure counts.

---

## 4. VynIP 2.0 Purity & Risk Score Formula

Starting from **Purity = 100** (**Risk = 0**), deductions are applied **only** from verified signals:
- Tor Exit Node (official Tor Project bulk exit list): **-45**
- Confirmed VPN / Proxy signal: **-22** (or **-30** if both)
- Confirmed Datacenter / Hosting ASN: **-15**
- Confirmed Public DNSBL Listing (ignoring open-resolver policy codes): **-15 per list** (max **-45**)
- RIPEstat RPKI Invalid: **-10**
- Broadcast IP (RDAP registered country ≠ GeoIP consensus country): **-5**
- Multi-source GeoIP Country Divergence: **-5**
- Elevated Upstream Abuse Risk Score (≥ 40): **up to -20**

Every score response includes the complete `score.factors` array detailing `id`, `label`, `impact`, `basis`, and `source`. Unverified attributes are explicitly returned as `"unknown"` rather than guessed.
