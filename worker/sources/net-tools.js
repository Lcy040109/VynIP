import { isIP } from "node:net";
import { clientIp, HttpError, target, upstream } from "../http.js";
import { directLookupRegistration } from "../whois.js";
import { checkTorExit } from "./ip-intel.js";

const USER_AGENT = "VynIP/2.0 (+https://ip.040130.xyz)";
const GLOBALPING_BASE = "https://api.globalping.io/v1";
const RIPESTAT_BASE = "https://stat.ripe.net/data";

const ALLOWED_DNS_TYPES = new Set([
  "A",
  "AAAA",
  "CNAME",
  "MX",
  "TXT",
  "NS",
  "SOA",
  "CAA",
  "PTR",
  "SRV",
]);

const DNS_RESOLVERS = {
  cloudflare: {
    id: "cloudflare",
    name: "Cloudflare (1.1.1.1)",
    url: "https://cloudflare-dns.com/dns-query",
  },
  google: {
    id: "google",
    name: "Google Public DNS (8.8.8.8)",
    url: "https://dns.google/resolve",
  },
  quad9: {
    id: "quad9",
    name: "Quad9 (9.9.9.9)",
    url: "https://dns.quad9.net:5053/dns-query",
  },
  alidns: {
    id: "alidns",
    name: "AliDNS (223.5.5.5)",
    url: "https://dns.alidns.com/resolve",
  },
};

const DNS_TYPE_NAMES = {
  1: "A",
  2: "NS",
  5: "CNAME",
  6: "SOA",
  12: "PTR",
  15: "MX",
  16: "TXT",
  28: "AAAA",
  33: "SRV",
  257: "CAA",
};

const ALLOWED_TCPING_PORTS = new Set([
  21, 22, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995, 1080, 1883, 3306,
  3389, 5432, 6379, 8000, 8080, 8443, 8888, 9000,
]);

/** Performs a real DoH DNS record query against the chosen public resolver. */
export async function queryDnsRecords({ name, type = "A", resolver = "cloudflare" }) {
  const cleanName = target(name);
  const cleanType = String(type || "A").toUpperCase();
  if (!ALLOWED_DNS_TYPES.has(cleanType))
    throw new HttpError(400, "不支持的 DNS 记录类型");
  const chosen = DNS_RESOLVERS[resolver] ?? DNS_RESOLVERS.cloudflare;

  const qs = new URLSearchParams({ name: cleanName, type: cleanType });
  const started = Date.now();
  const data = await upstream(
    `${chosen.url}?${qs}`,
    {
      headers: { Accept: "application/dns-json", "User-Agent": USER_AGENT },
      redirect: "manual",
      signal: AbortSignal.timeout(6_000),
    },
    128_000,
  );
  const latencyMs = Date.now() - started;

  const formatRows = (list) =>
    (Array.isArray(list) ? list : []).map((row) => ({
      name: row.name,
      type: DNS_TYPE_NAMES[row.type] ?? String(row.type),
      ttl: typeof row.TTL === "number" ? row.TTL : undefined,
      data: row.data,
    }));

  return {
    query: cleanName,
    type: cleanType,
    resolver: { id: chosen.id, name: chosen.name },
    status: data?.Status,
    dnssecValidated: Boolean(data?.AD),
    latencyMs,
    answers: formatRows(data?.Answer),
    authority: formatRows(data?.Authority),
  };
}

/** Real ASN Intelligence Lookup via official RIPEstat + RDAP. */
export async function lookupAsnDetail(rawAsn) {
  const normalized = String(rawAsn ?? "").trim().toUpperCase().replace(/^AS/, "");
  if (!/^\d{1,10}$/.test(normalized))
    throw new HttpError(400, "请输入有效的 ASN 编号（例如 AS13335 或 13335）");
  const num = Number(normalized);
  if (!Number.isSafeInteger(num) || num < 1 || num > 4294967294)
    throw new HttpError(400, "ASN 编号超出有效范围");

  const ripe = (ep) =>
    upstream(
      `${RIPESTAT_BASE}/${ep}/data.json?sourceapp=vynip&resource=AS${normalized}`,
      {
        headers: { Accept: "application/json", "User-Agent": USER_AGENT },
        redirect: "manual",
        signal: AbortSignal.timeout(8_000),
      },
      2_000_000,
    );

  const [overviewRes, prefixesRes, neighboursRes, rdapRes] = await Promise.allSettled([
    ripe("as-overview"),
    ripe("announced-prefixes"),
    ripe("asn-neighbours"),
    directLookupRegistration(`AS${normalized}`),
  ]);

  if (overviewRes.status !== "fulfilled" && rdapRes.status !== "fulfilled") {
    throw new HttpError(502, "RIPEstat 与 RDAP ASN 数据源暂不可用");
  }

  const overview = overviewRes.status === "fulfilled" ? overviewRes.value?.data : null;
  const prefixes =
    prefixesRes.status === "fulfilled" && Array.isArray(prefixesRes.value?.data?.prefixes)
      ? prefixesRes.value.data.prefixes.map((p) => p.prefix).filter(Boolean)
      : [];
  const ipv4Prefixes = prefixes.filter((p) => !p.includes(":"));
  const ipv6Prefixes = prefixes.filter((p) => p.includes(":"));

  const rawNeighbours =
    neighboursRes.status === "fulfilled" && Array.isArray(neighboursRes.value?.data?.neighbours)
      ? neighboursRes.value.data.neighbours
      : [];
  const upstreams = rawNeighbours
    .filter((n) => n.type === "left")
    .sort((a, b) => (b.power ?? 0) - (a.power ?? 0))
    .slice(0, 12)
    .map((n) => ({ asn: String(n.asn), power: n.power }));
  const peers = rawNeighbours
    .filter((n) => n.type === "right")
    .sort((a, b) => (b.power ?? 0) - (a.power ?? 0))
    .slice(0, 12)
    .map((n) => ({ asn: String(n.asn), power: n.power }));

  const rdap = rdapRes.status === "fulfilled" ? rdapRes.value?.data : null;

  return {
    asn: `AS${normalized}`,
    number: num,
    holder: overview?.holder || rdap?.name || undefined,
    announced: Boolean(overview?.announced),
    block: overview?.block?.name || overview?.block?.desc || undefined,
    country: rdap?.country || undefined,
    ipv4PrefixCount: ipv4Prefixes.length,
    ipv6PrefixCount: ipv6Prefixes.length,
    sampleIpv4Prefixes: ipv4Prefixes.slice(0, 20),
    sampleIpv6Prefixes: ipv6Prefixes.slice(0, 20),
    upstreams,
    downstreams: peers,
    source: "RIPEstat + RDAP",
  };
}

function gpHeaders(env, extra = {}) {
  const token = env?.GLOBALPING_TOKEN?.trim();
  return {
    Accept: "application/json",
    "User-Agent": USER_AGENT,
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
    ...extra,
  };
}

/** Starts a real Traceroute / MTR measurement via official Globalping API v1. */
export async function startTraceMeasurement(input, env) {
  const host = target(input?.host);
  const protocol = String(input?.protocol || "ICMP").toUpperCase();
  if (!["ICMP", "TCP", "UDP"].includes(protocol))
    throw new HttpError(400, "协议仅支持 ICMP、TCP 或 UDP");

  const location =
    typeof input?.location === "string" && input.location.trim()
      ? [{ magic: input.location.trim().slice(0, 60), limit: 1 }]
      : [{ continent: "AS", limit: 1 }, { continent: "NA", limit: 1 }, { continent: "EU", limit: 1 }];

  const payload = {
    type: "mtr",
    target: host,
    locations: location,
    measurementOptions: {
      protocol,
      packets: 3,
      ...(protocol !== "ICMP" && Number.isInteger(input?.port) && ALLOWED_TCPING_PORTS.has(input.port)
        ? { port: input.port }
        : {}),
    },
  };

  let res;
  try {
    res = await fetch(`${GLOBALPING_BASE}/measurements`, {
      method: "POST",
      headers: gpHeaders(env, { "Content-Type": "application/json" }),
      body: JSON.stringify(payload),
      redirect: "manual",
      signal: AbortSignal.timeout(10_000),
    });
  } catch {
    throw new HttpError(502, "Globalping 路由追踪服务连接失败或超时");
  }
  if (!res.ok) {
    await res.body?.cancel();
    throw new HttpError(
      res.status === 429 ? 429 : 502,
      res.status === 429 ? "Globalping 请求频率受限，请稍后重试" : `Globalping 暂不可用 (${res.status})`,
    );
  }
  const data = await res.json();
  if (!data?.id) throw new HttpError(502, "Globalping 未返回追踪任务 ID");
  return { id: String(data.id), target: host, protocol };
}

/** Fetches Traceroute / MTR measurement results from Globalping API v1. */
export async function getTraceResult(id, env) {
  if (!/^[a-zA-Z0-9_-]{8,64}$/.test(id))
    throw new HttpError(400, "无效的追踪任务 ID");
  const data = await upstream(
    `${GLOBALPING_BASE}/measurements/${encodeURIComponent(id)}`,
    { headers: gpHeaders(env), redirect: "manual" },
    2_000_000,
  );
  return {
    id: String(data.id ?? id),
    status: String(data.status ?? "in-progress"),
    target: String(data.target ?? ""),
    results: (Array.isArray(data.results) ? data.results : []).map((item) => ({
      probe: {
        country: item.probe?.country ?? "",
        city: item.probe?.city ?? "",
        network: item.probe?.network ?? "",
        asn: item.probe?.asn,
      },
      result: {
        status: item.result?.status ?? "in-progress",
        resolvedAddress: item.result?.resolvedAddress,
        hops: Array.isArray(item.result?.hops)
          ? item.result.hops.map((hop, idx) => ({
              hop: idx + 1,
              host: hop.resolvedHostname || hop.resolvedAddress || "*",
              address: hop.resolvedAddress || null,
              asn: Array.isArray(hop.asn) ? hop.asn[0] : undefined,
              stats: hop.stats
                ? {
                    min: hop.stats.min,
                    avg: hop.stats.avg,
                    max: hop.stats.max,
                    loss: hop.stats.loss,
                  }
                : undefined,
            }))
          : [],
        rawOutput: item.result?.rawOutput,
      },
    })),
  };
}

/**
 * Real TCPing measurement:
 * - On VPS native Node.js, measures direct TCP connect handshake RTT (4 attempts) via node:net.
 * - On Cloudflare Workers (where raw arbitrary TCP sockets may be unavailable or restricted),
 *   falls back to Globalping TCP ping measurement or reports exact capability honestly.
 */
export async function runTcping(input, env) {
  const host = target(input?.host);
  const port = Number(input?.port ?? 443);
  if (!Number.isInteger(port) || !ALLOWED_TCPING_PORTS.has(port)) {
    throw new HttpError(
      400,
      `出于安全考虑，TCPing 仅支持常用服务端口 (${[...ALLOWED_TCPING_PORTS].join(", ")})`,
    );
  }
  const attempts = Math.min(4, Math.max(1, Number(input?.count ?? 4)));

  // Try native Node.js TCP socket probing (VPS native mode)
  if (typeof process !== "undefined" && process.versions?.node) {
    const net = await import("node:net");
    const dns = await import("node:dns/promises");
    let address = host;
    if (!isIP(host)) {
      const resolved = await dns.lookup(host, { verbatim: true }).catch(() => null);
      if (!resolved?.address) throw new HttpError(400, "无法解析目标域名");
      // Verify resolved address is strictly public (prevents DNS rebinding SSRF)
      address = target(resolved.address);
    }

    const samples = [];
    for (let i = 0; i < attempts; i += 1) {
      const started = performance.now();
      const sample = await new Promise((resolve) => {
        const socket = net.createConnection({ host: address, port, timeout: 4_000 });
        let settled = false;
        const done = (ok, err) => {
          if (settled) return;
          settled = true;
          const rttMs = Number((performance.now() - started).toFixed(2));
          socket.destroy();
          resolve(ok ? { seq: i + 1, ok: true, rttMs } : { seq: i + 1, ok: false, error: err });
        };
        socket.once("connect", () => done(true));
        socket.once("timeout", () => done(false, "timeout"));
        socket.once("error", (e) => done(false, e.code || "connect_error"));
      });
      samples.push(sample);
    }

    const okRtts = samples.filter((s) => s.ok).map((s) => s.rttMs);
    const min = okRtts.length ? Math.min(...okRtts) : null;
    const max = okRtts.length ? Math.max(...okRtts) : null;
    const avg = okRtts.length
      ? Number((okRtts.reduce((a, b) => a + b, 0) / okRtts.length).toFixed(2))
      : null;
    const loss = Number((((attempts - okRtts.length) / attempts) * 100).toFixed(1));

    return {
      mode: "vps_native_tcp",
      host,
      resolvedAddress: address,
      port,
      attempts,
      succeeded: okRtts.length,
      loss,
      stats: { min, avg, max },
      samples,
    };
  }

  // Workers runtime: delegate to Globalping TCP ping measurement
  const res = await fetch(`${GLOBALPING_BASE}/measurements`, {
    method: "POST",
    headers: gpHeaders(env, { "Content-Type": "application/json" }),
    body: JSON.stringify({
      type: "ping",
      target: host,
      locations: [{ continent: "AS", limit: 1 }],
      measurementOptions: { protocol: "TCP", port, packets: attempts },
    }),
    redirect: "manual",
    signal: AbortSignal.timeout(10_000),
  });
  if (!res.ok) {
    await res.body?.cancel();
    throw new HttpError(502, `Workers 模式 TCPing 探测暂不可用 (${res.status})`);
  }
  const created = await res.json();
  return {
    mode: "globalping_tcp",
    host,
    port,
    measurementId: created?.id,
    note: "Cloudflare Workers 边缘环境不支持任意直连 TCP 套接字，已转由 Globalping 节点执行真实 TCP 探测",
  };
}

const SKIP_ECHO_HEADER =
  /^(cf-|x-forwarded-|x-real-ip$|cdn-loop$|cookie$|authorization$|host$|connection$|true-client-ip$)/i;

export const HIGH_ENTROPY_HINTS = [
  "Sec-CH-UA-Full-Version-List",
  "Sec-CH-UA-Arch",
  "Sec-CH-UA-Bitness",
  "Sec-CH-UA-Model",
  "Sec-CH-UA-Platform-Version",
  "Sec-CH-UA-WoW64",
  "Sec-CH-UA-Form-Factors",
].join(", ");

/**
 * Returns real server-observed request headers, Client Hints, HTTP/TLS protocol, and Tor exit check.
 * Inspired by the MIT-licensed `who-are-you` sniffer architecture.
 */
export async function inspectRequestSignals(request) {
  const ip = clientIp(request);
  const cf = request.cf ?? {};
  const headers = {};
  for (const [k, v] of request.headers.entries()) {
    if (!SKIP_ECHO_HEADER.test(k)) headers[k.toLowerCase()] = v;
  }

  let tor = { available: false, isTor: false };
  if (ip) {
    try {
      tor = await checkTorExit(ip);
    } catch {
      tor = { available: false, isTor: false };
    }
  }

  const runtime =
    typeof process !== "undefined" && process.versions?.node
      ? "vps-node"
      : "cloudflare-workers";

  return {
    runtime,
    observedIp: ip || null,
    httpProtocol: cf.httpProtocol || (runtime === "vps-node" ? "HTTP/1.1 or HTTP/2 (via Nginx)" : null),
    tlsVersion: cf.tlsVersion || null,
    tlsCipher: cf.tlsCipher || null,
    clientTcpRtt: typeof cf.clientTcpRtt === "number" ? cf.clientTcpRtt : null,
    colo: cf.colo || null,
    tlsClientHelloLength: cf.tlsClientHelloLength ?? null,
    tlsClientExtensionsSha1: cf.tlsClientExtensionsSha1 ?? null,
    clientHints: {
      ua: request.headers.get("sec-ch-ua"),
      mobile: request.headers.get("sec-ch-ua-mobile"),
      platform: request.headers.get("sec-ch-ua-platform"),
      platformVersion: request.headers.get("sec-ch-ua-platform-version"),
      arch: request.headers.get("sec-ch-ua-arch"),
      bitness: request.headers.get("sec-ch-ua-bitness"),
      model: request.headers.get("sec-ch-ua-model"),
      fullVersionList: request.headers.get("sec-ch-ua-full-version-list"),
    },
    headers,
    tor,
    capabilities: {
      ja3Ja4: Boolean(cf.botManagement?.ja3Hash || cf.botManagement?.ja4 || cf.tlsClientExtensionsSha1),
      http3Quic: Boolean(cf.httpProtocol && /3|quic/i.test(cf.httpProtocol)),
      tcpSynFingerprint: false,
      note:
        runtime === "vps-node"
          ? "VPS 原生部署下，底层 TLS/HTTP3/TCP SYN 指纹需在反向代理或独立探测服务开启透传头"
          : "Cloudflare Workers 边缘环境自动提供 TLS 与 HTTP 协议元数据",
    },
  };
}
