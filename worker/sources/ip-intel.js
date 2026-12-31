import { isIP } from "node:net";
import { HttpError, publicIp, target, upstream } from "../http.js";
import { geoIp, ipProfile } from "../ipbot.js";
import { directIpNetwork } from "../network.js";
import { directLookupRegistration } from "../whois.js";
import { queryParallel } from "./registry.js";

const USER_AGENT = "VynIP/2.0 (+https://ip.040130.xyz)";
const DOH_PROVIDERS = [
  "https://cloudflare-dns.com/dns-query",
  "https://dns.google/resolve",
];

// Six established public IPv4 DNSBL zones (checked via DoH A-record queries).
const DNSBL_ZONES = [
  { id: "spamhaus_zen", name: "Spamhaus ZEN", zone: "zen.spamhaus.org" },
  { id: "spamcop", name: "SpamCop", zone: "bl.spamcop.net" },
  { id: "barracuda", name: "Barracuda", zone: "b.barracudacentral.org" },
  { id: "sorbs", name: "SORBS", zone: "dnsbl.sorbs.net" },
  { id: "cbl", name: "Abuseat CBL", zone: "cbl.abuseat.org" },
  { id: "psbl", name: "PSBL", zone: "psbl.surriel.com" },
];

// Hosting / cloud / datacenter keywords used ONLY as transparent signal evidence.
const HOSTING_PATTERN =
  /\b(amazon|aws|google\s*cloud|microsoft|azure|digitalocean|linode|akamai|vultr|choopa|hetzner|ovh|oracle|alibaba|aliyun|tencent|cloudflare|fastly|leaseweb|quadranet|datacamp|m247|cogent|colo|hosting|cloud|server|vps|idc|datacenter|data\s*center|frantech|buyvm|racknerd|dmit|bandwagon|it7)\b/i;

const MOBILE_PATTERN =
  /\b(mobile|cellular|wireless|lte|5g|t-mobile|verizon\s*wireless|vodafone|softbank\s*bb|docomo|kddi|china\s*mobile|cmcc)\b/i;

const RESIDENTIAL_ISP_PATTERN =
  /\b(telecom|unicom|broadband|comcast|xfinity|charter|spectrum|at&t|verizon\s*fios|cox\s*communications|bt\s*group|virgin\s*media|deutsche\s*telekom|orange\s*s\.a\.|ntt\s*communications|kpn|telstra|rogers|bell\s*canada|shaw|starlink|chinanet|cncgroup|cernet)\b/i;

const RIR_BY_URL = [
  ["arin.net", "ARIN"],
  ["ripe.net", "RIPE NCC"],
  ["apnic.net", "APNIC"],
  ["lacnic.net", "LACNIC"],
  ["afrinic.net", "AFRINIC"],
];

let torCache = { fetchedAt: 0, ips: null };

/** Loads Tor Project official bulk exit list (cached 1h in memory, never sends user IP to Tor). */
export async function checkTorExit(ip) {
  if (isIP(ip) !== 4) return { available: true, isTor: false, note: "Tor bulk exit list covers IPv4" };
  const now = Date.now();
  if (!torCache.ips || now - torCache.fetchedAt > 3_600_000) {
    const res = await fetch("https://check.torproject.org/torbulkexitlist", {
      headers: { "User-Agent": USER_AGENT },
      redirect: "manual",
      signal: AbortSignal.timeout(5_000),
    });
    if (!res.ok) throw new Error(`tor_list_${res.status}`);
    const text = await res.text();
    const set = new Set(
      text
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter((line) => isIP(line) === 4),
    );
    torCache = { fetchedAt: now, ips: set };
  }
  return { available: true, isTor: torCache.ips.has(ip), listSize: torCache.ips.size };
}

async function dohResolve(name, type = "A", timeoutMs = 3_500) {
  for (const base of DOH_PROVIDERS) {
    try {
      const qs = new URLSearchParams({ name, type });
      const data = await upstream(
        `${base}?${qs}`,
        {
          headers: { Accept: "application/dns-json", "User-Agent": USER_AGENT },
          redirect: "manual",
          signal: AbortSignal.timeout(timeoutMs),
        },
        64_000,
      );
      if (data && typeof data.Status === "number") return data;
    } catch {
      // Try next resolver
    }
  }
  return null;
}

/** Resolves a domain name to public IPv4 (A) and IPv6 (AAAA) addresses via DoH. */
export async function resolveDomainToIps(rawDomain) {
  const domain = target(rawDomain);
  if (isIP(domain)) {
    const normalized = publicIp(domain);
    return {
      query: normalized,
      isDomain: false,
      ipv4: isIP(normalized) === 4 ? [normalized] : [],
      ipv6: isIP(normalized) === 6 ? [normalized] : [],
      primary: normalized,
    };
  }
  const [aRes, aaaaRes] = await Promise.all([
    dohResolve(domain, "A"),
    dohResolve(domain, "AAAA"),
  ]);
  const filterPublic = (res, expectedType) => {
    const out = [];
    for (const ans of res?.Answer ?? []) {
      if (ans?.type !== expectedType || typeof ans.data !== "string") continue;
      try {
        out.push(publicIp(ans.data.trim()));
      } catch {
        // Ignore private/non-public answers
      }
    }
    return [...new Set(out)];
  };
  const ipv4 = filterPublic(aRes, 1);
  const ipv6 = filterPublic(aaaaRes, 28);
  const primary = ipv4[0] ?? ipv6[0] ?? null;
  if (!primary) throw new HttpError(404, "未解析到该域名的公网 IP 地址");
  return { query: domain, isDomain: true, ipv4, ipv6, primary };
}

/** Queries 6 public DNSBL lists via DoH for IPv4, handling Spamhaus open-resolver policy codes honestly. */
export async function checkDnsbl(ip) {
  if (isIP(ip) !== 4) {
    return {
      supported: false,
      checked: 0,
      listedCount: 0,
      results: [],
      note: "DNSBL 主要覆盖 IPv4 地址",
    };
  }
  const reversed = ip.split(".").reverse().join(".");
  const results = await Promise.all(
    DNSBL_ZONES.map(async (item) => {
      const data = await dohResolve(`${reversed}.${item.zone}`, "A", 3_000);
      if (!data) {
        return { id: item.id, name: item.name, zone: item.zone, status: "unavailable" };
      }
      if (data.Status === 3 || !Array.isArray(data.Answer) || data.Answer.length === 0) {
        return { id: item.id, name: item.name, zone: item.zone, status: "clean" };
      }
      const codes = data.Answer.filter((a) => a?.type === 1 && typeof a.data === "string").map((a) =>
        a.data.trim(),
      );
      // Spamhaus returns 127.255.255.252/254/255 when queried via shared public resolvers — NOT a listing!
      if (codes.some((c) => c.startsWith("127.255.255."))) {
        return {
          id: item.id,
          name: item.name,
          zone: item.zone,
          status: "unavailable",
          reason: "public_resolver_blocked",
        };
      }
      const listedCodes = codes.filter((c) => c.startsWith("127.0."));
      if (listedCodes.length > 0) {
        return {
          id: item.id,
          name: item.name,
          zone: item.zone,
          status: "listed",
          codes: listedCodes,
        };
      }
      return { id: item.id, name: item.name, zone: item.zone, status: "clean" };
    }),
  );
  const checked = results.filter((r) => r.status === "clean" || r.status === "listed").length;
  const listedCount = results.filter((r) => r.status === "listed").length;
  return { supported: true, checked, listedCount, results };
}

async function fetchIpWhois(ip) {
  const data = await upstream(
    `https://ipwho.is/${encodeURIComponent(ip)}`,
    {
      headers: { Accept: "application/json", "User-Agent": USER_AGENT },
      redirect: "manual",
      signal: AbortSignal.timeout(6_000),
    },
    128_000,
  );
  if (data?.success === false) throw new Error(data.message || "ipwhois_failed");
  return {
    source: "ipwho.is",
    ip: data.ip,
    country: data.country,
    countryCode: data.country_code?.toUpperCase(),
    region: data.region,
    city: data.city,
    latitude: typeof data.latitude === "number" ? data.latitude : undefined,
    longitude: typeof data.longitude === "number" ? data.longitude : undefined,
    timezone: data.timezone?.id,
    asn: data.connection?.asn ? String(data.connection.asn) : undefined,
    isp: data.connection?.isp || undefined,
    org: data.connection?.org || undefined,
    domain: data.connection?.domain || undefined,
  };
}

async function fetchIpSb(ip) {
  const data = await upstream(
    `https://api.ip.sb/geoip/${encodeURIComponent(ip)}`,
    {
      headers: { Accept: "application/json", "User-Agent": USER_AGENT },
      redirect: "manual",
      signal: AbortSignal.timeout(6_000),
    },
    128_000,
  );
  if (!data?.ip) throw new Error("ipsb_invalid");
  return {
    source: "ip.sb",
    ip: data.ip,
    country: data.country,
    countryCode: data.country_code?.toUpperCase(),
    region: data.region,
    city: data.city,
    latitude: typeof data.latitude === "number" ? data.latitude : undefined,
    longitude: typeof data.longitude === "number" ? data.longitude : undefined,
    timezone: data.timezone,
    asn: data.asn ? String(data.asn) : undefined,
    isp: data.isp || undefined,
    org: data.organization || data.asn_organization || undefined,
  };
}

function detectRir(rdapData) {
  const links = Array.isArray(rdapData?.links) ? rdapData.links : [];
  const urls = links.map((l) => String(l?.href ?? "")).join(" ");
  for (const [host, rir] of RIR_BY_URL) {
    if (urls.includes(host)) return rir;
  }
  const handle = String(rdapData?.handle ?? "").toUpperCase();
  if (handle.includes("ARIN")) return "ARIN";
  if (handle.includes("RIPE")) return "RIPE NCC";
  if (handle.includes("APNIC")) return "APNIC";
  if (handle.includes("LACNIC")) return "LACNIC";
  if (handle.includes("AFRINIC")) return "AFRINIC";
  return undefined;
}

function extractRdapOrg(rdapData) {
  const entities = Array.isArray(rdapData?.entities) ? rdapData.entities : [];
  for (const ent of entities) {
    const vcard = Array.isArray(ent?.vcardArray?.[1]) ? ent.vcardArray[1] : [];
    const fn = vcard.find((row) => Array.isArray(row) && row[0] === "fn");
    if (typeof fn?.[3] === "string" && fn[3].trim()) return fn[3].trim();
  }
  return rdapData?.name || undefined;
}

function pickConsensus(values) {
  const counts = new Map();
  for (const v of values.filter(Boolean)) {
    counts.set(v, (counts.get(v) ?? 0) + 1);
  }
  const sorted = [...counts.entries()].sort((a, b) => b[1] - a[1]);
  return {
    value: sorted[0]?.[0],
    agreement: sorted.length <= 1 ? (sorted.length === 1 ? "unanimous" : "none") : "divergent",
    distinct: sorted.map(([val, count]) => ({ value: val, count })),
  };
}

/**
 * Computes transparent VynIP 2.0 IP purity & risk assessment using ONLY verified signals.
 * Never invents residential/native/dual-ISP attributes without concrete evidence.
 */
export function evaluateIpCheckup({
  ip,
  geoSources,
  ipbotProfile,
  rdap,
  network,
  dnsbl,
  tor,
}) {
  const countryConsensus = pickConsensus(geoSources.map((s) => s.countryCode));
  const cityConsensus = pickConsensus(geoSources.map((s) => s.city));
  const primaryGeo = geoSources[0] ?? {};

  const asn =
    network?.asns?.[0] ||
    (ipbotProfile?.asn ? String(ipbotProfile.asn) : undefined) ||
    geoSources.find((s) => s.asn)?.asn;
  const isp =
    ipbotProfile?.company?.name ||
    geoSources.find((s) => s.isp)?.isp ||
    geoSources.find((s) => s.org)?.org;
  const org =
    ipbotProfile?.asOrganization ||
    geoSources.find((s) => s.org)?.org ||
    extractRdapOrg(rdap?.data) ||
    isp;

  const rdapCountry = rdap?.data?.country?.toUpperCase() || undefined;
  const rir = detectRir(rdap?.data);
  const rdapOrg = extractRdapOrg(rdap?.data);

  // 1. Native vs Broadcast IP analysis (only when RDAP registration country & GeoIP country exist)
  let ipOrigin = {
    classification: "unknown",
    rdapCountry,
    geoCountry: countryConsensus.value,
    basis: "缺少权威 RDAP 注册国家或地理定位数据，无法确认原生/广播属性",
  };
  if (rdapCountry && countryConsensus.value) {
    if (rdapCountry === countryConsensus.value) {
      ipOrigin = {
        classification: "native",
        rdapCountry,
        geoCountry: countryConsensus.value,
        basis: `RDAP 注册国家 (${rdapCountry}) 与多源定位国家 (${countryConsensus.value}) 一致`,
      };
    } else {
      ipOrigin = {
        classification: "broadcast",
        rdapCountry,
        geoCountry: countryConsensus.value,
        basis: `RDAP 注册国家 (${rdapCountry}) 与当前实际路由定位 (${countryConsensus.value}) 不一致，存在跨区广播特征`,
      };
    }
  }

  // 2. Network usage type (strictly evidence-based; never force unknown -> residential)
  const combinedText = [isp, org, rdapOrg, network?.ptr].filter(Boolean).join(" ");
  const profileType = String(
    ipbotProfile?.company?.type || ipbotProfile?.asn_info?.type || "",
  ).toLowerCase();
  const isTor = Boolean(tor?.isTor || ipbotProfile?.company?.is_tor);
  const isProxy = Boolean(
    ipbotProfile?.company?.is_proxy ||
      geoSources.some((s) => s.isProxy === true),
  );
  const isVpn = Boolean(ipbotProfile?.company?.is_vpn);

  let usageType = "unknown";
  let usageBasis = "现有公开元数据不足以确认具体网络类型";
  if (
    profileType.includes("hosting") ||
    profileType.includes("datacenter") ||
    HOSTING_PATTERN.test(combinedText)
  ) {
    usageType = "hosting";
    usageBasis = profileType.includes("hosting")
      ? `IP 画像分类为 ${profileType}`
      : `ASN / 组织名称 (${org || isp}) 匹配云厂商或数据中心特征`;
  } else if (profileType.includes("mobile") || MOBILE_PATTERN.test(combinedText)) {
    usageType = "mobile";
    usageBasis = "运营商元数据匹配移动蜂窝网络特征";
  } else if (profileType.includes("business") || profileType.includes("education")) {
    usageType = "business";
    usageBasis = `IP 画像分类为 ${profileType}`;
  } else if (
    profileType === "isp" ||
    profileType.includes("residential") ||
    RESIDENTIAL_ISP_PATTERN.test(combinedText)
  ) {
    usageType = "residential";
    usageBasis =
      profileType === "isp" || profileType.includes("residential")
        ? `IP 画像分类为运营商接入 (${profileType})`
        : `组织名称 (${org || isp}) 匹配宽带运营商特征`;
  }

  // 3. Single-ISP vs Dual-ISP analysis (conservative & transparent)
  const asnType = String(ipbotProfile?.asn_info?.type || "").toLowerCase();
  const companyType = String(ipbotProfile?.company?.type || "").toLowerCase();
  let ispAttribute = {
    classification: "unknown",
    asnType: asnType || undefined,
    companyType: companyType || undefined,
    basis: "需要同时具备 ASN 性质与 IP 分配组织性质才能判定单/双 ISP",
  };
  if (asnType && companyType) {
    const asnIsIsp = asnType === "isp";
    const companyIsIsp = companyType === "isp";
    if (asnIsIsp && companyIsIsp) {
      ispAttribute = {
        classification: "dual_isp",
        asnType,
        companyType,
        basis: "ASN 类型与分配公司类型均为 ISP",
      };
    } else if (asnIsIsp || companyIsIsp) {
      ispAttribute = {
        classification: "single_isp",
        asnType,
        companyType,
        basis: `ASN 类型 (${asnType}) 与公司类型 (${companyType}) 仅一侧为 ISP`,
      };
    } else {
      ispAttribute = {
        classification: "non_isp",
        asnType,
        companyType,
        basis: `ASN 类型 (${asnType}) 与公司类型 (${companyType}) 均为非 ISP`,
      };
    }
  } else if (usageType === "hosting") {
    ispAttribute = {
      classification: "non_isp",
      basis: "归属云服务商或数据中心网络，非双 ISP 住宅属性",
    };
  }

  // 4. Independent VynIP 2.0 Purity & Risk Scoring (0–100, every factor documented)
  const factors = [];
  let penalty = 0;

  if (isTor) {
    penalty += 45;
    factors.push({
      id: "tor_exit",
      label: "Tor 出口节点",
      impact: -45,
      basis: "命中 Tor Project 官方出口列表或风险画像 Tor 标记",
      source: tor?.isTor ? "Tor Project" : "ipbot",
    });
  }
  if (isVpn || isProxy) {
    const pts = isVpn && isProxy ? 30 : 22;
    penalty += pts;
    factors.push({
      id: "proxy_vpn",
      label: isVpn && isProxy ? "代理 / VPN 标记" : isVpn ? "VPN 标记" : "代理标记",
      impact: -pts,
      basis: "公开风险情报标记为代理或 VPN 出口",
      source: ipbotProfile ? "ipbot" : "FreeIPAPI",
    });
  }
  if (usageType === "hosting") {
    penalty += 15;
    factors.push({
      id: "datacenter",
      label: "数据中心 / 云主机网络",
      impact: -15,
      basis: usageBasis,
      source: "ASN / RDAP",
    });
  }
  if (dnsbl?.listedCount > 0) {
    const pts = Math.min(45, dnsbl.listedCount * 15);
    penalty += pts;
    factors.push({
      id: "dnsbl",
      label: `DNSBL 黑名单命中 (${dnsbl.listedCount}/${dnsbl.checked})`,
      impact: -pts,
      basis: dnsbl.results
        .filter((r) => r.status === "listed")
        .map((r) => r.name)
        .join(", "),
      source: "Public DNSBL (DoH)",
    });
  }
  const rpkiInvalid = network?.validations?.some((v) => v.status === "invalid");
  if (rpkiInvalid) {
    penalty += 10;
    factors.push({
      id: "rpki_invalid",
      label: "RPKI 路由验证无效",
      impact: -10,
      basis: "RIPEstat RPKI 校验结果为 invalid",
      source: "RIPEstat",
    });
  }
  if (ipOrigin.classification === "broadcast") {
    penalty += 5;
    factors.push({
      id: "broadcast_ip",
      label: "广播 IP（注册地与使用地不同）",
      impact: -5,
      basis: ipOrigin.basis,
      source: "RDAP + GeoIP",
    });
  }
  if (countryConsensus.agreement === "divergent") {
    penalty += 5;
    factors.push({
      id: "geo_divergence",
      label: "多库地理位置分歧",
      impact: -5,
      basis: countryConsensus.distinct.map((d) => `${d.value}(${d.count})`).join(" / "),
      source: "Multi-GeoIP",
    });
  }
  const upstreamRisk = Number(ipbotProfile?.risk?.score);
  if (Number.isFinite(upstreamRisk) && upstreamRisk >= 40) {
    const pts = Math.min(20, Math.round((upstreamRisk - 30) / 3));
    penalty += pts;
    factors.push({
      id: "abuse_history",
      label: `外部风险分值偏高 (${upstreamRisk})`,
      impact: -pts,
      basis: "第三方情报库存在历史滥用或风控记录",
      source: "ipbot",
    });
  }

  const riskScore = Math.max(0, Math.min(100, penalty));
  const purityScore = 100 - riskScore;
  const grade =
    purityScore >= 90
      ? "A"
      : purityScore >= 75
        ? "B"
        : purityScore >= 55
          ? "C"
          : purityScore >= 35
            ? "D"
            : "F";
  const riskLevel =
    riskScore <= 15
      ? "low"
      : riskScore <= 40
        ? "medium"
        : riskScore <= 70
          ? "high"
          : "critical";

  return {
    ip,
    version: isIP(ip),
    location: {
      country: primaryGeo.country,
      countryCode: countryConsensus.value,
      region: primaryGeo.region,
      city: cityConsensus.value || primaryGeo.city,
      latitude: primaryGeo.latitude,
      longitude: primaryGeo.longitude,
      timezone: primaryGeo.timezone,
      agreement: countryConsensus.agreement,
      sources: geoSources,
    },
    network: {
      asn,
      isp,
      org,
      rir,
      rdapOrg,
      rdapHandle: rdap?.data?.handle,
      cidr: network?.prefix,
      ptr: network?.ptr,
      rpki: network?.validations ?? [],
      topology: network?.topology,
    },
    attributes: {
      origin: ipOrigin,
      ispAttribute,
      usageType,
      usageBasis,
      flags: {
        isTor,
        isVpn,
        isProxy,
        isHosting: usageType === "hosting",
      },
    },
    dnsbl,
    score: {
      methodologyVersion: "vynip-2.0",
      purityScore,
      riskScore,
      grade,
      riskLevel,
      factors,
    },
  };
}

/**
 * Full VynIP 2.0 multi-source IP checkup (GeoIP cross-check + RDAP + RIPEstat + DoH PTR + 6x DNSBL + Tor + ipbot optional profile).
 */
export async function fullIpCheckup(rawInput, env) {
  let resolved = null;
  let ip;
  if (isIP(rawInput)) {
    ip = publicIp(rawInput);
  } else {
    resolved = await resolveDomainToIps(rawInput);
    ip = resolved.primary;
  }

  const settled = await queryParallel([
    { id: "ipwhois", label: "ipwho.is", run: () => fetchIpWhois(ip) },
    { id: "ipsb", label: "ip.sb", run: () => fetchIpSb(ip) },
    { id: "ipbot_geo", label: "ipbot Geo", run: () => geoIp(ip, env) },
    { id: "ipbot_profile", label: "ipbot Profile", run: () => ipProfile(ip, env) },
    { id: "rdap", label: "RDAP", run: () => directLookupRegistration(ip) },
    { id: "ripestat", label: "RIPEstat + DoH PTR", run: () => directIpNetwork(ip) },
    { id: "dnsbl", label: "Public DNSBL", run: () => checkDnsbl(ip) },
    { id: "tor", label: "Tor Exit List", run: () => checkTorExit(ip) },
  ]);

  const byId = Object.fromEntries(settled.map((s) => [s.id, s]));
  const geoSources = [];
  if (byId.ipwhois?.ok && byId.ipwhois.data) geoSources.push(byId.ipwhois.data);
  if (byId.ipsb?.ok && byId.ipsb.data) geoSources.push(byId.ipsb.data);
  if (byId.ipbot_geo?.ok && byId.ipbot_geo.data) {
    const g = byId.ipbot_geo.data;
    geoSources.push({
      source: "ipbot",
      ip: g.ip || ip,
      country: g.country,
      countryCode: g.country_code?.toUpperCase(),
      region: g.region,
      city: g.city,
      latitude: g.latitude,
      longitude: g.longitude,
      timezone: g.timezone,
      asn: g.asn ? String(g.asn) : undefined,
      isp: g.isp,
      org: g.org,
    });
  }

  if (geoSources.length === 0 && !byId.rdap?.ok && !byId.ripestat?.ok) {
    throw new HttpError(502, "所有上游 IP 数据源均暂不可用，请稍后重试");
  }

  const report = evaluateIpCheckup({
    ip,
    geoSources,
    ipbotProfile: byId.ipbot_profile?.ok ? byId.ipbot_profile.data : null,
    rdap: byId.rdap?.ok ? byId.rdap.data : null,
    network: byId.ripestat?.ok ? byId.ripestat.data : null,
    dnsbl: byId.dnsbl?.ok ? byId.dnsbl.data : { supported: false, checked: 0, listedCount: 0, results: [] },
    tor: byId.tor?.ok ? byId.tor.data : null,
  });

  return {
    ...report,
    ...(resolved ? { resolved } : {}),
    sources: settled.map((s) => ({
      id: s.id,
      label: s.label,
      ok: s.ok,
      latencyMs: s.latencyMs,
      ...(s.error ? { error: s.error } : {}),
    })),
    checkedAt: new Date().toISOString(),
  };
}

/**
 * Multi-source GeoIP with automatic failover (used by /api/geoip/:ip as resilient fallback).
 */
export async function resilientGeoIp(rawIp, env) {
  const ip = publicIp(rawIp);
  try {
    return await geoIp(ip, env);
  } catch {
    const fallback = await fetchIpWhois(ip).catch(() => fetchIpSb(ip));
    return {
      ip,
      country: fallback.country,
      country_code: fallback.countryCode,
      region: fallback.region,
      city: fallback.city,
      latitude: fallback.latitude,
      longitude: fallback.longitude,
      timezone: fallback.timezone,
      asn: fallback.asn ? Number(fallback.asn) : undefined,
      isp: fallback.isp || fallback.org,
      org: fallback.org,
      source: fallback.source,
    };
  }
}

/** Batch IP health check (max 20 IPs, bounded concurrency). */
export async function batchIpCheck(rawList, _env) {
  if (!Array.isArray(rawList) || rawList.length === 0)
    throw new HttpError(400, "请提供至少一个 IP 地址");
  if (rawList.length > 20)
    throw new HttpError(400, "单次批量检测最多支持 20 个 IP 地址");

  const uniqueIps = [...new Set(rawList.map((v) => String(v ?? "").trim()).filter(Boolean))];
  const results = new Array(uniqueIps.length);
  let cursor = 0;

  async function workerLoop() {
    while (cursor < uniqueIps.length) {
      const idx = cursor++;
      const raw = uniqueIps[idx];
      try {
        const ip = publicIp(raw);
        const [who, rdap, net, dnsbl, tor] = await Promise.allSettled([
          fetchIpWhois(ip),
          directLookupRegistration(ip),
          directIpNetwork(ip),
          checkDnsbl(ip),
          checkTorExit(ip),
        ]);
        const geoSources = who.status === "fulfilled" ? [who.value] : [];
        const evaluated = evaluateIpCheckup({
          ip,
          geoSources,
          ipbotProfile: null,
          rdap: rdap.status === "fulfilled" ? rdap.value : null,
          network: net.status === "fulfilled" ? net.value : null,
          dnsbl:
            dnsbl.status === "fulfilled"
              ? dnsbl.value
              : { supported: false, checked: 0, listedCount: 0, results: [] },
          tor: tor.status === "fulfilled" ? tor.value : null,
        });
        results[idx] = {
          ok: true,
          ip,
          country: evaluated.location.country,
          countryCode: evaluated.location.countryCode,
          city: evaluated.location.city,
          asn: evaluated.network.asn,
          isp: evaluated.network.isp || evaluated.network.org,
          cidr: evaluated.network.cidr,
          origin: evaluated.attributes.origin.classification,
          usageType: evaluated.attributes.usageType,
          dnsblListed: evaluated.dnsbl.listedCount,
          purityScore: evaluated.score.purityScore,
          riskScore: evaluated.score.riskScore,
          grade: evaluated.score.grade,
        };
      } catch (err) {
        results[idx] = {
          ok: false,
          ip: raw,
          error: err instanceof HttpError ? err.message : "检测失败",
        };
      }
    }
  }

  await Promise.all(Array.from({ length: Math.min(4, uniqueIps.length) }, workerLoop));
  return { count: results.length, results, checkedAt: new Date().toISOString() };
}
