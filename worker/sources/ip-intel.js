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
  /\b(amazon|aws|google\s*(cloud|llc)|microsoft|azure|digitalocean|linode|akamai|vultr|choopa|hetzner|ovh|oracle|alibaba|aliyun|tencent|cloudflare|fastly|leaseweb|quadranet|datacamp|m247|cogent|colo|hosting|cloud|server|vps|idc|datacenter|data\s*center|frantech|buyvm|racknerd|dmit|bandwagon|it7)\b/i;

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

// Common RDAP vCard postal country names -> ISO 3166-1 alpha-2 codes (for ARIN blocks omitting top-level country).
const COUNTRY_NAME_TO_CODE = {
  "united states": "US",
  "united states of america": "US",
  usa: "US",
  canada: "CA",
  "united kingdom": "GB",
  uk: "GB",
  china: "CN",
  "hong kong": "HK",
  taiwan: "TW",
  japan: "JP",
  "south korea": "KR",
  "korea, republic of": "KR",
  singapore: "SG",
  australia: "AU",
  germany: "DE",
  france: "FR",
  netherlands: "NL",
  ireland: "IE",
  switzerland: "CH",
  sweden: "SE",
  norway: "NO",
  finland: "FI",
  italy: "IT",
  spain: "ES",
  poland: "PL",
  brazil: "BR",
  india: "IN",
  russia: "RU",
  "russian federation": "RU",
  "new zealand": "NZ",
  mexico: "MX",
  malaysia: "MY",
  thailand: "TH",
  vietnam: "VN",
  indonesia: "ID",
  philippines: "PH",
  "united arab emirates": "AE",
};

let torCache = { fetchedAt: 0, ips: null };

/** Loads Tor Project official bulk exit list (cached 1h in memory, never sends user IP to Tor). */
export async function checkTorExit(ip) {
  if (isIP(ip) !== 4)
    return { available: true, isTor: false, note: "Tor bulk exit list covers IPv4" };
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

function detectRir(rdapData, ipbotProfile) {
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
  if (ipbotProfile?.asn_info?.registry) return String(ipbotProfile.asn_info.registry).toUpperCase();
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

function extractRdapCountry(rdapData, ipbotProfile) {
  if (typeof rdapData?.country === "string" && /^[a-z]{2}$/i.test(rdapData.country.trim())) {
    return { code: rdapData.country.trim().toUpperCase(), source: "RDAP" };
  }
  const entities = Array.isArray(rdapData?.entities) ? rdapData.entities : [];
  for (const ent of entities) {
    const vcard = Array.isArray(ent?.vcardArray?.[1]) ? ent.vcardArray[1] : [];
    const adr = vcard.find((row) => Array.isArray(row) && row[0] === "adr");
    if (!adr) continue;
    const candidates = [];
    if (typeof adr[1]?.label === "string") {
      const lines = adr[1].label
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter(Boolean);
      if (lines.length) candidates.push(lines.at(-1));
    }
    if (Array.isArray(adr[3]) && typeof adr[3][6] === "string" && adr[3][6].trim()) {
      candidates.push(adr[3][6].trim());
    }
    for (const raw of candidates) {
      if (/^[a-z]{2}$/i.test(raw)) {
        return { code: raw.toUpperCase(), source: "RDAP vCard" };
      }
      const mapped = COUNTRY_NAME_TO_CODE[raw.toLowerCase()];
      if (mapped) return { code: mapped, source: "RDAP vCard" };
    }
  }
  const regCode = ipbotProfile?.registered_country_code;
  if (typeof regCode === "string" && /^[a-z]{2}$/i.test(regCode.trim())) {
    return { code: regCode.trim().toUpperCase(), source: "RIR Registry" };
  }
  return { code: undefined, source: undefined };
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
 * Computes transparent VynIP 2.0.1 IP purity & risk assessment using ONLY verified signals.
 * Never invents residential/native/dual-ISP attributes or awards 100/Grade A when data is insufficient.
 */
export function evaluateIpCheckup({
  ip,
  geoSources,
  ipbotProfile,
  rdap,
  network,
  dnsbl,
  tor,
  sourceSummary = [],
}) {
  const countryConsensus = pickConsensus(geoSources.map((s) => s.countryCode));
  const cityConsensus = pickConsensus(geoSources.map((s) => s.city));
  const primaryGeo = geoSources[0] ?? {};

  const asn =
    network?.asns?.[0] ||
    (ipbotProfile?.asn ? String(ipbotProfile.asn) : undefined) ||
    geoSources.find((s) => s.asn)?.asn;
  const isp =
    ipbotProfile?.isp ||
    ipbotProfile?.company_name ||
    ipbotProfile?.company?.name ||
    geoSources.find((s) => s.isp)?.isp ||
    geoSources.find((s) => s.org)?.org;
  const org =
    ipbotProfile?.asOrganization ||
    ipbotProfile?.company_name ||
    geoSources.find((s) => s.org)?.org ||
    extractRdapOrg(rdap?.data) ||
    isp;

  const rdapCountryInfo = extractRdapCountry(rdap?.data, ipbotProfile);
  const rdapCountry = rdapCountryInfo.code;
  const rir = detectRir(rdap?.data, ipbotProfile);
  const rdapOrg = extractRdapOrg(rdap?.data);

  // 1. Native vs Broadcast IP analysis
  let ipOrigin = {
    classification: "unknown",
    rdapCountry,
    geoCountry: countryConsensus.value,
    basis: "缺少权威 RDAP/RIR 注册国家或地理定位数据，无法确认原生/广播属性",
  };
  if (rdapCountry && countryConsensus.value) {
    if (rdapCountry === countryConsensus.value) {
      ipOrigin = {
        classification: "native",
        rdapCountry,
        geoCountry: countryConsensus.value,
        basis: `${rdapCountryInfo.source} 注册国家 (${rdapCountry}) 与多源定位国家 (${countryConsensus.value}) 一致`,
      };
    } else {
      ipOrigin = {
        classification: "broadcast",
        rdapCountry,
        geoCountry: countryConsensus.value,
        basis: `${rdapCountryInfo.source} 注册国家 (${rdapCountry}) 与当前实际定位 (${countryConsensus.value}) 不一致，存在跨区广播特征`,
      };
    }
  }

  // 2. Network usage type (strictly evidence-based from verified ipbot_profile + ASN/RDAP metadata)
  const combinedText = [isp, org, rdapOrg, network?.ptr].filter(Boolean).join(" ");
  const asnType = String(
    ipbotProfile?.asn_kind || ipbotProfile?.asn_info?.type || "",
  ).toLowerCase();
  const companyType = String(
    ipbotProfile?.company_type || ipbotProfile?.company?.type || "",
  ).toLowerCase();
  const networkType = String(ipbotProfile?.network_type || "").toLowerCase();

  const isTor = Boolean(tor?.isTor || ipbotProfile?.is_tor || ipbotProfile?.company?.is_tor);
  const isVpn = Boolean(ipbotProfile?.is_vpn || ipbotProfile?.company?.is_vpn);
  const isProxy = Boolean(
    ipbotProfile?.is_proxy ||
      ipbotProfile?.is_residential_proxy ||
      ipbotProfile?.company?.is_proxy,
  );
  const isResidentialProxy = ipbotProfile?.is_residential_proxy === true;
  const isDatacenter =
    ipbotProfile?.is_datacenter === true ||
    networkType === "datacenter" ||
    ["hosting", "datacenter", "cdn"].includes(companyType) ||
    ["hosting", "datacenter", "cdn"].includes(asnType);
  const isMobile = ipbotProfile?.is_mobile === true || companyType === "mobile";
  const isAbuser = Boolean(
    ipbotProfile?.is_abuser ||
      (Array.isArray(ipbotProfile?.abuse_hits) && ipbotProfile.abuse_hits.length > 0),
  );

  let usageType = "unknown";
  let usageBasis = "现有公开元数据不足以确认具体网络用途类型";
  if (isResidentialProxy) {
    usageType = "residential_proxy";
    usageBasis = "风险情报检测到住宅代理出口特征 (is_residential_proxy)";
  } else if (isDatacenter || HOSTING_PATTERN.test(combinedText)) {
    usageType = "hosting";
    usageBasis = isDatacenter
      ? `网络画像标注为机房/云/CDN 网络（company_type=${companyType || "-"}, network_type=${networkType || "-"}）`
      : `ASN / 组织名称 (${org || isp}) 匹配云服务商或数据中心特征`;
  } else if (isMobile || MOBILE_PATTERN.test(combinedText)) {
    usageType = "mobile";
    usageBasis = "运营商元数据匹配移动蜂窝网络特征";
  } else if (
    ["business", "education", "government", "enterprise"].includes(companyType) ||
    ["business", "education", "government"].includes(asnType) ||
    networkType === "business"
  ) {
    usageType = "business";
    usageBasis = `网络画像标注为商业/机构网络（${companyType || asnType || networkType}）`;
  } else if (
    ipbotProfile?.isResidential === true ||
    (companyType === "isp" && asnType === "isp" && ipbotProfile?.is_datacenter === false) ||
    (RESIDENTIAL_ISP_PATTERN.test(combinedText) && ipbotProfile?.is_datacenter !== true)
  ) {
    usageType = "residential";
    usageBasis =
      ipbotProfile?.isResidential === true
        ? "IP 风险画像确认为家庭宽带/住宅接入 (isResidential=true)"
        : `ASN 与分配组织 (${org || isp}) 匹配宽带运营商且无数据中心标记`;
  }

  // 3. Single-ISP vs Dual-ISP analysis (conservative & evidence-backed)
  let ispAttribute = {
    classification: "unknown",
    asnType: asnType || undefined,
    companyType: companyType || undefined,
    basis: "需要同时具备 ASN 性质与 IP 分配组织性质才能判定单/双 ISP",
  };
  if (asnType && companyType) {
    const asnIsIsp = asnType === "isp";
    const companyIsIsp = companyType === "isp";
    if (asnIsIsp && companyIsIsp && !isDatacenter) {
      ispAttribute = {
        classification: "dual_isp",
        asnType,
        companyType,
        basis: "ASN 类型与分配组织类型均为 ISP 且非机房段",
      };
    } else if (asnIsIsp && companyIsIsp && isDatacenter) {
      ispAttribute = {
        classification: "single_isp",
        asnType,
        companyType,
        basis: "ASN 与分配组织为 ISP，但该地址段存在机房/IDC 特征，降级为单 ISP 参考",
      };
    } else if (asnIsIsp || companyIsIsp) {
      ispAttribute = {
        classification: "single_isp",
        asnType,
        companyType,
        basis: `ASN 类型 (${asnType}) 与组织类型 (${companyType}) 仅一侧为 ISP`,
      };
    } else {
      ispAttribute = {
        classification: "non_isp",
        asnType,
        companyType,
        basis: `ASN 类型 (${asnType}) 与组织类型 (${companyType}) 均为非 ISP`,
      };
    }
  } else if (usageType === "hosting") {
    ispAttribute = {
      classification: "non_isp",
      basis: "归属云服务商或数据中心网络，非双 ISP 住宅属性",
    };
  }

  // 4. Eight-dimension verification matrix (clearly distinguishes clean / risk / unavailable / timeout / insufficient)
  const sourceById = Object.fromEntries(sourceSummary.map((s) => [s.id, s]));
  const failStatusOf = (id) => {
    const src = sourceById[id];
    if (!src) return "unavailable";
    if (src.ok) return "clean";
    return /timeout|abort/i.test(String(src.error ?? "")) ? "timeout" : "unavailable";
  };

  const rpkiInvalid = network?.validations?.some((v) => v.status === "invalid");
  const rpkiValid = network?.validations?.some((v) => v.status === "valid");

  const checks = [
    {
      id: "geo_cross_check",
      label: "多源地理核验",
      status:
        geoSources.length === 0
          ? "unavailable"
          : geoSources.length < 2
            ? "insufficient"
            : countryConsensus.agreement === "divergent"
              ? "risk"
              : "clean",
      detail:
        geoSources.length === 0
          ? "无可用 GeoIP 数据源"
          : `${geoSources.length} 个数据源${countryConsensus.agreement === "divergent" ? "存在国家分歧" : "结论一致"}`,
    },
    {
      id: "rdap_origin",
      label: "原生 / 广播 IP",
      status:
        ipOrigin.classification === "native"
          ? "clean"
          : ipOrigin.classification === "broadcast"
            ? "risk"
            : rdap
              ? "insufficient"
              : failStatusOf("rdap"),
      detail: ipOrigin.basis,
    },
    {
      id: "network_classification",
      label: "网络用途类型",
      status:
        usageType === "unknown"
          ? "insufficient"
          : usageType === "hosting" || usageType === "residential_proxy"
            ? "risk"
            : "clean",
      detail: usageBasis,
    },
    {
      id: "isp_attribute",
      label: "单 / 双 ISP 属性",
      status:
        ispAttribute.classification === "unknown"
          ? "insufficient"
          : ispAttribute.classification === "non_isp"
            ? "risk"
            : "clean",
      detail: ispAttribute.basis,
    },
    {
      id: "bgp_rpki",
      label: "BGP / RPKI 路由",
      status: !network
        ? failStatusOf("ripestat")
        : rpkiInvalid
          ? "risk"
          : rpkiValid
            ? "clean"
            : "insufficient",
      detail: !network
        ? "RIPEstat 路由数据暂不可用"
        : rpkiInvalid
          ? "RPKI 校验无效 (invalid)"
          : rpkiValid
            ? `前缀 ${network.prefix ?? "-"} RPKI 有效`
            : "未发布 ROA 或未观察到路由",
    },
    {
      id: "dnsbl",
      label: "DNSBL 黑名单",
      status: !dnsbl?.supported
        ? "insufficient"
        : dnsbl.checked === 0
          ? failStatusOf("dnsbl")
          : dnsbl.listedCount > 0
            ? "risk"
            : dnsbl.checked >= 3
              ? "clean"
              : "insufficient",
      detail: !dnsbl?.supported
        ? dnsbl?.note || "仅支持 IPv4 DNSBL 检测"
        : `已核验 ${dnsbl.checked}/${dnsbl.results?.length ?? 0} 个列表，命中 ${dnsbl.listedCount} 个`,
    },
    {
      id: "tor_exit",
      label: "Tor 出口检测",
      status: !tor?.available
        ? failStatusOf("tor")
        : tor.isTor
          ? "risk"
          : "clean",
      detail: !tor?.available
        ? "Tor 出口列表暂不可用"
        : tor.isTor
          ? "命中 Tor 官方出口列表"
          : "未命中 Tor 出口列表",
    },
    {
      id: "risk_profile",
      label: "VPN / 代理 / 滥用画像",
      status: !ipbotProfile
        ? failStatusOf("ipbot_profile")
        : isVpn || isProxy || isTor || isAbuser || Number(ipbotProfile?.risk?.score) >= 40
          ? "risk"
          : "clean",
      detail: !ipbotProfile
        ? "风险画像数据源暂不可用"
        : isVpn || isProxy || isTor || isAbuser
          ? "检测到 VPN/代理/滥用风险信号"
          : `风险画像正常（外部风险分 ${ipbotProfile?.risk?.score ?? 0}）`,
    },
  ];

  // 5. Transparent VynIP 2.0.1 Purity & Risk Scoring (NEVER awards false 100/A on missing data)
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
  if (isResidentialProxy) {
    penalty += 30;
    factors.push({
      id: "residential_proxy",
      label: "住宅代理出口",
      impact: -30,
      basis: "风险画像检测到住宅代理特征",
      source: "ipbot",
    });
  } else if (isVpn || isProxy) {
    const pts = isVpn && isProxy ? 30 : 22;
    penalty += pts;
    factors.push({
      id: "proxy_vpn",
      label: isVpn && isProxy ? "代理 / VPN 标记" : isVpn ? "VPN 标记" : "代理标记",
      impact: -pts,
      basis: "公开风险情报标记为代理或 VPN 出口",
      source: "ipbot",
    });
  }
  if (usageType === "hosting") {
    penalty += 15;
    factors.push({
      id: "datacenter",
      label: "数据中心 / 云主机 / CDN 网络",
      impact: -15,
      basis: usageBasis,
      source: isDatacenter ? "ipbot / ASN" : "ASN / RDAP",
    });
  }
  if (isAbuser) {
    const hitCount = Array.isArray(ipbotProfile?.abuse_hits) ? ipbotProfile.abuse_hits.length : 1;
    const pts = Math.min(25, 10 + hitCount * 5);
    penalty += pts;
    factors.push({
      id: "abuse_flag",
      label: "存在历史滥用记录",
      impact: -pts,
      basis: `风险情报存在滥用标记（命中 ${hitCount} 项）`,
      source: "ipbot",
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
  if (Number.isFinite(upstreamRisk) && upstreamRisk >= 35) {
    const pts = Math.min(20, Math.round((upstreamRisk - 25) / 3));
    penalty += pts;
    factors.push({
      id: "abuse_history",
      label: `外部风险分值偏高 (${upstreamRisk})`,
      impact: -pts,
      basis: "第三方风险画像存在风控/滥用记录",
      source: "ipbot",
    });
  }

  const checkedDimensions = checks.filter(
    (c) => c.status === "clean" || c.status === "risk",
  ).length;
  const totalDimensions = checks.length;
  const dataCompleteness = Math.round((checkedDimensions / totalDimensions) * 100);

  const totalSourceCount = sourceSummary.length || 8;
  const validSourceCount = sourceSummary.length
    ? sourceSummary.filter((s) => s.ok).length
    : [
        geoSources.length > 0,
        Boolean(ipbotProfile),
        Boolean(rdap),
        Boolean(network),
        Boolean(dnsbl?.checked > 0),
        Boolean(tor?.available),
      ].filter(Boolean).length;
  const completionRate = Math.round((validSourceCount / Math.max(1, totalSourceCount)) * 100);

  // Strict scorability threshold: require >= 50% dimension completeness AND >= 3 valid sources.
  const scorable = dataCompleteness >= 50 && validSourceCount >= 3;
  const status = !scorable
    ? "unscorable"
    : dataCompleteness >= 85
      ? "complete"
      : "partial";
  const confidence = !scorable
    ? "insufficient"
    : dataCompleteness >= 85 && validSourceCount >= 6
      ? "high"
      : dataCompleteness >= 62
        ? "medium"
        : "low";

  let riskScore = null;
  let purityScore = null;
  let grade = null;
  let riskLevel = "unknown";

  if (scorable) {
    riskScore = Math.max(0, Math.min(100, penalty));
    purityScore = 100 - riskScore;
    // Never award Grade A when key dimensions remain unverified (partial completeness < 75%).
    const rawGrade =
      purityScore >= 90
        ? "A"
        : purityScore >= 75
          ? "B"
          : purityScore >= 55
            ? "C"
            : purityScore >= 35
              ? "D"
              : "F";
    grade = rawGrade === "A" && dataCompleteness < 75 ? "B" : rawGrade;
    riskLevel =
      riskScore <= 15
        ? "low"
        : riskScore <= 40
          ? "medium"
          : riskScore <= 70
            ? "high"
            : "critical";
  }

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
      cidr: network?.prefix || ipbotProfile?.cidr,
      ptr: network?.ptr || ipbotProfile?.rdns || undefined,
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
        isResidentialProxy,
        isHosting: usageType === "hosting",
        isAbuser,
      },
    },
    dnsbl,
    checks,
    score: {
      methodologyVersion: "vynip-2.0.1",
      scorable,
      status,
      confidence,
      validSourceCount,
      totalSourceCount,
      completionRate,
      checkedDimensions,
      totalDimensions,
      dataCompleteness,
      purityScore,
      riskScore,
      grade,
      riskLevel,
      factors,
      unscorableReason: scorable
        ? undefined
        : "有效数据源或关键检测维度不足（< 50%），为避免误导暂不给出综合评分",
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

  const sourceSummary = settled.map((s) => ({
    id: s.id,
    label: s.label,
    ok: s.ok,
    latencyMs: s.latencyMs,
    ...(s.error ? { error: s.error } : {}),
  }));

  const report = evaluateIpCheckup({
    ip,
    geoSources,
    ipbotProfile: byId.ipbot_profile?.ok ? byId.ipbot_profile.data : null,
    rdap: byId.rdap?.ok ? byId.rdap.data : null,
    network: byId.ripestat?.ok ? byId.ripestat.data : null,
    dnsbl: byId.dnsbl?.ok
      ? byId.dnsbl.data
      : { supported: false, checked: 0, listedCount: 0, results: [] },
    tor: byId.tor?.ok ? byId.tor.data : null,
    sourceSummary,
  });

  return {
    ...report,
    ...(resolved ? { resolved } : {}),
    sources: sourceSummary,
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

/** Batch IP health check (max 20 IPs, using the exact same fullIpCheckup scoring logic for 100% consistency). */
export async function batchIpCheck(rawList, env) {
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
        const evaluated = await fullIpCheckup(publicIp(raw), env);
        results[idx] = {
          ok: true,
          ip: evaluated.ip,
          country: evaluated.location.country,
          countryCode: evaluated.location.countryCode,
          city: evaluated.location.city,
          asn: evaluated.network.asn,
          isp: evaluated.network.isp || evaluated.network.org,
          cidr: evaluated.network.cidr,
          origin: evaluated.attributes.origin.classification,
          ispAttribute: evaluated.attributes.ispAttribute.classification,
          usageType: evaluated.attributes.usageType,
          dnsblListed: evaluated.dnsbl.listedCount,
          scorable: evaluated.score.scorable,
          scoreStatus: evaluated.score.status,
          confidence: evaluated.score.confidence,
          dataCompleteness: evaluated.score.dataCompleteness,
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
