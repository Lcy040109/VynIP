import { endpoint } from "@/lib/network";

export interface GeoSourceEntry {
  source: string;
  ip?: string;
  country?: string;
  countryCode?: string;
  region?: string;
  city?: string;
  latitude?: number;
  longitude?: number;
  timezone?: string;
  asn?: string;
  isp?: string;
  org?: string;
}

export interface ScoreFactor {
  id: string;
  label: string;
  impact: number;
  basis: string;
  source: string;
}

export interface CheckDimension {
  id: string;
  label: string;
  status:
    | "clean"
    | "risk"
    | "unavailable"
    | "timeout"
    | "insufficient"
    | "not_applicable";
  detail: string;
}

export interface DnsblEntry {
  id: string;
  name: string;
  zone: string;
  status: "clean" | "listed" | "unavailable";
  codes?: string[];
  reason?: string;
}

export interface IpCheckupReport {
  ip: string;
  version: number;
  resolved?: {
    query: string;
    isDomain: boolean;
    ipv4: string[];
    ipv6: string[];
    primary: string;
  };
  location: {
    country?: string;
    countryCode?: string;
    region?: string;
    city?: string;
    latitude?: number;
    longitude?: number;
    timezone?: string;
    agreement: "unanimous" | "divergent" | "none";
    sources: GeoSourceEntry[];
  };
  network: {
    asn?: string;
    isp?: string;
    org?: string;
    rir?: string;
    rdapOrg?: string;
    rdapHandle?: string;
    cidr?: string;
    ptr?: string;
    rpki: { asn: string; status: string }[];
  };
  attributes: {
    origin: {
      classification: "native" | "broadcast" | "unknown";
      rdapCountry?: string;
      geoCountry?: string;
      basis: string;
    };
    ispAttribute: {
      classification: "dual_isp" | "single_isp" | "non_isp" | "unknown";
      asnType?: string;
      companyType?: string;
      basis: string;
    };
    usageType:
      | "residential"
      | "residential_proxy"
      | "business"
      | "hosting"
      | "mobile"
      | "unknown";
    usageBasis: string;
    flags: {
      isTor: boolean;
      isVpn: boolean;
      isProxy: boolean;
      isResidentialProxy?: boolean;
      isHosting: boolean;
      isAbuser?: boolean;
    };
  };
  dnsbl: {
    supported: boolean;
    checked: number;
    listedCount: number;
    results: DnsblEntry[];
    note?: string;
  };
  checks: CheckDimension[];
  score: {
    methodologyVersion: string;
    scorable: boolean;
    status: "complete" | "partial" | "unscorable";
    confidence: "high" | "medium" | "low" | "insufficient";
    validSourceCount: number;
    totalSourceCount: number;
    completionRate: number;
    checkedDimensions: number;
    totalDimensions: number;
    dataCompleteness: number;
    purityScore: number | null;
    riskScore: number | null;
    grade: "A" | "B" | "C" | "D" | "F" | null;
    riskLevel: "low" | "medium" | "high" | "critical" | "unknown";
    factors: ScoreFactor[];
    unscorableReason?: string;
  };
  sources: {
    id: string;
    label: string;
    ok: boolean;
    latencyMs: number;
    error?: string;
  }[];
  checkedAt: string;
}

export interface DomainResolveResult {
  query: string;
  isDomain: boolean;
  ipv4: string[];
  ipv6: string[];
  primary: string;
}

export interface BatchIpResultItem {
  ok: boolean;
  ip: string;
  country?: string;
  countryCode?: string;
  city?: string;
  asn?: string;
  isp?: string;
  cidr?: string;
  origin?: string;
  ispAttribute?: string;
  usageType?: string;
  dnsblListed?: number;
  scorable?: boolean;
  scoreStatus?: "complete" | "partial" | "unscorable";
  confidence?: "high" | "medium" | "low" | "insufficient";
  dataCompleteness?: number;
  purityScore?: number | null;
  riskScore?: number | null;
  grade?: string | null;
  error?: string;
}

export const getIpCheckup = (target: string, signal?: AbortSignal) =>
  endpoint<IpCheckupReport>(`/ip/checkup/${encodeURIComponent(target)}`, {
    signal,
  });

export const resolveDomain = (domain: string, signal?: AbortSignal) =>
  endpoint<DomainResolveResult>(`/resolve/${encodeURIComponent(domain)}`, {
    signal,
  });

export const runBatchIpCheck = (ips: string[], signal?: AbortSignal) =>
  endpoint<{ count: number; results: BatchIpResultItem[]; checkedAt: string }>(
    "/ip/batch",
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ips }),
      signal,
      timeoutMs: 55_000,
    },
  );
