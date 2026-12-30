import { HttpError, publicIp, upstream } from "./http.js";

const RIPESTAT_BASE = "https://stat.ripe.net/data";
const DOH_ENDPOINTS = [
  "https://cloudflare-dns.com/dns-query",
  "https://dns.google/resolve",
];
const USER_AGENT = "VynIP/1.0 (+https://ip.040130.xyz)";

function reverseArpa(ip) {
  if (!ip.includes(":")) {
    return `${ip.split(".").reverse().join(".")}.in-addr.arpa`;
  }
  const [head = "", tail = ""] = ip.split("::");
  const headParts = head ? head.split(":") : [];
  const tailParts = ip.includes("::") && tail ? tail.split(":") : [];
  const missing = 8 - (headParts.length + tailParts.length);
  const full = [
    ...headParts,
    ...Array.from({ length: Math.max(0, missing) }, () => "0"),
    ...tailParts,
  ]
    .map((part) => part.padStart(4, "0"))
    .join("");
  return `${[...full].reverse().join(".")}.ip6.arpa`;
}

async function lookupPtr(ip) {
  const name = reverseArpa(ip);
  for (const base of DOH_ENDPOINTS) {
    try {
      const qs = new URLSearchParams({ name, type: "PTR" });
      const res = await upstream(
        `${base}?${qs}`,
        {
          headers: {
            Accept: "application/dns-json",
            "User-Agent": USER_AGENT,
          },
          redirect: "manual",
          signal: AbortSignal.timeout(3_500),
        },
        64_000,
      );
      if (res?.Status === 3) return { available: true, ptr: undefined };
      const answer = Array.isArray(res?.Answer)
        ? res.Answer.find((item) => item?.type === 12 && typeof item.data === "string")
        : undefined;
      if (answer) {
        const ptr = answer.data.replace(/\.$/, "").trim();
        return { available: true, ptr: ptr || undefined };
      }
      if (res?.Status === 0) return { available: true, ptr: undefined };
    } catch {
      // Try next DoH resolver
    }
  }
  return { available: false, ptr: undefined };
}

const TIER1_ASNS = new Set([
  "174",
  "209",
  "286",
  "701",
  "1239",
  "1299",
  "2914",
  "3257",
  "3320",
  "3356",
  "3491",
  "5511",
  "6453",
  "6461",
  "6762",
  "6830",
  "7018",
  "12956",
]);

function ripestat(endpoint, params, maxBytes = 2_000_000) {
  const qs = new URLSearchParams({ sourceapp: "vynip", ...params });
  return upstream(
    `${RIPESTAT_BASE}/${endpoint}/data.json?${qs}`,
    {
      headers: {
        Accept: "application/json",
        "User-Agent": USER_AGENT,
      },
      redirect: "manual",
    },
    maxBytes,
  );
}

function normalizePath(asPath) {
  const tokens = String(asPath ?? "")
    .trim()
    .split(/\s+/)
    .filter((token) => /^\d+$/.test(token));
  // Collapse consecutive AS-path prepends.
  const collapsed = [];
  for (const asn of tokens) {
    if (collapsed.at(-1) !== asn) collapsed.push(asn);
  }
  return collapsed;
}

function buildTopology(lookingGlass) {
  const rrcs = Array.isArray(lookingGlass?.rrcs) ? lookingGlass.rrcs : [];
  let observedPaths = 0;
  const originCounts = new Map();
  const directCounts = new Map();
  const secondaryCounts = new Map();
  const directVia = new Map();
  const edgeCounts = new Map();
  const secondaryEdgeCounts = new Map();

  for (const rrc of rrcs) {
    for (const peer of rrc?.peers ?? []) {
      const path = normalizePath(peer?.as_path);
      if (path.length === 0) continue;
      observedPaths += 1;
      const origin = path.at(-1);
      originCounts.set(origin, (originCounts.get(origin) ?? 0) + 1);

      if (path.length >= 2) {
        const direct = path.at(-2);
        directCounts.set(direct, (directCounts.get(direct) ?? 0) + 1);
        const ek = `${origin}->${direct}`;
        edgeCounts.set(ek, (edgeCounts.get(ek) ?? 0) + 1);

        if (path.length >= 3) {
          const secondary = path.at(-3);
          secondaryCounts.set(
            secondary,
            (secondaryCounts.get(secondary) ?? 0) + 1,
          );
          if (!directVia.has(secondary)) directVia.set(secondary, new Set());
          directVia.get(secondary).add(direct);
          const sek = `${direct}->${secondary}`;
          secondaryEdgeCounts.set(sek, (secondaryEdgeCounts.get(sek) ?? 0) + 1);
        }
      }
    }
  }

  if (observedPaths === 0) return undefined;

  const toItems = (map, limit, withVia = false) =>
    [...map.entries()]
      .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
      .slice(0, limit)
      .map(([asn, count]) => ({
        asn,
        count,
        share: Number((count / observedPaths).toFixed(4)),
        ...(TIER1_ASNS.has(asn) ? { tier1: true } : {}),
        ...(withVia && directVia.has(asn)
          ? { via: [...directVia.get(asn)].slice(0, 6) }
          : {}),
      }));

  const origins = toItems(originCounts, 6);
  const direct = toItems(directCounts, 12);
  const secondary = toItems(secondaryCounts, 12, true);
  const originSet = new Set(origins.map((i) => i.asn));
  const directSet = new Set(direct.map((i) => i.asn));
  const secondarySet = new Set(secondary.map((i) => i.asn));

  const edges = [...edgeCounts.entries()]
    .map(([key, count]) => {
      const [origin, directAsn] = key.split("->");
      return {
        origin,
        direct: directAsn,
        count,
        share: Number((count / observedPaths).toFixed(4)),
      };
    })
    .filter((e) => originSet.has(e.origin) && directSet.has(e.direct))
    .sort((a, b) => b.count - a.count)
    .slice(0, 24);

  const secondaryEdges = [...secondaryEdgeCounts.entries()]
    .map(([key, count]) => {
      const [directAsn, secAsn] = key.split("->");
      return {
        direct: directAsn,
        secondary: secAsn,
        count,
        share: Number((count / observedPaths).toFixed(4)),
      };
    })
    .filter((e) => directSet.has(e.direct) && secondarySet.has(e.secondary))
    .sort((a, b) => b.count - a.count)
    .slice(0, 24);

  return {
    observedPaths,
    queryTime: lookingGlass?.query_time,
    origins,
    direct,
    secondary,
    edges,
    secondaryEdges,
  };
}

/** Direct official RIPEstat BGP routing, RPKI validation, rDNS, and RIS topology lookup. */
export async function directIpNetwork(value) {
  const ip = publicIp(value);

  const [netRes, ptrRes] = await Promise.allSettled([
    ripestat("network-info", { resource: ip }, 512_000),
    lookupPtr(ip),
  ]);

  const routeAvailable = netRes.status === "fulfilled";
  const ptrAvailable =
    ptrRes.status === "fulfilled" && ptrRes.value.available === true;
  if (!routeAvailable && !ptrAvailable)
    throw new HttpError(502, "RIPEstat 路由数据源暂不可用");

  const prefix = routeAvailable ? netRes.value?.data?.prefix || undefined : undefined;
  const asns = routeAvailable && Array.isArray(netRes.value?.data?.asns)
    ? [...new Set(netRes.value.data.asns.map(String).filter(Boolean))]
    : [];
  const ptr = ptrAvailable ? ptrRes.value.ptr : undefined;

  let validations = [];
  let topology;

  if (prefix && asns.length > 0) {
    const [rpkiResults, lgResult] = await Promise.all([
      Promise.all(
        asns.slice(0, 3).map(async (asn) => {
          try {
            const res = await ripestat(
              "rpki-validation",
              { resource: asn, prefix },
              256_000,
            );
            return {
              asn,
              status: String(res?.data?.status ?? "unknown"),
            };
          } catch {
            return { asn, status: "unavailable" };
          }
        }),
      ),
      ripestat("looking-glass", { resource: prefix }, 3_000_000).catch(
        () => undefined,
      ),
    ]);
    validations = rpkiResults;
    if (lgResult?.data) topology = buildTopology(lgResult.data);
  }

  return {
    prefix,
    asns,
    ptr,
    routeAvailable,
    ptrAvailable,
    validations,
    source: "RIPE RIS / RIPEstat",
    ...(topology ? { topology } : {}),
  };
}
