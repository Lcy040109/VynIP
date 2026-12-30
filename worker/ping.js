import { HttpError, target, upstream } from "./http.js";

const GLOBALPING_BASE = "https://api.globalping.io/v1";
const USER_AGENT = "VynIP/1.0 (+https://ip.040130.xyz)";
const VALID_CONTINENTS = new Set(["AF", "AS", "EU", "NA", "OC", "SA"]);

// Major cloud / Tier-1 networks favored when selecting preferred probes per city.
const PREFERRED_ASNS = new Set([
  13335, 15169, 16509, 8075, 14061, 20473, 24940, 16276, 63949, 45102, 132203,
  31898, 4134, 4837, 9808,
]);

function gpHeaders(env, extra = {}) {
  const token = env?.GLOBALPING_TOKEN?.trim();
  return {
    Accept: "application/json",
    "User-Agent": USER_AGENT,
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
    ...extra,
  };
}

/** Catalog of currently online Globalping probe locations grouped by CC:City. */
export async function directPingNodes(env) {
  const probes = await upstream(
    `${GLOBALPING_BASE}/probes`,
    { headers: gpHeaders(env), redirect: "manual" },
    8_000_000,
  );
  if (!Array.isArray(probes))
    throw new HttpError(502, "Globalping 节点目录返回格式无效");

  const groups = new Map();
  for (const probe of probes) {
    const loc = probe?.location;
    if (!loc?.country || !loc?.city) continue;
    const cc = String(loc.country).toLowerCase();
    const city = String(loc.city).trim();
    const id = `${loc.country.toUpperCase()}:${city}`;
    let entry = groups.get(id);
    if (!entry) {
      entry = {
        id,
        cc,
        city,
        name: city,
        probes: 0,
        continent: loc.continent ? String(loc.continent).toUpperCase() : undefined,
        preferredProbes: 0,
      };
      groups.set(id, entry);
    }
    entry.probes += 1;
    const asn = Number(loc.asn);
    if (Number.isInteger(asn) && PREFERRED_ASNS.has(asn)) {
      entry.preferredProbes += 1;
      if (!entry.preferredAsn) {
        entry.preferredAsn = asn;
        entry.preferredNetwork = loc.network ? String(loc.network) : undefined;
      }
    }
  }

  return [...groups.values()]
    .map((item) => {
      if (!item.preferredProbes) delete item.preferredProbes;
      return item;
    })
    .sort((a, b) => a.id.localeCompare(b.id));
}

function buildLocations(input) {
  const locations = [];
  if (Array.isArray(input.nodes) && input.nodes.length > 0) {
    if (input.nodes.length > 50)
      throw new HttpError(400, "单次最多选择 50 个探测地区");
    for (const raw of input.nodes) {
      if (typeof raw !== "string")
        throw new HttpError(400, "无效的探测地区");
      const sep = raw.indexOf(":");
      if (sep !== 2) throw new HttpError(400, "无效的探测地区");
      const country = raw.slice(0, 2).toUpperCase();
      const city = raw.slice(3).trim();
      if (!/^[A-Z]{2}$/.test(country) || !city || city.length > 80)
        throw new HttpError(400, "无效的探测地区");
      locations.push({ country, city, limit: 1 });
    }
  } else if (Array.isArray(input.regions) && input.regions.length > 0) {
    const perRegion = Number(input.perRegion ?? 2);
    if (!Number.isInteger(perRegion) || perRegion < 1 || perRegion > 8)
      throw new HttpError(400, "每个大洲探针数量必须在 1-8 之间");
    const uniqueRegions = [...new Set(input.regions.map((r) => String(r).toUpperCase()))];
    if (
      uniqueRegions.some((r) => !VALID_CONTINENTS.has(r)) ||
      uniqueRegions.length * perRegion > 50
    )
      throw new HttpError(400, "无效的探测地区");
    for (const continent of uniqueRegions) {
      locations.push({ continent, limit: perRegion });
    }
  } else {
    throw new HttpError(400, "请选择至少一个探测地区");
  }
  return locations;
}

/** Starts a Globalping measurement (ICMP ping or HTTPS HEAD). */
export async function directStartPing(input, env) {
  const host = target(input.host);
  const protocol = input.protocol ?? "icmp";
  if (protocol !== "icmp" && protocol !== "https")
    throw new HttpError(400, "不支持的探测协议");

  const locations = buildLocations(input);
  const payload =
    protocol === "https"
      ? {
          type: "http",
          target: host,
          locations,
          measurementOptions: {
            protocol: "HTTPS",
            request: { method: "HEAD", path: "/" },
          },
        }
      : {
          type: "ping",
          target: host,
          locations,
          measurementOptions: { packets: 3 },
        };

  let response;
  try {
    response = await fetch(`${GLOBALPING_BASE}/measurements`, {
      method: "POST",
      headers: gpHeaders(env, { "Content-Type": "application/json" }),
      body: JSON.stringify(payload),
      redirect: "manual",
      signal: AbortSignal.timeout(12_000),
    });
  } catch {
    throw new HttpError(502, "Globalping 测量服务连接失败或超时");
  }

  const data = await response.json().catch(() => undefined);
  if (!response.ok) {
    if (response.status === 429)
      throw new HttpError(429, "Globalping 额度受限，请稍后重试");
    if (response.status >= 400 && response.status < 500)
      throw new HttpError(
        400,
        String(data?.error?.message ?? "探测参数无效或暂无可用探针").slice(0, 200),
      );
    throw new HttpError(502, `Globalping 服务暂不可用 (${response.status})`);
  }

  if (!data?.id) throw new HttpError(502, "Globalping 未返回测量 ID");
  return { id: String(data.id) };
}

/** Reads and normalizes a Globalping measurement result. */
export async function directPingResult(id, env) {
  if (!/^[a-zA-Z0-9_-]{8,80}$/.test(id))
    throw new HttpError(400, "无效的测量 ID");

  const data = await upstream(
    `${GLOBALPING_BASE}/measurements/${encodeURIComponent(id)}`,
    { headers: gpHeaders(env), redirect: "manual" },
    2_000_000,
  );

  const results = (Array.isArray(data?.results) ? data.results : []).map(
    (item) => ({
      probe: {
        country: String(item?.probe?.country ?? ""),
        city: String(item?.probe?.city ?? ""),
        network: String(item?.probe?.network ?? ""),
      },
      result: {
        status: String(item?.result?.status ?? "failed"),
        ...(typeof item?.result?.statusCode === "number"
          ? { statusCode: item.result.statusCode }
          : {}),
        ...(item?.result?.resolvedAddress
          ? { resolvedAddress: String(item.result.resolvedAddress) }
          : {}),
        ...(item?.result?.timings
          ? { timings: { total: item.result.timings.total } }
          : {}),
        ...(item?.result?.stats
          ? {
              stats: {
                min: item.result.stats.min,
                avg: item.result.stats.avg,
                max: item.result.stats.max,
                loss: item.result.stats.loss,
              },
            }
          : {}),
        ...(typeof item?.result?.rawOutput === "string"
          ? { rawOutput: item.result.rawOutput.slice(0, 4000) }
          : {}),
      },
    }),
  );

  return {
    id: String(data?.id ?? id),
    status: String(data?.status ?? "in-progress"),
    target: String(data?.target ?? ""),
    results,
  };
}
