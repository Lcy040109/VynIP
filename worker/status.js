import { boundedJson, HttpError } from "./http.js";
import services from "./services.json" with { type: "json" };

const FETCH_TIMEOUT_MS = 10_000;
const USER_AGENT = "VynIP/1.0 (+https://ip.040130.xyz)";

const INDICATOR_RANK = {
  none: 0,
  maintenance: 1,
  minor: 2,
  major: 3,
  critical: 4,
};

const COMPONENT_TO_INDICATOR = {
  operational: "none",
  under_maintenance: "maintenance",
  degraded_performance: "minor",
  partial_outage: "minor",
  major_outage: "major",
};

const INDICATOR_DESC = {
  none: "All Systems Operational",
  maintenance: "Service Under Maintenance",
  minor: "Minor Service Outage",
  major: "Major Service Outage",
  critical: "Critical System Outage",
};

function worstIndicator(a, b) {
  return (INDICATOR_RANK[b] ?? 0) > (INDICATOR_RANK[a] ?? 0) ? b : a;
}

function normalizeIndicator(value) {
  const v = String(value ?? "").toLowerCase().trim();
  if (v in INDICATOR_RANK) return v;
  if (v === "ok" || v === "operational" || v === "normal" || v === "up")
    return "none";
  if (v.includes("maint")) return "maintenance";
  if (v.includes("crit")) return "critical";
  if (v.includes("major") || v.includes("outage") || v.includes("down"))
    return "major";
  if (
    v.includes("minor") ||
    v.includes("degrad") ||
    v.includes("disrupt") ||
    v.includes("partial") ||
    v.includes("warn")
  )
    return "minor";
  return "none";
}

function normalizeComponentStatus(value) {
  const v = String(value ?? "").toLowerCase().trim();
  if (v in COMPONENT_TO_INDICATOR) return v;
  if (v === "ok" || v === "up" || v === "normal" || v === "none")
    return "operational";
  if (v.includes("maint")) return "under_maintenance";
  if (v.includes("major") || v.includes("down") || v.includes("critical"))
    return "major_outage";
  if (v.includes("partial") || v.includes("outage")) return "partial_outage";
  if (v.includes("degrad") || v.includes("minor") || v.includes("disrupt"))
    return "degraded_performance";
  return "operational";
}

async function fetchRaw(url, init = {}, maxBytes = 2_000_000) {
  let response;
  try {
    response = await fetch(url, {
      ...init,
      headers: {
        "User-Agent": USER_AGENT,
        ...(init.headers ?? {}),
      },
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
    });
  } catch {
    throw new HttpError(502, "官方状态源连接失败或超时");
  }
  if (!response.ok) {
    await response.body?.cancel();
    throw new HttpError(
      response.status === 429 ? 429 : 502,
      response.status === 429
        ? "官方状态源限流，请稍后重试"
        : `官方状态源暂不可用 (${response.status})`,
    );
  }
  const len = Number(response.headers.get("Content-Length"));
  if (len > maxBytes) {
    await response.body?.cancel();
    throw new HttpError(502, "官方状态源响应过大");
  }
  const buf = new Uint8Array(await response.arrayBuffer());
  if (buf.byteLength > maxBytes)
    throw new HttpError(502, "官方状态源响应过大");
  return buf;
}

function decodeText(bytes) {
  if (bytes.length >= 2 && bytes[0] === 0xff && bytes[1] === 0xfe)
    return new TextDecoder("utf-16le").decode(bytes.subarray(2));
  if (bytes.length >= 2 && bytes[0] === 0xfe && bytes[1] === 0xff)
    return new TextDecoder("utf-16be").decode(bytes.subarray(2));
  return new TextDecoder("utf-8").decode(bytes);
}

async function fetchJson(url, maxBytes = 2_000_000) {
  const bytes = await fetchRaw(
    url,
    { headers: { Accept: "application/json" } },
    maxBytes,
  );
  try {
    return JSON.parse(decodeText(bytes));
  } catch {
    throw new HttpError(502, "官方状态源返回了无效 JSON");
  }
}

async function fetchText(url, maxBytes = 2_000_000) {
  const bytes = await fetchRaw(
    url,
    { headers: { Accept: "application/rss+xml, application/xml, text/xml, text/html, */*" } },
    maxBytes,
  );
  return decodeText(bytes);
}

function decodeEntities(text) {
  return String(text ?? "")
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, "$1")
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function xmlTag(block, tag) {
  const match = block.match(new RegExp(`<${tag}(?:\\s[^>]*)?>([\\s\\S]*?)<\\/${tag}>`, "i"));
  return match ? match[1].trim() : "";
}

function xmlTags(block, tag) {
  const values = [];
  const re = new RegExp(`<${tag}(?:\\s[^>]*)?>([\\s\\S]*?)<\\/${tag}>`, "gi");
  for (const match of block.matchAll(re)) values.push(decodeEntities(match[1]));
  return values;
}

function parseRssItems(xml) {
  const items = [];
  for (const match of xml.matchAll(/<item\b[^>]*>([\s\S]*?)<\/item>/gi)) {
    const block = match[1];
    items.push({
      id: decodeEntities(xmlTag(block, "guid")) || decodeEntities(xmlTag(block, "link")),
      title: decodeEntities(xmlTag(block, "title")),
      link: decodeEntities(xmlTag(block, "link")),
      pubDate: decodeEntities(xmlTag(block, "pubDate")),
      description: decodeEntities(xmlTag(block, "description")),
      categories: xmlTags(block, "category").map((c) => c.toLowerCase()),
    });
  }
  return items;
}

function toIsoDate(value) {
  if (!value) return undefined;
  const ts = typeof value === "number" ? value : Date.parse(value);
  return Number.isFinite(ts) ? new Date(ts).toISOString() : undefined;
}

function formatStatuspage(data, service, filterRegex) {
  const now = new Date().toISOString();
  const rawComponents = Array.isArray(data?.components) ? data.components : [];
  const rawIncidents = Array.isArray(data?.incidents) ? data.incidents : [];

  const components = rawComponents
    .filter((c) => c && !c.group && typeof c.name === "string")
    .filter((c) => !filterRegex || filterRegex.test(c.name))
    .slice(0, 60)
    .map((c) => ({
      id: String(c.id ?? c.name),
      name: c.name,
      status: normalizeComponentStatus(c.status),
    }));

  const incidents = rawIncidents
    .filter((i) => i && typeof i.name === "string")
    .filter((i) => {
      if (!filterRegex) return true;
      const compNames = Array.isArray(i.components)
        ? i.components.map((c) => c?.name ?? "").join(" ")
        : "";
      return filterRegex.test(`${i.name} ${compNames}`);
    })
    .slice(0, 20)
    .map((i) => ({
      id: String(i.id ?? i.name),
      name: i.name,
      status: String(i.status ?? "investigating"),
      updated_at: toIsoDate(i.updated_at ?? i.created_at),
      shortlink: typeof i.shortlink === "string" ? i.shortlink : service.page,
    }));

  let indicator = normalizeIndicator(data?.status?.indicator);
  let description =
    typeof data?.status?.description === "string" && data.status.description
      ? data.status.description
      : INDICATOR_DESC[indicator];

  if (filterRegex) {
    indicator = "none";
    for (const c of components)
      indicator = worstIndicator(indicator, COMPONENT_TO_INDICATOR[c.status] ?? "none");
    for (const i of rawIncidents) {
      const compNames = Array.isArray(i?.components)
        ? i.components.map((c) => c?.name ?? "").join(" ")
        : "";
      if (filterRegex.test(`${i?.name ?? ""} ${compNames}`)) {
        const st = String(i?.status ?? "").toLowerCase();
        if (st !== "resolved" && st !== "completed" && st !== "postmortem")
          indicator = worstIndicator(indicator, normalizeIndicator(i?.impact || "minor"));
      }
    }
    description = INDICATOR_DESC[indicator];
  }

  return {
    status: { indicator, description },
    components,
    incidents,
    fetchedAt: now,
    checkedAt: toIsoDate(data?.page?.updated_at) ?? now,
    source: service.page,
  };
}

async function fetchStatuspage(service, filterRegex) {
  const data = await fetchJson(service.url, 4_000_000);
  if (!data?.status)
    throw new HttpError(502, "官方状态页未返回有效状态结构");
  return formatStatuspage(data, service, filterRegex);
}

async function fetchGcpIncidents(service, productRegex) {
  const now = new Date().toISOString();
  const list = await fetchJson("https://status.cloud.google.com/incidents.json", 4_000_000);
  if (!Array.isArray(list))
    throw new HttpError(502, "Google Cloud 状态接口返回格式无效");

  const active = list.filter((item) => {
    if (!item || item.end) return false;
    if (!productRegex) return true;
    const products = Array.isArray(item.affected_products)
      ? item.affected_products.map((p) => p?.title ?? "").join(" ")
      : "";
    return productRegex.test(`${item.service_name ?? ""} ${products} ${item.external_desc ?? ""}`);
  });

  let indicator = "none";
  for (const item of active) {
    const impact = String(item.status_impact ?? "").toUpperCase();
    if (impact.includes("OUTAGE")) indicator = worstIndicator(indicator, "major");
    else indicator = worstIndicator(indicator, "minor");
  }

  const incidents = active.slice(0, 15).map((item) => ({
    id: String(item.id ?? item.number ?? "incident"),
    name: String(item.external_desc || item.service_name || "Service incident"),
    status: String(item.status_impact ?? "investigating").toLowerCase(),
    updated_at: toIsoDate(item.modified ?? item.begin),
    shortlink: item.uri ? `https://status.cloud.google.com/${String(item.uri).replace(/^\/+/, "")}` : service.page,
  }));

  return {
    status: { indicator, description: INDICATOR_DESC[indicator] },
    components: [],
    incidents,
    fetchedAt: now,
    checkedAt: now,
    source: service.page,
  };
}

async function fetchRssStatus(service, feedUrl, { mode = "generic" } = {}) {
  const now = new Date().toISOString();
  const xml = await fetchText(feedUrl, 2_000_000);
  if (!/<rss\b|<feed\b/i.test(xml))
    throw new HttpError(502, "官方状态订阅源返回格式无效");

  const items = parseRssItems(xml);
  const active = items.filter((item) => {
    if (mode === "azure") return true;
    if (mode === "xai") {
      if (item.categories.includes("active")) return true;
      if (item.categories.includes("resolved")) return false;
      return /\bStatus:\s*ACTIVE\b/i.test(item.description);
    }
    // Generic RSS (e.g. DeepSeek): resolved/completed/postmortem items are not active outages.
    const text = `${item.title} ${item.description}`;
    if (/\b(resolved|completed|postmortem|fixed|restored|recovered)\b/i.test(text))
      return false;
    // Ignore stale entries older than 7 days that lack explicit active markers.
    const ts = Date.parse(item.pubDate);
    if (Number.isFinite(ts) && Date.now() - ts > 7 * 86400_000) return false;
    return true;
  });

  let indicator = "none";
  for (const item of active) {
    const text = `${item.title} ${item.description} ${item.categories.join(" ")}`;
    if (/\b(critical|major|outage)\b/i.test(text))
      indicator = worstIndicator(indicator, "major");
    else if (/\bmaintenance\b/i.test(text))
      indicator = worstIndicator(indicator, "maintenance");
    else indicator = worstIndicator(indicator, "minor");
  }

  return {
    status: { indicator, description: INDICATOR_DESC[indicator] },
    components: [],
    incidents: active.slice(0, 15).map((item, idx) => ({
      id: item.id || `rss-${idx}`,
      name: item.title || "Service incident",
      status: "investigating",
      updated_at: toIsoDate(item.pubDate),
      shortlink: item.link || service.page,
    })),
    fetchedAt: now,
    checkedAt: now,
    source: service.page,
  };
}

async function fetchAwsStatus(service) {
  const now = new Date().toISOString();
  const data = await fetchJson(service.url, 4_000_000);
  if (!Array.isArray(data))
    throw new HttpError(502, "AWS 状态接口返回格式无效");

  // AWS currentevents returns active events; filter out explicitly closed/resolved ones.
  const active = data.filter((e) => {
    if (!e || typeof e !== "object") return false;
    const status = String(e.status ?? "").toLowerCase();
    const summary = String(e.summary ?? "").toLowerCase();
    if (status === "0" || status === "closed" || status === "resolved")
      return false;
    if (/\[resolved\]/i.test(summary)) return false;
    return true;
  });

  let indicator = "none";
  for (const e of active) {
    const txt = `${e.summary ?? ""} ${e.event_type_code ?? ""}`;
    if (/disruption|outage|impaired/i.test(txt))
      indicator = worstIndicator(indicator, "major");
    else indicator = worstIndicator(indicator, "minor");
  }

  return {
    status: { indicator, description: INDICATOR_DESC[indicator] },
    components: [],
    incidents: active.slice(0, 20).map((e, idx) => ({
      id: String(e.arn ?? e.event_log?.[0]?.timestamp ?? `aws-${idx}`),
      name: String(e.summary || e.service_name || "AWS service event"),
      status: "investigating",
      updated_at: e.date ? toIsoDate(Number(e.date) * 1000) : undefined,
      shortlink: service.page,
    })),
    fetchedAt: now,
    checkedAt: now,
    source: service.page,
  };
}

async function fetchAliyunStatus(service, isQwen) {
  const now = new Date().toISOString();
  const data = await fetchJson(service.url, 2_000_000);
  if (!data || data.success === false)
    throw new HttpError(502, "阿里云状态接口返回异常");

  if (isQwen) {
    const entry = Array.isArray(data.data) ? data.data[0] : undefined;
    const events = entry?.eventDetails && typeof entry.eventDetails === "object"
      ? Object.values(entry.eventDetails).flat()
      : [];
    const active = events.filter((e) => {
      if (!e || typeof e !== "object") return false;
      const text = JSON.stringify(e);
      return /百炼|bailian|qwen|千问|dashscope|model/i.test(text);
    });
    const indicator = active.length > 0 ? "minor" : "none";
    return {
      status: { indicator, description: INDICATOR_DESC[indicator] },
      components: [],
      incidents: active.slice(0, 10).map((e, idx) => ({
        id: String(e.eventId ?? e.id ?? `qwen-${idx}`),
        name: String(e.title ?? e.eventTitle ?? "阿里云百炼服务事件"),
        status: "investigating",
        updated_at: toIsoDate(e.updateTime ?? e.gmtModified),
        shortlink: service.page,
      })),
      fetchedAt: now,
      checkedAt: now,
      source: service.page,
    };
  }

  const events = Array.isArray(data.data) ? data.data : [];
  const indicator = events.length > 0 ? "minor" : "none";
  return {
    status: { indicator, description: INDICATOR_DESC[indicator] },
    components: [],
    incidents: events.slice(0, 15).map((e, idx) => ({
      id: String(e.eventId ?? e.id ?? `aliyun-${idx}`),
      name: String(e.title ?? e.eventTitle ?? "阿里云服务事件"),
      status: "investigating",
      updated_at: toIsoDate(e.updateTime ?? e.gmtModified),
      shortlink: service.page,
    })),
    fetchedAt: now,
    checkedAt: now,
    source: service.page,
  };
}

async function fetchTencentCloudStatus(service) {
  const now = new Date().toISOString();
  const data = await fetchJson(service.url, 2_000_000);
  const areas = data?.Response?.Data?.AreaDetailList;
  if (!Array.isArray(areas))
    throw new HttpError(502, "腾讯云状态接口返回格式无效");

  const components = [];
  let affected = 0;
  for (const area of areas) {
    for (const region of area?.RegionList ?? []) {
      const hasEvent = Boolean(region?.EventsIn);
      if (hasEvent) affected += 1;
      components.push({
        id: String(region.RegionId ?? region.RegionName),
        name: String(region.RegionName ?? region.RegionId),
        status: hasEvent ? "partial_outage" : "operational",
      });
    }
  }
  const indicator = affected > 0 ? "minor" : "none";
  return {
    status: { indicator, description: INDICATOR_DESC[indicator] },
    components: components.slice(0, 60),
    incidents: [],
    fetchedAt: now,
    checkedAt: now,
    source: service.page,
  };
}

async function fetchDmitStatus(service) {
  const now = new Date().toISOString();
  const data = await fetchJson(service.url, 2_000_000);
  if (!data || typeof data.status !== "string")
    throw new HttpError(502, "DMIT 状态接口返回格式无效");

  const indicator = normalizeIndicator(data.status);
  const components = (Array.isArray(data.services) ? data.services : [])
    .slice(0, 60)
    .map((s) => ({
      id: String(s.slug ?? s.name),
      name: String(s.name ?? s.slug),
      status: normalizeComponentStatus(s.status),
    }));

  return {
    status: { indicator, description: INDICATOR_DESC[indicator] },
    components,
    incidents: [],
    fetchedAt: now,
    checkedAt: toIsoDate(data.updatedAt) ?? now,
    source: service.page,
  };
}

async function fetchBandwagonHostStatus(service) {
  const now = new Date().toISOString();
  const html = await fetchText(service.url, 512_000);
  const heading = decodeEntities(html.match(/<h1[^>]*>([\s\S]*?)<\/h1>/i)?.[1] ?? "");
  const badge = decodeEntities(html.match(/<span[^>]*class="[^"]*summary[^"]*"[^>]*>([\s\S]*?)<\/span>/i)?.[1] ?? "");
  if (!heading && !badge)
    throw new HttpError(502, "搬瓦工官方状态页解析失败");

  const combined = `${heading} ${badge}`;
  const indicator = /all systems operational|operational/i.test(combined) &&
    !/outage|degrad|down|incident|maint/i.test(combined)
    ? "none"
    : normalizeIndicator(combined);

  return {
    status: { indicator, description: heading || INDICATOR_DESC[indicator] },
    components: [],
    incidents: [],
    fetchedAt: now,
    checkedAt: now,
    source: service.page,
  };
}

async function fetchTelegramProbe(service) {
  const now = new Date().toISOString();
  let response;
  try {
    response = await fetch(service.url, {
      method: "HEAD",
      redirect: "follow",
      headers: { "User-Agent": USER_AGENT },
      signal: AbortSignal.timeout(6000),
    });
    if (response.status === 405) {
      await response.body?.cancel();
      response = await fetch(service.url, {
        method: "GET",
        redirect: "follow",
        headers: { "User-Agent": USER_AGENT },
        signal: AbortSignal.timeout(6000),
      });
    }
    await response.body?.cancel();
  } catch {
    throw new HttpError(502, "telegram.org 探测连接失败或超时");
  }
  const ok = response.status >= 200 && response.status < 400;
  const indicator = ok ? "none" : response.status >= 500 ? "major" : "minor";
  return {
    status: {
      indicator,
      description: ok ? "telegram.org Operational" : `telegram.org HTTP ${response.status}`,
    },
    components: [
      {
        id: "telegram-website",
        name: "telegram.org",
        status: ok ? "operational" : "major_outage",
      },
    ],
    incidents: [],
    fetchedAt: now,
    checkedAt: now,
    source: service.page,
  };
}

/**
 * Fetch real official service status directly from each platform's public status API/feed.
 * Zero dependency on third-party whitelists; never fabricates healthy status on failure.
 */
export async function directServiceStatus(id) {
  const service = services.find((s) => s.id === id);
  if (!service) throw new HttpError(404, "未知服务");
  if (!service.url)
    throw new HttpError(
      503,
      "该服务未提供已接入的公开状态接口，请查看官方状态页",
    );

  switch (service.id) {
    case "telegram":
      return fetchTelegramProbe(service);
    case "11":
      return fetchStatuspage(service, /replicate/i);
    case "31":
      return fetchGcpIncidents(service, /gemini|vertex|ai studio|generative/i);
    case "32":
      return fetchRssStatus(service, service.url, { mode: "deepseek" });
    case "33":
      return fetchRssStatus(service, service.url, { mode: "xai" });
    case "34":
      return fetchAliyunStatus(service, true);
    case "aliyun":
      return fetchAliyunStatus(service, false);
    case "tencent-cloud":
      return fetchTencentCloudStatus(service);
    case "aws":
      return fetchAwsStatus(service);
    case "google-cloud":
      return fetchGcpIncidents(service);
    case "azure":
      return fetchRssStatus(
        service,
        "https://azure.status.microsoft/en-us/status/feed/",
        { mode: "azure" },
      );
    case "dmit":
      return fetchDmitStatus(service);
    case "bandwagonhost":
      return fetchBandwagonHostStatus(service);
    default:
      return fetchStatuspage(service);
  }
}

export { boundedJson };
