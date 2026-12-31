import { isIP } from "node:net";
import { boundedJson, HttpError, publicIp, target } from "./http.js";

const RDAP_TIMEOUT_MS = 10_000;
const USER_AGENT = "VynIP/1.0 (+https://ip.040130.xyz)";

/** Normalizes a WHOIS query (domain, IP or AS number). */
export function registrationTarget(query) {
  const raw = query.trim();
  if (/^AS\d+$/i.test(raw)) {
    const asn = Number(raw.slice(2));
    if (!Number.isSafeInteger(asn) || asn < 1 || asn > 4294967295)
      throw new HttpError(400, "无效的 AS 号");
    return `AS${asn}`;
  }
  if (isIP(raw)) return publicIp(raw);
  let ascii;
  try {
    ascii = new URL(`https://${raw}`).hostname;
  } catch {
    throw new HttpError(400, "请输入有效的域名、IP 或 AS 号");
  }
  // Reject paths/userinfo instead of silently querying a different resource.
  if (/[\s/@?#:]/.test(raw))
    throw new HttpError(400, "仅输入域名，不包含路径或协议");
  return target(ascii);
}

function rdapUrlFor(query) {
  if (/^AS(\d+)$/i.test(query))
    return `https://rdap.org/autnum/${query.slice(2)}`;
  // IP addresses are validated by publicIp() to contain only [0-9a-fA-F:.];
  // RFC 7482 requires literal colons in IPv6 RDAP paths (percent-encoding ':' returns 400).
  if (isIP(query)) return `https://rdap.org/ip/${query}`;
  return `https://rdap.org/domain/${encodeURIComponent(query)}`;
}

function validateRedirect(location, base) {
  let next;
  try {
    next = new URL(location, base);
  } catch {
    throw new HttpError(502, "RDAP 重定向地址无效");
  }
  if (next.protocol !== "https:" || next.username || next.password)
    throw new HttpError(502, "RDAP 重定向协议不受支持");
  // Enforce public domain/IP only to prevent SSRF via malicious redirect.
  target(next.hostname);
  return next.href;
}

/** Direct official RDAP registration lookup (IANA / RIR via rdap.org bootstrap). */
export async function directLookupRegistration(query) {
  const normalized = registrationTarget(query);
  let url = rdapUrlFor(normalized);
  const deadline = AbortSignal.timeout(RDAP_TIMEOUT_MS);

  for (let hop = 0; hop < 4; hop += 1) {
    let response;
    try {
      response = await fetch(url, {
        headers: {
          Accept: "application/rdap+json, application/json",
          "User-Agent": USER_AGENT,
        },
        redirect: "manual",
        signal: deadline,
      });
    } catch {
      throw new HttpError(502, "RDAP 注册局连接失败或超时");
    }

    if (response.status >= 300 && response.status < 400) {
      const location = response.headers.get("Location");
      await response.body?.cancel();
      if (!location || hop === 3)
        throw new HttpError(502, "RDAP 注册局重定向失败");
      url = validateRedirect(location, url);
      continue;
    }

    if (response.status === 404) {
      await response.body?.cancel();
      throw new HttpError(404, "未查到该目标的公开 RDAP 注册信息");
    }
    if (response.status === 429) {
      await response.body?.cancel();
      throw new HttpError(429, "RDAP 注册局限流，请稍后重试");
    }
    if (!response.ok) {
      await response.body?.cancel();
      throw new HttpError(502, `RDAP 注册局暂不可用 (${response.status})`);
    }

    const data = await boundedJson(response, 1_500_000, 502);
    return {
      source: "RDAP · 注册局实时数据",
      query: normalized,
      data,
    };
  }
  throw new HttpError(502, "RDAP 查询失败");
}
