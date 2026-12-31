import { cachedJson } from "./cache.js";
import { challengeConfig, verifyChallenge } from "./challenges.js";
import { cfGeo } from "./geo.js";
import { clientIp, HttpError, inputJson, json, publicIp } from "./http.js";
import { siteIcon } from "./icons.js";
import { geoIp, ipProfile, lookupIp } from "./ipbot.js";
import { mapConfig } from "./map.js";
import { directIpNetwork } from "./network.js";
import { directPingNodes, directPingResult, directStartPing } from "./ping.js";
import { rateLimit } from "./rate-limit.js";
import services from "./services.json";
import { directServiceStatus } from "./status.js";
import { tlsFingerprint } from "./tls-fingerprint.js";
import { directLookupRegistration, registrationTarget } from "./whois.js";
import {
  batchIpCheck,
  fullIpCheckup,
  resilientGeoIp,
  resolveDomainToIps,
} from "./sources/ip-intel.js";
import {
  getTraceResult,
  HIGH_ENTROPY_HINTS,
  inspectRequestSignals,
  lookupAsnDetail,
  queryDnsRecords,
  runTcping,
  startTraceMeasurement,
} from "./sources/net-tools.js";
import { getSourcesHealth } from "./sources/registry.js";
import {
  handleVynboxEgress,
  handleVynboxHealth,
  handleVynboxInspect,
} from "./sources/vynbox.js";

function parseEnvOrigins(env) {
  const set = new Set();
  const rawList = [
    env?.PUBLIC_ORIGIN,
    ...String(env?.ALLOWED_ORIGINS ?? "").split(","),
  ];
  for (const raw of rawList) {
    const cleaned = String(raw ?? "").trim();
    if (!cleaned) continue;
    try {
      const parsed = new URL(cleaned);
      if (["http:", "https:"].includes(parsed.protocol) && parsed.pathname === "/")
        set.add(parsed.origin);
    } catch {
      // Ignore malformed configured origins
    }
  }
  return set;
}

function isAllowedOrigin(request, url, env) {
  const secFetchSite = request.headers.get("Sec-Fetch-Site")?.trim().toLowerCase();
  // Always reject browser-enforced cross-site requests immediately.
  if (secFetchSite === "cross-site") return false;

  const origin = request.headers.get("Origin")?.trim();
  if (!origin) return true;

  if (origin === url.origin) return true;
  if (request.allowedOrigins instanceof Set && request.allowedOrigins.has(origin))
    return true;
  if (parseEnvOrigins(env).has(origin)) return true;

  let originUrl;
  try {
    originUrl = new URL(origin);
  } catch {
    return false;
  }
  if (!["http:", "https:"].includes(originUrl.protocol)) return false;

  const proxy = request.proxyContext;
  if (proxy?.trustedProxy) {
    // Same hostname with outer TLS termination (e.g. Cloudflare Flexible SSL / reverse proxy).
    if (
      originUrl.protocol === "https:" &&
      originUrl.hostname.toLowerCase() === url.hostname.toLowerCase()
    ) {
      return true;
    }
    // Reverse proxy forwarded loopback Host (e.g. Nginx default Host: 127.0.0.1:8080)
    // while the browser guarantees Fetch Metadata Sec-Fetch-Site: same-origin.
    if (
      proxy.loopbackHost &&
      secFetchSite === "same-origin" &&
      originUrl.protocol === "https:"
    ) {
      return true;
    }
  }
  return false;
}

/** @type {ExportedHandler<Env>} */
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/worker" || url.pathname.startsWith("/worker/"))
      return new Response("Not found", { status: 404 });
    if (url.pathname !== "/api" && !url.pathname.startsWith("/api/")) {
      if (env.LOCAL_DEV === "true") {
        url.hostname = "127.0.0.1";
        url.port = "5137";
        url.protocol = "http:";
        return fetch(new Request(url, request));
      }
      return env.ASSETS.fetch(request);
    }
    try {
      if (!isAllowedOrigin(request, url, env))
        throw new HttpError(403, "仅支持同源调用");
      if (!["GET", "POST"].includes(request.method))
        throw new HttpError(405, "不支持此请求方法");
      const key = clientIp(request) ?? "local";
      const path = url.pathname.slice(4).replace(/\/$/, "");
      const limiter =
        request.method === "POST"
          ? env.ACTION_LIMITER
          : path.startsWith("/icons/")
            ? (env.ICON_LIMITER ?? env.API_LIMITER)
            : env.API_LIMITER;
      const bucket =
        request.method === "POST"
          ? "action"
          : path.startsWith("/icons/")
            ? "icon"
            : "api";
      if (
        !(await rateLimit(
          limiter,
          key,
          bucket,
          request.method === "POST" ? 5 : 180,
        ))
      )
        throw new HttpError(429, "请求过于频繁，请一分钟后重试");
      if (path === "/dns" || path.startsWith("/dns/"))
        throw new HttpError(404, "接口不存在");
      const isAction =
        path === "/ping/start" ||
        path === "/ip/batch" ||
        path === "/tools/trace/start" ||
        path === "/tools/tcping";
      if (
        (isAction && request.method !== "POST") ||
        (!isAction && request.method !== "GET")
      )
        throw new HttpError(405, "不支持此请求方法");
      if (path === "/browser/tls-fingerprint")
        return json(tlsFingerprint(request));
      if (path === "/browser/headers") {
        const signals = await inspectRequestSignals(request);
        return Response.json(signals, {
          headers: {
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "Accept-CH": HIGH_ENTROPY_HINTS,
            Vary: "Sec-CH-UA, Sec-CH-UA-Platform, Sec-CH-UA-Arch",
          },
        });
      }
      if (path === "/health/sources")
        return json({ sources: getSourcesHealth(), timestamp: new Date().toISOString() });
      if (path === "/v1/vynbox/health") return handleVynboxHealth();
      if (path === "/v1/vynbox/egress") return await handleVynboxEgress(request, env);
      if (path.startsWith("/v1/vynbox/inspect/"))
        return await handleVynboxInspect(decodeURIComponent(path.slice(19)), env);
      if (path.startsWith("/resolve/")) {
        const domain = decodeURIComponent(path.slice(9));
        return await cachedJson(
          new URL(`/api/resolve/${encodeURIComponent(domain.toLowerCase())}`, url.origin),
          120,
          () => resolveDomainToIps(domain),
        );
      }
      if (path.startsWith("/ip/checkup/")) {
        const rawTarget = decodeURIComponent(path.slice(12));
        return await cachedJson(
          new URL(`/api/ip/checkup/${encodeURIComponent(rawTarget.toLowerCase())}`, url.origin),
          120,
          () => fullIpCheckup(rawTarget, env),
          // Never cache partial, degraded, or unscorable checkup results.
          (data) => Boolean(data?.ip && data?.score?.status === "complete"),
        );
      }
      if (path === "/ip/batch") {
        const input = await inputJson(request);
        return json(await batchIpCheck(input.ips, env));
      }
      if (path === "/tools/dns") {
        const name = url.searchParams.get("name") ?? "";
        const type = url.searchParams.get("type") ?? "A";
        const resolver = url.searchParams.get("resolver") ?? "cloudflare";
        return json(await queryDnsRecords({ name, type, resolver }));
      }
      if (path.startsWith("/tools/asn/")) {
        const asn = decodeURIComponent(path.slice(11));
        return await cachedJson(
          new URL(`/api/tools/asn/${encodeURIComponent(asn.toUpperCase())}`, url.origin),
          1800,
          () => lookupAsnDetail(asn),
        );
      }
      if (path === "/tools/trace/start") {
        const input = await inputJson(request);
        return json(await startTraceMeasurement(input, env));
      }
      if (path.startsWith("/tools/trace/result/"))
        return json(await getTraceResult(path.slice(20), env));
      if (path === "/tools/tcping") {
        const input = await inputJson(request);
        return json(await runTcping(input, env));
      }
      if (path === "/browser/challenges")
        return json(challengeConfig(env, url.hostname));
      if (path.startsWith("/icons/"))
        return await siteIcon(decodeURIComponent(path.slice(7)));
      if (path === "/map/config") return json(mapConfig(env));
      if (path === "/me") {
        const data = cfGeo(request);
        if (!data.ip || key === "local" || env.LOCAL_DEV === "true")
          throw new HttpError(
            503,
            "当前环境没有真实访客公网 IP，请检查部署的访客 IP 配置；不会使用示例 IP。",
          );
        try {
          publicIp(data.ip);
        } catch {
          throw new HttpError(
            503,
            "当前环境没有真实访客公网 IP，请检查部署的访客 IP 配置；不会使用示例 IP。",
          );
        }
        return json(
          request.clientIpSource
            ? await geoIp(data.ip, env).catch(() => data)
            : data,
        );
      }
      if (path.startsWith("/geoip/")) {
        const ip = publicIp(decodeURIComponent(path.slice(7)));
        return await cachedJson(
          new URL(`/api/geoip/${encodeURIComponent(ip)}`, url.origin),
          3600,
          () => resilientGeoIp(ip, env),
        );
      }
      if (path.startsWith("/ip/network/")) {
        const ip = publicIp(decodeURIComponent(path.slice(12)));
        return await cachedJson(
          new URL(`/api/ip/network/${encodeURIComponent(ip)}`, url.origin),
          300,
          () => directIpNetwork(ip),
          (data) =>
            data.routeAvailable &&
            data.ptrAvailable &&
            data.validations.every((item) => item.status !== "unavailable"),
        );
      }
      if (path.startsWith("/ip/lookup/")) {
        const ip = publicIp(decodeURIComponent(path.slice(11)));
        return await cachedJson(
          new URL(`/api/ip/lookup/v2/${encodeURIComponent(ip)}`, url.origin),
          3600,
          () => lookupIp(ip, env),
          (data) => data.sources.length > 0 && data.rdap !== undefined,
        );
      }
      if (path.startsWith("/ip/profile/")) {
        const ip = publicIp(decodeURIComponent(path.slice(12)));
        return await cachedJson(
          new URL(`/api/ip/profile/${encodeURIComponent(ip)}`, url.origin),
          300,
          () => ipProfile(ip, env),
        );
      }
      if (path.startsWith("/whois/lookup/")) {
        const query = registrationTarget(decodeURIComponent(path.slice(14)));
        return await cachedJson(
          new URL(`/api/whois/lookup/${encodeURIComponent(query)}`, url.origin),
          3600,
          () => directLookupRegistration(query),
        );
      }
      if (path === "/ping/nodes")
        return await cachedJson(
          new URL("/api/ping/nodes", url.origin),
          300,
          () => directPingNodes(env),
          (data) => data.length > 0,
        );
      if (path === "/ping/start") {
        const input = await inputJson(request);
        if (
          !["turnstile", "turnstile-noninteractive"].includes(
            input.verification?.provider,
          )
        )
          throw new HttpError(403, "验证凭证无效，请重新验证");
        const verification = await verifyChallenge(
          input.verification,
          env,
          url.hostname,
          "ping_start",
          clientIp(request) ?? undefined,
        );
        if (!verification.success)
          throw new HttpError(403, verification.message);
        return json(await directStartPing(input, env));
      }
      if (path.startsWith("/ping/result/"))
        return json(await directPingResult(path.slice(13), env));
      if (path.startsWith("/status/")) {
        const service = services.find((s) => s.id === path.slice(8));
        if (!service) throw new HttpError(404, "未知服务");
        if (!service.url)
          throw new HttpError(
            503,
            "该服务未提供已接入的公开状态接口，请查看官方状态页",
          );
        return await cachedJson(
          new URL(`/api/status/${service.id}`, url.origin),
          60,
          () => directServiceStatus(service.id),
          (data) => Boolean(data.status?.indicator),
        );
      }
      throw new HttpError(404, "接口不存在");
    } catch (error) {
      if (error instanceof HttpError)
        return json({ error: error.message }, error.status);
      if (error instanceof URIError)
        return json({ error: "URL 编码无效" }, 400);
      // Never log visitor IP, request URL, credentials, or upstream error bodies.
      console.error(
        JSON.stringify({ event: "api_error", type: error?.name ?? "Error" }),
      );
      return json({ error: "查询暂时失败，请稍后重试" }, 502);
    }
  },
};
