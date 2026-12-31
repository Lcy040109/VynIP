import { createReadStream } from "node:fs";
import { readFile, stat } from "node:fs/promises";
import { BlockList, isIP } from "node:net";
import { extname, resolve, sep } from "node:path";
import { Readable } from "node:stream";
import worker from "../worker/index.js";

const mime = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".webp": "image/webp",
  ".ico": "image/x-icon",
  ".woff": "font/woff",
  ".woff2": "font/woff2",
  ".txt": "text/plain; charset=utf-8",
  ".webmanifest": "application/manifest+json; charset=utf-8",
};

export const normalizeIp = (ip) => ip?.replace(/^::ffff:/i, "") ?? "";

/**
 * Official Cloudflare reverse-proxy edge CIDRs (https://www.cloudflare.com/ips-v4
 * & https://www.cloudflare.com/ips-v6). Used ONLY when a request arrives from a
 * configured local TRUSTED_PROXIES hop (e.g. Nginx on 127.0.0.1) whose
 * $remote_addr / X-Forwarded-For is a verified Cloudflare proxy hop, so
 * CF-Connecting-IP can be safely honored without allowing non-CF spoofing.
 */
export const CLOUDFLARE_PROXY_CIDRS = [
  "173.245.48.0/20",
  "103.21.244.0/22",
  "103.22.200.0/22",
  "103.31.4.0/22",
  "141.101.64.0/18",
  "108.162.192.0/18",
  "190.93.240.0/20",
  "188.114.96.0/20",
  "197.234.240.0/22",
  "198.41.128.0/17",
  "162.158.0.0/15",
  "104.16.0.0/13",
  "104.24.0.0/14",
  "172.64.0.0/13",
  "131.0.72.0/22",
  "2400:cb00::/32",
  "2606:4700::/32",
  "2803:f800::/32",
  "2405:b500::/32",
  "2405:8100::/32",
  "2a06:98c0::/29",
  "2c0f:f248::/32",
].join(",");

const cloudflareProxyBlockList = trustedProxyList(CLOUDFLARE_PROXY_CIDRS);
const localProxyBlockList = trustedProxyList(
  "127.0.0.0/8,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7,fe80::/10",
);

export function isCloudflareProxyIp(ip) {
  const clean = normalizeIp(ip?.trim());
  const ver = isIP(clean);
  if (!ver) return false;
  return cloudflareProxyBlockList.check(clean, ver === 6 ? "ipv6" : "ipv4");
}

export function isLocalOrPrivateIp(ip) {
  const clean = normalizeIp(ip?.trim());
  const ver = isIP(clean);
  if (!ver) return false;
  return localProxyBlockList.check(clean, ver === 6 ? "ipv6" : "ipv4");
}

export function trustedProxyList(value = "") {
  const list = new BlockList();
  for (const entry of value.split(",").filter((item) => item.trim())) {
    const [ip, prefix] = entry.trim().split("/");
    const version = isIP(ip);
    const bits = Number(prefix);
    if (
      !version ||
      (prefix !== undefined &&
        (!/^\d+$/.test(prefix) || bits > (version === 6 ? 128 : 32)))
    )
      throw new Error("TRUSTED_PROXIES must contain IP addresses or CIDRs");
    const family = version === 6 ? "ipv6" : "ipv4";
    if (prefix === undefined) list.addAddress(ip, family);
    else list.addSubnet(ip, bits, family);
  }
  return list;
}

export function publicOrigin(value = "") {
  if (!value.trim()) return undefined;
  const url = new URL(value.trim());
  if (
    !["http:", "https:"].includes(url.protocol) ||
    url.username ||
    url.password ||
    url.pathname !== "/" ||
    url.search ||
    url.hash
  )
    throw new Error(
      "PUBLIC_ORIGIN must be an origin such as https://ip.example.com",
    );
  return url.origin;
}

/** Read only the global `/*` block; path-scoped rules are not emulated. */
export function globalHeaders(text) {
  const headers = {};
  let global = false;
  for (const line of text.split("\n")) {
    if (!line.trim() || line.trimStart().startsWith("#")) continue;
    if (!/^\s/.test(line)) {
      global = line.trim() === "/*";
      continue;
    }
    const index = line.indexOf(":");
    if (global && index > 0)
      headers[line.slice(0, index).trim()] = line.slice(index + 1).trim();
  }
  return headers;
}

function staticAssets(root) {
  return async (request) => {
    if (!["GET", "HEAD"].includes(request.method))
      return new Response("Method not allowed", {
        status: 405,
        headers: { Allow: "GET, HEAD" },
      });
    const pathname = decodeURIComponent(new URL(request.url).pathname);
    if (
      pathname.split("/").some((part) => part.startsWith(".")) ||
      /^\/(?:worker|_worker\.js|_headers|_redirects|_routes\.json|\.assetsignore)(?:\/|$)/.test(
        pathname,
      )
    )
      return new Response("Not found", { status: 404 });
    let file = resolve(root, `.${pathname}`);
    if (!file.startsWith(`${root}${sep}`) && file !== root)
      return new Response("Not found", { status: 404 });
    let info = await stat(file).catch(() => undefined);
    let fallback = false;
    if (!info?.isFile()) {
      if (
        pathname.startsWith("/assets/") ||
        (extname(pathname) &&
          !request.headers.get("Accept")?.includes("text/html"))
      )
        return new Response("Not found", { status: 404 });
      file = resolve(root, "index.html");
      info = await stat(file);
      fallback = true;
    }
    return new Response(
      request.method === "HEAD" ? null : Readable.toWeb(createReadStream(file)),
      {
        headers: {
          "Content-Type": mime[extname(file)] ?? "application/octet-stream",
          "Content-Length": String(info.size),
          "Cache-Control":
            !fallback && pathname.startsWith("/assets/")
              ? "public, max-age=31536000, immutable"
              : "no-cache",
        },
      },
    );
  };
}

/**
 * Build the standalone request handler. It receives transport facts from the
 * Node adapter and returns a Web Response, so it can be tested without ports.
 */
export function allowedOriginList(value = "") {
  const list = new Set();
  for (const part of value.split(",")) {
    const cleaned = part.trim();
    if (!cleaned) continue;
    list.add(publicOrigin(cleaned));
  }
  return list;
}

function forwardedProto(headers) {
  const cfVisitor = headers.get("CF-Visitor");
  if (cfVisitor) {
    try {
      const parsed = JSON.parse(cfVisitor);
      if (String(parsed?.scheme ?? "").toLowerCase() === "https") return "https";
    } catch {
      // Ignore malformed CF-Visitor
    }
  }
  const xfp = headers.get("X-Forwarded-Proto");
  if (xfp) {
    const values = xfp
      .split(",")
      .map((part) => part.trim().toLowerCase())
      .filter(Boolean);
    if (values.includes("https")) return "https";
  }
  const fwd = headers.get("Forwarded");
  if (fwd && /\bproto=https\b/i.test(fwd)) return "https";
  return "http";
}

function safeOriginFromHost(protocol, rawHost) {
  const host = String(rawHost ?? "")
    .split(",")[0]
    ?.trim();
  if (!host || /[\s/@\\]/.test(host)) return undefined;
  try {
    return new URL(`${protocol}://${host}`).origin;
  } catch {
    return undefined;
  }
}

function isLoopbackHost(rawHost) {
  const host = String(rawHost ?? "")
    .split(",")[0]
    ?.trim()
    .toLowerCase();
  if (!host) return true;
  try {
    const parsed = new URL(`http://${host}`);
    return (
      parsed.hostname === "localhost" ||
      parsed.hostname === "127.0.0.1" ||
      parsed.hostname === "[::1]" ||
      parsed.hostname === "::1"
    );
  } catch {
    return true;
  }
}

export async function createApp({
  assets,
  config = process.env,
  log = console,
}) {
  const root = resolve(assets);
  const proxies = trustedProxyList(config.TRUSTED_PROXIES);
  const origin = publicOrigin(config.PUBLIC_ORIGIN);
  const extraOrigins = allowedOriginList(config.ALLOWED_ORIGINS);
  const cfMode = (config.TRUST_CF_CONNECTING_IP ?? "auto").trim().toLowerCase();
  const trustCfAlways = cfMode === "true";
  const trustCfAuto = cfMode !== "never";
  const securityHeaders = globalHeaders(
    await readFile(resolve(root, "_headers"), "utf8"),
  );
  const env = {
    ...config,
    LOCAL_DEV: "false",
    ASSETS: { fetch: staticAssets(root) },
  };
  let warnedMissingForward = false;

  async function handle({ method, target, headers, body, peer }) {
    peer = normalizeIp(peer);
    const trusted =
      isIP(peer) > 0 && proxies.check(peer, isIP(peer) === 6 ? "ipv6" : "ipv4");
    const trustedCloudflarePeer =
      trustCfAuto && isIP(peer) > 0 && isCloudflareProxyIp(peer);
    const localOrPrivatePeer = isIP(peer) > 0 && isLocalOrPrivateIp(peer);
    const trustedProxy = trusted || trustedCloudflarePeer;
    const proxyOriginEligible = trustedProxy || localOrPrivatePeer;

    // Never accept a client-supplied Cloudflare identity unless a trusted
    // proxy is explicitly configured, the peer itself is a verified Cloudflare
    // edge IP, or the trusted proxy's upstream hop is a verified Cloudflare IP.
    const cfIp = normalizeIp(headers.get("CF-Connecting-IP")?.trim());
    headers.delete("CF-Connecting-IP");
    const forwardedIp = normalizeIp(
      headers.get("X-Forwarded-For")?.split(",").at(-1)?.trim(),
    );
    const realIp = normalizeIp(headers.get("X-Real-IP")?.trim());
    const proxyHopIp = isIP(forwardedIp)
      ? forwardedIp
      : isIP(realIp)
        ? realIp
        : "";
    let clientIp = peer;
    let source = "socket";
    if (trustedCloudflarePeer && isIP(cfIp)) {
      [clientIp, source] = [cfIp, "cloudflare-direct"];
    } else if (trusted) {
      if (
        isIP(cfIp) &&
        (trustCfAlways || (trustCfAuto && isCloudflareProxyIp(proxyHopIp)))
      ) {
        [clientIp, source] = [cfIp, "cloudflare-proxy"];
      } else if (isIP(forwardedIp)) {
        [clientIp, source] = [forwardedIp, "reverse-proxy"];
      } else if (isIP(realIp)) {
        [clientIp, source] = [realIp, "reverse-proxy-real-ip"];
      } else {
        clientIp = undefined;
        source = "reverse-proxy";
        if (!warnedMissingForward) {
          warnedMissingForward = true;
          log.warn(
            JSON.stringify({
              event: "proxy_missing_client_ip",
              hint: "set X-Forwarded-For or X-Real-IP",
            }),
          );
        }
      }
    }
    if (!target?.startsWith("/")) throw new URIError("Invalid request target");
    const protocol = proxyOriginEligible ? forwardedProto(headers) : "http";
    const effectiveHost =
      (proxyOriginEligible ? headers.get("X-Forwarded-Host") : null) ||
      headers.get("Host") ||
      "localhost";
    const loopbackHost = isLoopbackHost(effectiveHost);
    const derivedOrigin =
      safeOriginFromHost(protocol, effectiveHost) ?? "http://localhost";
    const base = origin ?? derivedOrigin;
    const allowedOrigins = new Set([base, ...extraOrigins]);
    if (proxyOriginEligible) {
      allowedOrigins.add(derivedOrigin);
      // Support Cloudflare Flexible SSL / reverse proxies that terminate TLS
      // on the exact same non-loopback hostname before forwarding HTTP locally.
      const httpsSameHost = safeOriginFromHost("https", effectiveHost);
      if (httpsSameHost && !loopbackHost) {
        allowedOrigins.add(httpsSameHost);
      }
      // Also allow exact-hostname HTTPS upgrade when PUBLIC_ORIGIN has the
      // same hostname with stale http:// scheme behind a proxy.
      if (origin && origin.startsWith("http://")) {
        try {
          const parsedPub = new URL(origin);
          if (parsedPub.hostname && !isLoopbackHost(parsedPub.hostname)) {
            allowedOrigins.add(`https://${parsedPub.hostname}`);
          }
        } catch {
          // Ignore invalid URL
        }
      }
    }
    const request = new Request(`${base}${target}`, {
      method,
      headers,
      ...(body && !["GET", "HEAD"].includes(method)
        ? { body, duplex: "half" }
        : {}),
    });
    request.clientIp = clientIp;
    request.clientIpSource = source;
    request.allowedOrigins = allowedOrigins;
    request.proxyContext = {
      trustedProxy: proxyOriginEligible,
      loopbackHost,
      hasConfiguredOrigin: Boolean(origin),
    };
    const response =
      new URL(request.url).pathname === "/healthz"
        ? new Response("ok\n", { headers: { "Cache-Control": "no-store" } })
        : await worker.fetch(request, env);
    if (method === "HEAD") await response.body?.cancel();
    const merged = new Headers(securityHeaders);
    for (const [name, value] of response.headers) merged.set(name, value);
    return new Response(method === "HEAD" ? null : response.body, {
      status: response.status,
      statusText: response.statusText,
      headers: merged,
    });
  }

  return { handle, securityHeaders };
}
