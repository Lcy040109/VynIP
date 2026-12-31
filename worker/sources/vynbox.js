import { isIP } from "node:net";
import { clientIp, HttpError, publicIp } from "../http.js";
import { fullIpCheckup } from "./ip-intel.js";
import { getSourcesHealth } from "./registry.js";

/**
 * Standardized VynBox integration API (/api/v1/vynbox/*).
 * VynIP runs completely independently; these endpoints expose structured JSON
 * for VynBox (or any third-party client) with uniform envelope and error codes.
 */

export function vynboxEnvelope(data, meta = {}) {
  return {
    ok: true,
    version: "2.0",
    timestamp: new Date().toISOString(),
    data,
    meta,
  };
}

export function vynboxError(code, message, status = 400) {
  return Response.json(
    {
      ok: false,
      version: "2.0",
      timestamp: new Date().toISOString(),
      error: { code, message },
    },
    {
      status,
      headers: {
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
      },
    },
  );
}

/**
 * Inspects the caller's actual observed egress IP from the real network connection.
 * Never fabricates a proxy node IP when proxy is not active.
 */
export async function handleVynboxEgress(request, env) {
  const rawIp = clientIp(request);
  if (!rawIp) {
    return vynboxError(
      "NO_PUBLIC_EGRESS_OBSERVED",
      "当前请求来自本地或内网环境，未观测到公网出口 IP",
      400,
    );
  }
  let ip;
  try {
    ip = publicIp(rawIp);
  } catch (err) {
    return vynboxError(
      "NON_PUBLIC_IP",
      err instanceof HttpError ? err.message : "非公网出口 IP",
      400,
    );
  }

  const checkup = await fullIpCheckup(ip, env);
  return Response.json(
    vynboxEnvelope(
      {
        observationMode: "actual_connection_egress",
        ip,
        ipVersion: isIP(ip),
        location: checkup.location,
        network: {
          asn: checkup.network.asn,
          isp: checkup.network.isp,
          org: checkup.network.org,
          rir: checkup.network.rir,
          cidr: checkup.network.cidr,
          ptr: checkup.network.ptr,
          rpki: checkup.network.rpki,
        },
        attributes: checkup.attributes,
        dnsbl: checkup.dnsbl,
        score: checkup.score,
      },
      {
        sources: checkup.sources,
      },
    ),
    {
      headers: {
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
      },
    },
  );
}

/** Standardized IP checkup endpoint for a specific public IP or domain. */
export async function handleVynboxInspect(rawTarget, env) {
  const checkup = await fullIpCheckup(rawTarget, env);
  return Response.json(
    vynboxEnvelope(checkup, { sources: checkup.sources }),
    {
      headers: {
        "Cache-Control": "public, max-age=120",
        "X-Content-Type-Options": "nosniff",
      },
    },
  );
}

/** Health & capability endpoint for VynBox / monitoring. */
export function handleVynboxHealth() {
  const runtime =
    typeof process !== "undefined" && process.versions?.node
      ? "vps-native"
      : "cloudflare-workers";
  return Response.json(
    vynboxEnvelope({
      status: "ok",
      runtime,
      capabilities: {
        egressInspection: true,
        ipDeepCheckup: true,
        batchIpCheck: true,
        dnsQuery: true,
        asnLookup: true,
        globalPing: true,
        traceroute: true,
        tcping: runtime === "vps-native" ? "native_tcp" : "globalping_tcp",
        serviceStatusCount: 44,
      },
      sources: getSourcesHealth(),
    }),
    {
      headers: {
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
      },
    },
  );
}
