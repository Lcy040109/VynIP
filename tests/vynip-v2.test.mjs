import assert from "node:assert/strict";
import { test } from "node:test";
import worker from "../.worker-test/index.js";
import { checkDnsbl, evaluateIpCheckup } from "../worker/sources/ip-intel.js";

const env = {
  APP_ENV: "prod",
  ASSETS: { fetch: async () => new Response("SPA asset") },
  API_LIMITER: { limit: async () => ({ success: true }) },
  ACTION_LIMITER: { limit: async () => ({ success: true }) },
};

function request(path, init = {}) {
  return new Request(`https://ip.040130.xyz${path}`, init);
}

async function withFetch(fn, run) {
  const original = globalThis.fetch;
  globalThis.fetch = fn;
  try {
    return await run();
  } finally {
    globalThis.fetch = original;
  }
}

test("VynIP 2.0 scoring deducts transparently from verified signals and never guesses unknown attributes", () => {
  const unverified = evaluateIpCheckup({
    ip: "198.51.100.10",
    geoSources: [{ source: "ipwho.is", country: "Japan", countryCode: "JP", city: "Tokyo" }],
    ipbotProfile: null,
    rdap: null,
    network: null,
    dnsbl: { supported: true, checked: 5, listedCount: 0, results: [] },
    tor: { available: true, isTor: false },
  });
  assert.equal(unverified.attributes.origin.classification, "unknown");
  assert.equal(unverified.attributes.ispAttribute.classification, "unknown");
  assert.equal(unverified.attributes.usageType, "unknown");
  assert.equal(unverified.score.purityScore, 100);
  assert.equal(unverified.score.grade, "A");

  const risky = evaluateIpCheckup({
    ip: "203.0.113.9",
    geoSources: [
      { source: "ipwho.is", country: "Germany", countryCode: "DE", org: "DigitalOcean LLC" },
      { source: "ip.sb", country: "United States", countryCode: "US", org: "DigitalOcean LLC" },
    ],
    ipbotProfile: { company: { is_vpn: true, type: "hosting" }, asn_info: { type: "hosting" } },
    rdap: { data: { country: "US", handle: "NET-DO", links: [{ href: "https://rdap.arin.net/registry/ip/203.0.113.9" }] } },
    network: { asns: ["14061"], prefix: "203.0.113.0/24", validations: [{ asn: "14061", status: "invalid" }] },
    dnsbl: {
      supported: true,
      checked: 6,
      listedCount: 1,
      results: [{ id: "spamcop", name: "SpamCop", zone: "bl.spamcop.net", status: "listed" }],
    },
    tor: { available: true, isTor: true },
  });

  assert.equal(risky.attributes.usageType, "hosting");
  assert.equal(risky.attributes.ispAttribute.classification, "non_isp");
  assert.equal(risky.attributes.origin.classification, "broadcast");
  assert.equal(risky.network.rir, "ARIN");
  assert.ok(risky.score.riskScore >= 90);
  assert.ok(risky.score.factors.some((f) => f.id === "tor_exit"));
  assert.ok(risky.score.factors.some((f) => f.id === "dnsbl"));
  assert.ok(risky.score.factors.some((f) => f.id === "rpki_invalid"));
});

test("DNSBL check ignores Spamhaus public-resolver policy codes instead of false-positive listings", async () => {
  await withFetch(
    async (url) => {
      if (String(url).includes("zen.spamhaus.org")) {
        return Response.json({
          Status: 0,
          Answer: [{ type: 1, data: "127.255.255.254" }],
        });
      }
      if (String(url).includes("bl.spamcop.net")) {
        return Response.json({
          Status: 0,
          Answer: [{ type: 1, data: "127.0.0.2" }],
        });
      }
      return Response.json({ Status: 3 });
    },
    async () => {
      const res = await checkDnsbl("1.1.1.1");
      assert.equal(res.supported, true);
      assert.equal(res.listedCount, 1);
      const spamhaus = res.results.find((r) => r.id === "spamhaus_zen");
      assert.equal(spamhaus?.status, "unavailable");
      const spamcop = res.results.find((r) => r.id === "spamcop");
      assert.equal(spamcop?.status, "listed");
    },
  );
});

test("VynIP 2.0 APIs handle VynBox health, DNS query, ASN lookup, and browser headers cleanly", async () => {
  const healthRes = await worker.fetch(request("/api/v1/vynbox/health"), env);
  assert.equal(healthRes.status, 200);
  const health = await healthRes.json();
  assert.equal(health.ok, true);
  assert.equal(health.version, "2.0");
  assert.equal(health.data.capabilities.serviceStatusCount, 44);

  const egressNoIp = await worker.fetch(request("/api/v1/vynbox/egress"), env);
  assert.equal(egressNoIp.status, 400);
  assert.equal((await egressNoIp.json()).error.code, "NO_PUBLIC_EGRESS_OBSERVED");

  await withFetch(
    async (url) => {
      const u = String(url);
      if (u.includes("cloudflare-dns.com/dns-query")) {
        return Response.json({
          Status: 0,
          AD: true,
          Answer: [{ name: "example.com.", type: 1, TTL: 300, data: "93.184.216.34" }],
        });
      }
      if (u.includes("as-overview"))
        return Response.json({ data: { holder: "CLOUDFLARENET", announced: true } });
      if (u.includes("announced-prefixes"))
        return Response.json({ data: { prefixes: [{ prefix: "1.1.1.0/24" }, { prefix: "2606:4700::/32" }] } });
      if (u.includes("asn-neighbours"))
        return Response.json({ data: { neighbours: [{ asn: 3356, type: "left", power: 100 }] } });
      if (u.includes("rdap.org/autnum/13335"))
        return Response.json({ name: "CLOUDFLARENET", country: "US" });
      if (u.includes("torbulkexitlist"))
        return new Response("185.220.101.1\n");
      return new Response("not found", { status: 404 });
    },
    async () => {
      const dnsRes = await worker.fetch(
        request("/api/tools/dns?name=example.com&type=A&resolver=cloudflare"),
        env,
      );
      assert.equal(dnsRes.status, 200);
      const dns = await dnsRes.json();
      assert.equal(dns.dnssecValidated, true);
      assert.equal(dns.answers[0].data, "93.184.216.34");

      const asnRes = await worker.fetch(request("/api/tools/asn/AS13335"), env);
      assert.equal(asnRes.status, 200);
      const asn = await asnRes.json();
      assert.equal(asn.asn, "AS13335");
      assert.equal(asn.ipv4PrefixCount, 1);
      assert.equal(asn.ipv6PrefixCount, 1);

      const hdrRes = await worker.fetch(
        request("/api/browser/headers", {
          headers: { "CF-Connecting-IP": "1.1.1.1", "Sec-CH-UA-Platform": '"Windows"' },
        }),
        env,
      );
      assert.equal(hdrRes.status, 200);
      assert.ok(hdrRes.headers.get("Accept-CH")?.includes("Sec-CH-UA-Arch"));
      const hdr = await hdrRes.json();
      assert.equal(hdr.tor.isTor, false);
      assert.equal(hdr.clientHints.platform, '"Windows"');
    },
  );
});
