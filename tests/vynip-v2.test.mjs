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

test("VynIP 2.0.1 scoring refuses to award 100/A on insufficient data and accurately reads top-level profile + ARIN vCard", () => {
  const unverified = evaluateIpCheckup({
    ip: "198.51.100.10",
    geoSources: [{ source: "ipwho.is", country: "Japan", countryCode: "JP", city: "Tokyo" }],
    ipbotProfile: null,
    rdap: null,
    network: null,
    dnsbl: { supported: true, checked: 0, listedCount: 0, results: [] },
    tor: { available: false, isTor: false },
    sourceSummary: [
      { id: "ipwhois", label: "ipwho.is", ok: true, latencyMs: 50 },
      { id: "ipsb", label: "ip.sb", ok: false, latencyMs: 5000, error: "timeout" },
      { id: "rdap", label: "RDAP", ok: false, latencyMs: 5000, error: "unavailable" },
      { id: "ripestat", label: "RIPEstat", ok: false, latencyMs: 5000, error: "unavailable" },
      { id: "ipbot_profile", label: "ipbot Profile", ok: false, latencyMs: 5000, error: "unavailable" },
      { id: "dnsbl", label: "Public DNSBL", ok: false, latencyMs: 5000, error: "unavailable" },
      { id: "tor", label: "Tor", ok: false, latencyMs: 5000, error: "unavailable" },
    ],
  });
  assert.equal(unverified.attributes.origin.classification, "unknown");
  assert.equal(unverified.attributes.ispAttribute.classification, "unknown");
  assert.equal(unverified.attributes.usageType, "unknown");
  assert.equal(unverified.score.scorable, false);
  assert.equal(unverified.score.status, "unscorable");
  assert.equal(unverified.score.purityScore, null);
  assert.equal(unverified.score.grade, null);

  // ARIN vCard + top-level ipbot_profile fields (e.g. 8.8.8.8)
  const arinGoogle = evaluateIpCheckup({
    ip: "8.8.8.8",
    geoSources: [
      { source: "ipwho.is", country: "United States", countryCode: "US", org: "Google LLC" },
      { source: "ip.sb", country: "United States", countryCode: "US", org: "Google" },
    ],
    ipbotProfile: {
      company_name: "Google LLC",
      company_type: "hosting",
      asn_kind: "hosting",
      network_type: "public",
      registered_country_code: "us",
      is_datacenter: true,
      isResidential: false,
      is_vpn: false,
      is_proxy: false,
      is_tor: false,
      risk: { score: 10 },
    },
    rdap: {
      data: {
        name: "GOGL",
        handle: "NET-8-8-8-0-2",
        entities: [
          {
            vcardArray: [
              "vcard",
              [["adr", { label: "1600 Amphitheatre Parkway\nMountain View\nCA\n94043\nUnited States" }, "text", ["", "", "", "", "", "", ""]]],
            ],
          },
        ],
      },
    },
    network: { asns: ["15169"], prefix: "8.8.8.0/24", ptr: "dns.google", validations: [{ asn: "15169", status: "valid" }] },
    dnsbl: { supported: true, checked: 4, listedCount: 0, results: [] },
    tor: { available: true, isTor: false },
    sourceSummary: Array.from({ length: 8 }, (_, i) => ({ id: `s${i}`, label: `s${i}`, ok: true, latencyMs: 100 })),
  });
  assert.equal(arinGoogle.attributes.origin.classification, "native");
  assert.equal(arinGoogle.attributes.origin.rdapCountry, "US");
  assert.equal(arinGoogle.attributes.usageType, "hosting");
  assert.equal(arinGoogle.attributes.ispAttribute.classification, "non_isp");
  assert.equal(arinGoogle.score.scorable, true);
  assert.equal(arinGoogle.score.status, "complete");
  assert.equal(arinGoogle.score.confidence, "high");
  assert.equal(arinGoogle.score.purityScore, 85);
  assert.equal(arinGoogle.score.grade, "B");

  const risky = evaluateIpCheckup({
    ip: "203.0.113.9",
    geoSources: [
      { source: "ipwho.is", country: "Germany", countryCode: "DE", org: "DigitalOcean LLC" },
      { source: "ip.sb", country: "United States", countryCode: "US", org: "DigitalOcean LLC" },
    ],
    ipbotProfile: { is_vpn: true, company_type: "hosting", asn_kind: "hosting", is_datacenter: true },
    rdap: { data: { country: "US", handle: "NET-DO", links: [{ href: "https://rdap.arin.net/registry/ip/203.0.113.9" }] } },
    network: { asns: ["14061"], prefix: "203.0.113.0/24", validations: [{ asn: "14061", status: "invalid" }] },
    dnsbl: {
      supported: true,
      checked: 6,
      listedCount: 1,
      results: [{ id: "spamcop", name: "SpamCop", zone: "bl.spamcop.net", status: "listed" }],
    },
    tor: { available: true, isTor: true },
    sourceSummary: Array.from({ length: 8 }, (_, i) => ({ id: `s${i}`, label: `s${i}`, ok: true, latencyMs: 100 })),
  });

  assert.equal(risky.attributes.usageType, "hosting");
  assert.equal(risky.attributes.ispAttribute.classification, "non_isp");
  assert.equal(risky.attributes.origin.classification, "broadcast");
  assert.equal(risky.network.rir, "ARIN");
  assert.equal(risky.score.scorable, true);
  assert.ok(risky.score.riskScore >= 90);
  assert.ok(risky.score.factors.some((f) => f.id === "tor_exit"));
  assert.ok(risky.score.factors.some((f) => f.id === "dnsbl"));
  assert.ok(risky.score.factors.some((f) => f.id === "rpki_invalid"));
});

test("IPv6 clean residential IP achieves 100% completeness, complete status, and 100/A uniformly with IPv4", () => {
  const v6 = evaluateIpCheckup({
    ip: "240e:3b7:1234::1",
    geoSources: [
      { source: "ipwho.is", country: "China", countryCode: "CN", org: "China Telecom" },
      { source: "ip.sb", country: "China", countryCode: "CN", org: "China Telecom" },
    ],
    ipbotProfile: {
      company_name: "China Telecom",
      company_type: "isp",
      asn_kind: "isp",
      registered_country_code: "cn",
      isResidential: true,
      is_datacenter: false,
      is_vpn: false,
      is_proxy: false,
      is_tor: false,
      risk: { score: 0 },
    },
    rdap: { data: { country: "CN", handle: "APNIC-CT" } },
    network: { asns: ["4134"], prefix: "240e:3b7::/32", validations: [{ asn: "4134", status: "unknown" }] },
    dnsbl: { supported: false, checked: 0, listedCount: 0, results: [] },
    tor: { available: true, isTor: false },
    sourceSummary: [
      { id: "ipwhois", label: "ipwho.is", ok: true, latencyMs: 50 },
      { id: "ipsb", label: "ip.sb", ok: true, latencyMs: 60 },
      { id: "ipbot_geo", label: "ipbot Geo", ok: true, latencyMs: 70 },
      { id: "ipbot_profile", label: "Profile (ipbot)", ok: true, latencyMs: 120 },
      { id: "rdap", label: "RDAP / RIR", ok: true, latencyMs: 100 },
      { id: "ripestat", label: "RIPEstat + DoH PTR", ok: true, latencyMs: 150 },
      { id: "dnsbl", label: "Public DNSBL", ok: true, latencyMs: 1 },
      { id: "tor", label: "Tor Exit List", ok: true, latencyMs: 1 },
    ],
  });
  assert.equal(v6.score.scorable, true);
  assert.equal(v6.score.status, "complete");
  assert.equal(v6.score.dataCompleteness, 100);
  assert.equal(v6.score.checkedDimensions, 7);
  assert.equal(v6.score.totalDimensions, 7);
  assert.equal(v6.score.purityScore, 100);
  assert.equal(v6.score.grade, "A");
  assert.equal(v6.checks.find((c) => c.id === "dnsbl")?.status, "not_applicable");
  assert.equal(v6.checks.find((c) => c.id === "bgp_rpki")?.status, "clean");
});

test("DNSBL check ignores public-resolver policy codes instead of false-positive listings", async () => {
  await withFetch(
    async (url) => {
      if (String(url).includes("b.barracudacentral.org")) {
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
      const barracuda = res.results.find((r) => r.id === "barracuda");
      assert.equal(barracuda?.status, "unavailable");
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
