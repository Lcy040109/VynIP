import assert from "node:assert/strict";
import { test } from "node:test";
import { directServiceStatus } from "../worker/status.js";
import { directLookupRegistration } from "../worker/whois.js";

async function withFetch(fn, run) {
  const original = globalThis.fetch;
  globalThis.fetch = fn;
  try {
    return await run();
  } finally {
    globalThis.fetch = original;
  }
}

test("Replicate status filters Cloudflare summary down to Replicate components", async () => {
  await withFetch(
    async () =>
      Response.json({
        status: { indicator: "major", description: "Major Outage" },
        components: [
          { id: "1", name: "Workers", status: "major_outage" },
          { id: "2", name: "Replicate API", status: "operational" },
        ],
        incidents: [],
      }),
    async () => {
      const res = await directServiceStatus("11");
      assert.equal(res.status.indicator, "none");
      assert.equal(res.components.length, 1);
      assert.equal(res.components[0].name, "Replicate API");
    },
  );
});

test("AWS UTF-16LE status feed decodes properly and reports active events honestly", async () => {
  const payload = JSON.stringify([
    { arn: "e1", summary: "Elevated error rates in us-east-1", status: "1", date: "1772369485" },
  ]);
  const utf16 = new Uint8Array(2 + payload.length * 2);
  utf16[0] = 0xff;
  utf16[1] = 0xfe;
  for (let i = 0; i < payload.length; i += 1) {
    const code = payload.charCodeAt(i);
    utf16[2 + i * 2] = code & 0xff;
    utf16[2 + i * 2 + 1] = code >> 8;
  }
  await withFetch(
    async () => new Response(utf16),
    async () => {
      const res = await directServiceStatus("aws");
      assert.equal(res.status.indicator, "minor");
      assert.equal(res.incidents.length, 1);
    },
  );
});

test("Grok RSS distinguishes active and resolved incidents", async () => {
  const xml = `<?xml version="1.0"?><rss version="2.0"><channel>
    <item><title>Active outage</title><guid>a1</guid><category>outage</category><category>active</category><description>Status: ACTIVE</description></item>
    <item><title>Old issue</title><guid>r1</guid><category>outage</category><category>resolved</category><description>Status: RESOLVED</description></item>
  </channel></rss>`;
  await withFetch(
    async () => new Response(xml, { headers: { "Content-Type": "application/xml" } }),
    async () => {
      const res = await directServiceStatus("33");
      assert.equal(res.status.indicator, "major");
      assert.equal(res.incidents.length, 1);
      assert.equal(res.incidents[0].id, "a1");
    },
  );
});

test("RDAP rejects redirects to private or non-HTTPS hosts (SSRF guard)", async () => {
  await withFetch(
    async () =>
      new Response(null, {
        status: 302,
        headers: { Location: "https://127.0.0.1/secret" },
      }),
    async () => {
      await assert.rejects(() => directLookupRegistration("example.com"), {
        status: 400,
      });
    },
  );
  await withFetch(
    async () =>
      new Response(null, {
        status: 302,
        headers: { Location: "http://rdap.verisign.com/com/v1/domain/example.com" },
      }),
    async () => {
      await assert.rejects(() => directLookupRegistration("example.com"), {
        status: 502,
      });
    },
  );
});
