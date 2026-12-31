import { useEffect, useState } from "react";
import { ErrorNotice, PageHeading, Pending, ToolCard } from "@/components/toolkit";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { endpoint } from "@/lib/network";
import { tr } from "@/lib/tr";
import { Gauge, Search } from "lucide-react";

interface DnsQueryResult {
  query: string;
  type: string;
  resolver: { id: string; name: string };
  status: number;
  dnssecValidated: boolean;
  latencyMs: number;
  answers: { name: string; type: string; ttl?: number; data: string }[];
  authority: { name: string; type: string; ttl?: number; data: string }[];
}

interface ResolverBench {
  id: string;
  name: string;
  url: string;
  latencyMs: number | null;
  dnssec?: boolean;
  ok: boolean;
}

const DNS_TYPES = ["A", "AAAA", "CNAME", "MX", "TXT", "NS", "SOA", "CAA", "PTR"] as const;
const SERVER_RESOLVERS = [
  { id: "cloudflare", label: "Cloudflare (1.1.1.1)" },
  { id: "google", label: "Google (8.8.8.8)" },
  { id: "quad9", label: "Quad9 (9.9.9.9)" },
  { id: "alidns", label: "AliDNS (223.5.5.5)" },
] as const;

const BROWSER_DOH_TARGETS = [
  { id: "cloudflare", name: "Cloudflare 1.1.1.1", url: "https://cloudflare-dns.com/dns-query?name=example.com&type=A" },
  { id: "google", name: "Google 8.8.8.8", url: "https://dns.google/resolve?name=example.com&type=A" },
  { id: "alidns", name: "AliDNS 223.5.5.5", url: "https://dns.alidns.com/resolve?name=example.com&type=A" },
  { id: "dnspod", name: "DNSPod 119.29.29.29", url: "https://doh.pub/resolve?name=example.com&type=A" },
  { id: "quad9", name: "Quad9 9.9.9.9", url: "https://dns.quad9.net:5053/dns-query?name=example.com&type=A" },
];

export default function DnsToolPage() {
  const [name, setName] = useState("example.com");
  const [type, setType] = useState<string>("A");
  const [resolver, setResolver] = useState<string>("cloudflare");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<Error>();
  const [result, setResult] = useState<DnsQueryResult>();

  const [benchBusy, setBenchBusy] = useState(false);
  const [bench, setBench] = useState<ResolverBench[]>([]);

  useEffect(() => {
    document.title = `${tr("DNS 查询与测速", "DNS Query & Speed Benchmark")} · VynIP`;
  }, []);

  const runLookup = async (e?: React.FormEvent) => {
    e?.preventDefault();
    const clean = name.trim().replace(/^https?:\/\//i, "").split("/")[0];
    if (!clean) return;
    setBusy(true);
    setError(undefined);
    try {
      const qs = new URLSearchParams({ name: clean, type, resolver });
      const data = await endpoint<DnsQueryResult>(`/tools/dns?${qs}`);
      setResult(data);
    } catch (err) {
      setError(err instanceof Error ? err : new Error(String(err)));
    } finally {
      setBusy(false);
    }
  };

  const runBenchmark = async () => {
    setBenchBusy(true);
    try {
      const rows = await Promise.all(
        BROWSER_DOH_TARGETS.map(async (item): Promise<ResolverBench> => {
          const started = performance.now();
          try {
            const r = await fetch(`${item.url}&_=${Date.now()}`, {
              headers: { Accept: "application/dns-json" },
              cache: "no-store",
              signal: AbortSignal.timeout(4500),
            });
            const ms = Math.round(performance.now() - started);
            if (!r.ok) return { ...item, latencyMs: null, ok: false };
            const json = (await r.json()) as { AD?: boolean };
            return { ...item, latencyMs: ms, dnssec: Boolean(json?.AD), ok: true };
          } catch {
            return { ...item, latencyMs: null, ok: false };
          }
        }),
      );
      rows.sort((a, b) => (a.latencyMs ?? Infinity) - (b.latencyMs ?? Infinity));
      setBench(rows);
    } finally {
      setBenchBusy(false);
    }
  };

  return (
    <div className="grid gap-3">
      <PageHeading
        title={tr("DNS 记录查询与公共 DNS 测速", "DNS Lookup & Resolver Benchmark")}
        description={tr(
          "通过标准 DoH 查询域名各类 DNS 记录与 DNSSEC 状态，并在浏览器本地实测主流公共 DNS 响应速度。",
          "Query DNS records and DNSSEC status via DoH, and benchmark public DoH resolvers directly from your browser.",
        )}
      />

      <ToolCard title={tr("DNS 记录查询（DoH）", "DNS Record Lookup (DoH)")}>
        <form onSubmit={runLookup} className="grid gap-2.5 sm:grid-cols-[1fr_auto_auto_auto]">
          <Input
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="example.com"
            spellCheck={false}
          />
          <select
            value={type}
            onChange={(e) => setType(e.target.value)}
            className="h-9 rounded-md border border-border bg-background px-2.5 text-xs"
            aria-label="DNS Record Type"
          >
            {DNS_TYPES.map((t) => (
              <option key={t} value={t}>
                {t}
              </option>
            ))}
          </select>
          <select
            value={resolver}
            onChange={(e) => setResolver(e.target.value)}
            className="h-9 rounded-md border border-border bg-background px-2.5 text-xs"
            aria-label="DNS Resolver"
          >
            {SERVER_RESOLVERS.map((r) => (
              <option key={r.id} value={r.id}>
                {r.label}
              </option>
            ))}
          </select>
          <Button type="submit" disabled={busy}>
            <Search className="size-3.5" />
            {busy ? <Pending>{tr("查询中", "Querying")}</Pending> : tr("查询", "Query")}
          </Button>
        </form>
        <ErrorNotice error={error} />

        {result && (
          <div className="mt-3 space-y-2">
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <Badge variant="secondary">{result.resolver.name}</Badge>
              <Badge variant="outline">
                {tr("耗时", "Latency")} {result.latencyMs} ms
              </Badge>
              <Badge variant={result.dnssecValidated ? "default" : "outline"}>
                DNSSEC: {result.dnssecValidated ? tr("已验证 (AD)", "Validated (AD)") : tr("未标记", "Not set")}
              </Badge>
            </div>
            {result.answers.length === 0 ? (
              <p className="text-xs text-muted-foreground">
                {tr("未返回匹配类型的应答记录。", "No matching DNS answers returned.")}
              </p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-border/60 text-muted-foreground">
                      <th className="py-1.5 pr-3">{tr("名称", "Name")}</th>
                      <th className="py-1.5 pr-3">{tr("类型", "Type")}</th>
                      <th className="py-1.5 pr-3">TTL</th>
                      <th className="py-1.5">{tr("记录值", "Data")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {result.answers.map((a, idx) => (
                      <tr key={`${a.data}-${idx}`} className="border-b border-border/30 last:border-0">
                        <td className="py-1.5 pr-3 font-mono">{a.name}</td>
                        <td className="py-1.5 pr-3">{a.type}</td>
                        <td className="py-1.5 pr-3 tabular-nums text-muted-foreground">{a.ttl ?? "—"}</td>
                        <td className="py-1.5 font-mono break-all">{a.data}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}
      </ToolCard>

      <ToolCard title={tr("浏览器本地 DoH 响应速度测试", "Browser DoH Resolver Speed Test")}>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <p className="text-xs text-muted-foreground">
            {tr(
              "直接在您的浏览器网络环境中实测 5 组主流公共 DoH 节点响应耗时与 DNSSEC 支持情况。",
              "Measures real DoH round-trip latency directly from your browser network across 5 public resolvers.",
            )}
          </p>
          <Button size="sm" disabled={benchBusy} onClick={runBenchmark}>
            <Gauge className="size-3.5" />
            {benchBusy ? <Pending>{tr("测速中…", "Testing…")}</Pending> : tr("开始测速", "Run Benchmark")}
          </Button>
        </div>

        {bench.length > 0 && (
          <div className="mt-3 grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
            {bench.map((b, idx) => (
              <div
                key={b.id}
                className="flex items-center justify-between rounded-lg bg-muted/50 px-3 py-2 text-xs"
              >
                <div>
                  <div className="font-semibold">
                    {idx === 0 && b.ok ? "★ " : ""}
                    {b.name}
                  </div>
                  <div className="text-[11px] text-muted-foreground">
                    {b.ok
                      ? `DNSSEC: ${b.dnssec ? "AD" : "—"}`
                      : tr("连接超时或受限", "Timeout / Blocked")}
                  </div>
                </div>
                <span className="font-mono text-sm font-semibold tabular-nums">
                  {b.latencyMs != null ? `${b.latencyMs} ms` : "—"}
                </span>
              </div>
            ))}
          </div>
        )}
      </ToolCard>
    </div>
  );
}
