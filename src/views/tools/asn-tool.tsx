import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { ErrorNotice, PageHeading, Pending, ToolCard } from "@/components/toolkit";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { endpoint } from "@/lib/network";
import { tr } from "@/lib/tr";
import { Network } from "lucide-react";

interface AsnResult {
  asn: string;
  number: number;
  holder?: string;
  announced: boolean;
  block?: string;
  country?: string;
  ipv4PrefixCount: number;
  ipv6PrefixCount: number;
  sampleIpv4Prefixes: string[];
  sampleIpv6Prefixes: string[];
  upstreams: { asn: string; power?: number }[];
  downstreams: { asn: string; power?: number }[];
  source: string;
}

const PRESETS = ["AS13335", "AS15169", "AS4134", "AS4837", "AS45102"];

export default function AsnToolPage() {
  const [input, setInput] = useState("AS13335");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<Error>();
  const [data, setData] = useState<AsnResult>();

  useEffect(() => {
    document.title = `${tr("ASN 自治系统查询", "ASN Lookup")} · VynIP`;
  }, []);

  const queryAsn = async (value: string) => {
    const clean = value.trim();
    if (!clean) return;
    setInput(clean);
    setBusy(true);
    setError(undefined);
    try {
      const res = await endpoint<AsnResult>(`/tools/asn/${encodeURIComponent(clean)}`);
      setData(res);
    } catch (err) {
      setError(err instanceof Error ? err : new Error(String(err)));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="grid gap-3">
      <PageHeading
        title={tr("ASN 自治系统与路由前缀查询", "ASN & Announced Prefixes Lookup")}
        description={tr(
          "直连官方 RIPEstat 与 RDAP 查询任意 ASN 的归属机构、宣告 IPv4/IPv6 前缀数量与上下游邻居关系。",
          "Query official RIPEstat and RDAP for ASN holder, announced IPv4/IPv6 prefixes, and BGP neighbors.",
        )}
      />

      <ToolCard title={tr("输入 ASN 编号", "Enter ASN")}>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void queryAsn(input);
          }}
          className="flex gap-2"
        >
          <Input
            value={input}
            onChange={(e) => setInput(e.target.value)}
            placeholder="AS13335 / 15169"
            spellCheck={false}
          />
          <Button type="submit" disabled={busy}>
            <Network className="size-3.5" />
            {busy ? <Pending>{tr("查询中", "Looking up")}</Pending> : tr("查询", "Lookup")}
          </Button>
        </form>
        <div className="mt-2 flex flex-wrap gap-1.5 text-xs">
          {PRESETS.map((p) => (
            <button
              key={p}
              type="button"
              onClick={() => void queryAsn(p)}
              className="rounded-md bg-muted px-2 py-0.5 font-mono text-muted-foreground hover:text-foreground"
            >
              {p}
            </button>
          ))}
        </div>
        <ErrorNotice error={error} />
      </ToolCard>

      {data && (
        <div className="grid gap-2.5">
          <ToolCard title={`${data.asn} — ${data.holder || tr("未知机构", "Unknown Holder")}`}>
            <div className="grid gap-2 sm:grid-cols-4">
              <div className="rounded-lg bg-muted/50 p-2.5 text-xs">
                <div className="text-muted-foreground">{tr("路由状态", "BGP Status")}</div>
                <div className="mt-1 font-semibold">
                  {data.announced ? tr("已宣告 (Announced)", "Announced") : tr("未宣告", "Not announced")}
                </div>
              </div>
              <div className="rounded-lg bg-muted/50 p-2.5 text-xs">
                <div className="text-muted-foreground">{tr("IPv4 宣告前缀", "IPv4 Prefixes")}</div>
                <div className="mt-1 text-base font-bold tabular-nums">{data.ipv4PrefixCount}</div>
              </div>
              <div className="rounded-lg bg-muted/50 p-2.5 text-xs">
                <div className="text-muted-foreground">{tr("IPv6 宣告前缀", "IPv6 Prefixes")}</div>
                <div className="mt-1 text-base font-bold tabular-nums">{data.ipv6PrefixCount}</div>
              </div>
              <div className="rounded-lg bg-muted/50 p-2.5 text-xs">
                <div className="text-muted-foreground">{tr("注册地区 / RIR", "Country / Registry")}</div>
                <div className="mt-1 truncate font-semibold" title={data.block}>
                  {data.country || "—"}
                </div>
              </div>
            </div>
            <div className="mt-2.5 flex flex-wrap gap-2">
              <Button size="sm" variant="outline" asChild>
                <Link to={`/whois?q=${encodeURIComponent(data.asn)}`}>
                  {tr("查看 RDAP 注册详情", "Open RDAP WHOIS")}
                </Link>
              </Button>
            </div>
          </ToolCard>

          <div className="grid gap-2.5 lg:grid-cols-2">
            <ToolCard title={tr("上游邻居 ASN（Upstreams）", "Upstream Neighbors")}>
              <div className="flex flex-wrap gap-1.5">
                {data.upstreams.length === 0 ? (
                  <span className="text-xs text-muted-foreground">—</span>
                ) : (
                  data.upstreams.map((u) => (
                    <button key={u.asn} type="button" onClick={() => void queryAsn(`AS${u.asn}`)}>
                      <Badge variant="outline" className="cursor-pointer font-mono">
                        AS{u.asn}
                      </Badge>
                    </button>
                  ))
                )}
              </div>
            </ToolCard>

            <ToolCard title={tr("下游 / 对等邻居（Peers / Downstreams）", "Peers / Downstreams")}>
              <div className="flex flex-wrap gap-1.5">
                {data.downstreams.length === 0 ? (
                  <span className="text-xs text-muted-foreground">—</span>
                ) : (
                  data.downstreams.map((d) => (
                    <button key={d.asn} type="button" onClick={() => void queryAsn(`AS${d.asn}`)}>
                      <Badge variant="outline" className="cursor-pointer font-mono">
                        AS{d.asn}
                      </Badge>
                    </button>
                  ))
                )}
              </div>
            </ToolCard>
          </div>

          <ToolCard title={tr("示例宣告前缀（IPv4 / IPv6）", "Sample Announced Prefixes")}>
            <div className="flex flex-wrap gap-1.5">
              {[...data.sampleIpv4Prefixes, ...data.sampleIpv6Prefixes].map((p) => (
                <Badge key={p} variant="secondary" className="font-mono text-[11px]">
                  {p}
                </Badge>
              ))}
            </div>
          </ToolCard>
        </div>
      )}
    </div>
  );
}
