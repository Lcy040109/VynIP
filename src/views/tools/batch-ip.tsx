import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { CountryFlag } from "@/components/country-flag";
import { ErrorNotice, IpText, PageHeading, Pending, ToolCard } from "@/components/toolkit";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { tr } from "@/lib/tr";
import { runBatchIpCheck, type BatchIpResultItem } from "@/views/ip/checkup-api";
import { Download, Play } from "lucide-react";
import { toast } from "sonner";

const SAMPLE_IPS = "1.1.1.1\n8.8.8.8\n223.5.5.5\n9.9.9.9";

export default function BatchIpPage() {
  const [text, setText] = useState(SAMPLE_IPS);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<Error>();
  const [rows, setRows] = useState<BatchIpResultItem[]>([]);

  useEffect(() => {
    document.title = `${tr("批量 IP 体检", "Batch IP Checkup")} · VynIP`;
  }, []);

  const run = async () => {
    const ips = text
      .split(/[\s,;]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (ips.length === 0) {
      toast.error(tr("请输入至少一个公网 IP", "Enter at least one public IP"));
      return;
    }
    if (ips.length > 20) {
      toast.error(tr("单次最多检测 20 个 IP", "Maximum 20 IPs per batch"));
      return;
    }
    setBusy(true);
    setError(undefined);
    try {
      const res = await runBatchIpCheck(ips);
      setRows(res.results);
      toast.success(tr(`已完成 ${res.count} 个 IP 体检`, `Checked ${res.count} IPs`));
    } catch (e) {
      setError(e instanceof Error ? e : new Error(String(e)));
    } finally {
      setBusy(false);
    }
  };

  const exportCsv = () => {
    if (!rows.length) return;
    const header = "ip,ok,country,city,asn,isp,cidr,origin,usageType,dnsblListed,purityScore,riskScore,grade,error";
    const lines = rows.map((r) =>
      [
        r.ip,
        r.ok,
        r.country ?? "",
        r.city ?? "",
        r.asn ?? "",
        `"${(r.isp ?? "").replace(/"/g, '""')}"`,
        r.cidr ?? "",
        r.origin ?? "",
        r.usageType ?? "",
        r.dnsblListed ?? "",
        r.purityScore ?? "",
        r.riskScore ?? "",
        r.grade ?? "",
        `"${(r.error ?? "").replace(/"/g, '""')}"`,
      ].join(","),
    );
    const blob = new Blob([[header, ...lines].join("\n")], { type: "text/csv;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "vynip-batch-checkup.csv";
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  return (
    <div className="grid gap-3">
      <PageHeading
        title={tr("批量 IP 深度体检", "Batch IP Checkup")}
        description={tr(
          "一次输入最多 20 个公网 IPv4 / IPv6 地址（每行或空格分隔），并行执行地理定位、RDAP 原生/广播判定、RIPEstat 路由、6 源 DNSBL 与纯净度评分。",
          "Paste up to 20 public IPv4/IPv6 addresses to run parallel GeoIP, RDAP native/broadcast analysis, RIPEstat BGP, 6x DNSBL, and VynIP purity scoring.",
        )}
      />

      <ToolCard title={tr("输入 IP 列表（最多 20 个）", "IP List (Up to 20)")}>
        <textarea
          value={text}
          onChange={(e) => setText(e.target.value)}
          rows={5}
          spellCheck={false}
          className="w-full rounded-lg border border-border bg-background p-3 font-mono text-xs outline-none focus:ring-2 focus:ring-primary/40"
          placeholder="1.1.1.1&#10;8.8.8.8"
        />
        <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2">
          <Button disabled={busy} onClick={run}>
            <Play className="size-3.5" />
            {busy ? <Pending>{tr("批量检测中…", "Checking…")}</Pending> : tr("开始批量体检", "Run Batch Check")}
          </Button>
          {rows.length > 0 && (
            <Button size="sm" variant="outline" onClick={exportCsv}>
              <Download className="size-3.5" />
              {tr("导出 CSV", "Export CSV")}
            </Button>
          )}
        </div>
        <ErrorNotice error={error} />
      </ToolCard>

      {rows.length > 0 && (
        <ToolCard title={tr(`体检结果（${rows.length} 条）`, `Results (${rows.length})`)}>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-border/60 text-muted-foreground">
                  <th className="py-2 pr-3">IP</th>
                  <th className="py-2 pr-3">{tr("纯净度 / 风险", "Purity / Risk")}</th>
                  <th className="py-2 pr-3">{tr("位置", "Location")}</th>
                  <th className="py-2 pr-3">ASN / ISP</th>
                  <th className="py-2 pr-3">{tr("属性", "Attributes")}</th>
                  <th className="py-2">DNSBL</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((r) => (
                  <tr key={r.ip} className="border-b border-border/30 last:border-0">
                    <td className="py-2 pr-3 font-mono whitespace-nowrap">
                      {r.ok ? (
                        <Link to={`/ip/${encodeURIComponent(r.ip)}`} className="text-primary hover:underline">
                          <IpText ip={r.ip} link={false} />
                        </Link>
                      ) : (
                        r.ip
                      )}
                    </td>
                    {r.ok ? (
                      <>
                        <td className="py-2 pr-3 whitespace-nowrap">
                          {r.scorable && r.purityScore != null ? (
                            <Badge variant="secondary" className="mr-1 font-mono">
                              {r.purityScore}/100 ({r.grade})
                            </Badge>
                          ) : (
                            <Badge variant="outline" className="mr-1 text-amber-600">
                              {tr("暂无法评分", "Unscorable")}
                            </Badge>
                          )}
                          {r.dataCompleteness != null && (
                            <span className="text-[10px] text-muted-foreground">
                              {r.dataCompleteness}%
                            </span>
                          )}
                        </td>
                        <td className="py-2 pr-3 whitespace-nowrap">
                          <span className="inline-flex items-center gap-1.5">
                            {r.countryCode && <CountryFlag code={r.countryCode} />}
                            {[r.country, r.city].filter(Boolean).join(" · ") || "—"}
                          </span>
                        </td>
                        <td className="py-2 pr-3 text-muted-foreground">
                          {r.asn ? `AS${r.asn} ` : ""}
                          {r.isp || "—"}
                        </td>
                        <td className="py-2 pr-3 whitespace-nowrap">
                          <Badge variant="outline" className="mr-1 text-[10px]">
                            {r.origin}
                          </Badge>
                          <Badge variant="outline" className="text-[10px]">
                            {r.usageType}
                          </Badge>
                        </td>
                        <td className="py-2 whitespace-nowrap">
                          {r.dnsblListed ? (
                            <span className="font-semibold text-rose-600">{r.dnsblListed}</span>
                          ) : (
                            <span className="text-emerald-600">0</span>
                          )}
                        </td>
                      </>
                    ) : (
                      <td colSpan={5} className="py-2 text-rose-600">
                        {r.error}
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </ToolCard>
      )}
    </div>
  );
}
