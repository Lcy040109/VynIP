import { Link } from "react-router-dom";
import { CountryFlag } from "@/components/country-flag";
import { Pending, ToolCard } from "@/components/toolkit";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { maskIp } from "@/lib/ip-address";
import { tr } from "@/lib/tr";
import { hideIpAtom } from "@/store/privacy";
import { useQuery } from "@tanstack/react-query";
import { useAtomValue } from "jotai";
import {
  AlertCircle,
  CheckCircle2,
  Clock,
  Download,
  FileText,
  Layers,
  Share2,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import { toast } from "sonner";
import {
  getIpCheckup,
  type CheckDimension,
  type IpCheckupReport,
} from "./checkup-api";

function originLabel(c: IpCheckupReport["attributes"]["origin"]["classification"]) {
  if (c === "native") return tr("原生 IP", "Native IP");
  if (c === "broadcast") return tr("广播 IP", "Broadcast IP");
  return tr("无法确认", "Unverified");
}

function ispAttrLabel(c: IpCheckupReport["attributes"]["ispAttribute"]["classification"]) {
  if (c === "dual_isp") return tr("双 ISP", "Dual ISP");
  if (c === "single_isp") return tr("单 ISP", "Single ISP");
  if (c === "non_isp") return tr("非 ISP（机房/机构）", "Non-ISP (Hosting/Org)");
  return tr("无法确认", "Unverified");
}

function usageLabel(u: IpCheckupReport["attributes"]["usageType"]) {
  const map: Record<string, string> = {
    residential: tr("家庭宽带 / 运营商", "Residential / ISP"),
    residential_proxy: tr("住宅代理", "Residential Proxy"),
    business: tr("商业 / 机构网络", "Business / Org"),
    hosting: tr("数据中心 / 云主机", "Datacenter / Hosting"),
    mobile: tr("移动蜂窝网络", "Mobile Carrier"),
    unknown: tr("无法确认", "Unverified"),
  };
  return map[u] ?? u;
}

function scoreStatusLabel(s: IpCheckupReport["score"]["status"]) {
  if (s === "complete") return tr("完整检测", "Complete");
  if (s === "partial") return tr("部分检测完成", "Partial Check");
  return tr("暂无法评分", "Unscorable");
}

function confidenceLabel(c: IpCheckupReport["score"]["confidence"]) {
  if (c === "high") return tr("高", "High");
  if (c === "medium") return tr("中", "Medium");
  if (c === "low") return tr("低", "Low");
  return tr("不足", "Insufficient");
}

function checkStatusBadge(status: CheckDimension["status"]) {
  switch (status) {
    case "clean":
      return (
        <span className="inline-flex shrink-0 items-center gap-0.5 text-emerald-600 dark:text-emerald-400">
          <CheckCircle2 className="size-3.5" />
          {tr("未发现风险", "Clean")}
        </span>
      );
    case "risk":
      return (
        <span className="inline-flex shrink-0 items-center gap-0.5 font-semibold text-amber-600 dark:text-amber-400">
          <AlertCircle className="size-3.5" />
          {tr("发现风险/特征", "Risk Signal")}
        </span>
      );
    case "timeout":
      return (
        <span className="inline-flex shrink-0 items-center gap-0.5 text-muted-foreground">
          <Clock className="size-3.5" />
          {tr("检测超时", "Timeout")}
        </span>
      );
    case "unavailable":
      return (
        <span className="inline-flex shrink-0 items-center gap-0.5 text-muted-foreground">
          <XCircle className="size-3.5" />
          {tr("数据源不可用", "Unavailable")}
        </span>
      );
    case "not_applicable":
      return (
        <span className="shrink-0 text-muted-foreground">
          {tr("不适用", "N/A")}
        </span>
      );
    default:
      return (
        <span className="shrink-0 text-muted-foreground">
          {tr("数据不足/无法确认", "Insufficient")}
        </span>
      );
  }
}

function riskColor(level: IpCheckupReport["score"]["riskLevel"]) {
  if (level === "low") return "text-emerald-600 dark:text-emerald-400";
  if (level === "medium") return "text-amber-600 dark:text-amber-400";
  if (level === "unknown") return "text-muted-foreground";
  return "text-rose-600 dark:text-rose-400";
}

function buildMarkdownReport(report: IpCheckupReport, hidden: boolean): string {
  const ipLabel = hidden ? maskIp(report.ip) : report.ip;
  const scoreSummary = report.score.scorable
    ? `${report.score.purityScore}/100 (Grade ${report.score.grade}, Risk ${report.score.riskScore}%, ${scoreStatusLabel(report.score.status)})`
    : `${scoreStatusLabel(report.score.status)} — ${report.score.unscorableReason ?? ""}`;
  const lines = [
    `# VynIP 2.0 IP Checkup Report — ${ipLabel}`,
    "",
    `- **Checked At**: ${report.checkedAt}`,
    `- **VynIP Purity Score**: ${scoreSummary}`,
    `- **Sources / Completeness / Confidence**: ${report.score.validSourceCount}/${report.score.totalSourceCount} sources (${report.score.completionRate}%), ${report.score.checkedDimensions}/${report.score.totalDimensions} checks (${report.score.dataCompleteness}%), Confidence: ${confidenceLabel(report.score.confidence)}`,
    `- **Location**: ${[report.location.country, report.location.region, report.location.city].filter(Boolean).join(" / ") || "Unknown"} (${report.location.agreement})`,
    `- **ASN / ISP / Org**: AS${report.network.asn ?? "-"} / ${report.network.isp ?? "-"} / ${report.network.org ?? "-"}`,
    `- **RIR / CIDR / PTR**: ${report.network.rir ?? "-"} / ${report.network.cidr ?? "-"} / ${report.network.ptr ?? "-"}`,
    `- **Origin**: ${originLabel(report.attributes.origin.classification)} (${report.attributes.origin.basis})`,
    `- **ISP Attribute**: ${ispAttrLabel(report.attributes.ispAttribute.classification)} (${report.attributes.ispAttribute.basis})`,
    `- **Usage Type**: ${usageLabel(report.attributes.usageType)} (${report.attributes.usageBasis})`,
    `- **DNSBL**: ${report.dnsbl.listedCount}/${report.dnsbl.checked} listed`,
    "",
    "## Score Breakdown",
    ...(report.score.factors.length
      ? report.score.factors.map(
          (f) => `- **${f.label}** (${f.impact}): ${f.basis} [${f.source}]`,
        )
      : ["- No negative risk factors detected across verified sources."]),
  ];
  return lines.join("\n");
}

function triggerDownload(filename: string, content: string, mime: string) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function IpCheckupPanel({ ip }: { ip: string }) {
  const hidden = useAtomValue(hideIpAtom);
  const query = useQuery({
    queryKey: ["vynip-checkup", ip],
    enabled: Boolean(ip),
    staleTime: 120_000,
    retry: 1,
    queryFn: ({ signal }) => getIpCheckup(ip, signal),
  });

  if (query.isPending) {
    return (
      <ToolCard title={tr("VynIP 2.0 多源深度体检与纯净度评估", "VynIP 2.0 Multi-Source Deep Checkup")}>
        <div className="py-4 text-center text-sm text-muted-foreground">
          <Pending>
            {tr("正在并行查询多库定位、RDAP、RIPEstat、6 源 DNSBL 与 Tor 出口表…", "Querying multi-GeoIP, RDAP, RIPEstat, 6x DNSBL, and Tor exit list…")}
          </Pending>
        </div>
      </ToolCard>
    );
  }

  if (query.error || !query.data) {
    return null;
  }

  const r = query.data;
  const exportSafe = () => {
    const payload = hidden
      ? {
          ...r,
          ip: maskIp(r.ip),
          location: {
            ...r.location,
            sources: r.location.sources.map((s) => ({
              ...s,
              ip: s.ip ? maskIp(s.ip) : undefined,
            })),
          },
        }
      : r;
    triggerDownload(
      `vynip-report-${hidden ? "masked" : r.ip.replace(/:/g, "-")}.json`,
      JSON.stringify(payload, null, 2),
      "application/json",
    );
    toast.success(tr("已导出 JSON 体检报告", "Exported JSON report"));
  };

  const exportMarkdown = () => {
    triggerDownload(
      `vynip-report-${hidden ? "masked" : r.ip.replace(/:/g, "-")}.md`,
      buildMarkdownReport(r, hidden),
      "text/markdown;charset=utf-8",
    );
    toast.success(tr("已导出 Markdown 体检报告", "Exported Markdown report"));
  };

  const copyShareUrl = async () => {
    try {
      await navigator.clipboard.writeText(window.location.href);
      toast.success(tr("已复制检测报告链接", "Copied report link"));
    } catch {
      toast.error(tr("复制失败", "Copy failed"));
    }
  };

  return (
    <div className="grid gap-2.5">
      <ToolCard
        title={tr("VynIP 2.0 独立纯净度与属性体检", "VynIP 2.0 Purity Score & Attributes")}
      >
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border/60 pb-3">
          <div className="flex flex-wrap items-center gap-4">
            {r.score.scorable && r.score.purityScore !== null ? (
              <div className="flex items-baseline gap-1.5">
                <span className={`text-3xl font-bold tabular-nums ${riskColor(r.score.riskLevel)}`}>
                  {r.score.purityScore}
                </span>
                <span className="text-xs text-muted-foreground">/ 100</span>
              </div>
            ) : (
              <span className="text-lg font-semibold text-amber-600 dark:text-amber-400">
                {tr("暂无法评分", "Unscorable")}
              </span>
            )}
            <div className="flex flex-wrap items-center gap-1.5">
              <Badge variant={r.score.status === "complete" ? "default" : "secondary"}>
                {scoreStatusLabel(r.score.status)}
              </Badge>
              {r.score.scorable && r.score.grade && (
                <Badge variant="secondary" className="font-semibold">
                  {tr("等级", "Grade")} {r.score.grade}
                </Badge>
              )}
              {r.score.scorable && r.score.riskScore !== null && (
                <Badge variant="outline">
                  {tr("风险", "Risk")} {r.score.riskScore}%
                </Badge>
              )}
              <Badge variant="outline">
                {tr("置信度", "Confidence")}: {confidenceLabel(r.score.confidence)}
              </Badge>
              <Badge variant="outline">
                {originLabel(r.attributes.origin.classification)}
              </Badge>
              <Badge variant="outline">
                {ispAttrLabel(r.attributes.ispAttribute.classification)}
              </Badge>
              <Badge variant="outline">
                {usageLabel(r.attributes.usageType)}
              </Badge>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            <Button size="sm" variant="outline" onClick={exportMarkdown}>
              <FileText className="size-3.5" />
              {tr("导出报告", "Export MD")}
            </Button>
            <Button size="sm" variant="outline" onClick={exportSafe}>
              <Download className="size-3.5" />
              JSON
            </Button>
            <Button size="sm" variant="outline" onClick={copyShareUrl}>
              <Share2 className="size-3.5" />
              {tr("分享", "Share")}
            </Button>
            <Button size="sm" variant="outline" asChild>
              <Link to="/tools/batch">
                <Layers className="size-3.5" />
                {tr("批量体检", "Batch")}
              </Link>
            </Button>
          </div>
        </div>

        {/* Data completeness & confidence metadata strip */}
        <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 rounded-lg bg-muted/40 px-3 py-1.5 text-[11px] text-muted-foreground">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
            <span>
              {tr("有效数据源", "Valid Sources")}:{" "}
              <strong className="text-foreground">
                {r.score.validSourceCount}/{r.score.totalSourceCount}
              </strong>{" "}
              ({r.score.completionRate}%)
            </span>
            <span>
              {tr("维度完整度", "Data Completeness")}:{" "}
              <strong className="text-foreground">
                {r.score.checkedDimensions}/{r.score.totalDimensions}
              </strong>{" "}
              ({r.score.dataCompleteness}%)
            </span>
            <span>
              {tr("评分置信度", "Confidence")}:{" "}
              <strong className="text-foreground">{confidenceLabel(r.score.confidence)}</strong>
            </span>
          </div>
          <span className="tabular-nums">
            {tr("更新时间", "Updated")}: {new Date(r.checkedAt).toLocaleString()}
          </span>
        </div>

        {/* Structured attribute cards */}
        <div className="mt-3 grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
          <div className="rounded-lg bg-muted/50 p-2.5">
            <div className="text-[11px] text-muted-foreground">
              {tr("原生 / 广播分析", "Native vs Broadcast")}
            </div>
            <div className="mt-0.5 text-sm font-semibold">
              {originLabel(r.attributes.origin.classification)}
            </div>
            <div className="mt-1 text-[11px] leading-snug text-muted-foreground">
              {r.attributes.origin.basis}
            </div>
          </div>
          <div className="rounded-lg bg-muted/50 p-2.5">
            <div className="text-[11px] text-muted-foreground">
              {tr("单 / 双 ISP 分析", "Single vs Dual ISP")}
            </div>
            <div className="mt-0.5 text-sm font-semibold">
              {ispAttrLabel(r.attributes.ispAttribute.classification)}
            </div>
            <div className="mt-1 text-[11px] leading-snug text-muted-foreground">
              {r.attributes.ispAttribute.basis}
            </div>
          </div>
          <div className="rounded-lg bg-muted/50 p-2.5">
            <div className="text-[11px] text-muted-foreground">
              {tr("网络用途类型", "Network Usage Type")}
            </div>
            <div className="mt-0.5 text-sm font-semibold">
              {usageLabel(r.attributes.usageType)}
            </div>
            <div className="mt-1 text-[11px] leading-snug text-muted-foreground">
              {r.attributes.usageBasis}
            </div>
          </div>
          <div className="rounded-lg bg-muted/50 p-2.5">
            <div className="text-[11px] text-muted-foreground">
              {tr("RIR / 网段 / 反向解析", "RIR / CIDR / PTR")}
            </div>
            <div className="mt-0.5 truncate text-sm font-semibold">
              {r.network.rir || "—"} · {r.network.cidr || "—"}
            </div>
            <div className="mt-1 truncate text-[11px] text-muted-foreground" title={r.network.ptr}>
              PTR: {r.network.ptr || tr("无 PTR 记录", "No PTR")}
            </div>
          </div>
        </div>

        {/* 8-dimension verification matrix */}
        {Array.isArray(r.checks) && r.checks.length > 0 && (
          <div className="mt-3 grid gap-1.5 sm:grid-cols-2 lg:grid-cols-4">
            {r.checks.map((item) => (
              <div
                key={item.id}
                className="flex flex-col justify-between gap-1 rounded-lg border border-border/50 bg-background/60 px-2.5 py-2 text-[11px]"
                title={item.detail}
              >
                <div className="flex items-center justify-between gap-1">
                  <span className="font-medium text-foreground">{item.label}</span>
                  {checkStatusBadge(item.status)}
                </div>
                <span className="truncate text-muted-foreground">{item.detail}</span>
              </div>
            ))}
          </div>
        )}

        {/* Transparent scoring breakdown */}
        <div className="mt-3 rounded-lg border border-border/60 p-3">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-semibold">
            <span className="flex items-center gap-1.5">
              {r.score.scorable && r.score.factors.length === 0 ? (
                <ShieldCheck className="size-4 text-emerald-500" />
              ) : (
                <ShieldAlert className="size-4 text-amber-500" />
              )}
              {tr("评分计算依据（仅基于已核验证据，缺失项不视为正常）", "Transparent Score Factors (Verified Evidence Only)")}
            </span>
            <span className="font-normal text-muted-foreground">
              {r.score.methodologyVersion}
            </span>
          </div>
          {!r.score.scorable ? (
            <p className="mt-1.5 text-xs text-amber-600 dark:text-amber-400">
              {r.score.unscorableReason}
            </p>
          ) : r.score.factors.length === 0 ? (
            <p className="mt-1.5 text-xs text-muted-foreground">
              {r.score.status === "partial"
                ? tr(
                    "已核验维度中未发现风险扣分项，但部分维度数据不足或暂不可用，结果仅供参考。",
                    "No risk factors found in verified dimensions, though some checks were partial or unavailable.",
                  )
                : tr(
                    "所有已核验公开数据源中均未观测到 Tor、VPN/代理、数据中心、DNSBL 命中或 RPKI 无效等扣分项。",
                    "No Tor, VPN/proxy, datacenter, DNSBL listing, or RPKI invalid signals were observed across verified sources.",
                  )}
            </p>
          ) : (
            <div className="mt-2 grid gap-1.5">
              {r.score.factors.map((f) => (
                <div
                  key={f.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded bg-muted/40 px-2.5 py-1.5 text-xs"
                >
                  <div className="min-w-0">
                    <span className="font-medium">{f.label}</span>
                    <span className="ml-2 text-muted-foreground">{f.basis}</span>
                  </div>
                  <div className="flex shrink-0 items-center gap-2">
                    <Badge variant="outline" className="text-[10px]">
                      {f.source}
                    </Badge>
                    <span className="font-mono font-semibold text-rose-600 dark:text-rose-400">
                      {f.impact}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </ToolCard>

      {/* Multi-source GeoIP cross-check + 6x DNSBL side-by-side */}
      <div className="grid gap-2.5 lg:grid-cols-2">
        <ToolCard
          title={tr(
            `多数据源地理交叉核验（${r.location.agreement === "unanimous" ? "各库一致" : r.location.agreement === "divergent" ? "存在分歧" : "单源"}）`,
            `Multi-Source GeoIP Cross-Check (${r.location.agreement})`,
          )}
        >
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-border/60 text-muted-foreground">
                  <th className="py-1.5 pr-2 font-medium">{tr("数据源", "Source")}</th>
                  <th className="py-1.5 pr-2 font-medium">{tr("国家 / 地区", "Location")}</th>
                  <th className="py-1.5 font-medium">ASN / ISP</th>
                </tr>
              </thead>
              <tbody>
                {r.location.sources.map((s) => (
                  <tr key={s.source} className="border-b border-border/30 last:border-0">
                    <td className="py-1.5 pr-2 font-medium whitespace-nowrap">{s.source}</td>
                    <td className="py-1.5 pr-2">
                      <span className="inline-flex items-center gap-1.5">
                        {s.countryCode && <CountryFlag code={s.countryCode} />}
                        <span>
                          {[s.country, s.region, s.city].filter(Boolean).join(" · ") || "—"}
                        </span>
                      </span>
                    </td>
                    <td className="py-1.5 text-muted-foreground">
                      {s.asn ? `AS${s.asn} ` : ""}
                      {s.isp || s.org || "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </ToolCard>

        <ToolCard
          title={tr(
            `DNSBL 黑名单检测（命中 ${r.dnsbl.listedCount} / 已核验 ${r.dnsbl.checked}）`,
            `DNSBL Blocklists (${r.dnsbl.listedCount} listed / ${r.dnsbl.checked} checked)`,
          )}
        >
          {!r.dnsbl.supported ? (
            <p className="text-xs text-muted-foreground">
              {r.dnsbl.note || tr("当前地址类型不支持传统 IPv4 DNSBL 列表", "DNSBL applies primarily to IPv4 addresses")}
            </p>
          ) : (
            <div className="grid grid-cols-2 gap-1.5 sm:grid-cols-3">
              {r.dnsbl.results.map((item) => (
                <div
                  key={item.id}
                  className="flex items-center justify-between gap-1.5 rounded-lg bg-muted/50 px-2.5 py-2 text-xs"
                  title={item.zone}
                >
                  <span className="truncate font-medium">{item.name}</span>
                  {item.status === "clean" ? (
                    <span className="inline-flex shrink-0 items-center gap-0.5 text-emerald-600 dark:text-emerald-400">
                      <CheckCircle2 className="size-3.5" />
                      {tr("正常", "Clean")}
                    </span>
                  ) : item.status === "listed" ? (
                    <span className="inline-flex shrink-0 items-center gap-0.5 font-semibold text-rose-600 dark:text-rose-400">
                      <XCircle className="size-3.5" />
                      {tr("命中", "Listed")}
                    </span>
                  ) : (
                    <span className="shrink-0 text-[11px] text-muted-foreground">
                      {tr("受限/不可用", "N/A")}
                    </span>
                  )}
                </div>
              ))}
            </div>
          )}
          {/* Source latency pills */}
          <div className="mt-3 flex flex-wrap gap-1.5 border-t border-border/50 pt-2">
            {r.sources.map((s) => (
              <span
                key={s.id}
                className="inline-flex items-center gap-1 rounded bg-muted/60 px-1.5 py-0.5 text-[10px] text-muted-foreground"
              >
                <span
                  className={`size-1.5 rounded-full ${s.ok ? "bg-emerald-500" : "bg-amber-500"}`}
                />
                {s.label} ({s.latencyMs}ms)
              </span>
            ))}
          </div>
        </ToolCard>
      </div>
    </div>
  );
}
