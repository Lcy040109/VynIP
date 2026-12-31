import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { CountryFlag } from "@/components/country-flag";
import { IpText, PageHeading, Pending, ToolCard } from "@/components/toolkit";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { probe, trace } from "@/lib/network";
import { tr } from "@/lib/tr";
import { extendedAiPlatforms, type ExtendedAiPlatform } from "@/views/ai/extended-platforms";
import { getGeo } from "@/views/home/api";
import { getStatus } from "@/views/status/api";
import { useQueries } from "@tanstack/react-query";
import { AlertTriangle, CheckCircle2, ExternalLink, RefreshCw, XCircle } from "lucide-react";

interface AiCheckResult {
  reachable: boolean;
  latencyMs: number | null;
  exitIp?: string;
  countryCode?: string;
  country?: string;
  colo?: string;
}

async function runSingleAiCheck(
  item: ExtendedAiPlatform,
  signal: AbortSignal,
): Promise<AiCheckResult> {
  let exitIp: string | undefined;
  let countryCode: string | undefined;
  let country: string | undefined;
  let colo: string | undefined;

  if (item.traceDomain) {
    try {
      const trRes = await trace(item.traceDomain, AbortSignal.any([signal, AbortSignal.timeout(4000)]));
      exitIp = trRes.ip;
      countryCode = trRes.country_code;
      colo = trRes.colo;
      if (exitIp && !countryCode) {
        const g = await getGeo(exitIp, signal, 4000).catch(() => null);
        countryCode = g?.country_code;
        country = g?.country;
      }
    } catch {
      // Fall through to generic browser reachability probe
    }
  }

  const ms = await probe(item.probeUrl, AbortSignal.any([signal, AbortSignal.timeout(4500)]));
  const reachable = ms >= 0 || Boolean(exitIp);
  return {
    reachable,
    latencyMs: ms >= 0 ? ms : null,
    exitIp,
    countryCode,
    country,
    colo,
  };
}

export default function AiSuitePage() {
  const [runId, setRunId] = useState(0);

  useEffect(() => {
    document.title = `${tr("AI 专项检测中心", "AI Diagnostics Center")} · VynIP`;
  }, []);

  const probeQueries = useQueries({
    queries: extendedAiPlatforms.map((platform) => ({
      queryKey: ["vynip-ai-14", platform.id, runId],
      staleTime: 60_000,
      retry: false,
      queryFn: ({ signal }: { signal: AbortSignal }) =>
        runSingleAiCheck(platform, signal),
    })),
  });

  const uniqueStatusIds = [
    ...new Set(extendedAiPlatforms.map((p) => p.statusId).filter(Boolean)),
  ] as string[];

  const statusQueries = useQueries({
    queries: uniqueStatusIds.map((id) => ({
      queryKey: ["service-status", id],
      staleTime: 60_000,
      retry: false,
      queryFn: ({ signal }: { signal: AbortSignal }) => getStatus(id, signal),
    })),
  });

  const statusById = new Map(
    uniqueStatusIds.map((id, idx) => [id, statusQueries[idx]?.data]),
  );

  const reachableCount = probeQueries.filter((q) => q.data?.reachable).length;
  const settledCount = probeQueries.filter((q) => !q.isPending).length;

  return (
    <div className="grid gap-3">
      <PageHeading
        title={tr("AI 专项检测中心（14 平台）", "AI Diagnostics Center (14 Platforms)")}
        description={tr(
          "直接从您的浏览器发起网络连通性、延迟与出口探测，并实时联动各平台官方服务状态。",
          "Measures browser network reachability, latency, and observed exit IPs directly from your device alongside live official service statuses.",
        )}
      />

      <Alert>
        <AlertTriangle className="size-4" />
        <AlertDescription className="text-xs leading-relaxed">
          {tr(
            "重要说明：本检测严格区分「浏览器网络可访问性」「官方服务状态」「官方开放地区」与「账号资格」。网络连通仅代表当前链路可到达目标站点，不构成账号不被风控、封禁或免验证的承诺。",
            "Notice: This check separates Browser Network Reachability, Official Service Status, Official Region Support, and Account Eligibility. Reachability does not guarantee account eligibility or prevent verification/bans.",
          )}
        </AlertDescription>
      </Alert>

      <ToolCard
        title={tr(
          `检测概览：${reachableCount} / ${extendedAiPlatforms.length} 可达（已完成 ${settledCount}/${extendedAiPlatforms.length}）`,
          `Overview: ${reachableCount} / ${extendedAiPlatforms.length} Reachable (${settledCount}/${extendedAiPlatforms.length} checked)`,
        )}
      >
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap gap-1.5">
            <Button size="sm" variant="outline" asChild>
              <Link to="/unlock/gpt">
                ChatGPT {tr("深度专项", "Deep Check")}
                <ExternalLink className="size-3.5" />
              </Link>
            </Button>
            <Button size="sm" variant="outline" asChild>
              <Link to="/unlock/claude">
                Claude {tr("深度专项", "Deep Check")}
                <ExternalLink className="size-3.5" />
              </Link>
            </Button>
            <Button size="sm" variant="outline" asChild>
              <Link to="/status?group=AI">
                {tr("全部 AI 官方状态", "All AI Status")}
              </Link>
            </Button>
            <Button size="sm" variant="outline" asChild>
              <Link to="/leak/dns">
                {tr("DNS 泄漏检测", "DNS Leak")}
              </Link>
            </Button>
          </div>
          <Button size="sm" onClick={() => setRunId((n) => n + 1)}>
            <RefreshCw className="size-3.5" />
            {tr("重新检测", "Re-test")}
          </Button>
        </div>

        <div className="grid gap-2 sm:grid-cols-2">
          {extendedAiPlatforms.map((platform, idx) => {
            const q = probeQueries[idx];
            const res = q?.data;
            const svc = platform.statusId ? statusById.get(platform.statusId) : undefined;
            const ind = svc?.status?.indicator;

            return (
              <div
                key={platform.id}
                className="flex flex-col justify-between gap-2 rounded-xl border border-border/60 bg-muted/30 p-3"
              >
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <div className="flex items-center gap-1.5 font-semibold text-sm">
                      <span>{platform.name}</span>
                      <Badge variant="outline" className="text-[10px]">
                        {platform.domain}
                      </Badge>
                    </div>
                    <p className="mt-1 text-[11px] text-muted-foreground">
                      {tr(platform.regionPolicyNoteZh, platform.regionPolicyNoteEn)}
                    </p>
                  </div>
                  <div className="shrink-0 text-right">
                    {q?.isPending ? (
                      <span className="text-xs text-muted-foreground">
                        <Pending>{tr("检测中", "Testing")}</Pending>
                      </span>
                    ) : res?.reachable ? (
                      <span className="inline-flex items-center gap-1 text-xs font-semibold text-emerald-600 dark:text-emerald-400">
                        <CheckCircle2 className="size-3.5" />
                        {res.latencyMs != null ? `${res.latencyMs} ms` : tr("可达", "Reachable")}
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 text-xs font-semibold text-rose-600 dark:text-rose-400">
                        <XCircle className="size-3.5" />
                        {tr("不可达", "Unreachable")}
                      </span>
                    )}
                  </div>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border/40 pt-2 text-[11px]">
                  <div className="flex flex-wrap items-center gap-2 text-muted-foreground">
                    {res?.exitIp ? (
                      <span className="inline-flex items-center gap-1">
                        {res.countryCode && <CountryFlag code={res.countryCode} />}
                        <IpText ip={res.exitIp} />
                        {res.colo && <span>({res.colo})</span>}
                      </span>
                    ) : (
                      <span>{tr("出口 IP 需依赖边缘 Trace", "Exit IP via trace N/A")}</span>
                    )}
                  </div>
                  <div className="flex items-center gap-1.5">
                    {ind && (
                      <Badge
                        variant={ind === "none" ? "secondary" : "destructive"}
                        className="text-[10px]"
                      >
                        {ind === "none"
                          ? tr("官方正常", "Official OK")
                          : `${tr("官方异常", "Official")} (${ind})`}
                      </Badge>
                    )}
                    {platform.dedicatedRoute && (
                      <Link
                        to={platform.dedicatedRoute}
                        className="text-primary hover:underline"
                      >
                        {tr("专项详情 →", "Details →")}
                      </Link>
                    )}
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      </ToolCard>
    </div>
  );
}
