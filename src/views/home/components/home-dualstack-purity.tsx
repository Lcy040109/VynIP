import { Link } from "react-router-dom";
import { IpText, Pending } from "@/components/toolkit";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { UnderlineHover } from "@/components/underline-hover";
import { tr } from "@/lib/tr";
import { getBrowserIp } from "@/views/home/api";
import { getIpCheckup } from "@/views/ip/checkup-api";
import { useQuery } from "@tanstack/react-query";
import { Globe, ShieldAlert, ShieldCheck } from "lucide-react";

export function HomeDualStackPurity({ primaryIp }: { primaryIp?: string }) {
  const v4Query = useQuery({
    queryKey: ["vynip-home-v4"],
    staleTime: 60_000,
    retry: false,
    queryFn: ({ signal }) => getBrowserIp(4, signal),
  });

  const v6Query = useQuery({
    queryKey: ["vynip-home-v6"],
    staleTime: 60_000,
    retry: false,
    queryFn: ({ signal }) => getBrowserIp(6, signal),
  });

  const inspectIp = primaryIp || v4Query.data?.ip || v6Query.data?.ip || "";
  const checkupQuery = useQuery({
    queryKey: ["vynip-checkup", inspectIp],
    enabled: Boolean(inspectIp),
    staleTime: 120_000,
    retry: false,
    queryFn: ({ signal }) => getIpCheckup(inspectIp, signal),
  });

  const report = checkupQuery.data;

  return (
    <div className="grid gap-2.5 md:grid-cols-2">
      {/* Section 3: IPv4 & IPv6 Dual-Stack Summary */}
      <Card>
        <CardHeader>
          <div className="flex items-center justify-between gap-2">
            <CardTitle className="flex items-center gap-1.5 text-sm">
              <Globe className="size-4 text-primary" />
              {tr("IPv4 与 IPv6 双栈出口", "IPv4 & IPv6 Dual-Stack")}
            </CardTitle>
            <UnderlineHover asChild>
              <Link
                to="/tools/suite"
                className="text-[0.78rem] text-muted-foreground"
              >
                {tr("详细检测 →", "Details →")}
              </Link>
            </UnderlineHover>
          </div>
        </CardHeader>
        <CardContent className="grid gap-2 text-xs">
          <div className="flex items-center justify-between gap-2 rounded-lg bg-muted/50 px-3 py-2">
            <span className="font-medium text-muted-foreground">IPv4</span>
            <span className="font-mono font-semibold">
              {v4Query.isPending ? (
                <Pending>{tr("探测中", "Probing")}</Pending>
              ) : v4Query.data?.ip ? (
                <IpText ip={v4Query.data.ip} />
              ) : (
                <span className="text-muted-foreground">{tr("未检测到", "Not detected")}</span>
              )}
            </span>
          </div>
          <div className="flex items-center justify-between gap-2 rounded-lg bg-muted/50 px-3 py-2">
            <span className="font-medium text-muted-foreground">IPv6</span>
            <span className="truncate font-mono font-semibold">
              {v6Query.isPending ? (
                <Pending>{tr("探测中", "Probing")}</Pending>
              ) : v6Query.data?.ip ? (
                <IpText ip={v6Query.data.ip} />
              ) : (
                <span className="text-muted-foreground">{tr("当前网络未开启公网 IPv6", "No public IPv6")}</span>
              )}
            </span>
          </div>
        </CardContent>
      </Card>

      {/* Section 4: IP Purity & Risk Summary */}
      <Card>
        <CardHeader>
          <div className="flex items-center justify-between gap-2">
            <CardTitle className="flex items-center gap-1.5 text-sm">
              {report && report.score.riskScore > 40 ? (
                <ShieldAlert className="size-4 text-amber-500" />
              ) : (
                <ShieldCheck className="size-4 text-primary" />
              )}
              {tr("IP 纯净度与综合风险", "IP Purity & Risk Summary")}
            </CardTitle>
            {inspectIp && (
              <UnderlineHover asChild>
                <Link
                  to={`/ip/${encodeURIComponent(inspectIp)}`}
                  className="text-[0.78rem] text-muted-foreground"
                >
                  {tr("完整体检报告 →", "Full Report →")}
                </Link>
              </UnderlineHover>
            )}
          </div>
        </CardHeader>
        <CardContent className="text-xs">
          {!inspectIp || checkupQuery.isPending ? (
            <div className="py-3 text-muted-foreground">
              <Pending>{tr("正在聚合多源纯净度、RDAP 与 6 源 DNSBL…", "Evaluating multi-source purity, RDAP & 6x DNSBL…")}</Pending>
            </div>
          ) : report ? (
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-baseline gap-1.5">
                <span className="text-2xl font-bold tabular-nums text-primary">
                  {report.score.purityScore}
                </span>
                <span className="text-muted-foreground">
                  / 100 · {tr("等级", "Grade")} {report.score.grade}
                </span>
              </div>
              <div className="flex flex-wrap gap-1.5">
                <Badge variant="outline">
                  {tr("风险", "Risk")} {report.score.riskScore}%
                </Badge>
                <Badge variant="secondary">
                  {report.attributes.origin.classification === "native"
                    ? tr("原生 IP", "Native")
                    : report.attributes.origin.classification === "broadcast"
                      ? tr("广播 IP", "Broadcast")
                      : tr("属性待核验", "Unverified")}
                </Badge>
                <Badge variant="outline">
                  DNSBL {report.dnsbl.listedCount}/{report.dnsbl.checked}
                </Badge>
              </div>
            </div>
          ) : (
            <div className="py-2 text-muted-foreground">
              {tr("暂未获取多源体检数据，可点击上方输入框手动查询任意 IP。", "Enter an IP above for a full checkup.")}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
