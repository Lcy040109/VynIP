import { useEffect, useState } from "react";
import { IpText, PageHeading, Pending, ToolCard } from "@/components/toolkit";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { probe, trace } from "@/lib/network";
import { tr } from "@/lib/tr";
import { getBrowserIp } from "@/views/home/api";
import { CheckCircle2, Cloud, Globe, RefreshCw, Tv, XCircle } from "lucide-react";

interface StreamTarget {
  id: string;
  name: string;
  url: string;
  noteZh: string;
  noteEn: string;
}

const STREAMING_TARGETS: StreamTarget[] = [
  { id: "netflix", name: "Netflix", url: "https://www.netflix.com/favicon.ico", noteZh: "网络可达不代表解锁全部非自制片库", noteEn: "Reachability ≠ full regional catalog unlock" },
  { id: "disney", name: "Disney+", url: "https://www.disneyplus.com/favicon.ico", noteZh: "需支持地区原生/干净出口", noteEn: "Requires supported regional exit" },
  { id: "youtube", name: "YouTube", url: "https://www.youtube.com/favicon.ico", noteZh: "全球访问及 Premium 区域以出口为准", noteEn: "Access and Premium region depend on exit" },
  { id: "tiktok", name: "TikTok", url: "https://www.tiktok.com/favicon.ico", noteZh: "香港/中国大陆/印度受区域限制", noteEn: "Restricted in CN/HK/IN" },
  { id: "spotify", name: "Spotify", url: "https://open.spotify.com/favicon.ico", noteZh: "支持全球大部分地区", noteEn: "Available globally in most regions" },
  { id: "prime", name: "Prime Video", url: "https://www.primevideo.com/favicon.ico", noteZh: "对机房/VPN IP 限制较严", noteEn: "Strict datacenter/VPN checks" },
  { id: "max", name: "Max (HBO)", url: "https://www.max.com/favicon.ico", noteZh: "限美/欧/亚太部分已上线地区", noteEn: "Available in select launch countries" },
  { id: "twitch", name: "Twitch", url: "https://www.twitch.tv/favicon.ico", noteZh: "全球直播流媒体网络可达性", noteEn: "Global live streaming reachability" },
];

const CDN_TARGETS = [
  { id: "cloudflare", name: "Cloudflare", url: "https://www.cloudflare.com/cdn-cgi/trace" },
  { id: "fastly", name: "Fastly", url: "https://www.fastly.com/favicon.ico" },
  { id: "akamai", name: "Akamai", url: "https://www.akamai.com/favicon.ico" },
  { id: "cloudfront", name: "AWS CloudFront", url: "https://d1.awsstatic.com/favicon.ico" },
  { id: "vercel", name: "Vercel Edge", url: "https://vercel.com/favicon.ico" },
  { id: "aliyun", name: "AliCloud CDN", url: "https://www.aliyun.com/favicon.ico" },
];

function hasEui64Mac(ipv6: string): boolean {
  const lower = ipv6.toLowerCase();
  return lower.includes("ff:fe");
}

export default function NetworkSuitePage() {
  const [busy, setBusy] = useState(true);
  const [runKey, setRunKey] = useState(0);
  const [streaming, setStreaming] = useState<Record<string, { ok: boolean; ms: number | null }>>({});
  const [cfTrace, setCfTrace] = useState<Record<string, string> | null>(null);
  const [cdns, setCdns] = useState<{ id: string; name: string; ok: boolean; ms: number | null }[]>([]);
  const [ipv4, setIpv4] = useState<string | null>(null);
  const [ipv6, setIpv6] = useState<string | null>(null);
  const [v6Checked, setV6Checked] = useState(false);

  const runAll = () => {
    setBusy(true);
    setRunKey((k) => k + 1);
  };

  useEffect(() => {
    let active = true;
    const controller = new AbortController();
    const signal = controller.signal;
    const execute = async () => {
      try {
        const [streamRes, cdnRes, cfRes, v4Res, v6Res] = await Promise.all([
          Promise.all(
            STREAMING_TARGETS.map(async (item) => {
              const ms = await probe(item.url, AbortSignal.any([signal, AbortSignal.timeout(4500)]));
              return [item.id, { ok: ms >= 0, ms: ms >= 0 ? ms : null }] as const;
            }),
          ),
          Promise.all(
            CDN_TARGETS.map(async (item) => {
              const ms = await probe(item.url, AbortSignal.any([signal, AbortSignal.timeout(4500)]));
              return { id: item.id, name: item.name, ok: ms >= 0, ms: ms >= 0 ? ms : null };
            }),
          ),
          fetch("https://www.cloudflare.com/cdn-cgi/trace", {
            cache: "no-store",
            signal: AbortSignal.timeout(4500),
          })
            .then((r) => (r.ok ? r.text() : ""))
            .then((text) => {
              const map: Record<string, string> = {};
              for (const line of text.split("\n")) {
                const idx = line.indexOf("=");
                if (idx > 0) map[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
              }
              return Object.keys(map).length ? map : null;
            })
            .catch(async () => {
              const tRes = await trace("www.cloudflare.com", signal).catch(() => null);
              return tRes ? { ip: tRes.ip, colo: tRes.colo ?? "", loc: tRes.country_code ?? "" } : null;
            }),
          getBrowserIp(4, signal).then((r) => r.ip).catch(() => null),
          getBrowserIp(6, signal).then((r) => r.ip).catch(() => null),
        ]);
        if (!active) return;
        setStreaming(Object.fromEntries(streamRes));
        setCdns(cdnRes);
        setCfTrace(cfRes);
        setIpv4(v4Res);
        setIpv6(v6Res);
        setV6Checked(true);
      } finally {
        if (active) setBusy(false);
      }
    };
    void execute();
    return () => {
      active = false;
      controller.abort();
    };
  }, [runKey]);

  return (
    <div className="grid gap-3">
      <PageHeading
        title={tr("流媒体可达性、CDN 边缘与 IPv6 综合诊断", "Streaming, CDN Radar & IPv6 Readiness")}
        description={tr(
          "全部探测均从您的浏览器真实网络直接发起，准确反映当前出口对主流流媒体、CDN 边缘节点与 IPv6 双栈的支持情况。",
          "All probes run directly from your browser to verify real streaming reachability, CDN edge latency, Cloudflare trace, and IPv6 readiness.",
        )}
      />

      <div className="flex justify-end">
        <Button size="sm" disabled={busy} onClick={runAll}>
          <RefreshCw className={`size-3.5 ${busy ? "animate-spin" : ""}`} />
          {busy ? <Pending>{tr("检测中…", "Testing…")}</Pending> : tr("重新检测", "Re-test All")}
        </Button>
      </div>

      {/* Streaming reachability */}
      <ToolCard title={tr("主流流媒体网络可用性", "Streaming Network Availability")}>
        <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
          {STREAMING_TARGETS.map((item) => {
            const st = streaming[item.id];
            return (
              <div
                key={item.id}
                className="flex flex-col justify-between gap-1.5 rounded-xl bg-muted/40 p-2.5 text-xs"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="inline-flex items-center gap-1.5 font-semibold">
                    <Tv className="size-3.5 text-primary" />
                    {item.name}
                  </span>
                  {!st ? (
                    <span className="text-muted-foreground">…</span>
                  ) : st.ok ? (
                    <span className="inline-flex items-center gap-1 font-mono text-emerald-600 dark:text-emerald-400">
                      <CheckCircle2 className="size-3.5" />
                      {st.ms} ms
                    </span>
                  ) : (
                    <span className="inline-flex items-center gap-1 text-rose-600 dark:text-rose-400">
                      <XCircle className="size-3.5" />
                      {tr("不可达", "Blocked")}
                    </span>
                  )}
                </div>
                <div className="text-[10px] text-muted-foreground">
                  {tr(item.noteZh, item.noteEn)}
                </div>
              </div>
            );
          })}
        </div>
      </ToolCard>

      {/* Cloudflare & CDN Radar */}
      <ToolCard title={tr("Cloudflare 网络与 CDN 节点雷达", "Cloudflare Network & CDN Edge Radar")}>
        {cfTrace && (
          <div className="mb-3 grid gap-2 rounded-xl border border-border/60 bg-muted/30 p-3 text-xs sm:grid-cols-3 lg:grid-cols-6">
            <div>
              <div className="text-muted-foreground">{tr("接入节点 (Colo)", "Edge Colo")}</div>
              <div className="mt-0.5 font-mono font-semibold text-primary">{cfTrace.colo || "—"}</div>
            </div>
            <div>
              <div className="text-muted-foreground">{tr("观测出口 IP", "Observed IP")}</div>
              <div className="mt-0.5 font-mono">{cfTrace.ip ? <IpText ip={cfTrace.ip} /> : "—"}</div>
            </div>
            <div>
              <div className="text-muted-foreground">{tr("协议 / TLS", "HTTP / TLS")}</div>
              <div className="mt-0.5 font-mono">
                {cfTrace.http || "—"} · {cfTrace.tls || "—"}
              </div>
            </div>
            <div>
              <div className="text-muted-foreground">WARP</div>
              <div className="mt-0.5 font-mono">{cfTrace.warp || "off"}</div>
            </div>
            <div>
              <div className="text-muted-foreground">SNI / KEX</div>
              <div className="mt-0.5 truncate font-mono" title={`${cfTrace.sni} / ${cfTrace.kex}`}>
                {cfTrace.sni || "—"} · {cfTrace.kex || "—"}
              </div>
            </div>
            <div>
              <div className="text-muted-foreground">{tr("边缘地区", "Loc")}</div>
              <div className="mt-0.5 font-mono">{cfTrace.loc || "—"}</div>
            </div>
          </div>
        )}
        <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
          {cdns.map((c) => (
            <div
              key={c.id}
              className="flex items-center justify-between rounded-lg bg-muted/40 px-3 py-2 text-xs"
            >
              <span className="inline-flex items-center gap-1.5 font-medium">
                <Cloud className="size-3.5 text-primary" />
                {c.name}
              </span>
              <span className="font-mono font-semibold tabular-nums">
                {c.ok && c.ms != null ? `${c.ms} ms` : tr("不可达", "Unreachable")}
              </span>
            </div>
          ))}
        </div>
      </ToolCard>

      {/* IPv6 Dual-Stack Readiness */}
      <ToolCard title={tr("IPv6 双栈可用性与 EUI-64 隐私自检", "IPv6 Dual-Stack & EUI-64 Check")}>
        <div className="grid gap-2.5 sm:grid-cols-3">
          <div className="rounded-xl bg-muted/40 p-3 text-xs">
            <div className="text-muted-foreground">IPv4 {tr("公网连通", "Public Exit")}</div>
            <div className="mt-1 font-mono text-sm font-semibold">
              {ipv4 ? <IpText ip={ipv4} /> : v6Checked ? tr("未检测到 IPv4", "Not detected") : "…"}
            </div>
          </div>
          <div className="rounded-xl bg-muted/40 p-3 text-xs">
            <div className="text-muted-foreground">IPv6 {tr("公网连通", "Public Exit")}</div>
            <div className="mt-1 font-mono text-sm font-semibold break-all">
              {ipv6 ? <IpText ip={ipv6} /> : v6Checked ? tr("未检测到公网 IPv6", "No public IPv6") : "…"}
            </div>
          </div>
          <div className="rounded-xl bg-muted/40 p-3 text-xs">
            <div className="text-muted-foreground">{tr("双栈结论与隐私", "Stack & Privacy")}</div>
            <div className="mt-1 flex flex-wrap items-center gap-1.5">
              <Badge variant={ipv4 && ipv6 ? "default" : "secondary"}>
                <Globe className="mr-1 size-3" />
                {ipv4 && ipv6
                  ? tr("IPv4 + IPv6 双栈可用", "Dual-Stack Ready")
                  : ipv4
                    ? tr("仅 IPv4", "IPv4 Only")
                    : ipv6
                      ? tr("仅 IPv6", "IPv6 Only")
                      : tr("探测中", "Probing")}
              </Badge>
              {ipv6 && hasEui64Mac(ipv6) && (
                <Badge variant="destructive">
                  {tr("检测到 EUI-64 (ff:fe) MAC 特征", "EUI-64 (ff:fe) MAC pattern")}
                </Badge>
              )}
            </div>
          </div>
        </div>
      </ToolCard>
    </div>
  );
}
