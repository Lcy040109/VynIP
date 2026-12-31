import { Link } from "react-router-dom";
import { SiteLogo } from "@/components/site-logo";
import { Card, CardContent } from "@/components/ui/card";
import { t } from "@/i18n";
import { tr } from "@/lib/tr";
import {
  Activity,
  FileSearch,
  Fingerprint,
  Gauge,
  Globe,
  Layers,
  LockKeyholeOpen,
  Network,
  Radar,
  Route,
  Search,
  Server,
  ShieldAlert,
  Sparkles,
  Tv,
  Webcam,
} from "lucide-react";

const tileClass =
  "flex min-w-0 flex-col items-center gap-2 rounded-[12px] border border-transparent px-1.5 pt-3 pb-2.5 text-center text-[12px] leading-[1.35] text-foreground no-underline transition-[background-color,border-color] duration-150 ease-[ease] hover:border-[color-mix(in_srgb,var(--primary)_24%,transparent)] hover:bg-[color-mix(in_srgb,var(--primary)_14%,var(--card))] hover:text-primary hover:no-underline focus-visible:border-[color-mix(in_srgb,var(--primary)_24%,transparent)] focus-visible:bg-[color-mix(in_srgb,var(--primary)_14%,var(--card))] focus-visible:text-primary focus-visible:no-underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring active:border-[color-mix(in_srgb,var(--primary)_24%,transparent)] active:bg-[color-mix(in_srgb,var(--primary)_14%,var(--card))] active:text-primary active:no-underline";

/** Icon tint by tile position (1-based), mirroring the former nth-child rules. */
export function iconTone(position: number) {
  if (position === 2 || position === 3) return "bg-muted/70 text-primary";
  if (position % 3 === 0)
    return "bg-[color-mix(in_srgb,#69b49a_12%,var(--card))] text-[#428873]";
  if (position % 3 === 1)
    return "bg-[color-mix(in_srgb,#8caedf_12%,var(--card))] text-[#6989b5]";
  return "bg-[color-mix(in_srgb,#b59dc9_12%,var(--card))] text-[#9781ad]";
}

/** Flat directory of every tool; each opens in a new tab. */
export function HomeShortcuts() {
  const tools = [
    {
      path: "/ip",
      label: t("common.ipLookup"),
      description: t("home.ipDetectionNewTab"),
      icon: Search,
    },
    {
      path: "/leak/dns",
      label: t("navigation.dnsLeak"),
      description: t("dns.faq.whatTitle"),
      icon: ShieldAlert,
    },
    {
      path: "/leak/webrtc",
      label: t("navigation.webrtcLeak"),
      description: t("webrtc.whatIsAWebrtcLeak"),
      icon: Webcam,
    },
    {
      path: "/unlock/sites",
      label: t("navigation.unlockSites"),
      description: t("navigation.networkUnlock"),
      icon: LockKeyholeOpen,
    },
    {
      path: "/unlock/gpt",
      label: t("home.chatgptDiagnostics"),
      description: t("home.checkAiServiceResponsesAndNetworkExits"),
      icon: () => <SiteLogo website="https://chatgpt.com" className="size-6" />,
    },
    {
      path: "/unlock/claude",
      label: t("common.claudeChinaUserCheck"),
      description: t("home.inspectLanguageTimezoneDeviceSignalsExposedBrowser"),
      icon: () => <SiteLogo website="https://claude.ai" className="size-6" />,
    },
    {
      path: "/speedtest",
      label: t("navigation.speedtest"),
      description: t("navigation.speedtest"),
      icon: Gauge,
    },
    {
      path: "/whois",
      label: "WHOIS",
      description: t("pageHelp.lookUpRegistrationDetailsDomainIpAsnIncluding"),
      icon: FileSearch,
    },
    {
      path: "/ping",
      label: t("home.globalPing"),
      description: t("pageHelp.testLatencyPacketLossRegionsAroundWorldCompare"),
      icon: Radar,
    },
    {
      path: "/browser/fingerprint",
      label: t("common.browserFingerprint"),
      description: t("home.exploreFingerprintComponentsAndChanges"),
      icon: Fingerprint,
    },
    {
      path: "/browser/checks",
      label: t("common.consistency"),
      description: t("home.checkBrowserEnvironmentAndDeviceSignals"),
      icon: Globe,
    },
    {
      path: "/status",
      label: t("navigation.serviceStatus"),
      description: t("home.viewPlatformIncidentsAndServiceUpdates"),
      icon: Activity,
    },
    {
      path: "/tools/ai",
      label: tr("AI 14 平台检测", "AI 14 Platforms"),
      description: tr("ChatGPT / Codex / Claude / Gemini / Cursor / Copilot 等 14 平台专项检测", "14 AI platform diagnostics"),
      icon: Sparkles,
    },
    {
      path: "/tools/suite",
      label: tr("流媒体 / IPv6", "Streaming & IPv6"),
      description: tr("Netflix / Disney+ / YouTube、Cloudflare CDN 雷达与 IPv6 双栈测试", "Streaming, CDN radar & IPv6 test"),
      icon: Tv,
    },
    {
      path: "/tools/batch",
      label: tr("批量 IP 体检", "Batch IP Check"),
      description: tr("一次检测最多 20 个 IP 的纯净度、风险与 DNSBL 状态", "Batch check up to 20 IPs"),
      icon: Layers,
    },
    {
      path: "/tools/dns",
      label: tr("DNS 查询与测速", "DNS & Speed"),
      description: tr("DoH DNS 记录查询与公共 DNS 节点响应速度测试", "DoH DNS lookup & resolver speed test"),
      icon: Server,
    },
    {
      path: "/tools/trace",
      label: tr("路由追踪 / TCPing", "Trace & TCPing"),
      description: tr("全球 MTR 路由追踪与真实 TCP 端口握手延迟检测", "Global MTR traceroute & TCPing"),
      icon: Route,
    },
    {
      path: "/tools/asn",
      label: tr("ASN 查询", "ASN Lookup"),
      description: tr("查询 ASN 归属、IPv4/IPv6 宣告前缀与上下游邻居", "ASN holder, prefixes & BGP neighbors"),
      icon: Network,
    },
  ];
  return (
    // `data-plain-links`: the home page's hover-underline rule skips these tiles.
    <Card data-plain-links="">
      <CardContent>
        <nav
          aria-label={t("home.popularTools")}
          className="grid grid-cols-[repeat(auto-fill,minmax(104px,1fr))] gap-1 max-xs:grid-cols-[repeat(4,minmax(0,1fr))]"
        >
          {tools.map((tool, index) => (
            <Link
              key={tool.path}
              to={tool.path}
              title={tool.description}
              target="_blank"
              rel="noopener"
              className={tileClass}
            >
              <span
                className={`grid size-10 flex-none place-items-center rounded-[12px] [&_svg]:size-5 [&_svg]:stroke-[1.75] ${iconTone(index + 1)}`}
              >
                <tool.icon aria-hidden="true" />
              </span>
              <span className="line-clamp-2">{tool.label}</span>
            </Link>
          ))}
        </nav>
      </CardContent>
    </Card>
  );
}
