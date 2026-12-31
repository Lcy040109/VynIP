import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Pending, ToolCard } from "@/components/toolkit";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { endpoint } from "@/lib/network";
import { tr } from "@/lib/tr";
import { getBrowserIp, getGeo } from "@/views/home/api";
import { AlertTriangle, CheckCircle2, Fingerprint, RefreshCw, ShieldCheck } from "lucide-react";

interface ServerSignals {
  runtime: string;
  observedIp: string | null;
  httpProtocol: string | null;
  tlsVersion: string | null;
  tlsCipher: string | null;
  clientTcpRtt: number | null;
  colo: string | null;
  tlsClientHelloLength: number | null;
  tlsClientExtensionsSha1: string | null;
  clientHints: Record<string, string | null>;
  headers: Record<string, string>;
  tor: { available: boolean; isTor: boolean };
  capabilities: {
    ja3Ja4: boolean;
    http3Quic: boolean;
    tcpSynFingerprint: boolean;
    note: string;
  };
}

interface LocalProbes {
  canvasHash: string;
  webglVendor: string;
  webglRenderer: string;
  webglHash: string;
  audioHash: string;
  fontsDetected: string[];
  timeZone: string;
  locale: string;
  languages: string[];
  screen: string;
  cpuCores: string;
  deviceMemory: string;
  uaPlatform: string;
  userAgent: string;
  ipv6Eui64: boolean;
}

interface Contradiction {
  id: string;
  severity: "warn" | "info";
  title: string;
  detail: string;
}

async function sha256Short(input: string): Promise<string> {
  if (typeof crypto === "undefined" || !crypto.subtle) return "unavailable";
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input));
  return [...new Uint8Array(buf)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("")
    .slice(0, 16);
}

async function computeCanvasHash(): Promise<string> {
  try {
    const canvas = document.createElement("canvas");
    canvas.width = 240;
    canvas.height = 60;
    const ctx = canvas.getContext("2d");
    if (!ctx) return "blocked";
    ctx.textBaseline = "top";
    ctx.font = "14px 'Arial', sans-serif";
    ctx.fillStyle = "#0066ff";
    ctx.fillRect(10, 8, 90, 24);
    ctx.fillStyle = "#00c2d1";
    ctx.fillText("VynIP 2.0 Canvas Probe 🧭", 12, 14);
    ctx.beginPath();
    ctx.arc(195, 30, 16, 0, Math.PI * 2);
    ctx.strokeStyle = "#0ea5e9";
    ctx.stroke();
    return await sha256Short(canvas.toDataURL());
  } catch {
    return "blocked";
  }
}

async function computeWebglProbe(): Promise<{ vendor: string; renderer: string; hash: string }> {
  try {
    const canvas = document.createElement("canvas");
    const gl = (canvas.getContext("webgl") || canvas.getContext("experimental-webgl")) as WebGLRenderingContext | null;
    if (!gl) return { vendor: "unavailable", renderer: "unavailable", hash: "unavailable" };
    const ext = gl.getExtension("WEBGL_debug_renderer_info");
    const vendor = String(
      (ext ? gl.getParameter(ext.UNMASKED_VENDOR_WEBGL) : gl.getParameter(gl.VENDOR)) ?? "unknown",
    );
    const renderer = String(
      (ext ? gl.getParameter(ext.UNMASKED_RENDERER_WEBGL) : gl.getParameter(gl.RENDERER)) ?? "unknown",
    );
    const exts = gl.getSupportedExtensions()?.length ?? 0;
    const maxTex = gl.getParameter(gl.MAX_TEXTURE_SIZE);
    const hash = await sha256Short(`${vendor}|${renderer}|${exts}|${maxTex}`);
    return { vendor, renderer, hash };
  } catch {
    return { vendor: "blocked", renderer: "blocked", hash: "blocked" };
  }
}

async function computeAudioHash(): Promise<string> {
  try {
    const Ctor =
      window.OfflineAudioContext ||
      (window as unknown as { webkitOfflineAudioContext?: typeof OfflineAudioContext })
        .webkitOfflineAudioContext;
    if (!Ctor) return "unavailable";
    const ctx = new Ctor(1, 4410, 44100);
    const osc = ctx.createOscillator();
    osc.type = "triangle";
    osc.frequency.value = 10000;
    const comp = ctx.createDynamicsCompressor();
    comp.threshold.value = -50;
    comp.knee.value = 40;
    comp.ratio.value = 12;
    comp.attack.value = 0;
    comp.release.value = 0.25;
    osc.connect(comp);
    comp.connect(ctx.destination);
    osc.start(0);
    const buffer = await ctx.startRendering();
    const channel = buffer.getChannelData(0);
    let sum = 0;
    for (let i = 500; i < Math.min(channel.length, 2500); i += 1) {
      sum += Math.abs(channel[i]);
    }
    return await sha256Short(sum.toFixed(10));
  } catch {
    return "blocked";
  }
}

function detectCommonFonts(): string[] {
  try {
    const canvas = document.createElement("canvas");
    const ctx = canvas.getContext("2d");
    if (!ctx) return [];
    const sample = "mmmmmmmmmmlliWW123中文";
    const baseFonts = ["monospace", "sans-serif", "serif"];
    const baseWidths = baseFonts.map((bf) => {
      ctx.font = `72px ${bf}`;
      return ctx.measureText(sample).width;
    });
    const candidates = [
      "Segoe UI",
      "Microsoft YaHei",
      "PingFang SC",
      "SF Pro Display",
      "Helvetica Neue",
      "Noto Sans CJK SC",
      "Ubuntu",
      "Roboto",
      "Consolas",
      "Menlo",
      "Monaco",
      "Fira Code",
    ];
    return candidates.filter((font) =>
      baseFonts.some((bf, i) => {
        ctx.font = `72px '${font}', ${bf}`;
        return Math.abs(ctx.measureText(sample).width - baseWidths[i]) > 0.5;
      }),
    );
  } catch {
    return [];
  }
}

export function WhoAreYouPanel() {
  const [busy, setBusy] = useState(true);
  const [local, setLocal] = useState<LocalProbes | null>(null);
  const [server, setServer] = useState<ServerSignals | null>(null);
  const [ipTz, setIpTz] = useState<string | null>(null);
  const [contradictions, setContradictions] = useState<Contradiction[]>([]);

  const [runKey, setRunKey] = useState(0);
  const run = () => {
    setBusy(true);
    setRunKey((k) => k + 1);
  };

  useEffect(() => {
    let active = true;
    const execute = async () => {
      try {
        const [canvasHash, webgl, audioHash, srv, v6Res, v4Res] = await Promise.all([
          computeCanvasHash(),
          computeWebglProbe(),
          computeAudioHash(),
          endpoint<ServerSignals>("/browser/headers").catch(() => null),
          getBrowserIp(6).catch(() => null),
          getBrowserIp(4).catch(() => null),
        ]);
        if (!active) return;

        const resolved = Intl.DateTimeFormat().resolvedOptions();
        const nav = navigator as Navigator & {
          deviceMemory?: number;
          userAgentData?: { platform?: string };
        };
        const localData: LocalProbes = {
          canvasHash,
          webglVendor: webgl.vendor,
          webglRenderer: webgl.renderer,
          webglHash: webgl.hash,
          audioHash,
          fontsDetected: detectCommonFonts(),
          timeZone: resolved.timeZone || "unknown",
          locale: resolved.locale || "unknown",
          languages: [...(navigator.languages ?? [navigator.language])].filter(Boolean),
          screen: `${window.screen.width}×${window.screen.height} @${window.devicePixelRatio}x (${window.screen.colorDepth}bit)`,
          cpuCores: navigator.hardwareConcurrency ? `${navigator.hardwareConcurrency} cores` : "—",
          deviceMemory: nav.deviceMemory ? `${nav.deviceMemory} GB` : "—",
          uaPlatform: nav.userAgentData?.platform || navigator.platform || "—",
          userAgent: navigator.userAgent,
          ipv6Eui64: Boolean(v6Res?.ip && v6Res.ip.toLowerCase().includes("ff:fe")),
        };

        const checkIp = v4Res?.ip || srv?.observedIp;
        const geo = checkIp ? await getGeo(checkIp).catch(() => null) : null;
        if (!active) return;
        const observedTz = geo?.timezone || null;

        const issues: Contradiction[] = [];
        if (observedTz && localData.timeZone && observedTz !== localData.timeZone) {
          issues.push({
            id: "tz-mismatch",
            severity: "warn",
            title: tr("浏览器时区与出口 IP 时区不一致", "Browser Timezone vs Exit IP Timezone Mismatch"),
            detail: tr(
              `浏览器时区为 ${localData.timeZone}，而出口 IP 定位时区为 ${observedTz}（常见于代理或 VPN 环境）。`,
              `Browser timezone is ${localData.timeZone}, while exit IP timezone is ${observedTz} (common under VPN/proxy).`,
            ),
          });
        }
        const chPlat = srv?.clientHints?.platform?.replace(/"/g, "");
        if (chPlat && localData.userAgent) {
          const uaLower = localData.userAgent.toLowerCase();
          const platLower = chPlat.toLowerCase();
          if (
            (platLower.includes("windows") && !uaLower.includes("windows")) ||
            (platLower.includes("macos") && !uaLower.includes("mac os")) ||
            (platLower.includes("linux") && !uaLower.includes("linux") && !uaLower.includes("android"))
          ) {
            issues.push({
              id: "ua-ch-mismatch",
              severity: "warn",
              title: tr("User-Agent 与 Client Hints 平台冲突", "User-Agent vs Client Hints Platform Mismatch"),
              detail: `Sec-CH-UA-Platform=${chPlat} vs User-Agent`,
            });
          }
        }
        if (srv?.tor?.isTor) {
          issues.push({
            id: "tor-exit",
            severity: "warn",
            title: tr("当前出口命中 Tor 出口节点列表", "Exit IP Matches Tor Exit List"),
            detail: tr("网站可直接识别为 Tor 匿名网络出口。", "Websites can classify this exit as a Tor node."),
          });
        }
        if (localData.ipv6Eui64) {
          issues.push({
            id: "ipv6-eui64",
            severity: "warn",
            title: tr("IPv6 地址包含 EUI-64 (ff:fe) 特征", "IPv6 EUI-64 (ff:fe) MAC Pattern Detected"),
            detail: tr(
              "您的公网 IPv6 可能嵌入了网卡 MAC 地址，建议在系统网络设置中开启 IPv6 隐私扩展。",
              "Your public IPv6 may embed your NIC MAC address; enable IPv6 privacy extensions.",
            ),
          });
        }

        setLocal(localData);
        setServer(srv);
        setIpTz(observedTz);
        setContradictions(issues);
      } finally {
        if (active) setBusy(false);
      }
    };
    void execute();
    return () => {
      active = false;
    };
  }, [runKey]);

  return (
    <div className="mt-3 grid gap-2.5">
      <ToolCard
        title={tr(
          "隐私画像与环境矛盾综合检测（本地计算，不存储指纹）",
          "Privacy Portrait & Contradiction Analysis (Local, Zero Storage)",
        )}
      >
        <div className="flex flex-wrap items-center justify-between gap-2 pb-2.5 border-b border-border/60">
          <div className="flex flex-wrap items-center gap-2 text-xs">
            {busy ? (
              <Pending>{tr("正在采集浏览器本地指纹与服务端协议特征…", "Collecting local fingerprints & server protocol signals…")}</Pending>
            ) : contradictions.length === 0 ? (
              <span className="inline-flex items-center gap-1.5 font-semibold text-emerald-600 dark:text-emerald-400">
                <ShieldCheck className="size-4" />
                {tr("未发现明显的浏览器与网络环境矛盾", "No obvious browser/network contradictions found")}
              </span>
            ) : (
              <span className="inline-flex items-center gap-1.5 font-semibold text-amber-600 dark:text-amber-400">
                <AlertTriangle className="size-4" />
                {tr(`发现 ${contradictions.length} 项环境差异或隐私提示`, `Detected ${contradictions.length} environment differences or privacy notes`)}
              </span>
            )}
          </div>
          <div className="flex items-center gap-1.5">
            <Button size="sm" variant="outline" asChild>
              <Link to="/leak/dns">{tr("DNS 泄漏", "DNS Leak")}</Link>
            </Button>
            <Button size="sm" variant="outline" asChild>
              <Link to="/leak/webrtc">{tr("WebRTC 泄漏", "WebRTC Leak")}</Link>
            </Button>
            <Button size="sm" variant="outline" disabled={busy} onClick={run}>
              <RefreshCw className={`size-3.5 ${busy ? "animate-spin" : ""}`} />
              {tr("重测", "Re-run")}
            </Button>
          </div>
        </div>

        {contradictions.length > 0 && (
          <div className="mt-2.5 grid gap-1.5">
            {contradictions.map((c) => (
              <div
                key={c.id}
                className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs"
              >
                <div className="font-semibold text-amber-700 dark:text-amber-300">{c.title}</div>
                <div className="mt-0.5 text-muted-foreground">{c.detail}</div>
              </div>
            ))}
          </div>
        )}

        {local && (
          <div className="mt-3 grid gap-2.5 lg:grid-cols-2">
            {/* Group 1: Local Hardware & Media Fingerprints */}
            <div className="rounded-xl bg-muted/40 p-3 text-xs">
              <div className="mb-2 flex items-center gap-1.5 font-semibold">
                <Fingerprint className="size-4 text-primary" />
                {tr("媒体与硬件指纹（本地计算）", "Media & Hardware Fingerprints (Local)")}
              </div>
              <dl className="grid grid-cols-[110px_1fr] gap-y-1.5 gap-x-2">
                <dt className="text-muted-foreground">Canvas SHA-256</dt>
                <dd className="font-mono">{local.canvasHash}</dd>
                <dt className="text-muted-foreground">WebGL SHA-256</dt>
                <dd className="font-mono">{local.webglHash}</dd>
                <dt className="text-muted-foreground">Audio SHA-256</dt>
                <dd className="font-mono">{local.audioHash}</dd>
                <dt className="text-muted-foreground">GPU</dt>
                <dd className="break-words">{local.webglRenderer}</dd>
                <dt className="text-muted-foreground">{tr("屏幕 / 硬件", "Screen / HW")}</dt>
                <dd>
                  {local.screen} · {local.cpuCores} · {local.deviceMemory}
                </dd>
                <dt className="text-muted-foreground">{tr("系统时区 / IP 时区", "TZ / IP TZ")}</dt>
                <dd className="font-mono">
                  {local.timeZone} / {ipTz || "—"}
                </dd>
                <dt className="text-muted-foreground">{tr("语言列表", "Languages")}</dt>
                <dd className="font-mono">{local.languages.join(", ")}</dd>
                <dt className="text-muted-foreground">{tr("已检出字体", "Detected Fonts")}</dt>
                <dd>
                  {local.fontsDetected.length > 0
                    ? local.fontsDetected.join(", ")
                    : tr("未检出常见特征字体", "None of common signature fonts detected")}
                </dd>
              </dl>
            </div>

            {/* Group 2: Server-Observed Protocol & Client Hints */}
            <div className="rounded-xl bg-muted/40 p-3 text-xs">
              <div className="mb-2 flex items-center justify-between gap-2 font-semibold">
                <span className="flex items-center gap-1.5">
                  <CheckCircle2 className="size-4 text-primary" />
                  {tr("服务端观测协议与 Client Hints", "Server-Observed Protocol & Client Hints")}
                </span>
                {server && <Badge variant="outline">{server.runtime}</Badge>}
              </div>
              {server ? (
                <dl className="grid grid-cols-[120px_1fr] gap-y-1.5 gap-x-2">
                  <dt className="text-muted-foreground">HTTP / TLS</dt>
                  <dd className="font-mono">
                    {server.httpProtocol || "—"}
                    {server.tlsVersion ? ` · ${server.tlsVersion}` : ""}
                    {server.tlsCipher ? ` (${server.tlsCipher})` : ""}
                  </dd>
                  <dt className="text-muted-foreground">HTTP/3 & QUIC</dt>
                  <dd>
                    {server.capabilities.http3Quic
                      ? tr("已观测到 HTTP/3 (QUIC)", "Observed HTTP/3 (QUIC)")
                      : tr("当前连接未走 HTTP/3 或运行环境未透传", "Not observed on current connection/runtime")}
                  </dd>
                  <dt className="text-muted-foreground">TCP/IP SYN</dt>
                  <dd className="text-muted-foreground">
                    {tr("当前部署模式未启用底层内核态抓包", "Kernel-level TCP SYN capture not enabled in this deployment")}
                  </dd>
                  <dt className="text-muted-foreground">Sec-CH-UA</dt>
                  <dd className="break-all font-mono">{server.clientHints.ua || "—"}</dd>
                  <dt className="text-muted-foreground">Platform / Arch</dt>
                  <dd className="font-mono">
                    {server.clientHints.platform || local.uaPlatform}
                    {server.clientHints.arch ? ` · ${server.clientHints.arch}` : ""}
                    {server.clientHints.bitness ? ` (${server.clientHints.bitness}-bit)` : ""}
                  </dd>
                  <dt className="text-muted-foreground">Accept-Language</dt>
                  <dd className="break-all font-mono">{server.headers["accept-language"] || "—"}</dd>
                  <dt className="text-muted-foreground">DNT / Sec-GPC</dt>
                  <dd className="font-mono">
                    DNT={server.headers.dnt ?? "—"} · GPC={server.headers["sec-gpc"] ?? "—"}
                  </dd>
                  <dt className="text-muted-foreground">Tor Exit Check</dt>
                  <dd>
                    {!server.tor.available
                      ? tr("未检测", "Unavailable")
                      : server.tor.isTor
                        ? tr("命中 Tor 出口", "Tor Exit Detected")
                        : tr("非 Tor 出口", "Not a Tor Exit")}
                  </dd>
                </dl>
              ) : (
                <p className="text-muted-foreground">{tr("未能读取服务端请求头信息。", "Could not load server headers.")}</p>
              )}
              {server?.capabilities?.note && (
                <p className="mt-2 border-t border-border/40 pt-1.5 text-[11px] text-muted-foreground">
                  {server.capabilities.note}
                </p>
              )}
            </div>
          </div>
        )}
      </ToolCard>
    </div>
  );
}
