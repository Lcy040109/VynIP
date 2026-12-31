import { useEffect, useState } from "react";
import { ErrorNotice, PageHeading, Pending, ToolCard } from "@/components/toolkit";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { endpoint } from "@/lib/network";
import { tr } from "@/lib/tr";
import { Activity, Route as RouteIcon } from "lucide-react";

interface TraceHop {
  hop: number;
  host: string;
  address: string | null;
  asn?: number;
  stats?: { min: number; avg: number; max: number; loss: number };
}

interface TraceResult {
  id: string;
  status: string;
  target: string;
  results: {
    probe: { country: string; city: string; network: string; asn?: number };
    result: { status: string; resolvedAddress?: string; hops: TraceHop[]; rawOutput?: string };
  }[];
}

interface TcpingResult {
  mode: string;
  host: string;
  resolvedAddress?: string;
  port: number;
  attempts?: number;
  succeeded?: number;
  loss?: number;
  stats?: { min: number | null; avg: number | null; max: number | null };
  samples?: { seq: number; ok: boolean; rttMs?: number; error?: string }[];
  measurementId?: string;
  note?: string;
}

const COMMON_PORTS = [443, 80, 53, 22, 8080, 8443, 3389];

export default function TraceToolPage() {
  const [host, setHost] = useState("1.1.1.1");
  const [location, setLocation] = useState("");
  const [protocol, setProtocol] = useState<"ICMP" | "TCP">("ICMP");
  const [traceBusy, setTraceBusy] = useState(false);
  const [traceError, setTraceError] = useState<Error>();
  const [traceData, setTraceData] = useState<TraceResult>();

  const [tcpHost, setTcpHost] = useState("cloudflare.com");
  const [tcpPort, setTcpPort] = useState(443);
  const [tcpBusy, setTcpBusy] = useState(false);
  const [tcpError, setTcpError] = useState<Error>();
  const [tcpData, setTcpData] = useState<TcpingResult>();

  useEffect(() => {
    document.title = `${tr("路由追踪与 TCPing", "Traceroute & TCPing")} · VynIP`;
  }, []);

  const runTrace = async (e: React.FormEvent) => {
    e.preventDefault();
    const clean = host.trim().replace(/^https?:\/\//i, "").split("/")[0];
    if (!clean) return;
    setTraceBusy(true);
    setTraceError(undefined);
    setTraceData(undefined);
    try {
      const started = await endpoint<{ id: string }>("/tools/trace/start", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ host: clean, protocol, location: location.trim() || undefined }),
        timeoutMs: 25_000,
      });
      for (let i = 0; i < 12; i += 1) {
        await new Promise((r) => setTimeout(r, i === 0 ? 1500 : 2000));
        const res = await endpoint<TraceResult>(`/tools/trace/result/${encodeURIComponent(started.id)}`);
        setTraceData(res);
        if (res.status === "finished") break;
      }
    } catch (err) {
      setTraceError(err instanceof Error ? err : new Error(String(err)));
    } finally {
      setTraceBusy(false);
    }
  };

  const runTcp = async (e: React.FormEvent) => {
    e.preventDefault();
    const clean = tcpHost.trim().replace(/^https?:\/\//i, "").split("/")[0];
    if (!clean) return;
    setTcpBusy(true);
    setTcpError(undefined);
    setTcpData(undefined);
    try {
      const res = await endpoint<TcpingResult>("/tools/tcping", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ host: clean, port: tcpPort, count: 4 }),
        timeoutMs: 25_000,
      });
      setTcpData(res);
    } catch (err) {
      setTcpError(err instanceof Error ? err : new Error(String(err)));
    } finally {
      setTcpBusy(false);
    }
  };

  return (
    <div className="grid gap-3">
      <PageHeading
        title={tr("全球路由追踪（MTR）与 TCPing 探测", "Global Traceroute (MTR) & TCPing")}
        description={tr(
          "通过 Globalping 官方全球探针执行真实多区域 MTR 路由追踪，并提供真实 TCP 端口握手延迟探测。",
          "Run real global MTR traceroutes via Globalping probes and real TCP handshake latency checks.",
        )}
      />

      <ToolCard title={tr("全球路由追踪（MTR）", "Global Traceroute (MTR)")}>
        <form onSubmit={runTrace} className="grid gap-2 sm:grid-cols-[1fr_180px_100px_auto]">
          <Input
            value={host}
            onChange={(e) => setHost(e.target.value)}
            placeholder={tr("域名或公网 IP（如 1.1.1.1）", "Domain or public IP")}
            spellCheck={false}
          />
          <Input
            value={location}
            onChange={(e) => setLocation(e.target.value)}
            placeholder={tr("探测地（默认亚/美/欧）", "Location (default AS/NA/EU)")}
          />
          <select
            value={protocol}
            onChange={(e) => setProtocol(e.target.value as "ICMP" | "TCP")}
            className="h-9 rounded-md border border-border bg-background px-2 text-xs"
          >
            <option value="ICMP">ICMP</option>
            <option value="TCP">TCP</option>
          </select>
          <Button type="submit" disabled={traceBusy}>
            <RouteIcon className="size-3.5" />
            {traceBusy ? <Pending>{tr("追踪中…", "Tracing…")}</Pending> : tr("开始追踪", "Trace")}
          </Button>
        </form>
        <ErrorNotice error={traceError} />

        {traceData && (
          <div className="mt-3 grid gap-3">
            {traceData.results.map((item, idx) => (
              <div key={idx} className="rounded-xl border border-border/60 p-3">
                <div className="mb-2 flex flex-wrap items-center justify-between gap-2 text-xs">
                  <span className="font-semibold">
                    {item.probe.country} · {item.probe.city} ({item.probe.network})
                  </span>
                  <Badge variant="outline">
                    {item.result.resolvedAddress || traceData.target} · {item.result.status}
                  </Badge>
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-left font-mono text-[11px]">
                    <thead>
                      <tr className="border-b border-border/60 text-muted-foreground">
                        <th className="py-1 pr-2">#</th>
                        <th className="py-1 pr-2">{tr("节点", "Hop Host")}</th>
                        <th className="py-1 pr-2">ASN</th>
                        <th className="py-1 pr-2">Loss</th>
                        <th className="py-1">Avg / Min / Max</th>
                      </tr>
                    </thead>
                    <tbody>
                      {item.result.hops.map((h) => (
                        <tr key={h.hop} className="border-b border-border/20 last:border-0">
                          <td className="py-1 pr-2 text-muted-foreground">{h.hop}</td>
                          <td className="py-1 pr-2 break-all">{h.host}</td>
                          <td className="py-1 pr-2 text-muted-foreground">
                            {h.asn ? `AS${h.asn}` : "—"}
                          </td>
                          <td className="py-1 pr-2">
                            {h.stats ? `${h.stats.loss}%` : "—"}
                          </td>
                          <td className="py-1 tabular-nums">
                            {h.stats && h.stats.avg != null
                              ? `${h.stats.avg.toFixed(1)} / ${h.stats.min.toFixed(1)} / ${h.stats.max.toFixed(1)} ms`
                              : "*"}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            ))}
          </div>
        )}
      </ToolCard>

      <ToolCard title={tr("TCPing 端口连通与握手延迟", "TCPing Port Reachability & RTT")}>
        <form onSubmit={runTcp} className="grid gap-2 sm:grid-cols-[1fr_110px_auto]">
          <Input
            value={tcpHost}
            onChange={(e) => setTcpHost(e.target.value)}
            placeholder="cloudflare.com"
            spellCheck={false}
          />
          <select
            value={tcpPort}
            onChange={(e) => setTcpPort(Number(e.target.value))}
            className="h-9 rounded-md border border-border bg-background px-2 text-xs"
          >
            {COMMON_PORTS.map((p) => (
              <option key={p} value={p}>
                Port {p}
              </option>
            ))}
          </select>
          <Button type="submit" disabled={tcpBusy}>
            <Activity className="size-3.5" />
            {tcpBusy ? <Pending>{tr("探测中…", "Probing…")}</Pending> : "TCPing"}
          </Button>
        </form>
        <ErrorNotice error={tcpError} />

        {tcpData && (
          <div className="mt-3 space-y-2 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <Badge variant="secondary">{tcpData.mode}</Badge>
              <span>
                {tcpData.host}:{tcpData.port}
                {tcpData.resolvedAddress ? ` (${tcpData.resolvedAddress})` : ""}
              </span>
              {tcpData.loss != null && (
                <Badge variant={tcpData.loss === 0 ? "default" : "destructive"}>
                  Loss {tcpData.loss}%
                </Badge>
              )}
              {tcpData.stats?.avg != null && (
                <Badge variant="outline">
                  Avg {tcpData.stats.avg} ms (Min {tcpData.stats.min} / Max {tcpData.stats.max})
                </Badge>
              )}
            </div>
            {tcpData.note && <p className="text-muted-foreground">{tcpData.note}</p>}
            {tcpData.samples && (
              <div className="grid grid-cols-2 gap-1.5 sm:grid-cols-4">
                {tcpData.samples.map((s) => (
                  <div key={s.seq} className="rounded-lg bg-muted/50 px-2.5 py-1.5 font-mono">
                    #{s.seq}:{" "}
                    {s.ok ? (
                      <span className="text-emerald-600 dark:text-emerald-400">{s.rttMs} ms</span>
                    ) : (
                      <span className="text-rose-600 dark:text-rose-400">{s.error}</span>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </ToolCard>
    </div>
  );
}
