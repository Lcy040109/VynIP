import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { BrandLogo } from "@/components/brand-logo";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { tr } from "@/lib/tr";
import { Layers, Network, Route, Search, Sparkles, Tv } from "lucide-react";

export function HomeLookupHero() {
  const [query, setQuery] = useState("");
  const navigate = useNavigate();

  const onSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const clean = query
      .trim()
      .replace(/^https?:\/\//i, "")
      .split("/")[0];
    if (!clean) return;
    if (/^as\d+$/i.test(clean)) {
      navigate(`/tools/asn`);
      return;
    }
    navigate(`/ip/${encodeURIComponent(clean)}`);
  };

  return (
    <Card className="overflow-hidden border border-[color-mix(in_srgb,var(--brand-blue)_18%,var(--border))]! bg-[linear-gradient(135deg,color-mix(in_srgb,var(--brand-blue)_6%,var(--card))_0%,color-mix(in_srgb,var(--brand-cyan)_5%,var(--card))_100%)]">
      <CardContent className="p-4 max-sm:p-3">
        <div className="flex flex-wrap items-center justify-between gap-2 pb-2.5">
          <div className="flex items-center gap-2">
            <BrandLogo size={24} className="size-6 shrink-0" />
            <div>
              <h2 className="text-sm font-semibold tracking-tight text-foreground">
                {tr("VynIP 2.0 综合网络与 IP 体检", "VynIP 2.0 Network & IP Diagnostics")}
              </h2>
              <p className="text-[11px] text-muted-foreground">
                {tr(
                  "输入任意 IPv4、IPv6 或域名，立即执行多源定位、纯净度评分、DNSBL 与路由体检",
                  "Enter any IPv4, IPv6, or domain for multi-source GeoIP, purity score, DNSBL & BGP checkup",
                )}
              </p>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            <Button size="sm" variant="outline" className="h-7 text-xs" asChild>
              <Link to="/tools/ai">
                <Sparkles className="size-3 text-primary" />
                {tr("AI 14 平台", "14 AI Platforms")}
              </Link>
            </Button>
            <Button size="sm" variant="outline" className="h-7 text-xs" asChild>
              <Link to="/tools/suite">
                <Tv className="size-3 text-primary" />
                {tr("流媒体 / IPv6", "Streaming & IPv6")}
              </Link>
            </Button>
            <Button size="sm" variant="outline" className="h-7 text-xs" asChild>
              <Link to="/tools/batch">
                <Layers className="size-3 text-primary" />
                {tr("批量体检", "Batch IP")}
              </Link>
            </Button>
          </div>
        </div>

        <form onSubmit={onSubmit} className="flex gap-2">
          <Input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={tr(
              "输入 IPv4 / IPv6 或域名（例如 1.1.1.1、2606:4700:4700::1111、github.com）",
              "Enter IPv4, IPv6, or domain (e.g. 1.1.1.1, github.com)",
            )}
            className="h-10 bg-background/90 font-mono text-xs"
            spellCheck={false}
          />
          <Button
            type="submit"
            className="h-10 shrink-0 bg-[linear-gradient(135deg,var(--brand-blue),var(--brand-cyan))] px-4 text-white hover:opacity-95"
          >
            <Search className="size-4" />
            {tr("立即体检", "Check")}
          </Button>
        </form>

        <div className="mt-2.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-muted-foreground">
          <span>{tr("快捷工具：", "Quick tools:")}</span>
          <Link to="/tools/dns" className="hover:text-primary hover:underline">
            {tr("DNS 查询与测速", "DNS & Benchmark")}
          </Link>
          <Link to="/tools/trace" className="inline-flex items-center gap-0.5 hover:text-primary hover:underline">
            <Route className="size-3" />
            {tr("路由追踪 / TCPing", "Traceroute / TCPing")}
          </Link>
          <Link to="/tools/asn" className="inline-flex items-center gap-0.5 hover:text-primary hover:underline">
            <Network className="size-3" />
            {tr("ASN 查询", "ASN Lookup")}
          </Link>
          <Link to="/browser/fingerprint" className="hover:text-primary hover:underline">
            {tr("浏览器隐私指纹", "Browser Fingerprint")}
          </Link>
        </div>
      </CardContent>
    </Card>
  );
}
