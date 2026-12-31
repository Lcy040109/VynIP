import { useLayoutEffect, useRef, useState, useId } from "react";
import { Link, useLocation, useNavigate, useParams } from "react-router-dom";
import { LookupForm } from "@/components/lookup-form";
import { IpText, ErrorNotice, Pending } from "@/components/toolkit";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { useLookupHistory } from "@/hooks/use-lookup-history";
import { t } from "@/i18n";
import { isValidIp } from "@/lib/ip-address";
import { tr } from "@/lib/tr";
import { getOverseasIp, getDomesticIp } from "@/views/home/api";
import { useQuery } from "@tanstack/react-query";
import { gsap } from "gsap";
import { Crosshair, Layers, Search, X } from "lucide-react";
import { toast } from "sonner";
import { lookupIpWithFallback } from "./api";
import { resolveDomain } from "./checkup-api";
import { IpDetails } from "./details";
import type { IpbotLookup } from "./ipbot";
import { dossierTopClass } from "./styles";

export default function IpPage() {
  const { ip: rawParam = "" } = useParams();
  const location = useLocation();
  const navigate = useNavigate();
  const isDomainParam = Boolean(rawParam && !isValidIp(rawParam));

  const domainQuery = useQuery({
    queryKey: ["vynip-domain-resolve", rawParam],
    enabled: isDomainParam,
    staleTime: 120_000,
    retry: false,
    queryFn: ({ signal }) => resolveDomain(rawParam, signal),
  });

  const ip = isDomainParam ? (domainQuery.data?.primary ?? "") : rawParam;
  const history = useLookupHistory<IpbotLookup>("ip-tools:ipbot-history:v1");
  const cached = history.find(ip);
  const query = useQuery({
    queryKey: ["lookup-ip-profile", ip],
    enabled: Boolean(ip),
    initialData: cached?.data,
    initialDataUpdatedAt: cached?.savedAt,
    staleTime: 300_000,
    retry: false,
    queryFn: async ({ signal }) => {
      const result = await lookupIpWithFallback(ip, signal);
      // Degraded results must not replace a full cached lookup.
      if (!result.fallback) history.save(ip, result);
      return result;
    },
  });
  const [detectingSelf, setDetectingSelf] = useState(false);
  const detectMyIp = async () => {
    setDetectingSelf(true);
    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 8000);
      try {
        const res =
          (await getOverseasIp(controller.signal).catch(() => null)) ??
          (await getDomesticIp(controller.signal).catch(() => null));
        if (res?.ip) {
          navigate({
            pathname: `/ip/${encodeURIComponent(res.ip)}`,
            search: location.search,
          });
        } else {
          toast.error(tr("未能探测到本机公网 IP", "Could not detect your public IP"));
        }
      } finally {
        clearTimeout(timeout);
      }
    } finally {
      setDetectingSelf(false);
    }
  };
  const [searchOpen, setSearchOpen] = useState(true);
  const searchPanel = useRef<HTMLDivElement>(null);
  const searchButton = useRef<HTMLButtonElement>(null);
  const searchId = useId();
  const hasResult = Boolean(query.data);
  useLayoutEffect(() => {
    const panel = searchPanel.current;
    if (!panel) return;
    const reduced = window.matchMedia(
      "(prefers-reduced-motion: reduce)",
    ).matches;
    const tween = gsap.to(panel, {
      height: searchOpen ? "auto" : 0,
      opacity: searchOpen ? 1 : 0,
      duration: reduced ? 0 : 0.25,
      ease: "power2.out",
      overwrite: true,
      onComplete: () => {
        if (searchOpen) panel.querySelector("input")?.focus();
      },
    });
    return () => {
      tween.kill();
    };
  }, [searchOpen, hasResult]);
  const searchToggle = (
    <Button
      ref={searchButton}
      type="button"
      variant="ghost"
      size="icon"
      className="ml-auto size-8 shrink-0 text-primary"
      aria-label={searchOpen ? t("ip.collapseSearch") : t("ip.expandSearch")}
      aria-expanded={searchOpen}
      aria-controls={searchId}
      onClick={() => setSearchOpen((open) => !open)}
    >
      {searchOpen ? <X className="size-4" /> : <Search className="size-4" />}
    </Button>
  );
  const search = (
    <div
      ref={searchPanel}
      id={searchId}
      aria-hidden={!searchOpen}
      inert={!searchOpen}
      style={{ height: 0, opacity: 0, overflow: "hidden" }}
      onKeyDown={(event) => {
        if (event.key === "Escape") {
          setSearchOpen(false);
          searchButton.current?.focus();
        }
      }}
    >
      <div className="pt-2">
        <LookupForm
          grouped
          value={rawParam}
          placeholder={tr(
            "输入 IPv4、IPv6 地址或域名（例如 1.1.1.1 / github.com）",
            "Enter an IPv4, IPv6 address, or domain (e.g. 1.1.1.1 / github.com)",
          )}
          busy={query.isFetching || domainQuery.isFetching}
          onSubmit={(value) => {
            const clean = value.trim().replace(/^https?:\/\//i, "").split("/")[0];
            if (!clean) return;
            if (clean === rawParam) {
              if (isDomainParam) void domainQuery.refetch();
              void query.refetch();
            } else {
              navigate({
                pathname: `/ip/${encodeURIComponent(clean)}`,
                search: location.search,
              });
            }
          }}
        />
      </div>
    </div>
  );
  const recent = (
    <div className="flex items-center gap-3 pt-2">
      <div className="flex min-w-0 flex-1 items-center gap-2.5 overflow-x-auto text-[11px] whitespace-nowrap text-muted-foreground [scrollbar-width:none] max-md:gap-2">
        <span className="max-md:shrink-0">
          {history.entries.length
            ? t("common.recentLookups")
            : t("common.suggestedLookups")}
        </span>
        {(history.entries.length
          ? history.entries.map((entry) => entry.query)
          : ["1.1.1.1", "8.8.8.8", "223.5.5.5"]
        )
          .slice(0, 6)
          .map((value) => (
            <button
              key={value}
              type="button"
              className="cursor-pointer border-0 px-1 py-0.5 text-foreground max-md:min-h-8 max-md:px-1.5 max-md:py-1"
              onClick={() =>
                value === ip
                  ? void query.refetch()
                  : navigate({
                      pathname: `/ip/${encodeURIComponent(value)}`,
                      search: location.search,
                    })
              }
            >
              <IpText ip={value} link={false} />
            </button>
          ))}
      </div>
      {searchToggle}
    </div>
  );
  return (
    <div className="max-md:min-w-0 max-md:max-w-full [&_[data-slot=input-group]]:![border:0] [&_[data-slot=input-group]]:!bg-muted [&_[data-slot=input-group]]:![box-shadow:none]">
      <h1 className="sr-only">{t("common.ipLookup")}</h1>
      <ErrorNotice error={domainQuery.error ?? query.error} />
      {domainQuery.data && (
        <div className="mb-2.5 flex flex-wrap items-center gap-2 rounded-xl bg-card px-3.5 py-2.5 text-xs">
          <span className="font-medium text-muted-foreground">
            {tr(`域名 ${domainQuery.data.query} 解析结果：`, `Resolved ${domainQuery.data.query}:`)}
          </span>
          {[...domainQuery.data.ipv4, ...domainQuery.data.ipv6].map((addr) => (
            <button
              key={addr}
              type="button"
              onClick={() =>
                navigate({
                  pathname: `/ip/${encodeURIComponent(addr)}`,
                  search: location.search,
                })
              }
            >
              <Badge variant={addr === ip ? "default" : "outline"} className="cursor-pointer font-mono">
                {addr}
              </Badge>
            </button>
          ))}
        </div>
      )}
      {query.data?.fallback && !query.isFetching && (
        <Alert className="my-4">
          <AlertDescription>
            {t("ip.primarySourceUnavailableNotice")}
          </AlertDescription>
        </Alert>
      )}
      {(query.isFetching || domainQuery.isFetching) && (
        <p
          className="py-5 text-center text-[0.88rem] leading-[1.8] text-muted-foreground"
          role="status"
        >
          <Pending>{t("common.lookingUpEllipsis")}</Pending>
        </p>
      )}
      {query.data ? (
        <IpDetails
          key={query.data.profile.ip}
          data={query.data}
          search={search}
          recent={recent}
        />
      ) : (
        <div className={`${dossierTopClass} bg-card`}>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-sm font-semibold">
              {tr("IP / 域名深度体检", "IP & Domain Deep Checkup")}
            </span>
            <div className="flex items-center gap-1.5">
              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={detectingSelf}
                onClick={detectMyIp}
              >
                <Crosshair className="size-3.5" />
                {detectingSelf ? tr("探测中…", "Detecting…") : tr("检测本机 IP", "My Public IP")}
              </Button>
              <Button type="button" size="sm" variant="outline" asChild>
                <Link to="/tools/batch">
                  <Layers className="size-3.5" />
                  {tr("批量检测", "Batch Check")}
                </Link>
              </Button>
            </div>
          </div>
          {search}
          {recent}
        </div>
      )}
    </div>
  );
}
