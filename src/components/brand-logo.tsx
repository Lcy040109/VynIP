import brandLogoUrl from "@/assets/vynip-logo.svg";
import { brand } from "@/config/brand";
import { cn } from "@/lib/utils";

export function BrandLogo({
  size = 24,
  className,
}: {
  size?: number;
  className?: string;
}) {
  return (
    <img
      src={brandLogoUrl}
      alt={brand.name}
      width={size}
      height={size}
      decoding="async"
      className={cn("shrink-0 object-contain", className)}
    />
  );
}
