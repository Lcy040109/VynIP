export function normalizeIp(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const ip = value.trim();
  if (ip.includes(":")) {
    if (!/^[\da-f:.]+$/i.test(ip)) return null;
    try {
      return new URL(`https://[${ip}]/`).hostname.slice(1, -1);
    } catch {
      return null;
    }
  }
  if (
    !/^\d{1,3}(?:\.\d{1,3}){3}$/.test(ip) ||
    ip.split(".").some((part) => Number(part) > 255)
  )
    return null;
  return ip.split(".").map(Number).join(".");
}

export function sameIp(left: unknown, right: unknown): boolean {
  const ip = normalizeIp(left);
  return ip !== null && ip === normalizeIp(right);
}

export function isValidIp(value: unknown): boolean {
  return normalizeIp(value) !== null;
}

export function maskIp(ip: string): string {
  const normalized = normalizeIp(ip);
  if (!normalized) return ip;
  if (normalized.includes(":")) {
    const parts = normalized.split(":");
    return `${parts.slice(0, 2).join(":")}:****:****`;
  }
  const parts = normalized.split(".");
  return `${parts[0]}.${parts[1]}.*.*`;
}
