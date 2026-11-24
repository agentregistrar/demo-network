/**
 * Origin and hostname helpers shared by discovery, broker, and RP code.
 */

/**
 * Returns the canonical serialized origin for `raw`: lowercase scheme and
 * host, default port removed, path/query/fragment discarded.
 */
export function canonicalOrigin(raw: string): string {
  const url = new URL(raw);
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new TypeError(`Unsupported origin scheme: ${url.protocol}`);
  }
  return url.origin;
}

function stripHostname(hostname: string): string {
  let host = hostname.trim().toLowerCase();
  if (host.startsWith("[")) host = host.slice(1);
  if (host.endsWith("]")) host = host.slice(0, -1);
  if (host.endsWith(".")) host = host.slice(0, -1);
  return host;
}

function isIpv4Loopback(host: string): boolean {
  const parts = host.split(".");
  if (parts.length !== 4) return false;
  const first = parts[0];
  if (first === undefined || !/^\d{1,3}$/.test(first)) return false;
  return Number(first) === 127;
}

/**
 * True for `localhost`, any `*.localhost` name, `127.0.0.0/8`, and `::1`.
 */
export function isLoopbackHost(hostname: string): boolean {
  const host = stripHostname(hostname);
  return (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host === "::1" ||
    isIpv4Loopback(host)
  );
}

/**
 * A deliberately small eTLD+1 helper. It handles the demo network's `.com`
 * and `.dev` domains, two-label hosts, and IP literals. It does not attempt to
 * ship a public suffix list.
 */
export function registrableDomain(hostname: string): string {
  const host = stripHostname(hostname);
  if (host === "") return host;

  if (host.includes(":")) return host;
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) return host;

  const labels = host.split(".");
  if (labels.length <= 2) return host;
  return labels.slice(-2).join(".");
}

/** True when both inputs serialize to the same canonical origin. */
export function isSameOrigin(a: string, b: string): boolean {
  try {
    return canonicalOrigin(a) === canonicalOrigin(b);
  } catch {
    return false;
  }
}
