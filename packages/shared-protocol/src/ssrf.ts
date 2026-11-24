/**
 * SSRF guard for outbound requests.
 *
 * The guard works on URL literals only. It does not resolve DNS, which keeps
 * it usable in Workers and avoids a second resolution race; private IPv4 and
 * IPv6 literals are rejected before any connection is attempted.
 */

export type UnsafeUrlCode = "invalid_url" | "blocked_host";

/** Error thrown when a URL fails the outbound safety policy. */
export class UnsafeUrlError extends Error {
  readonly code: UnsafeUrlCode;

  constructor(code: UnsafeUrlCode, message: string) {
    super(message);
    this.name = "UnsafeUrlError";
    this.code = code;
  }
}

export interface AssertSafeUrlOptions {
  /**
   * Permits loopback hosts, `.local`/`.internal` hostnames, and single-label
   * Docker service names. Intended for local development and Docker Compose
   * only.
   */
  allowLoopback?: boolean;
}

const BLOCKED_IPV4_RANGES: ReadonlyArray<readonly [string, number]> = [
  ["10.0.0.0", 8],
  ["127.0.0.0", 8],
  ["169.254.0.0", 16],
  ["172.16.0.0", 12],
  ["192.168.0.0", 16],
  ["100.64.0.0", 10],
  ["0.0.0.0", 8],
];

/** Parses a dotted-quad IPv4 literal into an unsigned 32-bit integer. */
function parseIpv4(host: string): number | null {
  const parts = host.split(".");
  if (parts.length !== 4) return null;

  let value = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const octet = Number(part);
    if (octet > 255) return null;
    value = value * 256 + octet;
  }
  return value >>> 0;
}

function matchesCidr(value: number, base: number, bits: number): boolean {
  if (bits === 0) return true;
  const mask = (0xffffffff << (32 - bits)) >>> 0;
  return (value & mask) === (base & mask);
}

const BLOCKED_IPV4 = BLOCKED_IPV4_RANGES.map(([base, bits]) => {
  const parsed = parseIpv4(base);
  if (parsed === null) throw new Error(`Invalid IPv4 range: ${base}`);
  return { base: parsed, bits };
});

function isBlockedIpv4(value: number): boolean {
  return BLOCKED_IPV4.some((range) =>
    matchesCidr(value, range.base, range.bits),
  );
}

function isLoopbackIpv4(value: number): boolean {
  return value >>> 24 === 127;
}

function isLoopbackIpv6(bytes: Uint8Array): boolean {
  return bytesAreZero(bytes, 0, 15) && bytes[15] === 1;
}

function bytesAreZero(bytes: Uint8Array, start: number, end: number): boolean {
  for (let index = start; index < end; index += 1) {
    if (bytes[index] !== 0) return false;
  }
  return true;
}

function parseHextets(parts: string[]): number[] | null {
  const values: number[] = [];
  for (const part of parts) {
    if (!/^[0-9a-f]{1,4}$/.test(part)) return null;
    values.push(Number.parseInt(part, 16));
  }
  return values;
}

/**
 * Rewrites an embedded dotted-quad IPv4 tail (`::ffff:127.0.0.1`) into two
 * hexadecimal groups so the address can be parsed as a normal IPv6 literal.
 */
function expandEmbeddedIpv4(address: string): string | null {
  const lastColon = address.lastIndexOf(":");
  if (lastColon === -1) return null;

  const last = address.slice(lastColon + 1);
  if (!last.includes(".")) return address;

  const value = parseIpv4(last);
  if (value === null) return null;

  const high = ((value >>> 16) & 0xffff).toString(16);
  const low = (value & 0xffff).toString(16);
  return `${address.slice(0, lastColon + 1)}${high}:${low}`;
}

/** Parses an IPv6 literal (brackets and zone id allowed) into 16 bytes. */
function parseIpv6(host: string): Uint8Array | null {
  let address = host.trim().toLowerCase();
  if (address.startsWith("[")) address = address.slice(1);
  if (address.endsWith("]")) address = address.slice(0, -1);

  const zoneIndex = address.indexOf("%");
  if (zoneIndex !== -1) address = address.slice(0, zoneIndex);
  if (!address.includes(":")) return null;

  const expanded = expandEmbeddedIpv4(address);
  if (expanded === null) return null;
  address = expanded;

  let groups: number[] = [];
  const doubleColonIndex = address.indexOf("::");

  if (doubleColonIndex !== -1) {
    if (address.indexOf("::", doubleColonIndex + 2) !== -1) return null;

    const head = address.slice(0, doubleColonIndex);
    const tail = address.slice(doubleColonIndex + 2);
    const headParts = head === "" ? [] : head.split(":");
    const tailParts = tail === "" ? [] : tail.split(":");
    const explicitGroups = headParts.length + tailParts.length;
    if (explicitGroups > 7) return null;

    const headValues = parseHextets(headParts);
    const tailValues = parseHextets(tailParts);
    if (headValues === null || tailValues === null) return null;

    groups = [
      ...headValues,
      ...new Array<number>(8 - explicitGroups).fill(0),
      ...tailValues,
    ];
  } else {
    const parts = address.split(":");
    if (parts.length !== 8) return null;
    const values = parseHextets(parts);
    if (values === null) return null;
    groups = values;
  }

  if (groups.length !== 8) return null;

  const bytes = new Uint8Array(16);
  for (let index = 0; index < 8; index += 1) {
    const group = groups[index];
    if (group === undefined) return null;
    bytes[index * 2] = group >>> 8;
    bytes[index * 2 + 1] = group & 0xff;
  }
  return bytes;
}

function isBlockedIpv6(bytes: Uint8Array): boolean {
  if (bytesAreZero(bytes, 0, 16)) return true;

  const first = bytes[0] ?? 0;
  const second = bytes[1] ?? 0;

  // Unique local addresses (fc00::/7) and link-local addresses (fe80::/10).
  if ((first & 0xfe) === 0xfc) return true;
  if (first === 0xfe && (second & 0xc0) === 0x80) return true;

  // IPv4-mapped (::ffff:0:0/96) and IPv4-compatible (::/96) forms.
  if (bytesAreZero(bytes, 0, 10)) {
    const third = bytes[10] ?? 0;
    const fourth = bytes[11] ?? 0;
    const mapped = third === 0xff && fourth === 0xff;
    const compatible = third === 0 && fourth === 0;
    if (mapped || compatible) {
      const value =
        (((bytes[12] ?? 0) << 24) |
          ((bytes[13] ?? 0) << 16) |
          ((bytes[14] ?? 0) << 8) |
          (bytes[15] ?? 0)) >>>
        0;
      return isBlockedIpv4(value);
    }
  }

  return false;
}

function isLoopbackName(hostname: string): boolean {
  return hostname === "localhost" || hostname.endsWith(".localhost");
}

function isLocalSuffix(hostname: string): boolean {
  return (
    hostname === "local" ||
    hostname.endsWith(".local") ||
    hostname === "internal" ||
    hostname.endsWith(".internal")
  );
}

function httpAllowedForHost(
  hostname: string,
  ipv4: number | null,
  ipv6: Uint8Array | null,
): boolean {
  if (ipv4 !== null) return ipv4 === 0x7f000001;
  if (ipv6 !== null) return isLoopbackIpv6(ipv6);
  if (isLoopbackName(hostname)) return true;
  // A single-label Docker Compose service name such as `broker-alpha`.
  return !hostname.includes(".");
}

/**
 * Validates `raw` against the outbound request policy and returns the parsed
 * URL. Throws {@link UnsafeUrlError} with a stable `code`.
 */
export function assertSafeUrl(
  raw: string,
  opts: AssertSafeUrlOptions = {},
): URL {
  const allowLoopback = opts.allowLoopback === true;

  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new UnsafeUrlError("invalid_url", `Invalid URL: ${raw}`);
  }

  if (url.username !== "" || url.password !== "") {
    throw new UnsafeUrlError(
      "invalid_url",
      "URLs with embedded credentials are not allowed",
    );
  }

  if (url.hash !== "") {
    throw new UnsafeUrlError("invalid_url", "URLs with fragments are not allowed");
  }

  const rawHostname = url.hostname.toLowerCase();
  const hostname = rawHostname.startsWith("[")
    ? rawHostname.slice(1, -1)
    : rawHostname.replace(/\.$/, "");

  if (hostname === "") {
    throw new UnsafeUrlError("invalid_url", "URL must include a hostname");
  }

  const ipv4 = parseIpv4(hostname);
  const ipv6 = ipv4 === null && hostname.includes(":")
    ? parseIpv6(hostname)
    : null;

  if (ipv4 === null && ipv6 === null && hostname.includes(":")) {
    throw new UnsafeUrlError("invalid_url", `Invalid IPv6 literal: ${hostname}`);
  }

  if (url.protocol === "http:") {
    if (!allowLoopback || !httpAllowedForHost(hostname, ipv4, ipv6)) {
      throw new UnsafeUrlError(
        "invalid_url",
        "Only HTTPS URLs are allowed; plain HTTP is limited to explicit loopback development targets",
      );
    }
  } else if (url.protocol !== "https:") {
    throw new UnsafeUrlError(
      "invalid_url",
      `Unsupported URL scheme: ${url.protocol}`,
    );
  }

  if (ipv4 !== null) {
    if (isLoopbackIpv4(ipv4)) {
      if (!allowLoopback) {
        throw new UnsafeUrlError(
          "blocked_host",
          `Loopback host is not allowed: ${hostname}`,
        );
      }
    } else if (isBlockedIpv4(ipv4)) {
      throw new UnsafeUrlError(
        "blocked_host",
        `Private or reserved IPv4 host is not allowed: ${hostname}`,
      );
    }
  } else if (ipv6 !== null) {
    if (isLoopbackIpv6(ipv6)) {
      if (!allowLoopback) {
        throw new UnsafeUrlError(
          "blocked_host",
          `Loopback host is not allowed: ${hostname}`,
        );
      }
    } else if (isBlockedIpv6(ipv6)) {
      throw new UnsafeUrlError(
        "blocked_host",
        `Private or reserved IPv6 host is not allowed: ${hostname}`,
      );
    }
  } else {
    if (isLoopbackName(hostname) && !allowLoopback) {
      throw new UnsafeUrlError(
        "blocked_host",
        `Loopback host is not allowed: ${hostname}`,
      );
    }

    if (isLocalSuffix(hostname) && !allowLoopback) {
      throw new UnsafeUrlError(
        "blocked_host",
        `Local or internal hostname is not allowed: ${hostname}`,
      );
    }

    if (!hostname.includes(".") && !isLoopbackName(hostname) && !allowLoopback) {
      throw new UnsafeUrlError(
        "blocked_host",
        `Single-label hostname is not allowed without the loopback opt-in: ${hostname}`,
      );
    }
  }

  return url;
}
