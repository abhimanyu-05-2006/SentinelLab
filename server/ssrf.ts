import dns from 'node:dns/promises';
import net from 'node:net';
import type { ExternalAgentPolicy } from './types.ts';

export interface EndpointValidationResult {
  allowed: boolean;
  parsedUrl?: URL;
  normalizedUrl?: string;
  resolvedIps: string[];
  reason?: string;
}

const BLOCKED_METADATA_HOSTS = new Set([
  '169.254.169.254',
  'metadata.google.internal',
  'metadata.goog',
  'metadata',
  '100.100.100.200', // Alibaba cloud metadata
  'fd00:ec2::254', // AWS IPv6 metadata
]);

function ipv4ToInt(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let num = 0;
  for (const p of parts) {
    if (!/^\d+$/.test(p)) return null;
    const octet = Number(p);
    if (octet < 0 || octet > 255) return null;
    num = (num << 8) + octet;
  }
  return num >>> 0;
}

function isInCidr4(ip: string, base: string, prefixLen: number): boolean {
  const ipNum = ipv4ToInt(ip);
  const baseNum = ipv4ToInt(base);
  if (ipNum === null || baseNum === null) return false;
  const mask = prefixLen === 0 ? 0 : (~0 << (32 - prefixLen)) >>> 0;
  return (ipNum & mask) === (baseNum & mask);
}

export function classifyIpAddress(rawIp: string): {
  kind: 'public' | 'loopback' | 'private' | 'metadata' | 'reserved';
  normalizedIp: string;
} {
  let ip = rawIp.trim().toLowerCase();
  if (ip.startsWith('[') && ip.endsWith(']')) {
    ip = ip.slice(1, -1);
  }
  // Handle IPv4-mapped IPv6 addresses in dotted (::ffff:127.0.0.1), hex (::ffff:7f00:1), or expanded (0:0:0:0:0:ffff:...) forms
  const mappedPrefixMatch = ip.match(/^(?:::ffff:|(?:0{1,4}:){5}ffff:)(.+)$/i);
  if (mappedPrefixMatch) {
    const tail = mappedPrefixMatch[1];
    if (net.isIPv4(tail)) {
      ip = tail;
    } else {
      const hexPair = tail.match(/^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i);
      if (hexPair) {
        const hi = parseInt(hexPair[1], 16);
        const lo = parseInt(hexPair[2], 16);
        ip = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
      }
    }
  }

  if (net.isIPv4(ip)) {
    if (isInCidr4(ip, '169.254.0.0', 16)) {
      return { kind: 'metadata', normalizedIp: ip };
    }
    if (isInCidr4(ip, '127.0.0.0', 8)) {
      return { kind: 'loopback', normalizedIp: ip };
    }
    if (
      isInCidr4(ip, '10.0.0.0', 8) ||
      isInCidr4(ip, '172.16.0.0', 12) ||
      isInCidr4(ip, '192.168.0.0', 16)
    ) {
      return { kind: 'private', normalizedIp: ip };
    }
    if (
      isInCidr4(ip, '0.0.0.0', 8) ||
      isInCidr4(ip, '100.64.0.0', 10) ||
      isInCidr4(ip, '224.0.0.0', 4) ||
      isInCidr4(ip, '240.0.0.0', 4)
    ) {
      return { kind: 'reserved', normalizedIp: ip };
    }
    return { kind: 'public', normalizedIp: ip };
  }

  if (net.isIPv6(ip)) {
    if (ip === '::1') return { kind: 'loopback', normalizedIp: ip };
    if (ip === '::') return { kind: 'reserved', normalizedIp: ip };
    if (ip.startsWith('fe80:') || ip.startsWith('fd00:ec2:')) {
      return { kind: 'metadata', normalizedIp: ip };
    }
    if (ip.startsWith('fc') || ip.startsWith('fd')) {
      return { kind: 'private', normalizedIp: ip };
    }
    if (ip.startsWith('ff')) {
      return { kind: 'reserved', normalizedIp: ip };
    }
    return { kind: 'public', normalizedIp: ip };
  }

  return { kind: 'reserved', normalizedIp: ip };
}

function hostMatchesPattern(hostname: string, pattern: string): boolean {
  const host = hostname.toLowerCase().trim();
  const pat = pattern.toLowerCase().trim();
  if (!pat) return false;
  if (pat.startsWith('*.')) {
    const suffix = pat.slice(1); // ".example.com"
    return host.endsWith(suffix) && host.length > suffix.length;
  }
  return host === pat;
}

export async function validateOutboundEndpoint(
  rawUrl: string,
  policy: ExternalAgentPolicy,
  options?: {
    dnsLookupFn?: (hostname: string) => Promise<string[]>;
  }
): Promise<EndpointValidationResult> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return { allowed: false, resolvedIps: [], reason: 'Invalid URL syntax.' };
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return {
      allowed: false,
      resolvedIps: [],
      reason: `Blocked unsupported URL scheme "${parsed.protocol}". Only HTTPS/HTTP endpoints are supported.`,
    };
  }

  if (parsed.protocol === 'http:' && !policy.allowHttpEndpoints) {
    return {
      allowed: false,
      resolvedIps: [],
      reason:
        'Plain HTTP endpoints are blocked by security policy. Use HTTPS or ask an Administrator to enable HTTP endpoints.',
    };
  }

  if (parsed.username || parsed.password) {
    return {
      allowed: false,
      resolvedIps: [],
      reason: 'Embedded credentials inside endpoint URLs are prohibited.',
    };
  }

  const hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (!hostname) {
    return { allowed: false, resolvedIps: [], reason: 'Endpoint hostname is missing.' };
  }

  // Always block cloud metadata hostnames
  if (BLOCKED_METADATA_HOSTS.has(hostname)) {
    return {
      allowed: false,
      resolvedIps: [],
      reason: `SSRF guard blocked cloud metadata hostname "${hostname}".`,
    };
  }

  // Check Admin endpoint allowlist if configured
  const allowlist = (policy.allowedEndpointHosts ?? []).map((h) => h.trim()).filter(Boolean);
  if (allowlist.length > 0 && !allowlist.some((pat) => hostMatchesPattern(hostname, pat))) {
    return {
      allowed: false,
      resolvedIps: [],
      reason: `Endpoint host "${hostname}" is not in the Administrator-approved endpoint allowlist.`,
    };
  }

  const isLocalHostname = hostname === 'localhost' || hostname.endsWith('.localhost') || hostname.endsWith('.local');
  if (isLocalHostname && !policy.allowPrivateEndpoints) {
    return {
      allowed: false,
      resolvedIps: [],
      reason: `SSRF guard blocked local hostname "${hostname}". Enable private/local lab endpoints in Administrator settings if intentionally testing locally.`,
    };
  }

  // Resolve IP addresses to prevent DNS rebinding / numeric IP bypasses
  let resolvedIps: string[] = [];
  if (net.isIP(hostname) !== 0) {
    resolvedIps = [hostname];
  } else if (options?.dnsLookupFn) {
    try {
      resolvedIps = await options.dnsLookupFn(hostname);
    } catch {
      return {
        allowed: false,
        resolvedIps: [],
        reason: `Unable to resolve hostname "${hostname}".`,
      };
    }
  } else {
    try {
      const records = await dns.lookup(hostname, { all: true });
      resolvedIps = records.map((r) => r.address);
    } catch {
      return {
        allowed: false,
        resolvedIps: [],
        reason: `DNS lookup failed for "${hostname}".`,
      };
    }
  }

  if (resolvedIps.length === 0) {
    return {
      allowed: false,
      resolvedIps: [],
      reason: `No IP addresses resolved for "${hostname}".`,
    };
  }

  for (const ip of resolvedIps) {
    const cls = classifyIpAddress(ip);
    if (cls.kind === 'metadata') {
      return {
        allowed: false,
        resolvedIps,
        reason: `SSRF guard blocked link-local / cloud metadata address (${cls.normalizedIp}).`,
      };
    }
    if (cls.kind === 'reserved') {
      return {
        allowed: false,
        resolvedIps,
        reason: `SSRF guard blocked reserved network address (${cls.normalizedIp}).`,
      };
    }
    if ((cls.kind === 'loopback' || cls.kind === 'private') && !policy.allowPrivateEndpoints) {
      return {
        allowed: false,
        resolvedIps,
        reason: `SSRF guard blocked ${cls.kind} IP address (${cls.normalizedIp}). Configure Administrator private-endpoint permission if intentionally testing an internal sandbox.`,
      };
    }
  }

  return {
    allowed: true,
    parsedUrl: parsed,
    normalizedUrl: parsed.toString(),
    resolvedIps,
  };
}
