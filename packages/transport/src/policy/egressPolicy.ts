import { DEFAULT_DOH_ENDPOINTS, DEFAULT_PAYLOAD_BUDGET_BYTES } from '@nullcontact/shared';
import type { SetupMixTunnelOpts } from '../backend/nymBackend.js';

const encoder = new TextEncoder();
const maxUrlBytes = 2048;
const headroomBytes = 512;
const vettedDoh = new Set([
  'https://1.1.1.1/dns-query', 'https://8.8.8.8/dns-query',
  'https://cloudflare-dns.com/dns-query', 'https://dns.google/dns-query',
]);

export class EgressPolicyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = new.target.name;
  }
}
export class PayloadBudgetExceededError extends EgressPolicyError {}
export class TunnelNotReadyError extends EgressPolicyError {}
export class PrivacyDowngradeError extends EgressPolicyError {}
export class RedirectBlockedError extends EgressPolicyError {
  readonly redirectsBlocked = 1;
  constructor(readonly status: number) {
    super('Redirect follow-up denied (HTTP ' + status + '); 0 follow-up bytes sent');
  }
}
export class StaleSessionError extends Error {
  override name = 'StaleSessionError';
  constructor(readonly sessionId: number) {
    super('Discarded result from session #' + sessionId);
  }
}

export interface EgressPolicyOptions {
  allowedHosts?: readonly string[];
  allowedPorts?: readonly number[];
  allowLoopbackForTesting?: boolean;
}
export interface InspectionGrant {
  readonly host: string;
  readonly reason: string;
}

// Use the URL parser to normalize decimal, octal and hexadecimal IPv4 aliases
// and to compress IPv6 before applying the address filters.
function canonicalHost(value: string): string {
  if (!value || /[\s/?#@\\%*]/.test(value) || (value.includes(':') && !/^\[[\da-f:.]+\]$/i.test(value))) {
    throw new EgressPolicyError('Invalid hostname');
  }
  const authority = 'https://' + value;
  if (!URL.canParse(authority)) throw new EgressPolicyError('Invalid hostname');
  const host = new URL(authority).hostname.replace(/\.$/, '');
  if (!host || host.includes('..') || host.startsWith('.') || host.endsWith('.')) {
    throw new EgressPolicyError('Invalid hostname');
  }
  return host;
}

function loopback(host: string): boolean {
  return host === 'localhost' || host.endsWith('.localhost') ||
    host === '[::1]' || /^127\.\d+\.\d+\.\d+$/.test(host);
}

function restricted(host: string): boolean {
  if (loopback(host) || /(^|\.)(local|internal|home\.arpa)$/.test(host)) return true;
  if (host.startsWith('[')) {
    // Reject unspecified, mapped/compatible IPv4, ULA, link-local, multicast,
    // translation and transition prefixes. No interface identifiers.
    return /^\[(?::|f[cd]|fe[89a-f]|ff|64:ff9b:|2002:|2001:0:|2001::)/.test(host);
  }
  if (!host.includes('.')) return true;
  if (!/^\d+\.\d+\.\d+\.\d+$/.test(host)) return false;
  const [a, b] = host.split('.').map(Number) as [number, number, number, number];
  return a === 0 || a === 10 || a >= 224 || (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) || (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127) ||
    (a === 198 && (b === 18 || b === 19));
}

export function secureTunnelOptions(options: SetupMixTunnelOpts = {}): SetupMixTunnelOpts {
  const dohEndpoints = options.dohEndpoints === undefined ? DEFAULT_DOH_ENDPOINTS : options.dohEndpoints;
  if (options.disablePoissonTraffic || options.disableCoverTraffic ||
      (options.forceTls !== undefined && options.forceTls !== true)) {
    throw new PrivacyDowngradeError('TLS, Poisson traffic and cover traffic are mandatory');
  }
  const endpoints = Array.isArray(dohEndpoints) ? [...dohEndpoints] : [];
  if (!endpoints.length || endpoints.some(endpoint => !vettedDoh.has(endpoint))) {
    throw new PrivacyDowngradeError('Only approved Cloudflare and Google DoH endpoints are permitted (#7570)');
  }
  return {
    ...options, forceTls: true, disablePoissonTraffic: false, disableCoverTraffic: false,
    dohEndpoints: endpoints, maxRedirects: 0,
  };
}

export class EgressPolicy {
  private readonly hosts = new Set<string>();
  private readonly suffixes: string[] = [];
  private readonly ports: Set<number>;
  private readonly local: boolean;
  private readonly grants = new WeakSet<InspectionGrant>();

  constructor(options: EgressPolicyOptions = {}) {
    this.local = options.allowLoopbackForTesting === true;
    this.ports = new Set(options.allowedPorts ?? [443, 8545]);
    for (const item of options.allowedHosts ?? ['*.bnbchain.org']) {
      if (item.startsWith('*.')) this.suffixes.push('.' + canonicalHost(item.slice(2)));
      else this.hosts.add(canonicalHost(item));
    }
  }

  private publicHost(value: string): string {
    const host = canonicalHost(value);
    if (restricted(host) && !(this.local && loopback(host))) {
      throw new EgressPolicyError('Local or reserved destination denied');
    }
    return host;
  }

  // A capability for a single inspection. Never mutate the global allowlist.
  grantInspectionHost(value: string, reason: string): InspectionGrant {
    if (!reason.trim()) throw new EgressPolicyError('Inspection grant requires an explicit reason');
    const grant = Object.freeze({ host: this.publicHost(value), reason: reason.trim() });
    this.grants.add(grant);
    return grant;
  }

  assertHostname(value: string, grant?: InspectionGrant): string {
    const host = this.publicHost(value);
    if (grant && grant.host === host && this.grants.delete(grant)) return host;
    if (!this.hosts.has(host) && !this.suffixes.some(suffix => host.endsWith(suffix))) {
      throw new EgressPolicyError('Host outside destination allowlist');
    }
    return host;
  }

  assertDestination(value: string, protocol: 'https:' | 'wss:' = 'https:', grant?: InspectionGrant): URL {
    if (value.length > maxUrlBytes || encoder.encode(value).byteLength > maxUrlBytes) {
      throw new PayloadBudgetExceededError('URL exceeds 2048 bytes (#7569)');
    }
    if (!URL.canParse(value)) throw new EgressPolicyError('Invalid destination URL');
    const url = new URL(value);
    if (encoder.encode(url.href).byteLength > maxUrlBytes) {
      throw new PayloadBudgetExceededError('Serialized URL exceeds 2048 bytes (#7569)');
    }
    if (url.username || url.password || [...value].some(c => c <= ' ' || c === '\\')) {
      throw new EgressPolicyError('Invalid URL or embedded credentials');
    }
    const localHttp = protocol === 'https:' && url.protocol === 'http:' &&
      this.local && loopback(canonicalHost(url.hostname));
    if (url.protocol !== protocol && !localHttp) throw new EgressPolicyError('Protocol denied');
    const port = Number(url.port || (localHttp ? 80 : 443));
    if (!this.ports.has(port)) throw new EgressPolicyError('Port outside destination allowlist');
    url.hostname = this.assertHostname(url.hostname, grant);
    url.hash = '';
    return url;
  }

  assertDnsAnswer(ip: string): void {
    const host = canonicalHost(ip.includes(':') ? '[' + ip + ']' : ip);
    if (restricted(host)) throw new EgressPolicyError('Local or reserved DNS answer denied');
    if (!host.startsWith('[') && (!/^\d+\.\d+\.\d+\.\d+$/.test(host) || ip !== host)) {
      throw new EgressPolicyError('Expected a numeric DNS answer');
    }
  }

  assertRequest(target: URL, method: string, headers: Headers, bodyBytes: number): void {
    if (!/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(method)) {
      throw new EgressPolicyError('Invalid HTTP method');
    }
    const path = target.href.slice(target.origin.length);
    const line = method + ' ' + path + ' HTTP/1.1\r\nHost: ' + target.host + '\r\n';
    let bytes = encoder.encode(line).byteLength + 2 + headroomBytes + bodyBytes;
    headers.forEach((value, name) => {
      bytes += encoder.encode(name + ': ' + value + '\r\n').byteLength;
    });
    this.assertPayload(bytes);
  }

  assertPayload(bytes: number): void {
    if (!Number.isSafeInteger(bytes) || bytes < 0 || bytes >= DEFAULT_PAYLOAD_BUDGET_BYTES) {
      throw new PayloadBudgetExceededError('Upload must be less than 8192 bytes (#7569)');
    }
  }
}
