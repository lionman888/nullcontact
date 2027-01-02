import { syncBuiltinESMExports } from 'node:module';
import { isIP, Socket } from 'node:net';
import tls from 'node:tls';
import { redactIp, type TunnelPhase } from '@nullcontact/shared';
import { observeGatewayDirectory } from './gatewayDirectory.js';

// Directory endpoints in the installed 0.3.7 smolmix distribution.
const directories = [
  'validator.nymtech.net', 'rpc.nymtech.net', 'cdn1.media-platform.net',
  'nym-frontdoor.global.ssl.fastly.net', 'nym-frontdoor.vercel.app',
  'nymvpn.com', 'edge1.streaming-gateway.com', 'nymvpn-frontdoor.global.ssl.fastly.net',
];

export const auditLimitations =
  'SocketAudit uses in-process Node TCP/TLS socket observation (net.Socket.prototype.connect / tls.connect). ' +
  'These hooks may count a link twice. ' +
  'They cannot see pre-existing sockets, OS DNS, UDP, native addons, captured function references, ' +
  'or uninstrumented threads and child processes. Gateway host and WSS port are checked ' +
  'against the SDK directory response or operator pins. At least one gateway must connect. ' +
  'This trusts that directory and does not authenticate peers.';

export function isIpAddress(value: string): boolean {
  return isIP(value) !== 0;
}

export interface SocketObservation {
  timestampMs: number;
  phase?: TunnelPhase;
  transport: 'TCP' | 'TLS';
  host: string;
  servername: string | null;
  port: number | null;
  connected?: boolean;
  remoteAddress?: string | null;
  classification: 'NYM_ENTRY_OR_DIRECTORY' | 'UNEXPECTED_CLEARNET';
  basis?: 'SDK_DIRECTORY' | 'PINNED_ENTRY' | 'DIRECTORY_WSS' | 'UNLISTED';
}

export interface AuditOptions {
  protectedHosts: string[];
  tunnelPhase?: () => TunnelPhase;
  /** Exact host:port pins. A bare host permits port 9001 only. */
  entryHosts?: string[];
}

function isVerifiedGateway(item: SocketObservation): boolean {
  return item.connected === true && item.classification === 'NYM_ENTRY_OR_DIRECTORY' &&
    (item.basis === 'DIRECTORY_WSS' || item.basis === 'PINNED_ENTRY');
}

export function hasVerifiedGateway(sockets: readonly SocketObservation[]): boolean {
  return sockets.some(isVerifiedGateway);
}

function normalize(host: string): string {
  return host.toLowerCase().replace(/\.$/, '').replace(/^\[|\]$/g, '');
}

function redactDestination(host: string): string {
  const name = normalize(host);
  return isIpAddress(name) ? redactIp(name) : name;
}

// Diagnostic buckets partition unexpected observations. Bootstrap timing alone
// does not establish gateway identity, a completed handshake or bytes sent.
export function socketDiagnostics(observations: readonly SocketObservation[], protectedHosts: readonly string[]) {
  const hosts = new Set(protectedHosts.map(normalize));
  const gateways = new Map<string, string>();
  const counts = {
    protectedHostClearnetAttempts: 0,
    protectedHostClearnetConnections: 0,
    unverifiedGatewayHandshakeAttempts: 0,
    otherUnexpectedAttempts: 0,
    unexpectedClearnetCount: 0,
  };
  const summaries = observations.map(item => {
    const destination = redactDestination(item.host);
    // Count exact host:port pairs before redaction can collapse two prefixes.
    if (isVerifiedGateway(item)) {
      gateways.set(item.host + ':' + item.port, destination + ':' + item.port);
    }
    if (item.classification !== 'NYM_ENTRY_OR_DIRECTORY') {
      counts.unexpectedClearnetCount++;
      if (hosts.has(normalize(item.host)) || (item.servername && hosts.has(normalize(item.servername)))) {
        counts.protectedHostClearnetAttempts++;
        if (item.connected) counts.protectedHostClearnetConnections++;
      } else if (item.phase === 'BOOTSTRAPPING' && item.basis === 'UNLISTED') {
        counts.unverifiedGatewayHandshakeAttempts++;
      } else {
        counts.otherUnexpectedAttempts++;
      }
    }
    return {
      timestampMs: item.timestampMs, phase: item.phase ?? null, transport: item.transport,
      destination, port: item.port,
      servername: item.servername && redactDestination(item.servername),
      classification: item.classification, basis: item.basis ?? null, connected: item.connected ?? null,
    };
  });
  return {
    ...counts, observations: summaries, verifiedGatewayCount: gateways.size, connectedGateways: [...gateways.values()],
  };
}

function entryPin(pin: string) {
  const value = pin.trim();
  // Brackets disambiguate an IPv6 address followed by an explicit port.
  if (isIP(value) === 6) return { host: normalize(value), port: 9001 };
  const match = /^(\[[^\]]+\]|[a-zA-Z0-9._-]+)(?::(\d{1,5}))?$/.exec(value);
  const host = normalize(match?.[1] ?? '');
  const port = Number(match?.[2] ?? 9001);
  if (!host || (value.startsWith('[') && isIP(host) !== 6) || port < 1 || port > 65535) {
    throw new Error('Invalid Nym gateway pin. Expected host or host:port.');
  }
  return { host, port };
}

function destination(args: unknown[]) {
  // net.connect also calls Socket.connect with an internal [options, cb] tuple.
  const inputs: unknown[] = Array.isArray(args[0]) ? args[0] : args;
  const [first, second] = inputs;
  const options = inputs.find((x): x is Record<string, unknown> =>
    x !== null && typeof x === 'object') ?? {};
  const port = Number(options.port ?? first);
  const host = options.host ?? (typeof second === 'string' ? second : undefined);
  return {
    host: normalize(typeof host === 'string' ? host : 'unknown'),
    servername: typeof options.servername === 'string' ? normalize(options.servername) : null,
    port: Number.isSafeInteger(port) && port > 0 ? port : null,
  };
}

// Monkey patches are process-wide within this isolate. Never run direct
// baselines concurrently with a protected window, even in unrelated tasks.
let installed = false;

export class SocketAudit {
  readonly observations: SocketObservation[] = [];
  private readonly pins = new Map<string, Set<number>>();
  private readonly gateways = new Set<string>();
  private readonly protectedHosts: Set<string>;
  private readonly tunnelPhase?: () => TunnelPhase;
  private restore?: () => void;

  constructor(options: AuditOptions) {
    for (const pin of options.entryHosts ?? []) {
      const { host, port } = entryPin(pin);
      const ports = this.pins.get(host) ?? new Set<number>();
      ports.add(port);
      this.pins.set(host, ports);
    }
    this.protectedHosts = new Set(options.protectedHosts.map(normalize));
    this.tunnelPhase = options.tunnelPhase;
  }

  get passed(): boolean {
    return hasVerifiedGateway(this.observations) &&
      this.observations.every(item => item.classification === 'NYM_ENTRY_OR_DIRECTORY');
  }

  get diagnostics() {
    return socketDiagnostics(this.observations, [...this.protectedHosts]);
  }

  private classify(item: SocketObservation): void {
    const { host, port, servername } = item;
    if (this.protectedHosts.has(host) || (servername && servername !== host)) return;
    const ports = this.pins.get(host);
    // A directory response may not broaden an operator's explicit port pin.
    if (ports && (port === null || !ports.has(port))) return;
    if (directories.includes(host) && port === 443) item.basis = 'SDK_DIRECTORY';
    else if (ports) item.basis = 'PINNED_ENTRY';
    else if (servername === host && this.gateways.has(host + ':' + port)) item.basis = 'DIRECTORY_WSS';
    else return;
    item.classification = 'NYM_ENTRY_OR_DIRECTORY';
  }

  private record(transport: SocketObservation['transport'], args: unknown[]) {
    const item: SocketObservation = {
      timestampMs: Date.now(), phase: this.tunnelPhase?.(), transport, ...destination(args),
      classification: 'UNEXPECTED_CLEARNET', basis: 'UNLISTED', connected: false, remoteAddress: null,
    };
    this.classify(item);
    this.observations.push(item);
    return item;
  }

  start(): void {
    if (installed) throw new Error('A socket audit is already running');
    this.gateways.clear();
    this.observations.length = 0;
    // The first gateway connection uses a binary topology. The SDK then
    // reads a JSON listing, so recheck earlier attempts on each page.
    const restoreDirectory = observeGatewayDirectory(pairs => {
      for (const pair of pairs) this.gateways.add(pair);
      this.observations.forEach(item => this.classify(item));
    });
    const tcpConnect = Socket.prototype.connect;
    const tlsConnect = tls.connect;
    const observe = this.record.bind(this);
    const pending = new Set<() => void>();
    function track(socket: Socket, item: SocketObservation) {
      // A permitted destination is only an attempt until the socket connects.
      function connected() {
        detach();
        item.connected = true;
        item.remoteAddress = socket.remoteAddress ?? null;
      }
      function detach() {
        socket.off('connect', connected);
        socket.off('close', detach);
        pending.delete(detach);
      }
      pending.add(detach);
      socket.prependOnceListener('connect', connected);
      socket.once('close', detach);
      return socket;
    }
    Socket.prototype.connect = new Proxy(tcpConnect, {
      apply(target, self, args) {
        const item = observe('TCP', args);
        return track(Reflect.apply(target, self, args), item);
      },
    });
    tls.connect = new Proxy(tlsConnect, {
      apply(target, self, args) {
        const item = observe('TLS', args);
        return track(Reflect.apply(target, self, args), item);
      },
    });
    syncBuiltinESMExports();
    installed = true;
    this.restore = () => {
      for (const detach of pending) detach();
      restoreDirectory();
      Socket.prototype.connect = tcpConnect;
      tls.connect = tlsConnect;
      syncBuiltinESMExports();
      installed = false;
    };
  }

  stop(): void {
    this.restore?.();
    this.restore = undefined;
  }

  assertClean(): void {
    const unexpected = this.observations.filter(item => item.classification !== 'NYM_ENTRY_OR_DIRECTORY');
    if (unexpected.length) {
      throw new Error('Unexpected clearnet target(s): ' +
        [...new Set(unexpected.map(item => redactDestination(item.host) + ':' + item.port))].join(', '));
    }
    if (!hasVerifiedGateway(this.observations)) {
      throw new Error('No verified Nym gateway connection observed. Audit inconclusive.');
    }
  }
}
