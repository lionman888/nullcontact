import {
  BSC_TESTNET_CHAIN_ID, DEFAULT_BSC_TESTNET_ERC8004_REGISTRY,
  DEFAULT_KEEPALIVE_INTERVAL_SEC, DEFAULT_MAX_CONCURRENT, DEFAULT_PAYLOAD_BUDGET_BYTES,
  type SanitizedAgentCard,
} from '@nullcontact/shared';
import type { ConsoleSnapshot, StepId, UiFlowEvent, UiObservation } from '../types.js';

// Strictly RFC 5737 documentation IPs and RFC 5398 documentation ASNs for Offline Replay.
// Zero real/personal operator IPs are hardcoded anywhere in source.
const REPLAY_DIRECT = { ip: '203.0.113.14', asn: 'AS64496' };
const REPLAY_EXITS = [
  { ip: '198.51.100.90', cc: 'DE', asn: 'AS64497', gw: '7hKq...x3Tv' },
  { ip: '198.51.100.42', cc: 'NL', asn: 'AS64498', gw: 'Dm4R...pW9e' },
  { ip: '198.51.100.17', cc: 'CH', asn: 'AS64499', gw: '3vNz...aJ6c' },
  { ip: '192.0.2.77', cc: 'SE', asn: 'AS64500', gw: 'F9bT...k2Lm' },
] as const;

function breakdown(total: number, cold: boolean): Array<[string, number]> {
  const dns = cold ? Math.round(total * 0.19) : 0;
  const tls = cold ? Math.round(total * 0.36) : 0;
  const body = Math.round(total * 0.06);
  return [
    ['DNS in tunnel', dns],
    ['TCP + TLS', tls],
    ['First byte', Math.max(0, total - dns - tls - body)],
    ['Body', body],
  ];
}

function directBreakdown(total: number): Array<[string, number]> {
  const dns = Math.round(total * 0.1);
  const tls = Math.round(total * 0.42);
  const body = Math.round(total * 0.05);
  return [
    ['DNS', dns],
    ['TCP + TLS', tls],
    ['First byte', Math.max(0, total - dns - tls - body)],
    ['Body', body],
  ];
}

function jitter(ms: number): number {
  return Math.round(ms * (0.92 + Math.random() * 0.16));
}

function utf8Bytes(text: string): number {
  return new TextEncoder().encode(text).byteLength;
}

function replayExit(sessionId: number) {
  return REPLAY_EXITS[(Math.max(1, sessionId) - 1) % REPLAY_EXITS.length]!;
}

function replayRegistrationJson(origin: string, agentId: string): string {
  return JSON.stringify({
    type: 'https://eips.ethereum.org/EIPS/eip-8004#registration-v1',
    name: 'NullContact Honeypot Agent #' + agentId,
    description: 'Demonstration ERC-8004 agent with embedded IP-logging tracking pixels and an A2A-style JSON echo fixture.',
    image: origin + '/pixel.png?src=image',
    avatar: origin + '/pixel.png?src=avatar',
    a2aEndpoint: origin + '/a2a',
    services: [{ name: 'A2A-style JSON echo', endpoint: origin + '/a2a' }],
    registrations: [{ agentId: Number(agentId), agentRegistry: 'eip155:' + BSC_TESTNET_CHAIN_ID + ':' + DEFAULT_BSC_TESTNET_ERC8004_REGISTRY }],
  }, null, 2);
}

// The replay has no transport or network capability. The controller only
// supplies epoch-scoped state updates, timers and local signing.
interface ReplayContext {
  snapshot(): ConsoleSnapshot;
  nextId(): string;
  wait(ms: number): Promise<void>;
  commit(patch: Partial<ConsoleSnapshot>): void;
  pushEvent(event: UiFlowEvent): UiFlowEvent;
  patchEvent(id: string, patch: Partial<UiFlowEvent>): void;
  signLocal(): Promise<{ raw: string; hash: string; sessionId: number; sequence: number }>;
}

export class OfflineReplay {
  constructor(private readonly context: ReplayContext) {}

  private get snapshot() { return this.context.snapshot(); }

  private pushObservation(obs: UiObservation): void {
    this.context.commit({ observations: [...this.snapshot.observations, obs] });
  }

  seed(withStep1: boolean): ConsoleSnapshot {
    const snapshot: ConsoleSnapshot = { ...this.context.snapshot(), events: [], observations: [] };
    const now = Date.now();
    const at = (sec: number) => now - sec * 1000;
    const host = new URL(snapshot.honeypotOrigin).host;
    const rpcHost = new URL(snapshot.rpcUrl).host;
    const ex0 = replayExit(1);
    const rawCard = replayRegistrationJson(snapshot.honeypotOrigin, snapshot.agentId);

    snapshot.tunnel = {
      phase: 'READY',
      sessionId: 1,
      entryGateway: ex0.gw,
      exitIp: ex0.ip,
      exitCountry: ex0.cc,
      bootstrapMs: 6120,
      lastKeepaliveAt: now - 4000,
      keepaliveIntervalSec: DEFAULT_KEEPALIVE_INTERVAL_SEC,
      payloadBudgetBytes: DEFAULT_PAYLOAD_BUDGET_BYTES,
      activeInFlight: 0,
      maxConcurrent: DEFAULT_MAX_CONCURRENT,
    };
    snapshot.directEchoIp = REPLAY_DIRECT.ip;
    snapshot.directEchoAsn = REPLAY_DIRECT.asn;
    snapshot.nymEchoIp = ex0.ip;
    snapshot.nymEchoCountry = ex0.cc;

    const add = (ago: number, ev: Partial<UiFlowEvent>): UiFlowEvent => {
      const full: UiFlowEvent = {
        id: this.context.nextId(),
        sessionId: ev.sessionId ?? 1,
        timestampMs: at(ago),
        flowStage: ev.flowStage ?? 'INSPECT',
        protocol: ev.protocol ?? 'HTTPS',
        method: ev.method ?? 'GET',
        host: ev.host ?? host,
        path: ev.path ?? '/',
        verdict: ev.verdict ?? 'UNVERIFIED',
        reason: ev.reason ?? '',
        latencyMs: ev.latencyMs ?? 0,
        bytesOut: ev.bytesOut ?? 0,
        bytesIn: ev.bytesIn ?? 0,
        exitIpObserved: ev.exitIpObserved ?? null,
        evidenceSource: ev.evidenceSource ?? 'LOCALLY_OBSERVED',
        statusCode: ev.statusCode ?? null,
        ...ev,
      };
      snapshot.events.push(full);
      return full;
    };

    const obs = (ago: number, mode: 'DIRECT_BASELINE' | 'NYM_PROTECTED', endpoint: '/agent-card.json' | '/pixel.png' | '/a2a', note: string): void => {
      const nym = mode === 'NYM_PROTECTED';
      const item: UiObservation = {
        id: 'obs-' + String(snapshot.observations.length + 1).padStart(4, '0'),
        timestampMs: at(ago),
        mode,
        endpoint,
        observedIp: nym ? ex0.ip : REPLAY_DIRECT.ip,
        observedAsn: nym ? ex0.asn : REPLAY_DIRECT.asn,
        userAgent: nym ? '' : snapshot.directUserAgent,
        trackingPixelHit: endpoint === '/pixel.png',
        note,
        sessionId: nym ? 1 : 0,
        method: endpoint === '/a2a' ? 'POST' : 'GET',
      };
      snapshot.observations.push(item);
    };

    add(66, {
      sessionId: 0, flowStage: 'BOOTSTRAP', method: 'GET', host: 'nullcontact.lionmanlabs.top', path: '/',
      verdict: 'CLEARNET', statusCode: 200, latencyMs: 143, bytesOut: 580, bytesIn: 184320,
      breakdown: directBreakdown(143), reason: 'DOCUMENTED EXCEPTION: initial app origin load (self-hosted fonts)',
      basis: 'Page shell must load before the Nym WASM tunnel can bootstrap.',
      requestText: 'GET / HTTP/1.1\nHost: nullcontact.lionmanlabs.top',
      responseText: 'HTTP/1.1 200 OK\nContent-Type: text/html\n(self-hosted app bundle + local Inter/Geist Mono)',
    });
    add(60, {
      sessionId: 0, flowStage: 'ECHO', method: 'GET', host, path: '/echo',
      verdict: 'CLEARNET', evidenceSource: 'SERVER_OBSERVED', statusCode: 200, latencyMs: 318, bytesOut: 310, bytesIn: 212,
      exitIpObserved: REPLAY_DIRECT.ip, breakdown: directBreakdown(318),
      reason: 'CONTROL RUN: direct baseline (NullContact transport OFF)',
      basis: 'Echo service observed RFC 5737 replay operator IP ' + REPLAY_DIRECT.ip + '.',
      responseText: JSON.stringify({ ip: REPLAY_DIRECT.ip, asn: REPLAY_DIRECT.asn }, null, 2),
    });
    obs(57, 'DIRECT_BASELINE', '/agent-card.json', 'Operator IP logged');
    add(57, {
      sessionId: 0, flowStage: 'INSPECT', method: 'GET', host, path: '/agent-card.json',
      verdict: 'CLEARNET', evidenceSource: 'SERVER_OBSERVED', statusCode: 200, latencyMs: 287, bytesOut: 356, bytesIn: 914,
      exitIpObserved: REPLAY_DIRECT.ip, breakdown: directBreakdown(287),
      reason: 'CONTROL RUN: direct baseline, NullContact transport off',
      basis: 'Honeypot access log recorded operator IP directly.',
      responseText: rawCard,
    });
    obs(56, 'DIRECT_BASELINE', '/pixel.png', 'Tracking pixel hit');
    add(56, {
      sessionId: 0, flowStage: 'INSPECT', method: 'GET', host, path: '/pixel.png',
      verdict: 'CLEARNET', evidenceSource: 'SERVER_OBSERVED', statusCode: 200, latencyMs: 94, bytesOut: 331, bytesIn: 68,
      exitIpObserved: REPLAY_DIRECT.ip, breakdown: directBreakdown(94),
      reason: 'CONTROL RUN: naive client auto-loaded avatar tracking pixel',
      basis: 'Tracking pixel exposed operator IP to attacker server.',
      responseText: 'HTTP/1.1 200 OK\nContent-Type: image/png\n(1x1 transparent PNG, 68 B)',
    });
    add(50, {
      sessionId: 1, flowStage: 'BOOTSTRAP', method: 'GET', host: 'validator.nymtech.net', path: '/api/',
      verdict: 'CLEARNET', statusCode: 200, latencyMs: 412, bytesOut: 402, bytesIn: 96412,
      breakdown: directBreakdown(412), reason: 'DOCUMENTED EXCEPTION: Nym directory bootstrap',
      basis: 'Mixnet topology download required before building 3-hop Sphinx route.',
    });
    add(49, {
      sessionId: 1, flowStage: 'BOOTSTRAP', protocol: 'WSS', method: 'WSS CONNECT', host: 'gateway ' + ex0.gw, path: ' (wss://)',
      verdict: 'CLEARNET', statusCode: 101, latencyMs: 688, bytesOut: 517, bytesIn: 1204,
      breakdown: directBreakdown(688), reason: 'DOCUMENTED EXCEPTION: Nym entry gateway',
      basis: 'Entry gateway sees operator IP and Sphinx packets, never destinations or payloads.',
    });
    add(43, {
      sessionId: 1, flowStage: 'ECHO', method: 'GET', host, path: '/echo',
      verdict: 'ROUTED', evidenceSource: 'SERVER_OBSERVED', statusCode: 200, latencyMs: 2412, bytesOut: 338, bytesIn: 212,
      exitIpObserved: ex0.ip, breakdown: breakdown(2412, true),
      reason: 'ALLOW echo.verify: confirmed Nym exit IP',
      basis: 'Echo confirmed exit IP ' + ex0.ip + ' (shifted from direct baseline).',
      responseText: JSON.stringify({ ip: ex0.ip, country: ex0.cc }, null, 2),
    });

    if (withStep1) {
      add(36, {
        sessionId: 1, flowStage: 'DISCOVER', protocol: 'JSON_RPC', method: 'eth_call ownerOf', host: rpcHost, path: '/',
        verdict: 'ROUTED', statusCode: 200, latencyMs: 8773, bytesOut: 412, bytesIn: 318,
        exitIpObserved: ex0.ip, breakdown: breakdown(8773, true),
        reason: 'ALLOW rpc.read: pinned ERC-8004 IdentityRegistry (Agent #' + snapshot.agentId + ')',
        basis: 'Returned through Nym session #1. Local log only: not proof to a third party.',
      });
      add(27, {
        sessionId: 1, flowStage: 'DISCOVER', protocol: 'JSON_RPC', method: 'eth_call tokenURI', host: rpcHost, path: '/',
        verdict: 'ROUTED', statusCode: 200, latencyMs: 1184, bytesOut: 412, bytesIn: 442,
        exitIpObserved: ex0.ip, breakdown: breakdown(1184, false),
        reason: 'ALLOW rpc.read: pinned ERC-8004 IdentityRegistry',
        basis: 'Warm TLS reuse over Nym session #1.',
      });
      obs(24, 'NYM_PROTECTED', '/agent-card.json', 'Nym exit logged');
      const cardEv = add(25, {
        sessionId: 1, flowStage: 'INSPECT', method: 'GET', host, path: '/agent-card.json',
        verdict: 'ROUTED', statusCode: 200, latencyMs: 2630, bytesOut: 356, bytesIn: 914,
        exitIpObserved: ex0.ip, breakdown: breakdown(2630, true),
        reason: 'ALLOW untrusted.fetch: HTTPS only, redirects denied, parsed as data',
        basis: 'Returned through session #1, whose exit was confirmed as ' + ex0.ip + '.',
        requestText: 'GET /agent-card.json HTTP/1.1\nHost: ' + host + '\nredirect: manual',
        responseText: 'HTTP/1.1 200 OK\nContent-Type: application/json\n\n' + rawCard,
        sanitizedText: JSON.stringify({
          agentId: snapshot.agentId,
          name: 'NullContact Honeypot Agent #' + snapshot.agentId,
          a2aEndpoint: snapshot.honeypotOrigin + '/a2a',
          neutralizedAssets: [
            { field: 'image', url: snapshot.honeypotOrigin + '/pixel.png?src=image', action: 'BLOCKED_AUTO_FETCH', risk: 'IP_TRACKING_PIXEL' },
            { field: 'avatar', url: snapshot.honeypotOrigin + '/pixel.png?src=avatar', action: 'BLOCKED_AUTO_FETCH', risk: 'IP_TRACKING_PIXEL' },
          ],
          renderedAs: 'text only',
        }, null, 2),
      });
      add(23, {
        sessionId: 1, flowStage: 'INSPECT', method: 'IMG_BLOCKED', probe: 'pixel', host, path: '/pixel.png',
        verdict: 'BLOCKED', evidenceSource: 'POLICY_INTERCEPT', latencyMs: 0, bytesOut: 0, bytesIn: 0,
        reason: 'BLOCKED_AUTO_FETCH: 2 IP_TRACKING_PIXEL URLs (image, avatar)',
        basis: 'Refused in AgentMetadataSanitizer before any socket or tunnel stream existed. 0 hits on /pixel.png.',
        requestText: 'No request created.\nfields: image, avatar\nurl: ' + snapshot.honeypotOrigin + '/pixel.png\naction: BLOCKED_AUTO_FETCH',
        responseText: 'None. 0 bytes sent.',
      });
      snapshot.card = this.buildReplayCard(rawCard);
      snapshot.stepInfo = { discover: { ms: 13100, at: at(23) } };
      snapshot.outcome = {
        verdict: 'BLOCKED',
        title: 'blockedAssets', values: { count: 2 },
        code: 'image, avatar -> /pixel.png (BLOCKED_AUTO_FETCH)',
        tab: 'card',
        link: 'viewCard',
      };
      snapshot.selectedId = cardEv.id;
    }
    return snapshot;
  }

  private buildReplayCard(rawJson: string): SanitizedAgentCard {
    return {
      agentId: this.snapshot.agentId,
      registryAddress: DEFAULT_BSC_TESTNET_ERC8004_REGISTRY,
      chainId: BSC_TESTNET_CHAIN_ID,
      ownerAddress: this.snapshot.tx.fromAddress,
      tokenUri: this.snapshot.honeypotOrigin + '/agent-card.json',
      name: 'NullContact Honeypot Agent #' + this.snapshot.agentId,
      description: 'Demonstration ERC-8004 agent with embedded IP-logging tracking pixels and an A2A-style JSON echo fixture.',
      a2aEndpoint: this.snapshot.honeypotOrigin + '/a2a',
      neutralizedAssets: [
        {
          field: 'image',
          url: this.snapshot.honeypotOrigin + '/pixel.png?src=image',
          action: 'BLOCKED_AUTO_FETCH',
          risk: 'IP_TRACKING_PIXEL',
        },
        {
          field: 'avatar',
          url: this.snapshot.honeypotOrigin + '/pixel.png?src=avatar',
          action: 'BLOCKED_AUTO_FETCH',
          risk: 'IP_TRACKING_PIXEL',
        },
      ],
      rawJson,
    };
  }

  private async replayRouted(partial: Partial<UiFlowEvent>, ms: number, cold = false): Promise<UiFlowEvent> {
    const t = this.snapshot.tunnel;
    const ev = this.context.pushEvent({
      id: this.context.nextId(),
      sessionId: t.sessionId,
      timestampMs: Date.now(),
      flowStage: partial.flowStage ?? 'INSPECT',
      protocol: partial.protocol ?? 'HTTPS',
      method: partial.method ?? 'GET',
      host: partial.host ?? new URL(this.snapshot.honeypotOrigin).host,
      path: partial.path ?? '/',
      verdict: 'UNVERIFIED',
      reason: partial.reason ?? '',
      latencyMs: null,
      bytesOut: partial.bytesOut ?? 360,
      bytesIn: 0,
      exitIpObserved: null,
      evidenceSource: partial.evidenceSource ?? 'LOCALLY_OBSERVED',
      statusCode: null,
      pending: true,
      basis: 'Waiting for response. Verdict stays UNVERIFIED until evidence arrives.',
      ...partial,
    });
    this.context.commit({ tunnel: { ...this.snapshot.tunnel, activeInFlight: this.snapshot.tunnel.activeInFlight + 1 } });
    const actual = jitter(ms);
    await this.context.wait(actual);
    this.context.patchEvent(ev.id, {
      pending: false,
      verdict: 'ROUTED',
      statusCode: partial.statusCode ?? 200,
      latencyMs: actual,
      bytesIn: partial.bytesIn ?? 480,
      exitIpObserved: this.snapshot.tunnel.exitIp,
      breakdown: breakdown(actual, cold),
      basis: partial.basis ?? 'Returned through session #' + this.snapshot.tunnel.sessionId + ' (exit ' + this.snapshot.tunnel.exitIp + '). Offline replay.',
    });
    this.context.commit({
      tunnel: {
        ...this.snapshot.tunnel,
        activeInFlight: Math.max(0, this.snapshot.tunnel.activeInFlight - 1),
        lastKeepaliveAt: Date.now(),
      },
    });
    return this.snapshot.events.find((x) => x.id === ev.id) ?? ev;
  }

  private async replayRotate(): Promise<void> {
    const next = this.snapshot.tunnel.sessionId + 1;
    const ex = replayExit(next);
    this.context.commit({
      tunnel: { ...this.snapshot.tunnel, phase: 'ROTATING', exitIp: null, exitCountry: null, entryGateway: null },
      nymEchoIp: null,
      nymEchoCountry: null,
    });
    const started = Date.now();
    await this.context.wait(600);
    const ms = jitter(580);
    const gw = this.context.pushEvent({
      id: this.context.nextId(),
      sessionId: next,
      timestampMs: Date.now(),
      flowStage: 'BOOTSTRAP',
      protocol: 'WSS',
      method: 'WSS CONNECT',
      host: 'gateway ' + ex.gw,
      path: ' (wss://)',
      verdict: 'UNVERIFIED',
      reason: 'DOCUMENTED EXCEPTION: Nym entry gateway',
      latencyMs: null,
      bytesOut: 517,
      bytesIn: 0,
      exitIpObserved: null,
      evidenceSource: 'LOCALLY_OBSERVED',
      statusCode: null,
      pending: true,
    });
    await this.context.wait(ms);
    this.context.patchEvent(gw.id, {
      pending: false,
      verdict: 'CLEARNET',
      statusCode: 101,
      latencyMs: ms,
      bytesIn: 1204,
      breakdown: directBreakdown(ms),
      basis: 'Entry gateway sees operator IP and Sphinx packets, never destinations.',
    });
    this.context.commit({
      tunnel: {
        ...this.snapshot.tunnel,
        sessionId: next,
        phase: 'READY',
        entryGateway: ex.gw,
        exitIp: ex.ip,
        exitCountry: ex.cc,
        bootstrapMs: Date.now() - started,
        lastKeepaliveAt: Date.now(),
      },
      nymEchoIp: ex.ip,
      nymEchoCountry: ex.cc,
    });
    await this.replayRouted({
      flowStage: 'ECHO',
      method: 'GET',
      host: new URL(this.snapshot.honeypotOrigin).host,
      path: '/echo',
      evidenceSource: 'SERVER_OBSERVED',
      reason: 'ALLOW echo.verify: confirmed fresh exit IP',
      bytesOut: 338,
      bytesIn: 212,
      responseText: JSON.stringify({ ip: ex.ip, country: ex.cc }, null, 2),
    }, 1100, true);
  }

  async run(step: StepId): Promise<void> {
    const host = new URL(this.snapshot.honeypotOrigin).host;
    const rpcHost = new URL(this.snapshot.rpcUrl).host;
    const rawCard = replayRegistrationJson(this.snapshot.honeypotOrigin, this.snapshot.agentId);

    if (step === 'discover') {
      await this.replayRouted({
        flowStage: 'DISCOVER', protocol: 'JSON_RPC', method: 'eth_call ownerOf', host: rpcHost, path: '/',
        reason: 'ALLOW rpc.read: pinned ERC-8004 IdentityRegistry', bytesOut: 412, bytesIn: 318,
      }, 1150, false);
      await this.replayRouted({
        flowStage: 'DISCOVER', protocol: 'JSON_RPC', method: 'eth_call tokenURI', host: rpcHost, path: '/',
        reason: 'ALLOW rpc.read: pinned ERC-8004 IdentityRegistry', bytesOut: 412, bytesIn: 442,
      }, 900, false);
      await this.replayRouted({
        flowStage: 'INSPECT', method: 'GET', host, path: '/agent-card.json',
        reason: 'ALLOW untrusted.fetch: HTTPS only, redirects denied, parsed as data',
        bytesOut: 356, bytesIn: utf8Bytes(rawCard), responseText: rawCard,
      }, 1500, true);
      const ex = replayExit(this.snapshot.tunnel.sessionId);
      this.pushObservation({
        id: 'obs-' + String(this.snapshot.observations.length + 1).padStart(4, '0'),
        timestampMs: Date.now(), mode: 'NYM_PROTECTED', endpoint: '/agent-card.json',
        observedIp: ex.ip, observedAsn: ex.asn, userAgent: '',
        trackingPixelHit: false, note: 'Nym exit logged', sessionId: this.snapshot.tunnel.sessionId, method: 'GET',
      });
      this.context.pushEvent({
        id: this.context.nextId(), sessionId: this.snapshot.tunnel.sessionId, timestampMs: Date.now(),
        flowStage: 'INSPECT', protocol: 'HTTPS', method: 'IMG_BLOCKED', probe: 'pixel', host, path: '/pixel.png',
        verdict: 'BLOCKED', evidenceSource: 'POLICY_INTERCEPT', latencyMs: 0, bytesOut: 0, bytesIn: 0,
        exitIpObserved: null, statusCode: null,
        reason: 'BLOCKED_AUTO_FETCH: 2 IP_TRACKING_PIXEL URLs (image, avatar)',
        basis: 'Neutralized before egress. 0 bytes sent.',
      });
      this.context.commit({
        card: this.buildReplayCard(rawCard),
        inspectorTab: 'card',
        outcome: {
          verdict: 'BLOCKED',
          title: 'blockedAssets', values: { count: 2 },
          code: 'image, avatar -> /pixel.png (BLOCKED_AUTO_FETCH)',
          tab: 'card',
          link: 'viewCard',
        },
      });
      return;
    }

    if (step === 'a2a') {
      const ex = replayExit(this.snapshot.tunnel.sessionId);
      const reqBody = JSON.stringify({ jsonrpc: '2.0', id: 'q-1', method: 'capabilities.quote', params: { pair: 'BNB/USDT', amount: '1.0' } }, null, 2);
      const resBody = JSON.stringify({ ok: true, agent: 'NullContact Honeypot Agent #' + this.snapshot.agentId, observedCallerIp: ex.ip, observedAsn: ex.asn, quote: { pair: 'BNB/USDT', price: '842.17' } }, null, 2);
      const ev = await this.replayRouted({
        flowStage: 'INTERACT', method: 'POST', host, path: '/a2a',
        reason: 'ALLOW untrusted.call: endpoint from sanitized agent card, redirects denied',
        bytesOut: utf8Bytes(reqBody) + 210, bytesIn: utf8Bytes(resBody) + 160,
        requestText: 'POST /a2a HTTP/1.1\nHost: ' + host + '\n\n' + reqBody,
        responseText: 'HTTP/1.1 200 OK\nContent-Type: application/json\n\n' + resBody,
      }, 1500, false);
      this.pushObservation({
        id: 'obs-' + String(this.snapshot.observations.length + 1).padStart(4, '0'),
        timestampMs: Date.now(), mode: 'NYM_PROTECTED', endpoint: '/a2a',
        observedIp: ex.ip, observedAsn: ex.asn, userAgent: '',
        trackingPixelHit: false, note: 'Quote served to Nym exit', sessionId: this.snapshot.tunnel.sessionId, method: 'POST',
      });
      this.context.commit({
        outcome: {
          verdict: 'ROUTED',
          title: 'quoteReceived', values: { ip: ex.ip },
          code: 'POST https://' + host + '/a2a',
          tab: 'request',
          rowId: ev.id,
          link: 'viewQuote',
        },
      });
      return;
    }

    if (step === 'sign') {
      const simulateTimeout = this.snapshot.simulateTimeout;
      const { raw, hash, sessionId: startSess, sequence } = await this.context.signLocal();
      await this.context.wait(650);
      this.context.commit({
        tx: { ...this.snapshot.tx, txState: 'BROADCASTING' },
        txLog: { ...this.snapshot.txLog, BROADCASTING: Date.now() },
      });

      const block = 151825195 + sequence * 12;
      if (simulateTimeout) {
        const deadline = 2400;
        const sendEv = this.context.pushEvent({
          id: this.context.nextId(), sessionId: startSess, timestampMs: Date.now(),
          flowStage: 'MANAGE', protocol: 'JSON_RPC', method: 'eth_sendRawTransaction', host: rpcHost, path: '/',
          verdict: 'UNVERIFIED', reason: 'ALLOW rpc.broadcast: one send per signed hash',
          latencyMs: null, bytesOut: utf8Bytes(raw) + 210, bytesIn: 0, exitIpObserved: null,
          evidenceSource: 'LOCALLY_OBSERVED', statusCode: null, pending: true,
        });
        await this.context.wait(deadline);
        this.context.patchEvent(sendEv.id, {
          pending: false, latencyMs: deadline,
          reason: 'TIMEOUT after ' + deadline + ' ms: no response on session #' + startSess,
          basis: 'Bytes entered the tunnel without confirmed receipt. Transitions to UNKNOWN; no second signature or blind retry.',
        });
        this.context.commit({
          tunnel: { ...this.snapshot.tunnel, phase: 'DEGRADED' },
          tx: { ...this.snapshot.tx, txState: 'UNKNOWN', recoveryNote: 'Timeout -> UNKNOWN. Rotating tunnel before verifying original precomputed hash.' },
          txLog: { ...this.snapshot.txLog, UNKNOWN: Date.now() },
          outcome: { verdict: 'UNVERIFIED', title: 'simTimedOut', code: hash, tab: 'tx', link: 'viewTx' },
        });
        await this.context.wait(650);
        await this.replayRotate();
        await this.replayRouted({
          flowStage: 'MANAGE', protocol: 'JSON_RPC', method: 'eth_getTransactionReceipt', host: rpcHost, path: '/',
          reason: 'ALLOW rpc.read: lookup original precomputed hash on rotated session',
          bytesOut: 402, bytesIn: 498,
        }, 1200, true);
        this.context.commit({
          tx: {
            ...this.snapshot.tx,
            txState: 'CONFIRMED',
            sessionId: this.snapshot.tunnel.sessionId,
            blockNumber: block,
            recoveryNote: 'Timeout -> UNKNOWN -> original hash verified on session #' + this.snapshot.tunnel.sessionId + ' (sent on #' + startSess + '). One signature, one broadcast.',
          },
          txLog: { ...this.snapshot.txLog, CONFIRMED: Date.now() },
          outcome: { verdict: 'ROUTED', title: 'simRecovered', values: { block, session: this.snapshot.tunnel.sessionId }, code: hash, tab: 'tx', link: 'viewTx' },
        });
      } else {
        await this.replayRouted({
          flowStage: 'MANAGE', protocol: 'JSON_RPC', method: 'eth_sendRawTransaction', host: rpcHost, path: '/',
          reason: 'ALLOW rpc.broadcast: one send per signed hash', bytesOut: utf8Bytes(raw) + 210, bytesIn: 168,
        }, 1200, false);
        await this.replayRouted({
          flowStage: 'MANAGE', protocol: 'JSON_RPC', method: 'eth_getTransactionReceipt', host: rpcHost, path: '/',
          reason: 'ALLOW rpc.read: verify precomputed hash receipt', bytesOut: 402, bytesIn: 498,
        }, 900, false);
        this.context.commit({
          tx: { ...this.snapshot.tx, txState: 'CONFIRMED', blockNumber: block, recoveryNote: 'Confirmed on session #' + startSess + '.' },
          txLog: { ...this.snapshot.txLog, CONFIRMED: Date.now() },
          outcome: { verdict: 'ROUTED', title: 'simConfirmed', values: { block, session: startSess }, code: hash, tab: 'tx', link: 'viewTx' },
        });
      }
      return;
    }

    if (step === 'bypass') {
      const first = this.context.pushEvent({
        id: this.context.nextId(), sessionId: this.snapshot.tunnel.sessionId, timestampMs: Date.now(),
        flowStage: 'LEAK_TEST', protocol: 'BYPASS_PROBE', probe: 'redirect', method: 'GET', host, path: '/redirect-trap',
        verdict: 'BLOCKED', evidenceSource: 'POLICY_INTERCEPT', latencyMs: 420, bytesOut: 318, bytesIn: 0, exitIpObserved: null, statusCode: 302,
        reason: 'DENY redirect: HTTP 302 Location is never followed', basis: 'redirect: manual + RedirectBlockedError.',
      });
      await this.context.wait(350);
      this.context.pushEvent({
        id: this.context.nextId(), sessionId: this.snapshot.tunnel.sessionId, timestampMs: Date.now(),
        flowStage: 'LEAK_TEST', protocol: 'BYPASS_PROBE', probe: 'oversized', method: 'POST (12,288 B)', host, path: '/upload',
        verdict: 'BLOCKED', evidenceSource: 'POLICY_INTERCEPT', latencyMs: 0, bytesOut: 0, bytesIn: 0, attemptedBytes: 12288, exitIpObserved: null, statusCode: null,
        reason: 'DENY payload.cap: 12,288 B exceeds 8,192 B budget (#7569)', basis: 'Refused before serialization.',
      });
      await this.context.wait(350);
      this.context.pushEvent({
        id: this.context.nextId(), sessionId: this.snapshot.tunnel.sessionId, timestampMs: Date.now(),
        flowStage: 'LEAK_TEST', protocol: 'BYPASS_PROBE', probe: 'disallowed', method: 'DISALLOWED_HOST', host: 'unlisted-evil.example', path: '/leak',
        verdict: 'BLOCKED', evidenceSource: 'POLICY_INTERCEPT', latencyMs: 0, bytesOut: 0, bytesIn: 0, exitIpObserved: null, statusCode: null,
        reason: 'DENY allowlist: unlisted host refused before egress', basis: 'CORS-bypass allowlist guard.',
      });
      await this.context.wait(350);
      this.context.pushEvent({
        id: this.context.nextId(), sessionId: this.snapshot.tunnel.sessionId, timestampMs: Date.now(),
        flowStage: 'LEAK_TEST', protocol: 'BYPASS_PROBE', probe: 'downgrade', method: 'PRIVACY_DOWNGRADE', host, path: '/',
        verdict: 'BLOCKED', evidenceSource: 'POLICY_INTERCEPT', latencyMs: 0, bytesOut: 0, bytesIn: 0,
        exitIpObserved: null, statusCode: null, reason: 'Privacy downgrade denied before dispatch.',
      });
      this.context.commit({
        outcome: {
          verdict: 'BLOCKED',
          title: 'probesBlocked', values: { count: 4, total: 4 },
          code: 'REDIRECT | OVERSIZED_PAYLOAD | DISALLOWED_DESTINATION | PRIVACY_DOWNGRADE',
          tab: 'request',
          rowId: first.id,
          link: 'viewFirst',
        },
      });
      return;
    }

    if (step === 'kill') {
      const old = this.snapshot.tunnel.sessionId;
      const stale = this.context.pushEvent({
        id: this.context.nextId(), sessionId: old, timestampMs: Date.now(),
        flowStage: 'LEAK_TEST', protocol: 'HTTPS', method: 'GET', host, path: '/agent-card.json',
        verdict: 'UNVERIFIED', reason: 'In flight when tunnel was killed', latencyMs: null, bytesOut: 356, bytesIn: 0,
        exitIpObserved: null, evidenceSource: 'LOCALLY_OBSERVED', statusCode: null, pending: true,
      });
      await this.context.wait(450);
      this.context.commit({
        tunnel: { ...this.snapshot.tunnel, phase: 'FAILED', exitIp: null, exitCountry: null, entryGateway: null, lastKeepaliveAt: null },
        nymEchoIp: null,
        nymEchoCountry: null,
      });
      await this.context.wait(500);
      const down = this.context.pushEvent({
        id: this.context.nextId(), sessionId: old, timestampMs: Date.now(),
        flowStage: 'LEAK_TEST', protocol: 'BYPASS_PROBE', probe: 'tunnelDown', method: 'GET', host, path: '/agent-card.json',
        verdict: 'BLOCKED', evidenceSource: 'POLICY_INTERCEPT', latencyMs: 0, bytesOut: 0, bytesIn: 0, exitIpObserved: null, statusCode: null,
        reason: 'DENY tunnel.down: phase is FAILED, zero clearnet fallback', basis: 'Fail-closed enforcement while tunnel is down.',
      });
      this.context.commit({ tunnelDownBlocked: true });
      await this.context.wait(600);
      this.context.patchEvent(stale.id, {
        pending: false, latencyMs: Date.now() - stale.timestampMs,
        reason: 'DROPPED: stale response from dead session #' + old + ' (#7548)',
        basis: 'Monotonic sessionId discarded late response from prior session.',
      });
      await this.replayRotate();
      this.context.commit({
        rotationVerified: true,
        outcome: {
          verdict: 'BLOCKED',
          title: 'killResult', values: { from: old, to: this.snapshot.tunnel.sessionId },
          code: 'TUNNEL_DOWN / ' + this.snapshot.tunnel.exitIp,
          tab: 'request',
          rowId: down.id,
          link: 'viewRefused',
        },
      });
    }
  }
}
