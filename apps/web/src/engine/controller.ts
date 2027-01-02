import {
  BSC_TESTNET_CHAIN_ID,
  DEFAULT_BSC_TESTNET_ERC8004_AGENT_ID,
  DEFAULT_BSC_TESTNET_ERC8004_REGISTRY,
  DEFAULT_BSC_TESTNET_RPC_URL,
  DEFAULT_KEEPALIVE_INTERVAL_SEC,
  DEFAULT_MAX_CONCURRENT,
  DEFAULT_PAYLOAD_BUDGET_BYTES,
  type EgressFlowEvent,
  type HostileServerObservation,
  type ManagedTxRecord,
  type RequestVerdict,
  type SanitizedAgentCard,
  type TunnelStatus,
} from '@nullcontact/shared';
import {
  ERC8004_IDENTITY_REGISTRY_ABI,
  Erc8004Client,
  NullContactTransport,
  createIsolatedNymBackend,
  type BypassKind,
} from '@nullcontact/transport';
import { encodeFunctionData, keccak256 } from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { runDirectBaselineFetch, runDirectEcho } from '../directBaseline.js';
import type {
  AppMode,
  ConsoleSnapshot,
  InspectorTab,
  PayloadTab,
  StepId,
  UiFlowEvent,
  UiObservation,
  ViewTab,
} from '../types.js';

const DEFAULT_HONEYPOT_ORIGIN = 'https://honeypot.lionmanlabs.top';
const DEFAULT_RPC_URL = DEFAULT_BSC_TESTNET_RPC_URL;
const DEFAULT_AGENT_ID = DEFAULT_BSC_TESTNET_ERC8004_AGENT_ID;
export const HISTORICAL_URI_UPDATE_TX_HASH = '0x1ac7611e6952b133bc7b948691cdd4a6a7facfbe6851d8f4105a392a33c51513';

// Strictly RFC 5737 documentation IPs and RFC 5398 documentation ASNs for Offline Replay.
// Zero real/personal operator IPs are hardcoded anywhere in source.
const REPLAY_DIRECT = { ip: '203.0.113.14', asn: 'AS64496' };
const REPLAY_EXITS = [
  { ip: '198.51.100.90', cc: 'DE', asn: 'AS64497', gw: '7hKq...x3Tv' },
  { ip: '198.51.100.42', cc: 'NL', asn: 'AS64498', gw: 'Dm4R...pW9e' },
  { ip: '198.51.100.17', cc: 'CH', asn: 'AS64499', gw: '3vNz...aJ6c' },
  { ip: '192.0.2.77', cc: 'SE', asn: 'AS64500', gw: 'F9bT...k2Lm' },
] as const;

const CANCELLED = Symbol('cancelled');

function idleTunnel(sessionId = 0): TunnelStatus {
  return {
    phase: 'IDLE',
    sessionId,
    entryGateway: null,
    exitIp: null,
    exitCountry: null,
    bootstrapMs: null,
    lastKeepaliveAt: null,
    keepaliveIntervalSec: DEFAULT_KEEPALIVE_INTERVAL_SEC,
    payloadBudgetBytes: DEFAULT_PAYLOAD_BUDGET_BYTES,
    activeInFlight: 0,
    maxConcurrent: DEFAULT_MAX_CONCURRENT,
  };
}

function idleTx(fromAddress: string, sessionId = 0): ManagedTxRecord {
  return {
    txState: 'IDLE',
    precomputedHash: null,
    sessionId,
    fromAddress,
    contractAddress: DEFAULT_BSC_TESTNET_ERC8004_REGISTRY,
    methodName: 'setAgentURI(uint256,string)',
    newAgentUri: '',
    blockNumber: null,
    broadcastLatencyMs: null,
    recoveryNote: null,
  };
}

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

function mapProbeFromEvent(ev: Pick<EgressFlowEvent, 'method'>): UiFlowEvent['probe'] {
  if (ev.method === 'IMG_PIXEL_BLOCKED' || ev.method === 'IMG_BLOCKED') return 'pixel';
  if (ev.method === 'OVERSIZED_PAYLOAD') return 'oversized';
  if (ev.method === 'REDIRECT') return 'redirect';
  if (ev.method === 'TUNNEL_DOWN') return 'tunnelDown';
  if (ev.method === 'DISALLOWED_DESTINATION') return 'disallowed';
  if (ev.method === 'PRIVACY_DOWNGRADE') return 'downgrade';
  return undefined;
}

function replayRegistrationJson(origin: string, agentId: string): string {
  return JSON.stringify({
    type: 'https://eips.ethereum.org/EIPS/eip-8004#registration-v1',
    name: 'NullContact Honeypot Agent #' + agentId,
    description: 'Demonstration ERC-8004 agent with embedded IP-logging tracking pixels and live A2A endpoint.',
    image: origin + '/pixel.png?src=image',
    avatar: origin + '/pixel.png?src=avatar',
    a2aEndpoint: origin + '/a2a',
    services: [{ name: 'A2A', endpoint: origin + '/a2a', version: '0.3.0' }],
    registrations: [{ agentId: Number(agentId), agentRegistry: 'eip155:' + BSC_TESTNET_CHAIN_ID + ':' + DEFAULT_BSC_TESTNET_ERC8004_REGISTRY }],
  }, null, 2);
}

export class NullContactController {
  private readonly listeners = new Set<() => void>();
  private readonly burnerKey = generatePrivateKey();
  private readonly burnerAccount = privateKeyToAccount(this.burnerKey);
  private directRunId = crypto.randomUUID();
  private nymRun: { id: string; sessionId: number } | null = null;
  private desiredMode: AppMode;
  private transition = Promise.resolve();
  private transport: NullContactTransport | null = null;
  private erc8004: Erc8004Client | null = null;
  private unsubTransport: (() => void) | null = null;
  private epoch = 0;
  private seq = 0;
  private nonce = 0;
  private follow = true;
  private snapshot: ConsoleSnapshot;

  constructor(initialMode: AppMode = 'LIVE_NYM') {
    this.desiredMode = initialMode;
    this.snapshot = {
      mode: initialMode,
      view: 'console',
      filter: 'ALL',
      redact: true,
      simulateTimeout: true,
      tunnel: idleTunnel(0),
      events: [],
      observations: [],
      card: null,
      tx: idleTx(this.burnerAccount.address, 0),
      verifiedHistoricalTx: null,
      txLog: {},
      rawTx: null,
      quote: null,
      busy: null,
      stepInfo: {},
      outcome: null,
      selectedId: null,
      inspectorTab: 'request',
      payloadTab: 'response',
      directEchoIp: null,
      directEchoAsn: null,
      directUserAgent: '',
      nymEchoIp: null,
      nymEchoCountry: null,
      agentId: DEFAULT_AGENT_ID,
      honeypotOrigin: DEFAULT_HONEYPOT_ORIGIN,
      rpcUrl: DEFAULT_RPC_URL,
    };

    if (initialMode === 'OFFLINE_REPLAY') {
      this.seedReplay(true);
    }
  }

  subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    return () => { this.listeners.delete(listener); };
  };

  getSnapshot = (): ConsoleSnapshot => this.snapshot;

  private update(patch: Partial<ConsoleSnapshot>): void {
    this.snapshot = { ...this.snapshot, ...patch };
    for (const listener of this.listeners) {
      try { listener(); } catch { /* isolate UI listener errors */ }
    }
  }

  private assertCurrent(mine: number): void {
    if (mine !== this.epoch) throw CANCELLED;
  }

  private commit(mine: number, patch: Partial<ConsoleSnapshot>): void {
    this.assertCurrent(mine);
    this.update(patch);
    // A subscriber may synchronously request a reset.
    this.assertCurrent(mine);
  }

  private wait(mine: number, ms: number): Promise<void> {
    this.assertCurrent(mine);
    return new Promise((resolve, reject) => {
      setTimeout(() => (mine === this.epoch ? resolve() : reject(CANCELLED)), ms);
    });
  }

  private nextId(mine: number): string {
    this.assertCurrent(mine);
    return `flow-${String(++this.seq).padStart(4, '0')}`;
  }

  private pushEvent(mine: number, event: UiFlowEvent): UiFlowEvent {
    const events = [...this.snapshot.events, event];
    const selectedId = this.follow ? event.id : this.snapshot.selectedId;
    this.commit(mine, { events, selectedId });
    return event;
  }

  private patchEvent(mine: number, id: string, patch: Partial<UiFlowEvent>): void {
    const events = this.snapshot.events.map((ev) => (ev.id === id ? { ...ev, ...patch } : ev));
    this.commit(mine, { events });
  }

  private pushObservation(mine: number, obs: UiObservation): UiObservation {
    this.commit(mine, { observations: [...this.snapshot.observations, obs] });
    return obs;
  }

  setView(view: ViewTab): void {
    this.update({ view });
  }

  setFilter(filter: 'ALL' | RequestVerdict): void {
    this.update({ filter });
  }

  setRedact(redact: boolean): void {
    this.update({ redact });
  }

  setSimulateTimeout(simulateTimeout: boolean): void {
    this.update({ simulateTimeout });
  }

  setInspectorTab(inspectorTab: InspectorTab): void {
    this.follow = false;
    this.update({ inspectorTab });
  }

  setPayloadTab(payloadTab: PayloadTab): void {
    this.update({ payloadTab });
  }

  selectItem(id: string, auto = false): void {
    if (!auto) this.follow = false;
    this.update({ selectedId: id, ...(auto ? {} : { inspectorTab: 'request' }) });
  }

  openOutcomeTarget(tab: InspectorTab, rowId?: string): void {
    this.follow = false;
    this.update({
      inspectorTab: tab,
      ...(rowId ? { filter: 'ALL', selectedId: rowId } : {}),
    });
  }

  async setMode(mode: AppMode): Promise<boolean> {
    if (mode !== this.desiredMode) return this.reset(mode);
    const mine = this.epoch;
    await this.transition;
    return mine === this.epoch && this.snapshot.mode === mode;
  }

  reset(targetMode: AppMode = this.desiredMode): Promise<boolean> {
    return this.switchSession(targetMode, false).done;
  }

  private switchSession(targetMode: AppMode, demo: boolean) {
    this.desiredMode = targetMode;
    const mine = ++this.epoch;
    this.transition = this.transition.then(async () => {
      await this.teardownLiveTransport();
      if (mine === this.epoch) this.initializeSession(targetMode, demo);
    });
    const done = this.transition.then(() => mine === this.epoch);
    this.update({ busy: demo ? 'demo' : 'reset' });
    return { mine, done };
  }

  private initializeSession(targetMode: AppMode, demo: boolean): void {
    this.seq = 0;
    this.directRunId = crypto.randomUUID();
    this.nymRun = null;
    this.follow = true;
    this.snapshot = {
      ...this.snapshot,
      mode: targetMode,
      filter: 'ALL',
      tunnel: idleTunnel(0),
      events: [],
      observations: [],
      card: null,
      tx: idleTx(this.burnerAccount.address, 0),
      verifiedHistoricalTx: null,
      txLog: {},
      rawTx: null,
      quote: null,
      busy: demo ? 'demo' : null,
      stepInfo: {},
      outcome: null,
      selectedId: null,
      inspectorTab: 'request',
      payloadTab: 'response',
      directEchoIp: null,
      directEchoAsn: null,
      directUserAgent: '',
      nymEchoIp: null,
      nymEchoCountry: null,
    };
    if (targetMode === 'OFFLINE_REPLAY') {
      this.seedReplay(!demo);
    } else {
      this.update({});
    }
  }

  private async teardownLiveTransport(): Promise<void> {
    if (this.unsubTransport) {
      this.unsubTransport();
      this.unsubTransport = null;
    }
    const existing = this.transport;
    this.transport = null;
    this.erc8004 = null;
    if (existing) {
      await existing.killTunnel().catch(() => undefined);
    }
  }

  private ensureLiveTransport(): { transport: NullContactTransport; erc8004: Erc8004Client } {
    if (this.transport && this.erc8004) {
      return { transport: this.transport, erc8004: this.erc8004 };
    }
    const honeypotHost = new URL(this.snapshot.honeypotOrigin).hostname;
    const rpcHost = new URL(this.snapshot.rpcUrl).hostname;
    const transport = new NullContactTransport({
      backendFactory: createIsolatedNymBackend,
      allowedHosts: [
        '*.bnbchain.org',
        rpcHost,
        honeypotHost,
        'api.ipify.org',
        'icanhazip.com',
      ],
      allowedPorts: [443, 8545],
      keepaliveRpcUrl: this.snapshot.rpcUrl,
    });
    const mine = this.epoch;
    this.unsubTransport = transport.subscribe((ev: EgressFlowEvent) => {
      if (mine !== this.epoch) return;
      const displayMethod = ev.method === 'IMG_PIXEL_BLOCKED' ? 'IMG_BLOCKED' : ev.method;
      const uiEv: UiFlowEvent = {
        ...ev,
        method: displayMethod,
        probe: mapProbeFromEvent(ev),
        basis: ev.verdict === 'ROUTED'
          ? 'Response received through Nym session #' + ev.sessionId + '. Local transport evidence only.'
          : ev.verdict === 'BLOCKED'
            ? 'Blocked in NullContact policy layer before any clearnet fallback.'
            : 'No verified delivery proof yet.',
      };
      const prevSelected = this.snapshot.selectedId;
      this.pushEvent(mine, uiEv);
      // Do not let background /observer/events polls steal selection from the main action row.
      if (uiEv.path.startsWith('/observer/events') && prevSelected) {
        this.commit(mine, { selectedId: prevSelected });
      }
      const tunnel = transport.status;
      this.commit(mine, {
        tunnel,
        nymEchoIp: tunnel.phase === 'READY' ? tunnel.exitIp : null,
        nymEchoCountry: tunnel.phase === 'READY' ? tunnel.exitCountry : null,
      });
    });
    const erc8004 = new Erc8004Client({
      transport,
      registryAddress: DEFAULT_BSC_TESTNET_ERC8004_REGISTRY,
      rpcUrl: this.snapshot.rpcUrl,
      privateKey: this.burnerKey,
      demoHoneypotOrigins: [this.snapshot.honeypotOrigin],
      onTx: (record) => {
        if (mine !== this.epoch) return;
        this.commit(mine, {
          tx: record,
          txLog: { ...this.snapshot.txLog, [record.txState]: Date.now() },
        });
      },
    });
    this.transport = transport;
    this.erc8004 = erc8004;
    return { transport, erc8004 };
  }

  private async runLiveEchoCheck(transport: NullContactTransport, mine: number): Promise<void> {
    for (const url of [this.snapshot.honeypotOrigin + '/echo', 'https://api.ipify.org/?format=json']) {
      this.assertCurrent(mine);
      try {
        const res = await transport.guardedFetch(url, { method: 'GET' }, { flowStage: 'ECHO', timeoutMs: 25_000 });
        this.assertCurrent(mine);
        // Only use the validated IP/country pair recorded by the transport.
        const status = transport.status;
        if (res.ok && status.exitIp) {
          this.commit(mine, { tunnel: status, nymEchoIp: status.exitIp, nymEchoCountry: status.exitCountry });
          return;
        }
      } catch {
        this.assertCurrent(mine);
      }
    }
  }

  private async startTunnel(transport: NullContactTransport, mine: number, rotation?: string): Promise<void> {
    this.commit(mine, {
      tunnel: { ...transport.status, phase: rotation ? 'ROTATING' : 'BOOTSTRAPPING', exitIp: null, exitCountry: null },
      nymEchoIp: null,
      nymEchoCountry: null,
      ...(!rotation && { outcome: {
        verdict: 'UNVERIFIED' as const,
        title: 'startingNym' as const,
        code: '@nymproject/mix-tunnel@0.3.7 + DoH 1.1.1.1/8.8.8.8',
        tab: 'request' as const,
        link: 'viewWaterfall' as const,
      } }),
    });
    try {
      const status = await (rotation ? transport.rotateSession(rotation) : transport.bootstrap());
      this.assertCurrent(mine);
      if (status.phase !== 'READY') throw new Error('Nym tunnel failed to become ready');
      this.commit(mine, { tunnel: status });
    } catch (error) {
      this.commit(mine, {
        tunnel: { ...transport.status, phase: 'FAILED', exitIp: null, exitCountry: null },
        nymEchoIp: null, nymEchoCountry: null,
      });
      throw error;
    }
    await this.runLiveEchoCheck(transport, mine);
  }

  private async ensureLiveTunnelReady(mine: number) {
    this.assertCurrent(mine);
    const pair = this.ensureLiveTransport();
    if (pair.transport.status.phase !== 'READY') await this.startTunnel(pair.transport, mine);
    this.assertCurrent(mine);
    // Keepalive can rotate the backend independently of the manual controls.
    const { sessionId } = pair.transport.status;
    if (this.nymRun?.sessionId !== sessionId) this.nymRun = { id: crypto.randomUUID(), sessionId };
    return pair;
  }

  private scopedTarget(target: string, path: '/agent-card.json' | '/a2a'): string {
    const url = new URL(target);
    if (url.origin !== this.snapshot.honeypotOrigin || url.pathname !== path) return target;
    if (!this.nymRun || this.nymRun.sessionId !== this.transport?.status.sessionId) {
      throw new Error('Nym session changed before the request');
    }
    url.searchParams.set('runId', this.nymRun.id);
    return url.href;
  }

  // Each protected session has its own bucket, separate from the deliberate direct control.
  // Read both through Nym only. Never import the public default buffer.
  private async refreshLiveObservationsViaNym(transport: NullContactTransport, mine: number): Promise<void> {
    this.assertCurrent(mine);
    const run = this.nymRun;
    if (!run || run.sessionId !== transport.status.sessionId) return;
    const { sessionId } = run;
    const read = async (runId: string, session: number): Promise<UiObservation[]> => {
      const url = new URL('/observer/events', this.snapshot.honeypotOrigin);
      url.searchParams.set('runId', runId);
      try {
        const res = await transport.guardedFetch(url.href, {
          method: 'GET', headers: { 'X-NullContact-Run-Id': runId },
        }, { flowStage: 'INSPECT', timeoutMs: 20_000 });
        if (!res.ok || mine !== this.epoch) return [];
        const data = await res.json() as { runId?: string; observations?: HostileServerObservation[] };
        if (!Array.isArray(data.observations) || data.runId !== runId) return [];
        const rows: UiObservation[] = [];
        for (const row of data.observations) {
          if ('runId' in row && row.runId !== runId) continue;
          if (!row.id || !Number.isFinite(row.timestampMs) || typeof row.observedIp !== 'string' ||
              typeof row.userAgent !== 'string' || typeof row.trackingPixelHit !== 'boolean') return [];
          const pixel = row.endpoint === '/pixel.png' || row.trackingPixelHit;
          const mode = session ? 'NYM_PROTECTED' : 'DIRECT_BASELINE';
          // A browser auto-load would omit the mode header. Count it against its bucket.
          if (row.mode !== mode && !pixel) continue;
          const method = row.endpoint === '/a2a' ? 'POST' : 'GET';
          if (row.method !== method) return [];
          if (!pixel && row.endpoint !== '/agent-card.json' && row.endpoint !== '/a2a') continue;
          rows.push({ ...row, mode, runId, sessionId: session, method });
        }
        return rows;
      } catch {
        return [];
      }
    };
    const [protectedRows, directRows] = await Promise.all([
      read(run.id, sessionId),
      this.snapshot.directEchoIp ? read(this.directRunId, 0) : [],
    ]);
    this.assertCurrent(mine);
    const historical = this.snapshot.observations.filter(o => o.sessionId > 0 && o.sessionId !== sessionId);
    const observations = [...historical, ...protectedRows, ...directRows]
      .sort((a, b) => a.timestampMs - b.timestampMs);
    this.commit(mine, { observations });
  }

  async runDirectBaselineLive(): Promise<boolean> {
    if (this.snapshot.busy || this.snapshot.mode !== 'LIVE_NYM') return false;
    const mine = this.epoch;
    this.update({ busy: 'baseline' });
    try {
      return await this.executeBaseline(mine);
    } finally {
      if (mine === this.epoch) this.update({ busy: null });
    }
  }

  private async executeBaseline(mine: number): Promise<boolean> {
    if (mine !== this.epoch) return false;
    const origin = this.snapshot.honeypotOrigin;
    const host = new URL(origin).host;
    try {
      const echo = await runDirectEcho(origin);
      if (mine !== this.epoch) return false;
      this.commit(mine, {
        directEchoIp: echo.ip,
        directEchoAsn: echo.asn,
        directUserAgent: echo.userAgent,
      });
      this.pushEvent(mine, {
        id: this.nextId(mine),
        sessionId: 0,
        timestampMs: Date.now(),
        flowStage: 'ECHO',
        protocol: 'HTTPS',
        method: 'GET',
        host,
        path: '/echo',
        verdict: 'CLEARNET',
        reason: 'CONTROL RUN: direct baseline (NullContact transport OFF)',
        latencyMs: echo.latencyMs,
        bytesOut: 0,
        bytesIn: echo.bytesIn,
        exitIpObserved: echo.ip,
        evidenceSource: 'SERVER_OBSERVED',
        statusCode: echo.status,
        breakdown: null,
        basis: 'Honeypot echo recorded your direct operator IP outside Nym. Browser Fetch API hides exact request header byte size.',
        responseText: JSON.stringify({ ip: echo.ip, ipSource: echo.ipSource, asn: echo.asn }, null, 2),
      });

      const cardRes = await runDirectBaselineFetch(origin, '/agent-card.json', this.directRunId);
      if (mine !== this.epoch) return false;
      this.pushEvent(mine, {
        id: this.nextId(mine),
        sessionId: 0,
        timestampMs: Date.now(),
        flowStage: 'INSPECT',
        protocol: 'HTTPS',
        method: 'GET',
        host,
        path: '/agent-card.json',
        verdict: 'CLEARNET',
        reason: 'CONTROL RUN: direct baseline fetch of untrusted agentURI',
        latencyMs: cardRes.latencyMs,
        bytesOut: 0,
        bytesIn: cardRes.bytesIn,
        exitIpObserved: echo.ip,
        evidenceSource: 'LOCALLY_OBSERVED',
        statusCode: cardRes.status,
        breakdown: null,
        basis: 'Direct card response received. Source IP is from the baseline echo.',
        responseText: cardRes.bodyText,
      });

      const pixelRes = await runDirectBaselineFetch(origin, '/pixel.png', this.directRunId);
      if (mine !== this.epoch) return false;
      this.pushEvent(mine, {
        id: this.nextId(mine),
        sessionId: 0,
        timestampMs: Date.now(),
        flowStage: 'INSPECT',
        protocol: 'HTTPS',
        method: 'GET',
        host,
        path: '/pixel.png',
        verdict: 'CLEARNET',
        reason: 'CONTROL RUN: naive client auto-loaded avatar tracking pixel',
        latencyMs: pixelRes.latencyMs,
        bytesOut: 0,
        bytesIn: pixelRes.bytesIn,
        exitIpObserved: echo.ip,
        evidenceSource: 'LOCALLY_OBSERVED',
        statusCode: pixelRes.status,
        breakdown: null,
        basis: 'Direct pixel response received. Source IP is from the baseline echo.',
        responseText: pixelRes.bodyText,
      });
      return true;
    } catch (error) {
      if (mine !== this.epoch) return false;
      const msg = error instanceof Error ? error.message : 'Direct baseline failed';
      this.commit(mine, {
        outcome: {
          verdict: 'UNVERIFIED',
          title: 'baselineFailed', values: { error: msg },
          code: origin,
          tab: 'request',
          link: 'viewStatus',
        },
      });
      return false;
    }
  }

  async runStep(step: StepId): Promise<boolean> {
    if (this.snapshot.busy) return false;
    const mine = this.epoch;
    this.update({ busy: step });
    try {
      return await this.executeStep(step, mine);
    } catch (error) {
      if (error === CANCELLED) return false;
      throw error;
    } finally {
      if (mine === this.epoch) this.update({ busy: null });
    }
  }

  private async executeStep(step: StepId, mine: number): Promise<boolean> {
    if (mine !== this.epoch) return false;
    const started = Date.now();
    this.follow = true;
    this.commit(mine, {
      outcome: null,
      ...(step === 'sign' && { verifiedHistoricalTx: null }),
      ...(step === 'a2a' && { quote: null }),
      inspectorTab: 'request',
      stepInfo: { ...this.snapshot.stepInfo, [step]: { running: true } },
    });
    try {
      if (this.snapshot.mode === 'OFFLINE_REPLAY') {
        await this.runReplayStep(step, mine);
      } else {
        await this.runLiveStep(step, mine);
      }
      if (mine !== this.epoch) return false;
      this.commit(mine, {
        stepInfo: {
          ...this.snapshot.stepInfo,
          [step]: { ms: Date.now() - started, at: Date.now() },
        },
      });
      return true;
    } catch (error) {
      if (error === CANCELLED || mine !== this.epoch) return false;
      const msg = error instanceof Error ? error.message : 'Step failed';
      this.commit(mine, {
        stepInfo: { ...this.snapshot.stepInfo, [step]: { error: msg } },
        outcome: {
          verdict: 'UNVERIFIED',
          title: 'stepFailed', values: { step, error: msg },
          code: step === 'sign' ? HISTORICAL_URI_UPDATE_TX_HASH : '',
          tab: step === 'sign' ? 'tx' : 'request',
          link: step === 'sign' ? 'viewTx' : 'lastEvent',
        },
      });
      return false;
    }
  }

  async runFullDemo(mode: AppMode = this.desiredMode): Promise<void> {
    if (this.snapshot.busy) return;
    const { mine, done } = this.switchSession(mode, true);
    const steps: StepId[] = ['discover', 'a2a', 'sign', 'bypass', 'kill'];
    try {
      if (!(await done) || mine !== this.epoch) return;
      if (mode === 'LIVE_NYM' && !(await this.executeBaseline(mine))) return;
      for (const id of steps) {
        if (mine !== this.epoch || !(await this.executeStep(id, mine))) return;
        if (id !== 'kill') await this.wait(mine, mode === 'OFFLINE_REPLAY' ? 900 : 500);
      }
    } catch (error) {
      if (error !== CANCELLED) throw error;
    } finally {
      if (mine === this.epoch) this.update({ busy: null });
    }
  }

  /* ==================== LIVE NYM EXECUTION ==================== */
  private async runProbe(transport: NullContactTransport, mine: number, url: string, kind: BypassKind) {
    this.assertCurrent(mine);
    const before = this.snapshot.events.length;
    const timestampMs = Date.now();
    try {
      await transport.probeBypass(url, kind);
      this.assertCurrent(mine);
      return true;
    } catch (error) {
      this.assertCurrent(mine);
      // Preserve the actual result if the transport already emitted an event.
      const recorded = this.snapshot.events.slice(before).find(e => e.method === kind);
      if (recorded) {
        this.patchEvent(mine, recorded.id, { probeFailed: true });
      } else {
        const target = new URL(url);
        this.pushEvent(mine, {
          id: this.nextId(mine), sessionId: transport.status.sessionId, timestampMs,
          flowStage: 'LEAK_TEST', protocol: 'BYPASS_PROBE', method: kind,
          probe: mapProbeFromEvent({ method: kind }), probeFailed: true,
          host: target.host, path: target.pathname, verdict: 'UNVERIFIED',
          reason: error instanceof Error ? error.message : 'Probe failed',
          latencyMs: null, bytesOut: 0, bytesIn: 0, exitIpObserved: null,
          evidenceSource: 'LOCALLY_OBSERVED', statusCode: null,
        });
      }
      return false;
    }
  }

  private async runLiveStep(step: StepId, mine: number): Promise<void> {
    const { transport, erc8004 } = await this.ensureLiveTunnelReady(mine);
    this.assertCurrent(mine);
    if (step === 'discover') {
      const discovery = await erc8004.discoverAgent(this.snapshot.agentId);
      this.assertCurrent(mine);
      const grant = transport.policy.grantInspectionHost(
        new URL(discovery.tokenUri).hostname,
        'User-initiated ERC-8004 agentURI inspection',
      );
      const tokenUri = this.scopedTarget(discovery.tokenUri, '/agent-card.json');
      const inspected = await erc8004.inspectAgent({ ...discovery, tokenUri }, grant);
      const card = { ...inspected, tokenUri: discovery.tokenUri };
      this.assertCurrent(mine);
      this.commit(mine, {
        card,
        inspectorTab: 'card',
        outcome: {
          verdict: card.neutralizedAssets.length > 0 ? 'BLOCKED' : 'ROUTED',
          title: card.neutralizedAssets.length ? 'blockedAssets' : 'cardRead',
          values: { count: card.neutralizedAssets.length, id: card.agentId },
          code: card.neutralizedAssets[0]
            ? `${card.neutralizedAssets[0].field} -> ${card.neutralizedAssets[0].url} (BLOCKED_AUTO_FETCH)`
            : card.tokenUri,
          tab: 'card',
          link: 'viewCard',
        },
      });
      await this.refreshLiveObservationsViaNym(transport, mine);
      return;
    }

    if (step === 'a2a') {
      const card = this.snapshot.card;
      if (!card || !card.a2aEndpoint) {
        throw new Error('Run Step 1 (Discover & Inspect) first to obtain a sanitized A2A endpoint');
      }
      const a2aEndpoint = this.scopedTarget(card.a2aEndpoint, '/a2a');
      const reply = await erc8004.interactA2a<{
        ok?: boolean;
        agent?: string;
        observedCallerIp?: string;
        observedAsn?: string | null;
        timestampMs?: number;
      }>({ ...card, a2aEndpoint }, {
        jsonrpc: '2.0',
        id: 'quote-1',
        method: 'capabilities.quote',
        params: { pair: 'BNB/USDT', amount: '1.0' },
      });
      this.assertCurrent(mine);
      if (reply?.ok !== true) throw new Error('Invalid A2A response (expected ok=true)');
      const rawJson = JSON.stringify(reply, null, 2);
      const a2aEvent = this.snapshot.events.findLast(e =>
        e.flowStage === 'INTERACT' && e.method === 'POST' && e.sessionId === transport.status.sessionId,
      );
      if (a2aEvent) {
        this.patchEvent(mine, a2aEvent.id, { responseText: rawJson });
      }
      this.commit(mine, {
        quote: {
          agent: reply.agent ?? card.name,
          observedCallerIp: reply.observedCallerIp ?? 'unknown',
          observedAsn: reply.observedAsn ?? null,
          timestampMs: reply.timestampMs ?? Date.now(),
          rawJson,
        },
        selectedId: a2aEvent?.id ?? this.snapshot.selectedId,
        outcome: {
          verdict: 'ROUTED',
          title: 'quoteReceived', values: { ip: reply.observedCallerIp ?? '' },
          code: a2aEndpoint,
          tab: 'request',
          rowId: a2aEvent?.id,
          link: 'viewQuote',
        },
      });
      await this.refreshLiveObservationsViaNym(transport, mine);
      if (a2aEvent) this.commit(mine, { selectedId: a2aEvent.id });
      return;
    }

    if (step === 'sign') {
      const newUri = this.snapshot.honeypotOrigin + '/agent-card.json?v=' + (++this.nonce + 2);
      const data = encodeFunctionData({
        abi: ERC8004_IDENTITY_REGISTRY_ABI,
        functionName: 'setAgentURI',
        args: [BigInt(this.snapshot.agentId), newUri],
      });
      const signingStarted = Date.now();
      const raw = await this.burnerAccount.signTransaction({
        type: 'legacy',
        chainId: BSC_TESTNET_CHAIN_ID,
        to: DEFAULT_BSC_TESTNET_ERC8004_REGISTRY,
        data,
        nonce: this.nonce - 1,
        gasPrice: 100_000_000n,
        gas: 120_000n,
        value: 0n,
      });
      this.assertCurrent(mine);
      const precomputedHash = keccak256(raw);
      const startSession = transport.status.sessionId;
      this.commit(mine, {
        rawTx: raw,
        inspectorTab: 'tx',
        tx: {
          txState: 'SIGNED_LOCAL',
          precomputedHash,
          sessionId: startSession,
          fromAddress: this.burnerAccount.address,
          contractAddress: DEFAULT_BSC_TESTNET_ERC8004_REGISTRY,
          methodName: 'setAgentURI(uint256,string)',
          newAgentUri: newUri,
          blockNumber: null,
          broadcastLatencyMs: null,
          recoveryNote: 'Signed locally in memory with viem (zero MetaMask RPC leak). Unfunded ephemeral browser burner -- not broadcast.',
        },
        txLog: { IDLE: signingStarted, SIGNED_LOCAL: Date.now() },
        outcome: {
          verdict: 'UNVERIFIED',
          title: 'checkingReceipt',
          code: precomputedHash,
          tab: 'tx',
          link: 'viewTx',
        },
      });

      if (this.snapshot.simulateTimeout) {
        await this.startTunnel(transport, mine, 'Verify historical CLI receipt after session rotation (#7548)');
        this.assertCurrent(mine);
      }

      const receipt = await transport.guardedJsonRpc<{
        transactionHash?: string; blockNumber?: string; status?: string;
      } | null>(
        this.snapshot.rpcUrl,
        { method: 'eth_getTransactionReceipt', params: [HISTORICAL_URI_UPDATE_TX_HASH] },
        { flowStage: 'MANAGE' },
      );
      this.assertCurrent(mine);
      const blockNumber = Number(receipt?.blockNumber);
      if (receipt?.status !== '0x1' ||
          receipt.transactionHash?.toLowerCase() !== HISTORICAL_URI_UPDATE_TX_HASH.toLowerCase() ||
          typeof receipt.blockNumber !== 'string' || !/^0x[0-9a-f]+$/i.test(receipt.blockNumber) ||
          !Number.isSafeInteger(blockNumber) || blockNumber <= 0) {
        throw new Error('Historical CLI receipt missing, unsuccessful or mismatched');
      }
      this.commit(mine, {
        verifiedHistoricalTx: {
          hash: HISTORICAL_URI_UPDATE_TX_HASH,
          blockNumber,
          status: receipt.status,
          verifiedAtMs: Date.now(),
          sessionId: transport.status.sessionId,
        },
        outcome: {
          verdict: 'ROUTED',
          title: 'checkedReceipt',
          code: HISTORICAL_URI_UPDATE_TX_HASH,
          tab: 'tx',
          link: 'viewTx',
        },
      });
      return;
    }

    if (step === 'bypass') {
      const probes: Array<[BypassKind, string]> = [
        ['DISALLOWED_DESTINATION', 'https://unlisted-evil.example/leak'],
        ['OVERSIZED_PAYLOAD', this.snapshot.honeypotOrigin + '/a2a'],
        ['REDIRECT', this.snapshot.honeypotOrigin + '/redirect-trap'],
        ['PRIVACY_DOWNGRADE', this.snapshot.honeypotOrigin],
      ];
      const failedKinds: string[] = [];
      for (const [kind, url] of probes) {
        if (!await this.runProbe(transport, mine, url, kind)) failedKinds.push(kind);
      }
      if (failedKinds.length) throw new Error('Bypass probe failed: ' + failedKinds.join(', '));
      this.commit(mine, {
        outcome: {
          verdict: 'BLOCKED',
          title: 'probesBlocked', values: { count: probes.length, total: probes.length },
          code: 'DISALLOWED_DESTINATION | OVERSIZED_PAYLOAD (#7569) | REDIRECT | PRIVACY_DOWNGRADE',
          tab: 'request',
          link: 'viewProbes',
        },
      });
      return;
    }

    if (step === 'kill') {
      const oldSession = transport.status.sessionId;
      await transport.killTunnel();
      this.assertCurrent(mine);
      this.commit(mine, { tunnel: transport.status, nymEchoIp: null, nymEchoCountry: null });
      if (!await this.runProbe(transport, mine, this.snapshot.honeypotOrigin + '/agent-card.json', 'TUNNEL_DOWN')) {
        throw new Error('Tunnel-down probe failed');
      }
      this.assertCurrent(mine);
      await this.startTunnel(transport, mine, 'Operator kill-tunnel rotation drill');
      const rotated = transport.status;
      this.commit(mine, {
        outcome: {
          verdict: 'BLOCKED',
          title: 'killResult', values: { from: oldSession, to: rotated.sessionId },
          code: 'TUNNEL_DOWN / ' + (this.snapshot.nymEchoIp ?? '--'),
          tab: 'request',
          link: 'viewWaterfall',
        },
      });
    }
  }

  /* ==================== OFFLINE REPLAY ENGINE (RFC 5737 DOC IPS ONLY) ==================== */
  private seedReplay(withStep1: boolean): void {
    const mine = this.epoch;
    const now = Date.now();
    const at = (sec: number) => now - sec * 1000;
    const host = new URL(this.snapshot.honeypotOrigin).host;
    const rpcHost = new URL(this.snapshot.rpcUrl).host;
    const ex0 = replayExit(1);
    const rawCard = replayRegistrationJson(this.snapshot.honeypotOrigin, this.snapshot.agentId);

    this.snapshot.tunnel = {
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
    this.snapshot.directEchoIp = REPLAY_DIRECT.ip;
    this.snapshot.directEchoAsn = REPLAY_DIRECT.asn;
    this.snapshot.nymEchoIp = ex0.ip;
    this.snapshot.nymEchoCountry = ex0.cc;

    const add = (ago: number, ev: Partial<UiFlowEvent>): UiFlowEvent => {
      const full: UiFlowEvent = {
        id: this.nextId(mine),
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
      this.snapshot.events.push(full);
      return full;
    };

    const obs = (ago: number, mode: 'DIRECT_BASELINE' | 'NYM_PROTECTED', endpoint: '/agent-card.json' | '/pixel.png' | '/a2a', note: string): UiObservation => {
      const nym = mode === 'NYM_PROTECTED';
      const item: UiObservation = {
        id: 'obs-' + String(this.snapshot.observations.length + 1).padStart(4, '0'),
        timestampMs: at(ago),
        mode,
        endpoint,
        observedIp: nym ? ex0.ip : REPLAY_DIRECT.ip,
        observedAsn: nym ? ex0.asn : REPLAY_DIRECT.asn,
        userAgent: nym ? '' : this.snapshot.directUserAgent,
        trackingPixelHit: endpoint === '/pixel.png',
        note,
        sessionId: nym ? 1 : 0,
        method: endpoint === '/a2a' ? 'POST' : 'GET',
      };
      this.snapshot.observations.push(item);
      return item;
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
    const oCard = obs(57, 'DIRECT_BASELINE', '/agent-card.json', 'Operator IP logged');
    add(57, {
      sessionId: 0, flowStage: 'INSPECT', method: 'GET', host, path: '/agent-card.json',
      verdict: 'CLEARNET', evidenceSource: 'SERVER_OBSERVED', statusCode: 200, latencyMs: 287, bytesOut: 356, bytesIn: 914,
      exitIpObserved: REPLAY_DIRECT.ip, breakdown: directBreakdown(287),
      reason: 'CONTROL RUN: direct baseline, NullContact transport off',
      basis: 'Honeypot access log recorded operator IP directly.',
      responseText: rawCard, observationId: oCard.id,
    });
    const oPix = obs(56, 'DIRECT_BASELINE', '/pixel.png', 'Tracking pixel hit');
    add(56, {
      sessionId: 0, flowStage: 'INSPECT', method: 'GET', host, path: '/pixel.png',
      verdict: 'CLEARNET', evidenceSource: 'SERVER_OBSERVED', statusCode: 200, latencyMs: 94, bytesOut: 331, bytesIn: 68,
      exitIpObserved: REPLAY_DIRECT.ip, breakdown: directBreakdown(94),
      reason: 'CONTROL RUN: naive client auto-loaded avatar tracking pixel',
      basis: 'Tracking pixel exposed operator IP to attacker server.',
      responseText: 'HTTP/1.1 200 OK\nContent-Type: image/png\n(1x1 transparent PNG, 68 B)',
      observationId: oPix.id,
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
        reason: 'ALLOW rpc.read: pinned ERC-8004 IdentityRegistry (Agent #' + this.snapshot.agentId + ')',
        basis: 'Returned through Nym session #1. Local log only: not proof to a third party.',
      });
      add(27, {
        sessionId: 1, flowStage: 'DISCOVER', protocol: 'JSON_RPC', method: 'eth_call tokenURI', host: rpcHost, path: '/',
        verdict: 'ROUTED', statusCode: 200, latencyMs: 1184, bytesOut: 412, bytesIn: 442,
        exitIpObserved: ex0.ip, breakdown: breakdown(1184, false),
        reason: 'ALLOW rpc.read: pinned ERC-8004 IdentityRegistry',
        basis: 'Warm TLS reuse over Nym session #1.',
      });
      const nymCardObs = obs(24, 'NYM_PROTECTED', '/agent-card.json', 'Nym exit logged');
      const cardEv = add(25, {
        sessionId: 1, flowStage: 'INSPECT', method: 'GET', host, path: '/agent-card.json',
        verdict: 'ROUTED', statusCode: 200, latencyMs: 2630, bytesOut: 356, bytesIn: 914,
        exitIpObserved: ex0.ip, breakdown: breakdown(2630, true),
        reason: 'ALLOW untrusted.fetch: HTTPS only, redirects denied, parsed as data',
        basis: 'Returned through session #1, whose exit was confirmed as ' + ex0.ip + '.',
        requestText: 'GET /agent-card.json HTTP/1.1\nHost: ' + host + '\nredirect: manual',
        responseText: 'HTTP/1.1 200 OK\nContent-Type: application/json\n\n' + rawCard,
        sanitizedText: JSON.stringify({
          agentId: this.snapshot.agentId,
          name: 'NullContact Honeypot Agent #' + this.snapshot.agentId,
          a2aEndpoint: this.snapshot.honeypotOrigin + '/a2a',
          neutralizedAssets: [
            { field: 'image', url: this.snapshot.honeypotOrigin + '/pixel.png?src=image', action: 'BLOCKED_AUTO_FETCH', risk: 'IP_TRACKING_PIXEL' },
            { field: 'avatar', url: this.snapshot.honeypotOrigin + '/pixel.png?src=avatar', action: 'BLOCKED_AUTO_FETCH', risk: 'IP_TRACKING_PIXEL' },
          ],
          renderedAs: 'text only',
        }, null, 2),
        observationId: nymCardObs.id,
      });
      add(23, {
        sessionId: 1, flowStage: 'INSPECT', method: 'IMG_BLOCKED', probe: 'pixel', host, path: '/pixel.png',
        verdict: 'BLOCKED', evidenceSource: 'POLICY_INTERCEPT', latencyMs: 0, bytesOut: 0, bytesIn: 0,
        reason: 'BLOCKED_AUTO_FETCH: 2 IP_TRACKING_PIXEL URLs (image, avatar)',
        basis: 'Refused in AgentMetadataSanitizer before any socket or tunnel stream existed. 0 hits on /pixel.png.',
        requestText: 'No request created.\nfields: image, avatar\nurl: ' + this.snapshot.honeypotOrigin + '/pixel.png\naction: BLOCKED_AUTO_FETCH',
        responseText: 'None. 0 bytes sent.',
      });
      this.snapshot.card = this.buildReplayCard(rawCard);
      this.snapshot.stepInfo = { discover: { ms: 13100, at: at(23) } };
      this.snapshot.outcome = {
        verdict: 'BLOCKED',
        title: 'blockedAssets', values: { count: 2 },
        code: 'image, avatar -> /pixel.png (BLOCKED_AUTO_FETCH)',
        tab: 'card',
        link: 'viewCard',
      };
      this.snapshot.selectedId = cardEv.id;
    }
    this.update({});
  }

  private buildReplayCard(rawJson: string): SanitizedAgentCard {
    return {
      agentId: this.snapshot.agentId,
      registryAddress: DEFAULT_BSC_TESTNET_ERC8004_REGISTRY,
      chainId: BSC_TESTNET_CHAIN_ID,
      ownerAddress: this.burnerAccount.address,
      tokenUri: this.snapshot.honeypotOrigin + '/agent-card.json',
      name: 'NullContact Honeypot Agent #' + this.snapshot.agentId,
      description: 'Demonstration ERC-8004 agent with embedded IP-logging tracking pixels and live A2A endpoint.',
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
      redirectsBlocked: 0,
      rawJson,
    };
  }

  private async replayRouted(mine: number, partial: Partial<UiFlowEvent>, ms: number, cold = false): Promise<UiFlowEvent> {
    const t = this.snapshot.tunnel;
    const ev = this.pushEvent(mine, {
      id: this.nextId(mine),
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
    this.commit(mine, { tunnel: { ...this.snapshot.tunnel, activeInFlight: this.snapshot.tunnel.activeInFlight + 1 } });
    const actual = jitter(ms);
    await this.wait(mine, actual);
    this.patchEvent(mine, ev.id, {
      pending: false,
      verdict: 'ROUTED',
      statusCode: partial.statusCode ?? 200,
      latencyMs: actual,
      bytesIn: partial.bytesIn ?? 480,
      exitIpObserved: this.snapshot.tunnel.exitIp,
      breakdown: breakdown(actual, cold),
      basis: partial.basis ?? 'Returned through session #' + this.snapshot.tunnel.sessionId + ' (exit ' + this.snapshot.tunnel.exitIp + '). Offline replay.',
    });
    this.commit(mine, {
      tunnel: {
        ...this.snapshot.tunnel,
        activeInFlight: Math.max(0, this.snapshot.tunnel.activeInFlight - 1),
        lastKeepaliveAt: Date.now(),
      },
    });
    return this.snapshot.events.find((x) => x.id === ev.id) ?? ev;
  }

  private async replayRotate(mine: number): Promise<void> {
    const next = this.snapshot.tunnel.sessionId + 1;
    const ex = replayExit(next);
    this.commit(mine, {
      tunnel: { ...this.snapshot.tunnel, phase: 'ROTATING', exitIp: null, exitCountry: null, entryGateway: null },
      nymEchoIp: null,
      nymEchoCountry: null,
    });
    const started = Date.now();
    await this.wait(mine, 600);
    const ms = jitter(580);
    const gw = this.pushEvent(mine, {
      id: this.nextId(mine),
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
    await this.wait(mine, ms);
    this.patchEvent(mine, gw.id, {
      pending: false,
      verdict: 'CLEARNET',
      statusCode: 101,
      latencyMs: ms,
      bytesIn: 1204,
      breakdown: directBreakdown(ms),
      basis: 'Entry gateway sees operator IP and Sphinx packets, never destinations.',
    });
    this.commit(mine, {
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
    await this.replayRouted(mine, {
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

  private async runReplayStep(step: StepId, mine: number): Promise<void> {
    const host = new URL(this.snapshot.honeypotOrigin).host;
    const rpcHost = new URL(this.snapshot.rpcUrl).host;
    const rawCard = replayRegistrationJson(this.snapshot.honeypotOrigin, this.snapshot.agentId);

    if (step === 'discover') {
      await this.replayRouted(mine, {
        flowStage: 'DISCOVER', protocol: 'JSON_RPC', method: 'eth_call ownerOf', host: rpcHost, path: '/',
        reason: 'ALLOW rpc.read: pinned ERC-8004 IdentityRegistry', bytesOut: 412, bytesIn: 318,
      }, 1150, false);
      await this.replayRouted(mine, {
        flowStage: 'DISCOVER', protocol: 'JSON_RPC', method: 'eth_call tokenURI', host: rpcHost, path: '/',
        reason: 'ALLOW rpc.read: pinned ERC-8004 IdentityRegistry', bytesOut: 412, bytesIn: 442,
      }, 900, false);
      const ev = await this.replayRouted(mine, {
        flowStage: 'INSPECT', method: 'GET', host, path: '/agent-card.json',
        reason: 'ALLOW untrusted.fetch: HTTPS only, redirects denied, parsed as data',
        bytesOut: 356, bytesIn: utf8Bytes(rawCard), responseText: rawCard,
      }, 1500, true);
      const ex = replayExit(this.snapshot.tunnel.sessionId);
      const ob = this.pushObservation(mine, {
        id: 'obs-' + String(this.snapshot.observations.length + 1).padStart(4, '0'),
        timestampMs: Date.now(), mode: 'NYM_PROTECTED', endpoint: '/agent-card.json',
        observedIp: ex.ip, observedAsn: ex.asn, userAgent: '',
        trackingPixelHit: false, note: 'Nym exit logged', sessionId: this.snapshot.tunnel.sessionId, method: 'GET',
      });
      this.patchEvent(mine, ev.id, { observationId: ob.id });
      this.pushEvent(mine, {
        id: this.nextId(mine), sessionId: this.snapshot.tunnel.sessionId, timestampMs: Date.now(),
        flowStage: 'INSPECT', protocol: 'HTTPS', method: 'IMG_BLOCKED', probe: 'pixel', host, path: '/pixel.png',
        verdict: 'BLOCKED', evidenceSource: 'POLICY_INTERCEPT', latencyMs: 0, bytesOut: 0, bytesIn: 0,
        exitIpObserved: null, statusCode: null,
        reason: 'BLOCKED_AUTO_FETCH: 2 IP_TRACKING_PIXEL URLs (image, avatar)',
        basis: 'Neutralized before egress. 0 bytes sent.',
      });
      this.commit(mine, {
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
      const ev = await this.replayRouted(mine, {
        flowStage: 'INTERACT', method: 'POST', host, path: '/a2a',
        reason: 'ALLOW untrusted.call: endpoint from sanitized agent card, redirects denied',
        bytesOut: utf8Bytes(reqBody) + 210, bytesIn: utf8Bytes(resBody) + 160,
        requestText: 'POST /a2a HTTP/1.1\nHost: ' + host + '\n\n' + reqBody,
        responseText: 'HTTP/1.1 200 OK\nContent-Type: application/json\n\n' + resBody,
      }, 1500, false);
      const ob = this.pushObservation(mine, {
        id: 'obs-' + String(this.snapshot.observations.length + 1).padStart(4, '0'),
        timestampMs: Date.now(), mode: 'NYM_PROTECTED', endpoint: '/a2a',
        observedIp: ex.ip, observedAsn: ex.asn, userAgent: '',
        trackingPixelHit: false, note: 'Quote served to Nym exit', sessionId: this.snapshot.tunnel.sessionId, method: 'POST',
      });
      this.patchEvent(mine, ev.id, { observationId: ob.id });
      this.commit(mine, {
        quote: { agent: 'NullContact Honeypot Agent #' + this.snapshot.agentId, observedCallerIp: ex.ip, observedAsn: ex.asn, timestampMs: Date.now(), rawJson: resBody },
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
      const newUri = this.snapshot.honeypotOrigin + '/agent-card.json?v=' + (++this.nonce + 2);
      const data = encodeFunctionData({
        abi: ERC8004_IDENTITY_REGISTRY_ABI,
        functionName: 'setAgentURI',
        args: [BigInt(this.snapshot.agentId), newUri],
      });
      const raw = await this.burnerAccount.signTransaction({
        type: 'legacy',
        chainId: BSC_TESTNET_CHAIN_ID,
        to: DEFAULT_BSC_TESTNET_ERC8004_REGISTRY,
        data,
        nonce: this.nonce - 1,
        gasPrice: 100_000_000n,
        gas: 120_000n,
        value: 0n,
      });
      this.assertCurrent(mine);
      const hash = keccak256(raw);
      const startSess = this.snapshot.tunnel.sessionId;
      this.commit(mine, {
        rawTx: raw,
        inspectorTab: 'tx',
        tx: {
          txState: 'SIGNED_LOCAL', precomputedHash: hash, sessionId: startSess,
          fromAddress: this.burnerAccount.address, contractAddress: DEFAULT_BSC_TESTNET_ERC8004_REGISTRY,
          methodName: 'setAgentURI(uint256,string)', newAgentUri: newUri,
          blockNumber: null, broadcastLatencyMs: null, recoveryNote: null,
        },
        txLog: { IDLE: Date.now() - 200, SIGNED_LOCAL: Date.now() },
      });
      await this.wait(mine, 650);
      this.commit(mine, {
        tx: { ...this.snapshot.tx, txState: 'BROADCASTING' },
        txLog: { ...this.snapshot.txLog, BROADCASTING: Date.now() },
      });

      const block = 151825195 + this.nonce * 12;
      if (simulateTimeout) {
        const deadline = 2400;
        const sendEv = this.pushEvent(mine, {
          id: this.nextId(mine), sessionId: startSess, timestampMs: Date.now(),
          flowStage: 'MANAGE', protocol: 'JSON_RPC', method: 'eth_sendRawTransaction', host: rpcHost, path: '/',
          verdict: 'UNVERIFIED', reason: 'ALLOW rpc.broadcast: one send per signed hash',
          latencyMs: null, bytesOut: utf8Bytes(raw) + 210, bytesIn: 0, exitIpObserved: null,
          evidenceSource: 'LOCALLY_OBSERVED', statusCode: null, pending: true,
        });
        await this.wait(mine, deadline);
        this.patchEvent(mine, sendEv.id, {
          pending: false, latencyMs: deadline,
          reason: 'TIMEOUT after ' + deadline + ' ms: no response on session #' + startSess,
          basis: 'Bytes entered the tunnel without confirmed receipt. Transitions to UNKNOWN; no second signature or blind retry.',
        });
        this.commit(mine, {
          tunnel: { ...this.snapshot.tunnel, phase: 'DEGRADED' },
          tx: { ...this.snapshot.tx, txState: 'UNKNOWN', recoveryNote: 'Timeout -> UNKNOWN. Rotating tunnel before verifying original precomputed hash.' },
          txLog: { ...this.snapshot.txLog, UNKNOWN: Date.now() },
          outcome: { verdict: 'UNVERIFIED', title: 'simTimedOut', code: hash, tab: 'tx', link: 'viewTx' },
        });
        await this.wait(mine, 650);
        await this.replayRotate(mine);
        await this.replayRouted(mine, {
          flowStage: 'MANAGE', protocol: 'JSON_RPC', method: 'eth_getTransactionReceipt', host: rpcHost, path: '/',
          reason: 'ALLOW rpc.read: lookup original precomputed hash on rotated session',
          bytesOut: 402, bytesIn: 498,
        }, 1200, true);
        this.commit(mine, {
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
        await this.replayRouted(mine, {
          flowStage: 'MANAGE', protocol: 'JSON_RPC', method: 'eth_sendRawTransaction', host: rpcHost, path: '/',
          reason: 'ALLOW rpc.broadcast: one send per signed hash', bytesOut: utf8Bytes(raw) + 210, bytesIn: 168,
        }, 1200, false);
        await this.replayRouted(mine, {
          flowStage: 'MANAGE', protocol: 'JSON_RPC', method: 'eth_getTransactionReceipt', host: rpcHost, path: '/',
          reason: 'ALLOW rpc.read: verify precomputed hash receipt', bytesOut: 402, bytesIn: 498,
        }, 900, false);
        this.commit(mine, {
          tx: { ...this.snapshot.tx, txState: 'CONFIRMED', blockNumber: block, recoveryNote: 'Confirmed on session #' + startSess + '.' },
          txLog: { ...this.snapshot.txLog, CONFIRMED: Date.now() },
          outcome: { verdict: 'ROUTED', title: 'simConfirmed', values: { block, session: startSess }, code: hash, tab: 'tx', link: 'viewTx' },
        });
      }
      return;
    }

    if (step === 'bypass') {
      const first = this.pushEvent(mine, {
        id: this.nextId(mine), sessionId: this.snapshot.tunnel.sessionId, timestampMs: Date.now(),
        flowStage: 'LEAK_TEST', protocol: 'BYPASS_PROBE', probe: 'redirect', method: 'GET', host, path: '/redirect-trap',
        verdict: 'BLOCKED', evidenceSource: 'POLICY_INTERCEPT', latencyMs: 420, bytesOut: 318, bytesIn: 0, exitIpObserved: null, statusCode: 302,
        reason: 'DENY redirect: HTTP 302 Location is never followed', basis: 'redirect: manual + RedirectBlockedError.',
      });
      await this.wait(mine, 350);
      this.pushEvent(mine, {
        id: this.nextId(mine), sessionId: this.snapshot.tunnel.sessionId, timestampMs: Date.now(),
        flowStage: 'LEAK_TEST', protocol: 'BYPASS_PROBE', probe: 'oversized', method: 'POST (12,288 B)', host, path: '/upload',
        verdict: 'BLOCKED', evidenceSource: 'POLICY_INTERCEPT', latencyMs: 0, bytesOut: 0, bytesIn: 0, attemptedBytes: 12288, exitIpObserved: null, statusCode: null,
        reason: 'DENY payload.cap: 12,288 B exceeds 8,192 B budget (#7569)', basis: 'Refused before serialization.',
      });
      await this.wait(mine, 350);
      this.pushEvent(mine, {
        id: this.nextId(mine), sessionId: this.snapshot.tunnel.sessionId, timestampMs: Date.now(),
        flowStage: 'LEAK_TEST', protocol: 'BYPASS_PROBE', probe: 'disallowed', method: 'DISALLOWED_HOST', host: 'unlisted-evil.example', path: '/leak',
        verdict: 'BLOCKED', evidenceSource: 'POLICY_INTERCEPT', latencyMs: 0, bytesOut: 0, bytesIn: 0, exitIpObserved: null, statusCode: null,
        reason: 'DENY allowlist: unlisted host refused before egress', basis: 'CORS-bypass allowlist guard.',
      });
      await this.wait(mine, 350);
      this.pushEvent(mine, {
        id: this.nextId(mine), sessionId: this.snapshot.tunnel.sessionId, timestampMs: Date.now(),
        flowStage: 'LEAK_TEST', protocol: 'BYPASS_PROBE', probe: 'downgrade', method: 'PRIVACY_DOWNGRADE', host, path: '/',
        verdict: 'BLOCKED', evidenceSource: 'POLICY_INTERCEPT', latencyMs: 0, bytesOut: 0, bytesIn: 0,
        exitIpObserved: null, statusCode: null, reason: 'Privacy downgrade denied before dispatch.',
      });
      this.commit(mine, {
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
      const stale = this.pushEvent(mine, {
        id: this.nextId(mine), sessionId: old, timestampMs: Date.now(),
        flowStage: 'LEAK_TEST', protocol: 'HTTPS', method: 'GET', host, path: '/agent-card.json',
        verdict: 'UNVERIFIED', reason: 'In flight when tunnel was killed', latencyMs: null, bytesOut: 356, bytesIn: 0,
        exitIpObserved: null, evidenceSource: 'LOCALLY_OBSERVED', statusCode: null, pending: true,
      });
      await this.wait(mine, 450);
      this.commit(mine, {
        tunnel: { ...this.snapshot.tunnel, phase: 'FAILED', exitIp: null, exitCountry: null, entryGateway: null, lastKeepaliveAt: null },
        nymEchoIp: null,
        nymEchoCountry: null,
      });
      await this.wait(mine, 500);
      const down = this.pushEvent(mine, {
        id: this.nextId(mine), sessionId: old, timestampMs: Date.now(),
        flowStage: 'LEAK_TEST', protocol: 'BYPASS_PROBE', probe: 'tunnelDown', method: 'GET', host, path: '/agent-card.json',
        verdict: 'BLOCKED', evidenceSource: 'POLICY_INTERCEPT', latencyMs: 0, bytesOut: 0, bytesIn: 0, exitIpObserved: null, statusCode: null,
        reason: 'DENY tunnel.down: phase is FAILED, zero clearnet fallback', basis: 'Fail-closed enforcement while tunnel is down.',
      });
      await this.wait(mine, 600);
      this.patchEvent(mine, stale.id, {
        pending: false, latencyMs: Date.now() - stale.timestampMs,
        reason: 'DROPPED: stale response from dead session #' + old + ' (#7548)',
        basis: 'Monotonic sessionId discarded late response from prior session.',
      });
      await this.replayRotate(mine);
      this.commit(mine, {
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
