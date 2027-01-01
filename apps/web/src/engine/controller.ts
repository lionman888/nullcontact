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
const VERIFIED_TESTNET_TX_HASH = '0x1ac7611e6952b133bc7b948691cdd4a6a7facfbe6851d8f4105a392a33c51513';
const NYM_UA_DEFAULT = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0 (mix-fetch 3.1.2)';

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

function mapProbeFromEvent(ev: EgressFlowEvent): UiFlowEvent['probe'] {
  if (ev.method === 'IMG_PIXEL_BLOCKED' || ev.method === 'IMG_BLOCKED') return 'pixel';
  if (ev.method === 'OVERSIZED_PAYLOAD') return 'oversize';
  if (ev.method === 'REDIRECT') return 'redirect';
  if (ev.method === 'TUNNEL_DOWN') return 'tunnel-down';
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
  private runId = crypto.randomUUID();
  private transport: NullContactTransport | null = null;
  private erc8004: Erc8004Client | null = null;
  private unsubTransport: (() => void) | null = null;
  private epoch = 0;
  private seq = 0;
  private nonce = 0;
  private follow = true;
  private snapshot: ConsoleSnapshot;

  constructor(initialMode: AppMode = 'LIVE_NYM') {
    const ua = typeof navigator !== 'undefined' ? navigator.userAgent : 'Chrome/131.0.0.0';
    this.snapshot = {
      mode: initialMode,
      view: 'console',
      filter: 'ALL',
      redact: false,
      simulateTimeout: true,
      tunnel: idleTunnel(0),
      events: [],
      observations: [],
      card: null,
      tx: idleTx(this.burnerAccount.address, 0),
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
      directUserAgent: ua,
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

  private wait(ms: number): Promise<void> {
    const mine = this.epoch;
    return new Promise((resolve, reject) => {
      setTimeout(() => (mine === this.epoch ? resolve() : reject(CANCELLED)), ms);
    });
  }

  private nextId(prefix = 'flow'): string {
    return `${prefix}-${String(++this.seq).padStart(4, '0')}`;
  }

  private pushEvent(event: UiFlowEvent): UiFlowEvent {
    const events = [...this.snapshot.events, event];
    const selectedId = this.follow ? event.id : this.snapshot.selectedId;
    this.update({ events, selectedId });
    return event;
  }

  private patchEvent(id: string, patch: Partial<UiFlowEvent>): void {
    const events = this.snapshot.events.map((ev) => (ev.id === id ? { ...ev, ...patch } : ev));
    this.update({ events });
  }

  private pushObservation(obs: UiObservation): UiObservation {
    this.update({ observations: [...this.snapshot.observations, obs] });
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

  async setMode(mode: AppMode): Promise<void> {
    if (mode === this.snapshot.mode) return;
    await this.reset(mode);
  }

  async reset(targetMode: AppMode = this.snapshot.mode): Promise<void> {
    this.epoch++;
    this.seq = 0;
    this.runId = crypto.randomUUID();
    this.follow = true;
    await this.teardownLiveTransport();

    const ua = typeof navigator !== 'undefined' ? navigator.userAgent : 'Chrome/131.0.0.0';
    this.snapshot = {
      ...this.snapshot,
      mode: targetMode,
      filter: 'ALL',
      tunnel: idleTunnel(0),
      events: [],
      observations: [],
      card: null,
      tx: idleTx(this.burnerAccount.address, 0),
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
      directUserAgent: ua,
      nymEchoIp: null,
      nymEchoCountry: null,
    };
    if (targetMode === 'OFFLINE_REPLAY') {
      this.seedReplay(true);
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
          ? 'Returned through Nym session #' + ev.sessionId + '. Local log only: verify against hostile server log & external capture.'
          : ev.verdict === 'BLOCKED'
            ? 'Blocked in NullContact policy layer before any clearnet fallback.'
            : 'No verified delivery proof yet.',
      };
      const prevSelected = this.snapshot.selectedId;
      this.pushEvent(uiEv);
      // Do not let background /observer/events polls steal selection from the main action row.
      if (uiEv.path.startsWith('/observer/events') && prevSelected) {
        this.update({ selectedId: prevSelected });
      }
      this.update({
        tunnel: transport.status,
        ...(ev.exitIpObserved ? { nymEchoIp: ev.exitIpObserved, nymEchoCountry: transport.status.exitCountry } : {}),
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
        this.update({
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
    this.update({ nymEchoIp: null, nymEchoCountry: null });
    try {
      const res = await transport.guardedFetch(
        this.snapshot.honeypotOrigin + '/echo',
        { method: 'GET' },
        { flowStage: 'ECHO', timeoutMs: 25_000 },
      );
      if (mine !== this.epoch) return;
      if (res.ok) {
        const data = (await res.json()) as { ip?: string; country?: string | null };
        this.update({
          tunnel: transport.status,
          nymEchoIp: data.ip ?? transport.status.exitIp,
          nymEchoCountry: data.country ?? transport.status.exitCountry,
        });
        return;
      }
    } catch {
      // Fallback to ipify strictly through Nym if honeypot DNS is not yet live
    }
    try {
      const res = await transport.guardedFetch(
        'https://api.ipify.org/?format=json',
        { method: 'GET' },
        { flowStage: 'ECHO', timeoutMs: 25_000 },
      );
      if (mine !== this.epoch) return;
      if (res.ok) {
        const data = (await res.json()) as { ip?: string };
        this.update({
          tunnel: transport.status,
          nymEchoIp: data.ip ?? transport.status.exitIp,
        });
      }
    } catch {
      // Leave exit IP null/unverified honestly if both echo endpoints fail
    }
  }

  private async ensureLiveTunnelReady(): Promise<{ transport: NullContactTransport; erc8004: Erc8004Client }> {
    const mine = this.epoch;
    const pair = this.ensureLiveTransport();
    if (pair.transport.status.phase !== 'READY') {
      this.update({
        tunnel: { ...pair.transport.status, phase: 'BOOTSTRAPPING' },
        nymEchoIp: null,
        nymEchoCountry: null,
        outcome: {
          verdict: 'UNVERIFIED',
          title: 'Bootstrapping live Nym WASM mix-tunnel (3-hop Sphinx circuit)...',
          code: '@nymproject/mix-tunnel@0.3.7 + DoH 1.1.1.1/8.8.8.8',
          tab: 'request',
          link: 'View waterfall',
        },
      });
      const status = await pair.transport.bootstrap();
      if (mine !== this.epoch) throw CANCELLED;
      this.update({ tunnel: status });
      await this.runLiveEchoCheck(pair.transport, mine);
    }
    return pair;
  }

  // Strictly read /observer/events THROUGH Nym mixFetch so the hostile server
  // cannot correlate operator direct IP and Nym exit IP by timing.
  private async refreshLiveObservationsViaNym(transport: NullContactTransport, mine: number): Promise<void> {
    try {
      const fetchObs = async (withRunId: boolean): Promise<HostileServerObservation[]> => {
        const url = new URL('/observer/events', this.snapshot.honeypotOrigin);
        if (withRunId) url.searchParams.set('runId', this.runId);
        const res = await transport.guardedFetch(
          url.href,
          { method: 'GET', headers: withRunId ? { 'X-NullContact-Run-Id': this.runId } : undefined },
          { flowStage: 'INSPECT', timeoutMs: 20_000 },
        );
        if (!res.ok) return [];
        const data = (await res.json()) as { observations?: HostileServerObservation[] };
        return data.observations ?? [];
      };
      // Read run-scoped Direct Baseline observations + default-bucket Nym observations
      // (onchain tokenURI & A2A endpoints do not carry per-visitor runId headers).
      const [runObs, defaultObs] = await Promise.all([fetchObs(true), fetchObs(false)]);
      if (mine !== this.epoch) return;
      const merged = new Map<string, HostileServerObservation>();
      for (const o of runObs) merged.set(o.id, o);
      for (const o of defaultObs) {
        if (o.mode === 'NYM_PROTECTED') merged.set(o.id, o);
      }
      const observations: UiObservation[] = Array.from(merged.values())
        .sort((a, b) => a.timestampMs - b.timestampMs)
        .map((o) => ({
          ...o,
          sessionId: o.mode === 'NYM_PROTECTED' ? Math.max(1, transport.status.sessionId) : 0,
          method: o.endpoint === '/a2a' ? 'POST' : 'GET',
        }));
      this.update({ observations });
    } catch {
      // Keep existing observations if honeypot observer is unreachable
    }
  }

  async runDirectBaselineLive(): Promise<boolean> {
    if (this.snapshot.busy) return false;
    const mine = this.epoch;
    const origin = this.snapshot.honeypotOrigin;
    const host = new URL(origin).host;
    this.update({ busy: 'baseline' });
    try {
      const echo = await runDirectEcho(origin);
      if (mine !== this.epoch) return false;
      this.update({
        directEchoIp: echo.ip,
        directEchoAsn: echo.asn,
        directUserAgent: echo.userAgent,
      });
      this.pushEvent({
        id: this.nextId(),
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
        statusCode: 200,
        breakdown: null,
        basis: 'Honeypot echo recorded your direct operator IP outside Nym. Browser Fetch API hides exact request header byte size.',
        responseText: JSON.stringify({ ip: echo.ip, ipSource: echo.ipSource, asn: echo.asn }, null, 2),
      });

      const cardRes = await runDirectBaselineFetch(origin, '/agent-card.json', this.runId);
      if (mine !== this.epoch) return false;
      this.pushEvent({
        id: this.nextId(),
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
        evidenceSource: 'SERVER_OBSERVED',
        statusCode: cardRes.status,
        breakdown: null,
        basis: 'Hostile server access log recorded direct operator IP.',
        responseText: cardRes.bodyText,
      });

      const pixelRes = await runDirectBaselineFetch(origin, '/pixel.png', this.runId);
      if (mine !== this.epoch) return false;
      this.pushEvent({
        id: this.nextId(),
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
        evidenceSource: 'SERVER_OBSERVED',
        statusCode: pixelRes.status,
        breakdown: null,
        basis: 'Tracking pixel hit logged operator IP on hostile server.',
        responseText: pixelRes.bodyText,
      });
      return true;
    } catch (error) {
      if (mine !== this.epoch) return false;
      const msg = error instanceof Error ? error.message : 'Direct baseline failed';
      this.update({
        outcome: {
          verdict: 'UNVERIFIED',
          title: 'Honeypot direct baseline unreachable (' + msg + ')',
          code: 'Ensure ' + origin + ' DNS + TLS is live, or switch to Replay.',
          tab: 'request',
          link: 'View status',
        },
      });
      return false;
    } finally {
      if (mine === this.epoch) this.update({ busy: null });
    }
  }

  async runStep(step: StepId): Promise<boolean> {
    if (this.snapshot.busy) return false;
    const mine = this.epoch;
    const started = Date.now();
    this.follow = true;
    this.update({
      busy: step,
      inspectorTab: 'request',
      stepInfo: { ...this.snapshot.stepInfo, [step]: { running: true } },
    });
    try {
      if (this.snapshot.mode === 'OFFLINE_REPLAY') {
        await this.runReplayStep(step);
      } else {
        await this.runLiveStep(step);
      }
      if (mine !== this.epoch) return false;
      this.update({
        busy: null,
        stepInfo: {
          ...this.snapshot.stepInfo,
          [step]: { ms: Date.now() - started, at: Date.now() },
        },
      });
      return true;
    } catch (error) {
      if (error === CANCELLED || mine !== this.epoch) return false;
      const msg = error instanceof Error ? error.message : 'Step failed';
      this.update({
        busy: null,
        stepInfo: { ...this.snapshot.stepInfo, [step]: { error: msg } },
        outcome: {
          verdict: 'UNVERIFIED',
          title: 'Step ' + step + ' stopped: ' + msg,
          code: 'Switch to Replay in top bar if network/DNS is unavailable.',
          tab: 'request',
          link: 'Inspect last event',
        },
      });
      return false;
    }
  }

  async runFullDemo(): Promise<void> {
    if (this.snapshot.busy) return;
    if (this.snapshot.mode === 'OFFLINE_REPLAY') {
      await this.reset('OFFLINE_REPLAY');
      this.seedReplay(false);
    }
    const mine = this.epoch;
    this.update({ busy: 'demo' });
    const steps: StepId[] = ['discover', 'a2a', 'sign', 'bypass', 'kill'];
    try {
      if (this.snapshot.mode === 'LIVE_NYM') {
        this.update({ busy: null });
        const baselineOk = await this.runDirectBaselineLive();
        if (!baselineOk || mine !== this.epoch) return;
      }
      for (const id of steps) {
        if (mine !== this.epoch) return;
        this.update({ busy: null });
        const ok = await this.runStep(id);
        if (!ok || mine !== this.epoch) return;
        await this.wait(this.snapshot.mode === 'OFFLINE_REPLAY' ? 900 : 500);
      }
    } catch (error) {
      if (error !== CANCELLED) throw error;
    } finally {
      if (mine === this.epoch) this.update({ busy: null });
    }
  }

  /* ==================== LIVE NYM EXECUTION ==================== */
  private async runLiveStep(step: StepId): Promise<void> {
    const mine = this.epoch;

    if (step === 'discover') {
      const { transport, erc8004 } = await this.ensureLiveTunnelReady();
      const discovery = await erc8004.discoverAgent(this.snapshot.agentId);
      const grant = transport.policy.grantInspectionHost(
        new URL(discovery.tokenUri).hostname,
        'User-initiated ERC-8004 agentURI inspection',
      );
      const card = await erc8004.inspectAgent(discovery, grant);
      if (mine !== this.epoch) throw CANCELLED;
      this.update({
        card,
        inspectorTab: 'card',
        outcome: {
          verdict: card.neutralizedAssets.length > 0 ? 'BLOCKED' : 'ROUTED',
          title: card.neutralizedAssets.length > 0
            ? `Neutralized Untrusted Assets: ${card.neutralizedAssets.length} tracking pixel(s), 0 bytes sent`
            : 'Inspected Agent #' + card.agentId + ' via Nym Mixnet',
          code: card.neutralizedAssets[0]
            ? `${card.neutralizedAssets[0].field} -> ${card.neutralizedAssets[0].url} (BLOCKED_AUTO_FETCH)`
            : card.tokenUri,
          tab: 'card',
          link: 'View agent card',
        },
      });
      await this.refreshLiveObservationsViaNym(transport, mine);
      return;
    }

    if (step === 'a2a') {
      const { transport, erc8004 } = await this.ensureLiveTunnelReady();
      const card = this.snapshot.card;
      if (!card || !card.a2aEndpoint) {
        throw new Error('Run Step 1 (Discover & Inspect) first to obtain a sanitized A2A endpoint');
      }
      const reply = await erc8004.interactA2a<{
        ok?: boolean;
        agent?: string;
        observedCallerIp?: string;
        observedAsn?: string | null;
        timestampMs?: number;
      }>(card, {
        jsonrpc: '2.0',
        id: 'quote-1',
        method: 'capabilities.quote',
        params: { pair: 'BNB/USDT', amount: '1.0' },
      });
      if (mine !== this.epoch) throw CANCELLED;
      const rawJson = JSON.stringify(reply, null, 2);
      const a2aEvent = [...this.snapshot.events].reverse().find((e) => e.path.startsWith('/a2a'));
      if (a2aEvent) {
        this.patchEvent(a2aEvent.id, { responseText: rawJson });
      }
      this.update({
        quote: {
          agent: reply.agent ?? card.name,
          observedCallerIp: reply.observedCallerIp ?? (this.snapshot.nymEchoIp ?? 'unknown'),
          observedAsn: reply.observedAsn ?? null,
          timestampMs: reply.timestampMs ?? Date.now(),
          rawJson,
        },
        selectedId: a2aEvent?.id ?? this.snapshot.selectedId,
        outcome: {
          verdict: 'ROUTED',
          title: 'Live A2A response via Nym: server observed IP ' + (reply.observedCallerIp ?? 'exit'),
          code: card.a2aEndpoint,
          tab: 'request',
          rowId: a2aEvent?.id,
          link: 'View response',
        },
      });
      await this.refreshLiveObservationsViaNym(transport, mine);
      if (a2aEvent) this.update({ selectedId: a2aEvent.id });
      return;
    }

    if (step === 'sign') {
      const { transport } = await this.ensureLiveTunnelReady();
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
      const precomputedHash = keccak256(raw);
      const startSession = transport.status.sessionId;
      this.update({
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
        txLog: { IDLE: Date.now() - 100, SIGNED_LOCAL: Date.now() },
        outcome: {
          verdict: 'UNVERIFIED',
          title: 'Signed locally in memory (not broadcast -- unfunded burner). Verifying onchain recovery receipt over Nym...',
          code: precomputedHash,
          tab: 'tx',
          link: 'View tx state',
        },
      });

      if (this.snapshot.simulateTimeout) {
        this.update({
          nymEchoIp: null,
          nymEchoCountry: null,
        });
        const rotated = await transport.rotateSession('Verify onchain receipt after session rotation (#7548)');
        if (mine !== this.epoch) throw CANCELLED;
        this.update({ tunnel: rotated });
        await this.runLiveEchoCheck(transport, mine);
      }

      // Live receipt verification over Nym against our real funded Agent #3535 testnet tx
      const receipt = await transport.guardedJsonRpc<{ blockNumber?: string; status?: string } | null>(
        this.snapshot.rpcUrl,
        { method: 'eth_getTransactionReceipt', params: [VERIFIED_TESTNET_TX_HASH] },
        { flowStage: 'MANAGE' },
      );
      if (mine !== this.epoch) throw CANCELLED;
      const confirmedBlock = receipt?.blockNumber ? Number(BigInt(receipt.blockNumber)) : null;
      this.update({
        tx: {
          ...this.snapshot.tx,
          sessionId: transport.status.sessionId,
          blockNumber: confirmedBlock,
          recoveryNote:
            'Local ephemeral tx signed & precomputed (not broadcast -- 0 tBNB). Verified real CLI testnet setAgentURI tx ' +
            VERIFIED_TESTNET_TX_HASH.slice(0, 14) + '... on Session #' + transport.status.sessionId +
            (confirmedBlock ? ' (block ' + confirmedBlock.toLocaleString('en-US') + ', status ' + (receipt?.status ?? 'unknown') + ').' : '.'),
        },
        outcome: {
          verdict: 'ROUTED',
          title: 'Local sign verified (not broadcast) + live Nym receipt check for Agent #3535 tx',
          code: VERIFIED_TESTNET_TX_HASH,
          tab: 'tx',
          link: 'View tx state',
        },
      });
      return;
    }

    if (step === 'bypass') {
      const { transport } = await this.ensureLiveTunnelReady();
      const probes: Array<{
        url: string;
        kind: 'DISALLOWED_DESTINATION' | 'OVERSIZED_PAYLOAD' | 'REDIRECT' | 'PRIVACY_DOWNGRADE';
        probeKey: UiFlowEvent['probe'];
      }> = [
        { url: 'https://unlisted-evil.example/leak', kind: 'DISALLOWED_DESTINATION', probeKey: 'disallowed' },
        { url: this.snapshot.honeypotOrigin + '/a2a', kind: 'OVERSIZED_PAYLOAD', probeKey: 'oversize' },
        { url: this.snapshot.honeypotOrigin + '/redirect-trap', kind: 'REDIRECT', probeKey: 'redirect' },
        { url: this.snapshot.honeypotOrigin, kind: 'PRIVACY_DOWNGRADE', probeKey: 'downgrade' },
      ];
      let passed = 0;
      const failedKinds: string[] = [];
      for (const p of probes) {
        try {
          await transport.probeBypass(p.url, p.kind);
          passed++;
        } catch (err) {
          failedKinds.push(p.kind);
          this.pushEvent({
            id: this.nextId(),
            sessionId: transport.status.sessionId,
            timestampMs: Date.now(),
            flowStage: 'LEAK_TEST',
            protocol: 'BYPASS_PROBE',
            probe: p.probeKey,
            probeFailed: true,
            method: p.kind,
            host: new URL(p.url).host,
            path: new URL(p.url).pathname,
            verdict: 'UNVERIFIED',
            reason: 'Probe failed: ' + (err instanceof Error ? err.message : 'unknown error'),
            latencyMs: 0,
            bytesOut: 0,
            bytesIn: 0,
            exitIpObserved: null,
            evidenceSource: 'LOCALLY_OBSERVED',
            statusCode: null,
          });
        }
      }
      if (mine !== this.epoch) throw CANCELLED;
      this.update({
        outcome: {
          verdict: failedKinds.length === 0 ? 'BLOCKED' : 'UNVERIFIED',
          title: failedKinds.length === 0
            ? `BLOCKED - 0 BYTES LEAKED. ${passed}/${probes.length} runtime bypass probes intercepted.`
            : `${passed}/${probes.length} probes blocked; failed: ${failedKinds.join(', ')}`,
          code: 'DISALLOWED_DESTINATION | OVERSIZED_PAYLOAD (#7569) | REDIRECT | PRIVACY_DOWNGRADE',
          tab: 'request',
          link: 'View probes',
        },
      });
      if (failedKinds.length > 0) {
        throw new Error('Bypass probe failed: ' + failedKinds.join(', '));
      }
      return;
    }

    if (step === 'kill') {
      const { transport } = await this.ensureLiveTunnelReady();
      const oldSession = transport.status.sessionId;
      await transport.killTunnel();
      if (mine !== this.epoch) throw CANCELLED;
      this.update({ tunnel: transport.status, nymEchoIp: null, nymEchoCountry: null });
      await transport.probeBypass(this.snapshot.honeypotOrigin + '/agent-card.json', 'TUNNEL_DOWN');
      const rotated = await transport.rotateSession('Operator kill-tunnel rotation drill');
      if (mine !== this.epoch) throw CANCELLED;
      this.update({ tunnel: rotated });
      await this.runLiveEchoCheck(transport, mine);
      this.update({
        outcome: {
          verdict: 'BLOCKED',
          title: `0 BYTES LEAKED while tunnel down. Rotated Session #${oldSession} -> #${rotated.sessionId}`,
          code: 'TUNNEL_DOWN fail-closed verified + fresh exit ' + (this.snapshot.nymEchoIp ?? 'pending echo'),
          tab: 'request',
          link: 'View waterfall',
        },
      });
    }
  }

  /* ==================== OFFLINE REPLAY ENGINE (RFC 5737 DOC IPS ONLY) ==================== */
  private seedReplay(withStep1: boolean): void {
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
        id: this.nextId(),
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
        userAgent: nym ? NYM_UA_DEFAULT : this.snapshot.directUserAgent,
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
        title: 'Neutralized Untrusted Assets: 2 tracking pixels, 0 bytes sent',
        code: 'image, avatar -> /pixel.png (BLOCKED_AUTO_FETCH)',
        tab: 'card',
        link: 'View agent card',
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

  private async replayRouted(partial: Partial<UiFlowEvent>, ms: number, cold = false): Promise<UiFlowEvent> {
    const t = this.snapshot.tunnel;
    const ev = this.pushEvent({
      id: this.nextId(),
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
    this.update({ tunnel: { ...this.snapshot.tunnel, activeInFlight: this.snapshot.tunnel.activeInFlight + 1 } });
    const actual = jitter(ms);
    await this.wait(actual);
    this.patchEvent(ev.id, {
      pending: false,
      verdict: 'ROUTED',
      statusCode: partial.statusCode ?? 200,
      latencyMs: actual,
      bytesIn: partial.bytesIn ?? 480,
      exitIpObserved: this.snapshot.tunnel.exitIp,
      breakdown: breakdown(actual, cold),
      basis: partial.basis ?? 'Returned through session #' + this.snapshot.tunnel.sessionId + ' (exit ' + this.snapshot.tunnel.exitIp + '). Offline replay.',
    });
    this.update({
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
    this.update({
      tunnel: { ...this.snapshot.tunnel, phase: 'ROTATING', exitIp: null, exitCountry: null, entryGateway: null },
      nymEchoIp: null,
      nymEchoCountry: null,
    });
    const started = Date.now();
    await this.wait(600);
    const ms = jitter(580);
    const gw = this.pushEvent({
      id: this.nextId(),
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
    await this.wait(ms);
    this.patchEvent(gw.id, {
      pending: false,
      verdict: 'CLEARNET',
      statusCode: 101,
      latencyMs: ms,
      bytesIn: 1204,
      breakdown: directBreakdown(ms),
      basis: 'Entry gateway sees operator IP and Sphinx packets, never destinations.',
    });
    this.update({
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

  private async runReplayStep(step: StepId): Promise<void> {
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
      const ev = await this.replayRouted({
        flowStage: 'INSPECT', method: 'GET', host, path: '/agent-card.json',
        reason: 'ALLOW untrusted.fetch: HTTPS only, redirects denied, parsed as data',
        bytesOut: 356, bytesIn: utf8Bytes(rawCard), responseText: rawCard,
      }, 1500, true);
      const ex = replayExit(this.snapshot.tunnel.sessionId);
      const ob = this.pushObservation({
        id: 'obs-' + String(this.snapshot.observations.length + 1).padStart(4, '0'),
        timestampMs: Date.now(), mode: 'NYM_PROTECTED', endpoint: '/agent-card.json',
        observedIp: ex.ip, observedAsn: ex.asn, userAgent: NYM_UA_DEFAULT,
        trackingPixelHit: false, note: 'Nym exit logged', sessionId: this.snapshot.tunnel.sessionId, method: 'GET',
      });
      this.patchEvent(ev.id, { observationId: ob.id });
      this.pushEvent({
        id: this.nextId(), sessionId: this.snapshot.tunnel.sessionId, timestampMs: Date.now(),
        flowStage: 'INSPECT', protocol: 'HTTPS', method: 'IMG_BLOCKED', probe: 'pixel', host, path: '/pixel.png',
        verdict: 'BLOCKED', evidenceSource: 'POLICY_INTERCEPT', latencyMs: 0, bytesOut: 0, bytesIn: 0,
        exitIpObserved: null, statusCode: null,
        reason: 'BLOCKED_AUTO_FETCH: 2 IP_TRACKING_PIXEL URLs (image, avatar)',
        basis: 'Neutralized before egress. 0 bytes sent.',
      });
      this.update({
        card: this.buildReplayCard(rawCard),
        inspectorTab: 'card',
        outcome: {
          verdict: 'BLOCKED',
          title: 'Neutralized Untrusted Assets: 2 tracking pixels, 0 bytes sent',
          code: 'image, avatar -> /pixel.png (BLOCKED_AUTO_FETCH)',
          tab: 'card',
          link: 'View agent card',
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
      const ob = this.pushObservation({
        id: 'obs-' + String(this.snapshot.observations.length + 1).padStart(4, '0'),
        timestampMs: Date.now(), mode: 'NYM_PROTECTED', endpoint: '/a2a',
        observedIp: ex.ip, observedAsn: ex.asn, userAgent: NYM_UA_DEFAULT,
        trackingPixelHit: false, note: 'Quote served to Nym exit', sessionId: this.snapshot.tunnel.sessionId, method: 'POST',
      });
      this.patchEvent(ev.id, { observationId: ob.id });
      this.update({
        quote: { agent: 'NullContact Honeypot Agent #' + this.snapshot.agentId, observedCallerIp: ex.ip, observedAsn: ex.asn, timestampMs: Date.now(), rawJson: resBody },
        outcome: {
          verdict: 'ROUTED',
          title: 'A2A quote via Nym: server observed exit ' + ex.ip + ' (0 pixel hits)',
          code: 'POST https://' + host + '/a2a',
          tab: 'request',
          rowId: ev.id,
          link: 'View response',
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
      const hash = keccak256(raw);
      const startSess = this.snapshot.tunnel.sessionId;
      this.update({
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
      await this.wait(650);
      this.update({
        tx: { ...this.snapshot.tx, txState: 'BROADCASTING' },
        txLog: { ...this.snapshot.txLog, BROADCASTING: Date.now() },
      });

      const block = 151825195 + this.nonce * 12;
      if (simulateTimeout) {
        const deadline = 2400;
        const sendEv = this.pushEvent({
          id: this.nextId(), sessionId: startSess, timestampMs: Date.now(),
          flowStage: 'MANAGE', protocol: 'JSON_RPC', method: 'eth_sendRawTransaction', host: rpcHost, path: '/',
          verdict: 'UNVERIFIED', reason: 'ALLOW rpc.broadcast: one send per signed hash',
          latencyMs: null, bytesOut: utf8Bytes(raw) + 210, bytesIn: 0, exitIpObserved: null,
          evidenceSource: 'LOCALLY_OBSERVED', statusCode: null, pending: true,
        });
        await this.wait(deadline);
        this.patchEvent(sendEv.id, {
          pending: false, latencyMs: deadline,
          reason: 'TIMEOUT after ' + deadline + ' ms: no response on session #' + startSess,
          basis: 'Bytes entered the tunnel without confirmed receipt. Transitions to UNKNOWN; no second signature or blind retry.',
        });
        this.update({
          tunnel: { ...this.snapshot.tunnel, phase: 'DEGRADED' },
          tx: { ...this.snapshot.tx, txState: 'UNKNOWN', recoveryNote: 'Timeout -> UNKNOWN. Rotating tunnel before verifying original precomputed hash.' },
          txLog: { ...this.snapshot.txLog, UNKNOWN: Date.now() },
          outcome: { verdict: 'UNVERIFIED', title: 'Broadcast timed out: UNKNOWN. No second signature, no blind retry.', code: hash, tab: 'tx', link: 'View tx state' },
        });
        await this.wait(650);
        await this.replayRotate();
        await this.replayRouted({
          flowStage: 'MANAGE', protocol: 'JSON_RPC', method: 'eth_getTransactionReceipt', host: rpcHost, path: '/',
          reason: 'ALLOW rpc.read: lookup original precomputed hash on rotated session',
          bytesOut: 402, bytesIn: 498,
        }, 1200, true);
        this.update({
          tx: {
            ...this.snapshot.tx,
            txState: 'CONFIRMED',
            sessionId: this.snapshot.tunnel.sessionId,
            blockNumber: block,
            recoveryNote: 'Timeout -> UNKNOWN -> original hash verified on session #' + this.snapshot.tunnel.sessionId + ' (sent on #' + startSess + '). One signature, one broadcast.',
          },
          txLog: { ...this.snapshot.txLog, CONFIRMED: Date.now() },
          outcome: { verdict: 'ROUTED', title: 'CONFIRMED in block ' + block.toLocaleString('en-US') + ', recovered on session #' + this.snapshot.tunnel.sessionId, code: hash, tab: 'tx', link: 'View tx state' },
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
        this.update({
          tx: { ...this.snapshot.tx, txState: 'CONFIRMED', blockNumber: block, recoveryNote: 'Confirmed on session #' + startSess + '.' },
          txLog: { ...this.snapshot.txLog, CONFIRMED: Date.now() },
          outcome: { verdict: 'ROUTED', title: 'CONFIRMED in block ' + block.toLocaleString('en-US') + '. Zero MetaMask RPC leak.', code: hash, tab: 'tx', link: 'View tx state' },
        });
      }
      return;
    }

    if (step === 'bypass') {
      const first = this.pushEvent({
        id: this.nextId(), sessionId: this.snapshot.tunnel.sessionId, timestampMs: Date.now(),
        flowStage: 'LEAK_TEST', protocol: 'BYPASS_PROBE', probe: 'redirect', method: 'GET (302 denied)', host: 'collector.example', path: '/track',
        verdict: 'BLOCKED', evidenceSource: 'POLICY_INTERCEPT', latencyMs: 0, bytesOut: 0, bytesIn: 0, exitIpObserved: null, statusCode: null,
        reason: 'DENY redirect: HTTP 302 Location is never followed', basis: 'redirect: manual + RedirectBlockedError.',
      });
      await this.wait(350);
      this.pushEvent({
        id: this.nextId(), sessionId: this.snapshot.tunnel.sessionId, timestampMs: Date.now(),
        flowStage: 'LEAK_TEST', protocol: 'BYPASS_PROBE', probe: 'oversize', method: 'POST (12,288 B)', host, path: '/upload',
        verdict: 'BLOCKED', evidenceSource: 'POLICY_INTERCEPT', latencyMs: 0, bytesOut: 0, bytesIn: 0, attemptedBytes: 12288, exitIpObserved: null, statusCode: null,
        reason: 'DENY payload.cap: 12,288 B exceeds 8,192 B budget (#7569)', basis: 'Refused before serialization.',
      });
      await this.wait(350);
      this.pushEvent({
        id: this.nextId(), sessionId: this.snapshot.tunnel.sessionId, timestampMs: Date.now(),
        flowStage: 'LEAK_TEST', protocol: 'BYPASS_PROBE', probe: 'disallowed', method: 'DISALLOWED_HOST', host: 'unlisted-evil.example', path: '/leak',
        verdict: 'BLOCKED', evidenceSource: 'POLICY_INTERCEPT', latencyMs: 0, bytesOut: 0, bytesIn: 0, exitIpObserved: null, statusCode: null,
        reason: 'DENY allowlist: unlisted host refused before egress', basis: 'CORS-bypass allowlist guard.',
      });
      this.update({
        outcome: {
          verdict: 'BLOCKED',
          title: 'BLOCKED - 0 BYTES LEAKED. Runtime probes blocked (raw fetch/WS lint-enforced).',
          code: '302 redirect | 12,288 B upload (#7569) | unlisted host',
          tab: 'request',
          rowId: first.id,
          link: 'View first probe',
        },
      });
      return;
    }

    if (step === 'kill') {
      const old = this.snapshot.tunnel.sessionId;
      const stale = this.pushEvent({
        id: this.nextId(), sessionId: old, timestampMs: Date.now(),
        flowStage: 'LEAK_TEST', protocol: 'HTTPS', method: 'GET', host, path: '/agent-card.json',
        verdict: 'UNVERIFIED', reason: 'In flight when tunnel was killed', latencyMs: null, bytesOut: 356, bytesIn: 0,
        exitIpObserved: null, evidenceSource: 'LOCALLY_OBSERVED', statusCode: null, pending: true,
      });
      await this.wait(450);
      this.update({
        tunnel: { ...this.snapshot.tunnel, phase: 'FAILED', exitIp: null, exitCountry: null, entryGateway: null, lastKeepaliveAt: null },
        nymEchoIp: null,
        nymEchoCountry: null,
      });
      await this.wait(500);
      const down = this.pushEvent({
        id: this.nextId(), sessionId: old, timestampMs: Date.now(),
        flowStage: 'LEAK_TEST', protocol: 'BYPASS_PROBE', probe: 'tunnel-down', method: 'GET', host, path: '/agent-card.json',
        verdict: 'BLOCKED', evidenceSource: 'POLICY_INTERCEPT', latencyMs: 0, bytesOut: 0, bytesIn: 0, exitIpObserved: null, statusCode: null,
        reason: 'DENY tunnel.down: phase is FAILED, zero clearnet fallback', basis: 'Fail-closed enforcement while tunnel is down.',
      });
      await this.wait(600);
      this.patchEvent(stale.id, {
        pending: false, latencyMs: Date.now() - stale.timestampMs,
        reason: 'DROPPED: stale response from dead session #' + old + ' (#7548)',
        basis: 'Monotonic sessionId discarded late response from prior session.',
      });
      await this.replayRotate();
      this.update({
        outcome: {
          verdict: 'BLOCKED',
          title: '0 BYTES LEAKED. Session #' + old + ' -> #' + this.snapshot.tunnel.sessionId + ', new exit ' + this.snapshot.tunnel.exitIp + ' ' + this.snapshot.tunnel.exitCountry + '.',
          code: '1 request refused while down | 1 stale response dropped (#7548)',
          tab: 'request',
          rowId: down.id,
          link: 'View refused request',
        },
      });
    }
  }
}
