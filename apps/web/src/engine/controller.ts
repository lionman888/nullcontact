import {
  BSC_TESTNET_CHAIN_ID,
  DEFAULT_BSC_TESTNET_ERC8004_AGENT_ID,
  DEFAULT_BSC_TESTNET_ERC8004_REGISTRY,
  DEFAULT_BSC_TESTNET_RPC_URL,
  DEFAULT_KEEPALIVE_INTERVAL_SEC,
  DEFAULT_MAX_CONCURRENT,
  DEFAULT_PAYLOAD_BUDGET_BYTES,
  type EgressFlowEvent,
  type ManagedTxRecord,
  type RequestVerdict,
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
import { runDirectBaselineFetch, runDirectEcho, type DirectPath } from '../directBaseline.js';
import { OfflineReplay } from './offlineReplay.js';
import { mergeObservations, readObservations } from './observations.js';
import type {
  AppMode,
  ConsoleSnapshot,
  InspectorTab,
  PayloadTab,
  StepId,
  UiFlowEvent,
  ViewTab,
} from '../types.js';

const DEFAULT_HONEYPOT_ORIGIN = 'https://honeypot.lionmanlabs.top';
const DEFAULT_RPC_URL = DEFAULT_BSC_TESTNET_RPC_URL;
const DEFAULT_AGENT_ID = DEFAULT_BSC_TESTNET_ERC8004_AGENT_ID;
export const HISTORICAL_URI_UPDATE_TX_HASH = '0x1ac7611e6952b133bc7b948691cdd4a6a7facfbe6851d8f4105a392a33c51513';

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

function mapProbeFromEvent(ev: Pick<EgressFlowEvent, 'method'>): UiFlowEvent['probe'] {
  if (ev.method === 'IMG_PIXEL_BLOCKED' || ev.method === 'IMG_BLOCKED') return 'pixel';
  if (ev.method === 'OVERSIZED_PAYLOAD') return 'oversized';
  if (ev.method === 'REDIRECT') return 'redirect';
  if (ev.method === 'TUNNEL_DOWN') return 'tunnelDown';
  if (ev.method === 'DISALLOWED_DESTINATION') return 'disallowed';
  if (ev.method === 'PRIVACY_DOWNGRADE') return 'downgrade';
  return undefined;
}

export class NullContactController {
  private readonly listeners = new Set<() => void>();
  private readonly burnerKey = generatePrivateKey();
  private readonly burnerAccount = privateKeyToAccount(this.burnerKey);
  private baselineAbort?: AbortController;
  private nymRun: { id: string; sessionId: number } | null = null;
  // Suppress live observations in replay without discarding their verdicts.
  private liveObservations: ConsoleSnapshot['observations'] = [];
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
      observerStatus: 'IDLE',
      observerCardRunId: null,
      directObserverStatus: 'IDLE',
      directRunId: null,
      tunnelDownBlocked: null,
      rotationVerified: null,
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
      this.snapshot = this.replay(this.epoch).seed(true);
    }
  }

  subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    return () => { this.listeners.delete(listener); };
  };

  getSnapshot = (): ConsoleSnapshot => this.snapshot;

  private update(patch: Partial<ConsoleSnapshot>): void {
    this.snapshot = { ...this.snapshot, ...patch };
    if (this.snapshot.mode === 'LIVE_NYM' && patch.observations) this.liveObservations = patch.observations;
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

  private replay(mine: number): OfflineReplay {
    return new OfflineReplay({
      snapshot: this.getSnapshot,
      nextId: () => this.nextId(mine),
      wait: ms => this.wait(mine, ms),
      commit: patch => this.commit(mine, patch),
      pushEvent: event => this.pushEvent(mine, event),
      patchEvent: (id, patch) => this.patchEvent(mine, id, patch),
      signLocal: () => this.signLocal(mine),
    });
  }

  private async signLocal(mine: number) {
    this.assertCurrent(mine);
    const { agentId, honeypotOrigin, tunnel: { sessionId }, mode } = this.snapshot;
    const sequence = ++this.nonce;
    const newAgentUri = honeypotOrigin + '/agent-card.json?v=' + (sequence + 2);
    const signingStarted = Date.now();
    const raw = await this.burnerAccount.signTransaction({
      type: 'legacy',
      chainId: BSC_TESTNET_CHAIN_ID,
      to: DEFAULT_BSC_TESTNET_ERC8004_REGISTRY,
      data: encodeFunctionData({
        abi: ERC8004_IDENTITY_REGISTRY_ABI,
        functionName: 'setAgentURI',
        args: [BigInt(agentId), newAgentUri],
      }),
      nonce: sequence - 1,
      gasPrice: 100_000_000n,
      gas: 120_000n,
      value: 0n,
    });
    const hash = keccak256(raw);
    this.commit(mine, {
      rawTx: raw,
      inspectorTab: 'tx',
      tx: {
        ...idleTx(this.burnerAccount.address, sessionId),
        txState: 'SIGNED_LOCAL',
        precomputedHash: hash,
        newAgentUri,
        recoveryNote: mode === 'LIVE_NYM' ? 'Signed locally in memory. No browser broadcast.' : null,
      },
      txLog: { IDLE: signingStarted, SIGNED_LOCAL: Date.now() },
    });
    return { raw, hash, sessionId, sequence };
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
    if (mode !== this.desiredMode) return this.switchSession(mode, false).done;
    const mine = this.epoch;
    await this.transition;
    return mine === this.epoch && this.snapshot.mode === mode;
  }

  reset(targetMode: AppMode = this.desiredMode): Promise<boolean> {
    this.liveObservations = [];
    return this.switchSession(targetMode, false).done;
  }

  private switchSession(targetMode: AppMode, demo: boolean) {
    this.desiredMode = targetMode;
    const mine = ++this.epoch;
    this.baselineAbort?.abort();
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
    this.nymRun = null;
    this.follow = true;
    this.snapshot = {
      ...this.snapshot,
      mode: targetMode,
      filter: 'ALL',
      tunnel: idleTunnel(0),
      events: [],
      observations: targetMode === 'LIVE_NYM' ? this.liveObservations : [],
      card: null,
      tx: idleTx(this.burnerAccount.address, 0),
      verifiedHistoricalTx: null,
      txLog: {},
      rawTx: null,
      observerStatus: 'IDLE',
      observerCardRunId: null,
      directObserverStatus: 'IDLE',
      directRunId: null,
      tunnelDownBlocked: null,
      rotationVerified: null,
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
      this.update(this.replay(this.epoch).seed(!demo));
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
    const unsubscribeEvents = transport.subscribe((ev: EgressFlowEvent) => {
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
    });
    const unsubscribeStatus = transport.subscribeStatus(tunnel => {
      if (mine !== this.epoch) return;
      this.commit(mine, {
        tunnel,
        nymEchoIp: tunnel.phase === 'READY' ? tunnel.exitIp : null,
        nymEchoCountry: tunnel.phase === 'READY' ? tunnel.exitCountry : null,
      });
    });
    this.unsubTransport = () => { unsubscribeEvents(); unsubscribeStatus(); };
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

  private async runLiveEchoCheck(transport: NullContactTransport, mine: number, sessionId: number): Promise<boolean> {
    for (const url of [this.snapshot.honeypotOrigin + '/echo', 'https://api.ipify.org/?format=json']) {
      this.assertCurrent(mine);
      if (transport.status.sessionId !== sessionId || transport.status.phase !== 'READY') return false;
      try {
        const res = await transport.guardedFetch(url, { method: 'GET' }, { flowStage: 'ECHO', timeoutMs: 25_000 });
        this.assertCurrent(mine);
        // Only use the validated IP/country pair recorded by the transport.
        const status = transport.status;
        if (res.ok && status.phase === 'READY' && status.sessionId === sessionId && status.exitIp) return true;
      } catch {
        this.assertCurrent(mine);
      }
    }
    return false;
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
    const sessionId = transport.status.sessionId;
    const echoVerified = await this.runLiveEchoCheck(transport, mine, sessionId);
    this.assertCurrent(mine);
    if (transport.status.phase !== 'READY' || transport.status.sessionId !== sessionId) {
      throw new Error('Nym session failed or changed during echo verification');
    }
    if (rotation && !echoVerified) throw new Error('Post-rotation echo could not be verified');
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

  private async refreshLiveObservationsViaNym(transport: NullContactTransport, mine: number): Promise<void> {
    this.assertCurrent(mine);
    const run = this.nymRun;
    if (!run || run.sessionId !== transport.status.sessionId) {
      this.commit(mine, { observerStatus: 'UNAVAILABLE', observerCardRunId: null });
      return;
    }
    const url = new URL('/observer/events', this.snapshot.honeypotOrigin);
    url.searchParams.set('runId', run.id);
    try {
      const res = await transport.guardedFetch(url.href, {
        method: 'GET', headers: { 'X-NullContact-Run-Id': run.id },
      }, { flowStage: 'INSPECT', timeoutMs: 20_000 });
      if (!res.ok) throw new Error('Observer HTTP ' + res.status);
      const rows = readObservations(await res.json(), run.id, run.sessionId);
      this.commit(mine, {
        observerStatus: 'OK',
        observerCardRunId: rows.some(o => o.endpoint === '/agent-card.json') ? run.id : null,
        observations: mergeObservations(this.snapshot.observations, rows),
      });
    } catch {
      this.commit(mine, { observerStatus: 'UNAVAILABLE', observerCardRunId: null });
    }
  }

  async runDirectBaselineLive(): Promise<boolean> {
    if (this.snapshot.busy || this.snapshot.mode !== 'LIVE_NYM' || this.transport) return false;
    const mine = this.epoch;
    this.update({ busy: 'baseline' });
    try {
      return await this.executeBaseline(mine);
    } finally {
      if (mine === this.epoch) this.update({ busy: null });
    }
  }

  private async executeBaseline(mine: number): Promise<boolean> {
    if (mine !== this.epoch || this.transport) return false;
    const origin = this.snapshot.honeypotOrigin;
    const host = new URL(origin).host;
    const abort = this.baselineAbort = new AbortController();
    const runId = crypto.randomUUID();
    let path: DirectPath | '/echo' = '/echo';
    let observerResponseRecorded = false;
    try {
      this.commit(mine, {
        directRunId: runId, directObserverStatus: 'IDLE',
        directEchoIp: null, directEchoAsn: null, directUserAgent: '',
      });
      const echo = await runDirectEcho(origin, abort.signal);
      this.commit(mine, {
        directEchoIp: echo.ip,
        directEchoAsn: echo.asn,
        directUserAgent: echo.userAgent,
      });
      this.pushEvent(mine, {
        id: this.nextId(mine), sessionId: 0, timestampMs: Date.now(),
        flowStage: 'ECHO', protocol: 'HTTPS', method: 'GET', host, path,
        verdict: 'CLEARNET', reason: 'CONTROL RUN: direct baseline (NullContact transport OFF)',
        latencyMs: echo.latencyMs, bytesOut: 0, bytesIn: echo.bytesIn,
        exitIpObserved: echo.ip, evidenceSource: 'SERVER_OBSERVED', statusCode: echo.status,
        basis: 'Direct echo recorded your operator IP outside Nym. Outbound bytes count the request body only.',
        responseText: JSON.stringify({ ip: echo.ip, ipSource: echo.ipSource, asn: echo.asn }, null, 2),
      });

      const requests = [
        ['/agent-card.json', 'Direct metadata request'],
        ['/pixel.png', 'Deliberate tracking pixel request'],
        ['/observer/events', 'Direct control log read before starting Nym'],
      ] as const;
      for (const [endpoint, reason] of requests) {
        path = endpoint;
        const result = await runDirectBaselineFetch(origin, path, runId, abort.signal);
        this.pushEvent(mine, {
          id: this.nextId(mine), sessionId: 0, timestampMs: Date.now(),
          flowStage: 'INSPECT', protocol: 'HTTPS', method: 'GET', host, path,
          verdict: 'CLEARNET', reason: 'CONTROL RUN: ' + reason,
          latencyMs: result.latencyMs, bytesOut: 0, bytesIn: result.bytesIn,
          exitIpObserved: echo.ip, evidenceSource: 'LOCALLY_OBSERVED', statusCode: result.status,
          basis: 'Direct response received. Source IP is from the baseline echo.',
          responseText: result.bodyText,
        });
        if (path === '/observer/events') {
          observerResponseRecorded = true;
          const rows = readObservations(JSON.parse(result.bodyText), runId, 0);
          this.commit(mine, {
            directObserverStatus: 'OK',
            observations: mergeObservations(this.snapshot.observations, rows),
          });
        }
      }
      return true;
    } catch (error) {
      if (mine !== this.epoch) return false;
      const msg = error instanceof Error ? error.message : 'Direct baseline failed';
      // Even an unsuccessful request may have exposed the operator address.
      // Keep it in the inventory unless the response was already recorded.
      if (!observerResponseRecorded) {
        this.pushEvent(mine, {
          id: this.nextId(mine), sessionId: 0, timestampMs: Date.now(),
          flowStage: path === '/echo' ? 'ECHO' : 'INSPECT', protocol: 'HTTPS', method: 'GET', host, path,
          verdict: 'UNVERIFIED', reason: 'Direct control attempted. IP exposure possible. ' + msg,
          latencyMs: null, bytesOut: 0, bytesIn: 0, exitIpObserved: null,
          evidenceSource: 'LOCALLY_OBSERVED', statusCode: null,
          basis: 'GET has no request body. No validated response. Header bytes are unavailable.',
        });
      }
      this.commit(mine, {
        directObserverStatus: path === '/observer/events' ? 'UNAVAILABLE' : 'IDLE',
        outcome: {
          verdict: 'UNVERIFIED',
          title: 'baselineFailed', values: { error: msg },
          code: origin + path, tab: 'request', link: 'viewStatus',
        },
      });
      return false;
    } finally {
      if (this.baselineAbort === abort) this.baselineAbort = undefined;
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
    const stepInfo = { ...this.snapshot.stepInfo, [step]: { running: true } };
    if (step === 'discover') delete stepInfo.a2a;
    this.commit(mine, {
      outcome: null,
      ...(step === 'sign' && { verifiedHistoricalTx: null }),
      ...(step === 'discover' && { card: null, observerCardRunId: null }),
      ...(step === 'kill' && { tunnelDownBlocked: null, rotationVerified: null }),
      inspectorTab: 'request',
      stepInfo,
    });
    try {
      if (step === 'a2a' && !this.snapshot.card?.a2aEndpoint) {
        throw new Error('Run Step 1 (Discover & Inspect) first to obtain a sanitized A2A endpoint');
      }
      if (this.snapshot.mode === 'OFFLINE_REPLAY') {
        await this.replay(mine).run(step);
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
        ...(step === 'kill' && this.snapshot.tunnelDownBlocked && { rotationVerified: false }),
        stepInfo: { ...this.snapshot.stepInfo, [step]: { error: msg } },
        outcome: {
          verdict: 'UNVERIFIED',
          title: step === 'kill' && this.snapshot.tunnelDownBlocked ? 'rotationFailed' : 'stepFailed',
          values: { step, error: msg },
          code: step === 'sign' ? HISTORICAL_URI_UPDATE_TX_HASH : '',
          tab: step === 'sign' ? 'tx' : 'request',
          link: step === 'sign' ? 'viewTx' : 'lastEvent',
        },
      });
      return false;
    }
  }

  async runFullDemo(mode: AppMode = this.desiredMode, consent?: { directBaseline: true }): Promise<void> {
    if (this.snapshot.busy || (mode === 'LIVE_NYM' && consent?.directBaseline !== true)) return;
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
        observedCallerIp?: string;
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
      const { hash: precomputedHash } = await this.signLocal(mine);
      this.commit(mine, {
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
      const tunnelDownBlocked = await this.runProbe(transport, mine, this.snapshot.honeypotOrigin + '/agent-card.json', 'TUNNEL_DOWN');
      this.commit(mine, { tunnelDownBlocked });
      if (!tunnelDownBlocked) throw new Error('Tunnel-down probe failed');
      await this.startTunnel(transport, mine, 'Operator kill-tunnel rotation drill');
      const rotated = transport.status;
      if (rotated.sessionId <= oldSession || rotated.phase !== 'READY' || !rotated.exitIp) {
        throw new Error('Rotation failed to verify a new READY session');
      }
      this.commit(mine, {
        rotationVerified: true,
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
}
