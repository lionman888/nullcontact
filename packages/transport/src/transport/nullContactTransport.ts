import {
  DEFAULT_BSC_TESTNET_RPC_URL, DEFAULT_PAYLOAD_BUDGET_BYTES, DEFAULT_RPC_TIMEOUT_MS,
  isRedirectStatus, type EgressFlowEvent, type TunnelStatus,
} from '@nullcontact/shared';
import { createPublicClient, custom, type Chain, type PublicClient } from 'viem';
import type { NymBackend, NymSocket } from '../backend/nymBackend.js';
import { readBoundedBody } from '../backend/responseBody.js';
import {
  EgressPolicy, EgressPolicyError, PayloadBudgetExceededError, PrivacyDowngradeError,
  RedirectBlockedError, secureTunnelOptions, StaleSessionError, TunnelNotReadyError,
  type EgressPolicyOptions, type InspectionGrant,
} from '../policy/egressPolicy.js';
import { TunnelSessionManager, type SessionOptions } from '../tunnel/sessionManager.js';

export interface TransportOptions extends EgressPolicyOptions, Omit<SessionOptions, 'keepaliveProbe'> {
  onEvent?: (event: EgressFlowEvent) => void;
  keepaliveUrl?: string;
  keepaliveRpcUrl?: string;
  verifyHostDnsResolution?: boolean;
}

export interface FlowMeta {
  flowStage?: EgressFlowEvent['flowStage'];
  timeoutMs?: number;
  inspectionGrant?: InspectionGrant;
}
export type BypassKind = 'DISALLOWED_DESTINATION' | 'OVERSIZED_PAYLOAD' | 'REDIRECT' |
  'TUNNEL_DOWN' | 'PRIVACY_DOWNGRADE';
export interface RpcPayload {
  method: string;
  params?: unknown;
  id?: number | string;
  jsonrpc?: '2.0';
}
export class JsonRpcError extends Error {
  override name = 'JsonRpcError';
  constructor(readonly code: number, message: string, readonly data?: unknown) { super(message); }
}

const encoder = new TextEncoder();
// A stale session can be detected either before or after submission.
const beforeDispatch = new WeakSet<object>();
const afterDispatch = new WeakSet<object>();
export function isPreDispatchError(error: unknown): boolean {
  return error instanceof Error && beforeDispatch.has(error) && !afterDispatch.has(error);
}
export function isPostDispatchError(error: unknown): boolean {
  return error instanceof Error && afterDispatch.has(error);
}
type Flow = EgressFlowEvent;
type Work<T> = (backend: NymBackend, dispatch: () => void) => Promise<T>;
type Prepare<T> = (flow: Flow) => Work<T> | Promise<Work<T>>;

// Only replay reads and the read-only A2A fixture. Check the serialized method
// as well as the flow label. Unknown methods, batches and writes fail closed.
const rpcReads = new Set([
  'eth_chainId', 'eth_blockNumber', 'eth_call', 'eth_estimateGas', 'eth_gasPrice',
  'eth_getBalance', 'eth_getCode', 'eth_getLogs', 'eth_getStorageAt', 'eth_getTransactionCount',
  'eth_getBlockByHash', 'eth_getBlockByNumber', 'eth_getTransactionByHash',
  'eth_getTransactionReceipt', 'eth_feeHistory', 'eth_maxPriorityFeePerGas', 'net_version',
]);

function canRetry(flow: Flow, target: URL, init: RequestInit): boolean {
  if (flow.protocol === 'HTTPS' && init.method?.toUpperCase() === 'GET') return true;
  if (init.method?.toUpperCase() !== 'POST') return false;
  const fixture = flow.protocol === 'HTTPS' && target.pathname === '/a2a';
  if (init.body == null) return fixture;
  if (typeof init.body !== 'string') return false;
  try {
    const body = JSON.parse(init.body);
    if (!body || typeof body !== 'object' || Array.isArray(body)) return false;
    if (flow.protocol === 'JSON_RPC') return body.method === flow.method && rpcReads.has(flow.method);
    return fixture && (body.method === 'ping' || body.method === 'capabilities.quote' || !Object.keys(body).length);
  } catch { return false; }
}

function location(url: string) {
  const parsed = URL.canParse(url) ? new URL(url) : null;
  return { host: parsed?.host ?? '', path: parsed?.host ? parsed.pathname : '' };
}

function eventFor(sessionId: number, url: string, method: string, protocol: Flow['protocol'], stage: Flow['flowStage']): Flow {
  return {
    id: crypto.randomUUID(), timestampMs: Date.now(), sessionId, ...location(url),
    method, protocol, flowStage: stage, verdict: 'UNVERIFIED', reason: 'No verified response',
    bytesIn: 0, bytesOut: 0, latencyMs: null, exitIpObserved: null,
    statusCode: null, evidenceSource: 'LOCALLY_OBSERVED',
  };
}

// Snapshot the exact bytes that will be sent. Do not accept an unbounded stream.
async function upload(target: URL, init: RequestInit, policy: EgressPolicy): Promise<{ init: RequestInit; bytes: number }> {
  const body = init.body;
  const headers = new Headers(init.headers);
  for (const name of ['host', 'connection', 'content-length', 'transfer-encoding', 'upgrade']) {
    if (headers.has(name)) throw new EgressPolicyError('Reserved request header: ' + name);
  }
  const method = init.method ?? 'GET';
  const result: RequestInit = { method, headers, redirect: 'manual' };
  policy.assertRequest(target, method, headers, 0);
  if (body == null) return { init: result, bytes: 0 };
  if (/^(get|head)$/i.test(method)) throw new EgressPolicyError('GET and HEAD cannot carry a body');
  if (body instanceof ReadableStream) throw new EgressPolicyError('Streaming uploads are disabled');
  if (body instanceof Blob) policy.assertPayload(body.size);
  if (typeof body === 'string') policy.assertPayload(body.length);
  if (body instanceof ArrayBuffer || ArrayBuffer.isView(body)) policy.assertPayload(body.byteLength);
  const encoded = new Response(body);
  const bytes = new Uint8Array(await encoded.arrayBuffer());
  policy.assertPayload(bytes.byteLength);
  const type = encoded.headers.get('content-type');
  if (type && !headers.has('content-type')) headers.set('content-type', type);
  policy.assertRequest(target, method, headers, bytes.byteLength);
  result.body = typeof body === 'string' ? body : bytes;
  return { init: result, bytes: bytes.byteLength };
}

async function withDeadline<T>(operation: Promise<T>, signal: AbortSignal): Promise<T> {
  let abort: () => void;
  const cancelled = new Promise<never>((_, reject) => {
    abort = () => reject(signal.reason);
    if (signal.aborted) abort();
    else signal.addEventListener('abort', abort, { once: true });
  });
  try {
    return await Promise.race([operation, cancelled]);
  } finally {
    signal.removeEventListener('abort', abort!);
  }
}

function readEcho(text: string): { ip: string; country: string | null } | null {
  let ip = text.trim();
  let country = null;
  if (ip.startsWith('{')) {
    try {
      const payload = JSON.parse(text);
      ip = payload.ip;
      if (typeof payload.country === 'string') country = payload.country;
    } catch { return null; }
  }
  if (typeof ip !== 'string' || !/^[a-f0-9:.]+$/i.test(ip) ||
      (!ip.includes(':') && !/^\d+\.\d+\.\d+\.\d+$/.test(ip))) return null;
  const host = ip.includes(':') ? '[' + ip + ']' : ip;
  const url = 'https://' + host;
  return URL.canParse(url) && new URL(url).hostname === host ? { ip, country } : null;
}

export class NullContactTransport {
  readonly policy: EgressPolicy;
  private readonly sessions: TunnelSessionManager;
  private readonly listeners = new Set<(event: Flow) => void>();
  private readonly probeMeta: FlowMeta = { flowStage: 'BOOTSTRAP', timeoutMs: 25_000 };
  private readonly probePolicy: EgressPolicy;
  private readonly verifyDns: boolean;
  private rpcId = 0;

  constructor(options: TransportOptions = {}) {
    this.policy = new EgressPolicy(options);
    this.verifyDns = options.verifyHostDnsResolution === true;
    if (options.onEvent) this.listeners.add(options.onEvent);
    const keepaliveUrl = options.keepaliveUrl;
    const useDefaultRpc = options.allowedHosts === undefined &&
      (options.allowedPorts === undefined || options.allowedPorts.includes(Number(new URL(DEFAULT_BSC_TESTNET_RPC_URL).port)));
    const keepaliveRpcUrl = options.keepaliveRpcUrl ?? (useDefaultRpc ? DEFAULT_BSC_TESTNET_RPC_URL : undefined);
    // Scope this exception to the private probe. It grants no new user egress.
    const probeUrl = keepaliveUrl ?? options.keepaliveRpcUrl;
    this.probePolicy = this.policy;
    if (probeUrl !== undefined) {
      const target = new URL(probeUrl);
      this.probePolicy = new EgressPolicy({
        allowedHosts: [target.hostname],
        allowedPorts: [Number(target.port || (target.protocol === 'http:' ? 80 : 443))],
        allowLoopbackForTesting: options.allowLoopbackForTesting,
      });
      this.probePolicy.assertDestination(probeUrl);
    }
    const dnsHost = options.allowedHosts?.find(value => !value.startsWith('*.')) ?? 'bsc-dataseed.bnbchain.org';
    this.sessions = new TunnelSessionManager({
      ...options,
      keepaliveProbe: async () => {
        const meta = this.probeMeta;
        if (keepaliveUrl) {
          const response = await this.guardedFetch(keepaliveUrl, { method: 'HEAD' }, meta);
          if (!response.ok) throw new Error('Keepalive failed');
        } else if (keepaliveRpcUrl) {
          await this.guardedJsonRpc(keepaliveRpcUrl, { method: 'eth_chainId' }, meta);
        } else {
          // Custom lists do not implicitly authorize an RPC. DNS may be cached.
          await this.guardedDns(dnsHost, meta);
        }
      },
    });
  }

  get status(): TunnelStatus { return this.sessions.status; }
  subscribeStatus(listener: (status: TunnelStatus) => void): () => void {
    return this.sessions.subscribeStatus(listener);
  }
  bootstrap() { return this.sessions.bootstrap(); }
  rotateSession(reason: string) { return this.sessions.rotateSession(reason); }
  killTunnel() { return this.sessions.killTunnel(); }

  subscribe(listener: (event: Flow) => void): () => void {
    this.listeners.add(listener);
    return () => { this.listeners.delete(listener); };
  }

  private emit(event: Flow): void {
    for (const listener of this.listeners) {
      try {
        void Promise.resolve(listener({ ...event })).catch(() => undefined);
      } catch { /* Isolate UI listener errors. */ }
    }
  }

  interceptAsset(url: string, reason: string): void {
    const method = reason === 'IP_TRACKING_PIXEL' ? 'IMG_PIXEL_BLOCKED' : 'ASSET_BLOCKED';
    this.emit({
      ...eventFor(this.status.sessionId, url, method, 'HTTPS', 'INSPECT'),
      verdict: 'BLOCKED', reason, evidenceSource: 'POLICY_INTERCEPT',
    });
  }

  private async perform<T>(flow: Flow, meta: FlowMeta, prepare: Prepare<T>, external?: AbortSignal | null): Promise<T> {
    const start = performance.now();
    let dispatched = false;
    const controller = new AbortController();
    const lifetime = this.sessions.sessionSignal;
    const signal = AbortSignal.any([controller.signal, lifetime, ...(external ? [external] : [])]);
    const probe = meta === this.probeMeta;
    let pending: Promise<T> | undefined;
    const timeout = setTimeout(() => controller.abort(new DOMException('Nym timeout', 'TimeoutError')),
      meta.timeoutMs ?? DEFAULT_RPC_TIMEOUT_MS);
    try {
      this.sessions.assertReady(flow.sessionId);
      signal.throwIfAborted();
      const work = await prepare(flow);
      this.sessions.assertReady(flow.sessionId);
      pending = this.sessions.run(backend => work(backend, () => {
        signal.throwIfAborted();
        this.sessions.assertReady(flow.sessionId);
        dispatched = true;
      }), signal, { probe, deadline: controller.signal });
      const result = await withDeadline(pending, signal);
      this.sessions.assertReady(flow.sessionId);
      if (flow.protocol === 'WSS' && flow.method === 'SEND') {
        flow.reason = 'Frame queued by Nym. No peer acknowledgement available';
      } else {
        flow.verdict = 'ROUTED';
        flow.reason = flow.stalePoolRetry ? 'Response received after one Nym retry' : 'Response received via Nym backend';
      }
      return result;
    } catch (caught) {
      // A session abort can cancel calls at different stages. Give each
      // caller a separate error so dispatch evidence is never shared.
      const error = lifetime.aborted && caught === lifetime.reason
        ? (caught instanceof TunnelNotReadyError
          ? new TunnelNotReadyError(caught.message) : new StaleSessionError(flow.sessionId))
        : caught;
      if (error instanceof Error) (dispatched ? afterDispatch : beforeDispatch).add(error);
      const cancelled = controller.signal.aborted || external?.aborted;
      if ((!dispatched && !cancelled && (error instanceof EgressPolicyError || error instanceof StaleSessionError)) ||
          error instanceof RedirectBlockedError) {
        flow.verdict = 'BLOCKED';
        flow.evidenceSource = 'POLICY_INTERCEPT';
      }
      flow.reason = error instanceof EgressPolicyError || error instanceof StaleSessionError
        ? error.message : error instanceof Error ? error.name : 'Transport error';
      throw error;
    } finally {
      // A caller abort does not stop SDK work. Keep its hard deadline until
      // the slot is released or the session is detached.
      if (external?.aborted && pending && !controller.signal.aborted && !lifetime.aborted) {
        const clear = () => {
          clearTimeout(timeout);
          lifetime.removeEventListener('abort', clear);
        };
        lifetime.addEventListener('abort', clear, { once: true });
        void pending.then(clear, clear);
      } else clearTimeout(timeout);
      flow.latencyMs = Math.round(performance.now() - start);
      this.emit(flow);
    }
  }

  guardedFetch(url: string, init: RequestInit = {}, meta: FlowMeta = {}): Promise<Response> {
    const flow = eventFor(this.status.sessionId, url, init.method ?? 'GET', 'HTTPS', meta.flowStage ?? 'INSPECT');
    return this.request(flow, url, init, meta);
  }

  private async checkResolution(backend: NymBackend, target: URL): Promise<void> {
    if (!this.verifyDns || target.hostname.startsWith('[') || /^[\d.]+$/.test(target.hostname)) return;
    this.policy.assertDnsAnswer(await backend.mixDNS(target.hostname));
  }

  private request(flow: Flow, url: string, init: RequestInit, meta: FlowMeta): Promise<Response> {
    return this.perform(flow, meta, async event => {
      const grant = event.flowStage === 'INSPECT' && event.protocol === 'HTTPS' &&
        event.method.toUpperCase() === 'GET' && init.body == null ? meta.inspectionGrant : undefined;
      const policy = meta === this.probeMeta ? this.probePolicy : this.policy;
      const target = policy.assertDestination(url, 'https:', grant);
      const prepared = await upload(target, init, policy);
      return async (backend, dispatch) => {
        await this.checkResolution(backend, target);
        dispatch();
        event.bytesOut = prepared.bytes;
        const started = performance.now();
        let response: Response;
        try {
          response = await backend.mixFetch(target.href, prepared.init);
        } catch (error) {
          // The archived SDK wraps the exact Hyper error with "hyper error: ".
          const message = error instanceof Error ? error.message : error;
          if ((message !== 'operation was canceled' && message !== 'hyper error: operation was canceled') ||
              !canRetry(event, target, prepared.init)) throw error;
          const firstLatencyMs = Math.round(performance.now() - started);
          await this.sessions.verifyReady(event.sessionId, meta === this.probeMeta);
          dispatch(); // Re-check lifetime, caller cancellation, deadline and session ID.
          event.stalePoolRetry = { firstError: message, firstLatencyMs };
          event.bytesOut += prepared.bytes;
          response = await backend.mixFetch(target.href, prepared.init);
        }
        event.statusCode = response.status;
        if (isRedirectStatus(response.status)) throw new RedirectBlockedError(response.status);
        if (response.redirected || response.status === 0) throw new Error('Unverifiable response');
        const body = await readBoundedBody(response);
        event.bytesIn = body?.byteLength ?? 0;
        if (event.flowStage === 'ECHO' && response.ok) {
          const echo = readEcho(new TextDecoder().decode(body ?? undefined));
          if (echo && flow.latencyMs === null && this.status.phase === 'READY' && this.status.sessionId === flow.sessionId) {
            this.sessions.observeExit(flow.sessionId, echo.ip, echo.country);
            event.exitIpObserved = echo.ip;
          }
        }
        return new Response(body, response);
      };
    }, init.signal);
  }

  async guardedJsonRpc<T = unknown>(url: string, payload: RpcPayload, meta: FlowMeta = {}): Promise<T> {
    const id = payload.id ?? ++this.rpcId;
    const flow = eventFor(this.status.sessionId, url, payload.method, 'JSON_RPC', meta.flowStage ?? 'DISCOVER');
    const response = await this.request(flow, url, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id, method: payload.method, params: payload.params ?? [] }),
    }, meta);
    if (!response.ok) throw new Error('RPC HTTP status ' + response.status);
    const reply = await response.json();
    try {
      this.sessions.assertReady(flow.sessionId);
    } catch (error) {
      if (error instanceof Error) afterDispatch.add(error);
      throw error;
    }
    if (reply?.jsonrpc !== '2.0' || reply.id !== id || ('result' in reply) === ('error' in reply)) {
      throw new Error('Invalid JSON-RPC reply or mismatched id');
    }
    if ('error' in reply) {
      const { code, message, data } = reply.error;
      if (typeof code !== 'number' || typeof message !== 'string') throw new Error('Invalid JSON-RPC error');
      // Never hand a viem client an actionable OffchainLookup revert, even
      // when a caller accidentally enables its default HTTP resolver.
      const revert = typeof data === 'object' ? data?.data : data;
      if (typeof revert === 'string' && /^0x556f1830/i.test(revert)) {
        throw new JsonRpcError(code, 'OffchainLookup denied (CCIP-Read disabled)');
      }
      throw new JsonRpcError(code, message, data);
    }
    return reply.result as T;
  }

  guardedDns(hostname: string, meta: FlowMeta = {}): Promise<string> {
    const flow = eventFor(this.status.sessionId, 'https://' + hostname, 'RESOLVE', 'DNS', meta.flowStage ?? 'DISCOVER');
    return this.perform(flow, meta, event => {
      const name = this.policy.assertHostname(hostname);
      return async (backend, dispatch) => {
        dispatch();
        event.bytesOut = encoder.encode(name).byteLength;
        const ip = await backend.mixDNS(name);
        event.bytesIn = encoder.encode(ip).byteLength;
        this.policy.assertDnsAnswer(ip);
        return ip;
      };
    });
  }

  guardedWebSocket(url: string, protocols: string | string[] = [], meta: FlowMeta = {}): Promise<NymSocket> {
    const flow = eventFor(this.status.sessionId, url, 'OPEN', 'WSS', meta.flowStage ?? 'INTERACT');
    return this.perform(flow, meta, () => {
      const target = this.policy.assertDestination(url, 'wss:');
      const list = typeof protocols === 'string' ? [protocols] : [...protocols];
      const headers = new Headers();
      if (list.length) headers.set('Sec-WebSocket-Protocol', list.join(', '));
      this.policy.assertRequest(target, 'GET', headers, 0);
      return async (backend, dispatch) => {
        await this.checkResolution(backend, target);
        dispatch();
        const socket = backend.createWebSocket(target.href, list);
        await socket.opened();
        if (socket.readyState !== 1) throw new Error('Nym socket failed to open');
        if (flow.verdict === 'UNVERIFIED' && flow.latencyMs !== null) {
          await socket.close();
          throw new Error('Socket opened after deadline');
        }
        return this.bindSocket(socket, flow, url, meta);
      };
    });
  }

  private bindSocket(socket: NymSocket, opened: Flow, url: string, meta: FlowMeta): NymSocket {
    this.sessions.assertReady(opened.sessionId);
    const events = new EventTarget();
    const lifetime = this.sessions.sessionSignal;
    let closed = false;
    const forward = (event: Event) => {
      if (closed || this.status.sessionId !== opened.sessionId || this.status.phase !== 'READY') return;
      events.dispatchEvent(event.type === 'message'
        ? new MessageEvent('message', { data: (event as MessageEvent).data }) : new Event('error'));
    };
    // A retiring worker can disappear without delivering its own close event.
    const finish = () => {
      if (closed) return;
      closed = true;
      lifetime.removeEventListener('abort', finish);
      socket.removeEventListener('message', forward);
      socket.removeEventListener('error', forward);
      socket.removeEventListener('close', finish);
      events.dispatchEvent(new Event('close'));
    };
    socket.addEventListener('message', forward);
    socket.addEventListener('error', forward);
    socket.addEventListener('close', finish);
    lifetime.addEventListener('abort', finish, { once: true });
    return {
      url, protocols: [...socket.protocols], get readyState() { return closed ? 3 : socket.readyState; },
      addEventListener: events.addEventListener.bind(events),
      removeEventListener: events.removeEventListener.bind(events),
      opened: () => socket.opened(),
      close: async (code, reason) => {
        if (closed) return;
        if (encoder.encode(reason).length > 123) throw new EgressPolicyError('WSS close reason exceeds 123 bytes');
        await socket.close(code, reason);
      },
      send: data => {
        const flow = eventFor(opened.sessionId, url, 'SEND', 'WSS', opened.flowStage);
        return this.perform(flow, meta, event => {
          const frame = typeof data === 'string' ? data : new Uint8Array(data).slice();
          const size = typeof frame === 'string' ? encoder.encode(frame).length : frame.byteLength;
          this.policy.assertPayload(size);
          return async (_backend, dispatch) => {
            if (closed) throw new Error('Socket closed');
            dispatch();
            event.bytesOut = size;
            await socket.send(frame);
          };
        });
      },
    };
  }

  async probeBypass(url: string, kind: BypassKind): Promise<Flow> {
    const flow = eventFor(this.status.sessionId, url, kind, 'BYPASS_PROBE', 'LEAK_TEST');
    if (kind === 'TUNNEL_DOWN') {
      if (this.status.phase !== 'FAILED') throw new Error('Kill the tunnel before the down probe');
    } else this.sessions.assertReady();
    try {
      if (kind === 'PRIVACY_DOWNGRADE') {
        await this.perform(flow, {}, () => {
          secureTunnelOptions({ disableCoverTraffic: true });
          throw new Error('Privacy downgrade unexpectedly accepted');
        });
      } else {
        if (kind === 'DISALLOWED_DESTINATION') {
          // Never dispatch an accidental positive control.
          try {
            this.policy.assertDestination(url);
            throw new Error('Provide an unlisted host for this probe');
          } catch (error) {
            if (!(error instanceof EgressPolicyError)) throw error;
          }
        } else if (kind !== 'TUNNEL_DOWN') this.policy.assertDestination(url);
        const init = kind === 'OVERSIZED_PAYLOAD'
          ? { method: 'POST', body: 'x'.repeat(DEFAULT_PAYLOAD_BUDGET_BYTES + 1) } : {};
        await this.request(flow, url, init, {});
      }
    } catch (error) {
      const expected = {
        DISALLOWED_DESTINATION: EgressPolicyError,
        OVERSIZED_PAYLOAD: PayloadBudgetExceededError,
        PRIVACY_DOWNGRADE: PrivacyDowngradeError,
        REDIRECT: RedirectBlockedError,
        TUNNEL_DOWN: TunnelNotReadyError,
      }[kind];
      if (error instanceof expected && error.constructor === expected && flow.verdict === 'BLOCKED') return flow;
      throw error;
    }
    throw new Error('Bypass probe was not blocked: ' + kind);
  }
}

/**
 * Direct createPublicClient callers MUST set ccipRead: false. viem's default
 * CCIP-Read resolver can call global fetch outside Nym. Prefer createNymPublicClient.
 */
export function createNymViemTransport(transport: NullContactTransport, rpcUrl: string, opts: FlowMeta = {}) {
  return custom({
    request: (payload: RpcPayload) => transport.guardedJsonRpc(rpcUrl, payload, opts),
  }, { key: 'nullcontact', name: 'Nym JSON-RPC', retryCount: 0 });
}

export function createNymPublicClient({
  transport, rpcUrl = DEFAULT_BSC_TESTNET_RPC_URL, chain, meta,
}: { transport: NullContactTransport; rpcUrl?: string; chain?: Chain; meta?: FlowMeta }): PublicClient {
  return createPublicClient({
    chain, ccipRead: false, transport: createNymViemTransport(transport, rpcUrl, meta),
  });
}
