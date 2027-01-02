import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  createNymViemTransport, createRealNymBackend, JsonRpcError, PayloadBudgetExceededError, StaleSessionError,
  TunnelNotReadyError, TunnelSessionManager, type NymSocket, type TunnelState,
} from '../src/index.js';
import { fixture, origin } from './fixture.js';

afterEach(() => vi.useRealTimers());

describe('reloadable Nym sessions', () => {
  it.each(['setup', 'state'])('times out a stalled bootstrap %s and ignores late completion', async step => {
    vi.useFakeTimers();
    const stalled = Promise.withResolvers<void>();
    const disconnect = vi.fn(async () => {});
    let attempts = 0;
    const { transport } = fixture({
      async setupMixTunnel() {
        if (++attempts === 1 && step === 'setup') await stalled.promise;
      },
      async getTunnelState() {
        if (attempts === 1 && step === 'state') await stalled.promise;
        return { state: 'ready' };
      },
      disconnectMixTunnel: disconnect,
    }, step === 'setup' ? {} : { bootstrapTimeoutMs: 25 });
    const timeout = step === 'setup' ? 60_000 : 25;
    const failed = expect(transport.bootstrap()).rejects.toMatchObject({ name: 'TimeoutError' });
    await vi.advanceTimersByTimeAsync(timeout - 1);
    expect(transport.status.phase).toBe('BOOTSTRAPPING');
    await vi.advanceTimersByTimeAsync(1);
    await failed;
    expect(transport.status.phase).toBe('FAILED');
    expect(disconnect).toHaveBeenCalledOnce();
    await expect(transport.guardedFetch(origin)).rejects.toThrow(TunnelNotReadyError);
    await transport.bootstrap();
    stalled.resolve();
    await vi.advanceTimersByTimeAsync(0);
    expect(transport.status).toMatchObject({ phase: 'READY', sessionId: 2 });
    await transport.killTunnel();
    expect(vi.getTimerCount()).toBe(0);
  });

  it('cancels a pending setup immediately on kill and clears its deadline', async () => {
    vi.useFakeTimers();
    const { transport } = fixture({ setupMixTunnel: () => new Promise<void>(() => {}) });
    const stopped = expect(transport.bootstrap()).rejects.toThrow(StaleSessionError);
    await vi.advanceTimersByTimeAsync(0);
    await transport.killTunnel();
    await stopped;
    expect(vi.getTimerCount()).toBe(0);
  });

  it('starts at zero, probes every 30s for liveness, and never carries timers across rotation (#7558)', async () => {
    vi.useFakeTimers();
    const { transport, calls, events } = fixture({}, { keepaliveUrl: origin + '/health' });
    expect(transport.status).toEqual({
      phase: 'IDLE', sessionId: 0, entryGateway: null, exitIp: null, exitCountry: null,
      bootstrapMs: null, lastKeepaliveAt: null, keepaliveIntervalSec: 30, payloadBudgetBytes: 8192,
      activeInFlight: 0, maxConcurrent: 3,
    });
    await transport.bootstrap();
    expect(transport.status).toMatchObject({ phase: 'READY', sessionId: 1 });
    await vi.advanceTimersByTimeAsync(29_999);
    expect(calls).toEqual([]);
    await vi.advanceTimersByTimeAsync(1);
    expect(calls).toEqual([origin + '/health']);
    expect(events[0]).toMatchObject({ method: 'HEAD', flowStage: 'BOOTSTRAP', verdict: 'ROUTED' });
    expect(transport.status.lastKeepaliveAt).toBe(Date.now());
    await transport.rotateSession('test');
    expect(transport.status.lastKeepaliveAt).toBeNull();
    await vi.advanceTimersByTimeAsync(30_000);
    expect(calls).toHaveLength(2);
    await transport.killTunnel();
    await vi.advanceTimersByTimeAsync(60_000);
    expect(calls).toHaveLength(2);
  });

  it('publishes the first keepalive immediately and isolates each status subscriber', async () => {
    vi.useFakeTimers();
    const { transport } = fixture();
    transport.subscribeStatus(status => { status.phase = 'FAILED'; throw new Error('broken observer'); });
    transport.subscribeStatus(async () => { throw new Error('rejected observer'); });
    const received = vi.fn();
    const unsubscribe = transport.subscribeStatus(received);
    await transport.bootstrap();
    expect(received).toHaveBeenLastCalledWith(expect.objectContaining({ phase: 'READY', lastKeepaliveAt: null }));
    await vi.advanceTimersByTimeAsync(30_000);
    expect(received).toHaveBeenLastCalledWith(expect.objectContaining({ phase: 'READY', lastKeepaliveAt: Date.now() }));
    await transport.guardedFetch(origin);
    expect(received).toHaveBeenCalledWith(expect.objectContaining({ activeInFlight: 1 }));
    expect(received).toHaveBeenLastCalledWith(expect.objectContaining({ activeInFlight: 0 }));
    unsubscribe();
    received.mockClear();
    await transport.killTunnel();
    expect(received).not.toHaveBeenCalled();
  });

  it('ends a stalled verifier window and refuses to reuse the same SDK realm (#7548)', async () => {
    vi.useFakeTimers();
    const dispatched = Promise.withResolvers<void>();
    const setupMixTunnel = vi.fn(async () => {});
    const disconnectMixTunnel = vi.fn(async () => {});
    const mixFetch = vi.fn(() => {
      dispatched.resolve();
      return new Promise<Response>(() => {});
    });
    vi.doMock('@nymproject/mix-tunnel', () => ({
      setupMixTunnel, disconnectMixTunnel, getTunnelState: async () => ({ state: 'ready' }),
    }));
    vi.doMock('@nymproject/mix-websocket', () => ({ MixWebSocket: class {} }));
    vi.doMock('@nymproject/mix-fetch', () => ({ mixFetch }));
    const { transport } = fixture({}, { backendFactory: createRealNymBackend });
    const phases: string[] = [];
    transport.subscribeStatus(status => phases.push(status.phase));
    try {
      await transport.bootstrap();
      const pending = expect(transport.guardedFetch(origin, { method: 'POST', body: '{}' }, { timeoutMs: 50 }))
        .rejects.toMatchObject({ name: 'TimeoutError' });
      await dispatched.promise;
      await vi.advanceTimersByTimeAsync(50);
      await pending;
      expect(transport.status).toMatchObject({ sessionId: 1, phase: 'FAILED' });
      expect(phases.slice(-2)).toEqual(['DEGRADED', 'FAILED']);
      await expect(transport.guardedFetch(origin)).rejects.toThrow(TunnelNotReadyError);
      await expect(transport.rotateSession('manual retry')).rejects.toThrow(/fresh worker/);
      expect(transport.status.phase).toBe('FAILED');
      expect(mixFetch).toHaveBeenCalledOnce();
      expect(setupMixTunnel).toHaveBeenCalledOnce();
      expect(disconnectMixTunnel).toHaveBeenCalledOnce();
    } finally {
      await transport.killTunnel();
      vi.doUnmock('@nymproject/mix-fetch');
      vi.doUnmock('@nymproject/mix-websocket');
      vi.doUnmock('@nymproject/mix-tunnel');
    }
  });

  it('tolerates a transient keepalive error but fails closed on SDK exit_silent', async () => {
    vi.useFakeTimers();
    let state: TunnelState = { state: 'ready' };
    let attempts = 0;
    const { transport, calls, events } = fixture({
      async getTunnelState() { return state; },
      async mixDNS() {
        if (++attempts === 1) throw new Error('probe failed');
        return '1.1.1.1';
      },
    });
    await transport.bootstrap();
    await vi.advanceTimersByTimeAsync(30_000);
    expect(transport.status).toMatchObject({ phase: 'READY', lastKeepaliveAt: null });
    await vi.advanceTimersByTimeAsync(30_000);
    expect(transport.status).toMatchObject({ phase: 'READY', sessionId: 1, lastKeepaliveAt: Date.now() });
    state = { state: 'failed', reason: { kind: 'exit_silent' } };
    await expect(transport.guardedFetch(origin)).rejects.toThrow(TunnelNotReadyError);
    expect(transport.status.phase).toBe('FAILED');
    expect(calls).toHaveLength(0);
    expect(events.map(e => e.verdict)).toEqual(['UNVERIFIED', 'ROUTED', 'BLOCKED']);
    await transport.killTunnel();
  });

  it('rotates on the third consecutive keepalive failure and resets on any success', async () => {
    vi.useFakeTimers();
    let attempt = 0;
    const { transport, backends } = fixture({
      async mixDNS() {
        if (++attempt === 3) return '1.1.1.1';
        throw new Error('probe failed');
      },
    });
    await transport.bootstrap();
    await vi.advanceTimersByTimeAsync(5 * 30_000);
    expect(transport.status).toMatchObject({ phase: 'READY', sessionId: 1 });
    await transport.guardedFetch(origin);
    await vi.advanceTimersByTimeAsync(2 * 30_000);
    expect(transport.status.sessionId).toBe(1);
    await vi.advanceTimersByTimeAsync(30_000);
    expect(backends).toHaveLength(2);
    expect(transport.status).toMatchObject({ phase: 'READY', sessionId: 2, lastKeepaliveAt: null });
    await transport.killTunnel();
  });

  it('reserves a probe for a custom RPC without widening normal host or port permissions', async () => {
    vi.useFakeTimers();
    const rpc = 'https://rpc.publicnode.com:9443/ping';
    const requests: string[] = [];
    const { transport, events } = fixture({
      async mixFetch(url, init) {
        requests.push(url);
        if (url !== rpc) return new Promise<Response>(() => {});
        const { method, id } = JSON.parse(String(init?.body));
        expect(method).toBe('eth_chainId');
        return Response.json({ id, jsonrpc: '2.0', result: '0x61' });
      },
    }, { keepaliveRpcUrl: rpc });
    await transport.bootstrap();
    await expect(transport.guardedFetch(rpc, {}, { flowStage: 'BOOTSTRAP' })).rejects.toThrow(/allowlist/);
    const active = Promise.allSettled([1, 2, 3].map(i => transport.guardedFetch(origin + '/' + i)));
    await vi.advanceTimersByTimeAsync(30_000);
    expect(requests).toEqual([origin + '/1', origin + '/2', origin + '/3', rpc]);
    expect(events.at(-1)).toMatchObject({ method: 'eth_chainId', verdict: 'ROUTED' });
    expect(transport.status).toMatchObject({ activeInFlight: 3, lastKeepaliveAt: Date.now() });
    await transport.killTunnel();
    await active;
  });

  it('bounds a stalled custom probe and honors the configured failure threshold', async () => {
    vi.useFakeTimers();
    const { transport, backends } = fixture();
    await transport.bootstrap();
    const probe = vi.fn(() => new Promise<void>(() => {}));
    const sessions = new TunnelSessionManager({
      backendFactory: () => ({ ...backends[0]! }), maxKeepaliveFailures: 2, keepaliveProbe: probe,
    });
    await transport.killTunnel();
    await sessions.bootstrap();
    try {
      await vi.advanceTimersByTimeAsync(55_000);
      expect(sessions.status).toMatchObject({ phase: 'READY', sessionId: 1 });
      await vi.advanceTimersByTimeAsync(30_000);
      expect(probe).toHaveBeenCalledTimes(2);
      expect(sessions.status).toMatchObject({ phase: 'READY', sessionId: 2 });
    } finally { await sessions.killTunnel(); }
  });

  it('detaches three wedged requests and rejects queued work without replay on the fresh session', async () => {
    vi.useFakeTimers();
    const disconnect = vi.fn(async () => {});
    const send = vi.fn(async (url: string) => {
      if (url === origin + '/healthy') return Response.json({ ok: true });
      return new Promise<Response>(() => {});
    });
    const { transport, backends } = fixture({ mixFetch: send, disconnectMixTunnel: disconnect });
    await transport.bootstrap();
    const requests = Promise.allSettled([1, 2, 3, 4].map(i =>
      transport.guardedFetch(origin + '/' + i, {}, { timeoutMs: i === 4 ? 500 : 50 })));
    await vi.advanceTimersByTimeAsync(49);
    expect(transport.status.activeInFlight).toBe(3);
    await vi.advanceTimersByTimeAsync(1);
    expect((await requests).every(row => row.status === 'rejected')).toBe(true);
    expect(send).toHaveBeenCalledTimes(3);
    expect(disconnect).toHaveBeenCalledOnce();
    expect(backends).toHaveLength(2);
    expect(transport.status).toMatchObject({ phase: 'READY', sessionId: 2, activeInFlight: 0 });
    expect(await (await transport.guardedFetch(origin + '/healthy')).json()).toEqual({ ok: true });
    await transport.killTunnel();
  });

  it('does not let an old disconnect failure reject a rotation', async () => {
    const { transport, backends } = fixture({
      async disconnectMixTunnel() { throw new Error('old worker died'); },
    });
    await transport.bootstrap();
    await expect(transport.rotateSession('fresh session')).resolves.toMatchObject({ phase: 'READY', sessionId: 2 });
    expect(backends).toHaveLength(2);
    expect((await transport.guardedFetch(origin)).ok).toBe(true);
    await transport.killTunnel();
  });

  it('drops old results and queued requests even during a reload (#7548)', async () => {
    const response = Promise.withResolvers<Response>();
    const full = Promise.withResolvers<void>();
    const disconnect = vi.fn(async () => {});
    let count = 0;
    const { transport, events, backends } = fixture({
      disconnectMixTunnel: disconnect,
      async mixFetch() {
        if (++count === 3) full.resolve();
        return response.promise;
      },
    });
    await transport.bootstrap();
    const results = Promise.allSettled(Array.from({ length: 5 }, () =>
      transport.guardedFetch(origin, {}, { flowStage: 'ECHO' })));
    await full.promise;
    const rotation = transport.rotateSession('renew one-shot WASM');
    expect(transport.status).toMatchObject({ sessionId: 2, phase: 'ROTATING' });
    await rotation;
    response.resolve(Response.json({ ip: '203.0.113.2' }));
    for (const row of await results) {
      expect(row.status).toBe('rejected');
      if (row.status === 'rejected') expect(row.reason).toBeInstanceOf(StaleSessionError);
    }
    expect(backends[0]).not.toBe(backends[1]);
    expect(disconnect).toHaveBeenCalledOnce();
    expect(events.every(e => e.verdict !== 'ROUTED' && e.sessionId === 1)).toBe(true);
    expect(transport.status).toMatchObject({ activeInFlight: 0, phase: 'READY', exitIp: null });
    expect(count).toBe(3);
    await transport.killTunnel();
  });

  it('reserves at most three slots and serves all excess requests FIFO', async () => {
    const order: number[] = [];
    const started = Array.from({ length: 9 }, () => Promise.withResolvers<void>());
    const release = started.map(() => Promise.withResolvers<void>());
    let active = 0;
    let peak = 0;
    const { transport } = fixture({
      async mixFetch(url) {
        const index = Number(new URL(url).pathname.slice(1));
        order.push(index);
        peak = Math.max(peak, ++active);
        started[index]!.resolve();
        await release[index]!.promise;
        active--;
        return Response.json(index);
      },
    });
    await transport.bootstrap();
    const pending = started.map((_, i) => transport.guardedFetch(origin + '/' + i));
    for (let i = 0; i < started.length; i++) {
      await started[Math.min(i + 2, started.length - 1)]!.promise;
      expect(transport.status.activeInFlight).toBeLessThanOrEqual(3);
      release[i]!.resolve();
    }
    expect(await Promise.all(pending)).toHaveLength(9);
    expect(peak).toBe(3);
    expect(order).toEqual(started.map((_, i) => i));
    expect(transport.status.activeInFlight).toBe(0);
    await transport.killTunnel();
  });

  it('makes every primitive fail closed after kill and only resumes on explicit bootstrap', async () => {
    const { transport, calls, events } = fixture();
    await transport.bootstrap();
    await transport.killTunnel();
    const attempts = [
      transport.guardedFetch(origin, { method: 'POST', body: 'test' }),
      transport.guardedDns('card.example'), transport.guardedWebSocket('wss://card.example'),
      transport.guardedJsonRpc(origin, { method: 'eth_chainId' }),
    ];
    for (const result of await Promise.allSettled(attempts)) {
      expect(result.status).toBe('rejected');
      if (result.status === 'rejected') expect(result.reason).toBeInstanceOf(TunnelNotReadyError);
    }
    expect(events).toHaveLength(4);
    expect(events.every(e => e.bytesOut === 0 && e.verdict === 'BLOCKED')).toBe(true);
    expect(calls).toEqual([]);
    await transport.bootstrap();
    expect(transport.status.sessionId).toBe(2);
    await transport.guardedDns('card.example');
    expect(calls).toEqual(['card.example']);
    await transport.killTunnel();
  });

  it('can retry an explicit bootstrap after setup or disconnect failed', async () => {
    let disconnects = 0;
    let setups = 0;
    const { transport } = fixture({
      async setupMixTunnel() { if (++setups === 1) throw new Error('setup failure'); },
      async disconnectMixTunnel() { if (++disconnects === 1) throw new Error('teardown failure'); },
    });
    await expect(transport.bootstrap()).rejects.toThrow('setup failure');
    expect(transport.status.phase).toBe('FAILED');
    await transport.bootstrap();
    expect(transport.status).toMatchObject({ phase: 'READY', sessionId: 2 });
    await transport.killTunnel();
  });
});

describe('guarded primitives', () => {
  it.each(['kill', 'rotate', 'peer'])('delivers one terminal WSS close on %s', async reason => {
    const peer = Object.assign(new EventTarget(), {
      url: 'wss://card.example/', protocols: [], readyState: 1 as const,
      async opened() {}, async send() {}, async close() {},
    });
    const { transport } = fixture({ createWebSocket: () => peer });
    await transport.bootstrap();
    const channel = await transport.guardedWebSocket(peer.url);
    const close = vi.fn(() => channel.readyState);
    const message = vi.fn();
    channel.addEventListener('close', close);
    channel.addEventListener('message', message);
    peer.dispatchEvent(new MessageEvent('message', { data: 'first' }));
    if (reason === 'peer') peer.dispatchEvent(new Event('close'));
    if (reason === 'rotate') await transport.rotateSession('fresh backend');
    else await transport.killTunnel();
    expect(close).toHaveBeenCalledOnce();
    expect(close).toHaveReturnedWith(3);
    peer.dispatchEvent(new MessageEvent('message', { data: 'late' }));
    peer.dispatchEvent(new Event('close'));
    expect(message).toHaveBeenCalledOnce();
    expect(close).toHaveBeenCalledOnce();
    await transport.killTunnel();
  });

  it('enforces the RPC deadline even when the backend ignores abort and does not retry', async () => {
    vi.useFakeTimers();
    const pending = Promise.withResolvers<Response>();
    const send = vi.fn(() => pending.promise);
    const { transport, events } = fixture({ mixFetch: send });
    await transport.bootstrap();
    const result = expect(transport.guardedJsonRpc(origin, { method: 'eth_blockNumber' }))
      .rejects.toMatchObject({ name: 'TimeoutError' });
    await vi.advanceTimersByTimeAsync(60_000);
    await result;
    expect(send).toHaveBeenCalledOnce();
    expect(events.filter(event => event.method === 'eth_blockNumber')).toMatchObject([
      { verdict: 'UNVERIFIED', sessionId: 1, protocol: 'JSON_RPC' },
    ]);
    expect(transport.status).toMatchObject({ activeInFlight: 0, sessionId: 2, phase: 'READY' });
    pending.resolve(Response.json({ id: 1, result: '0x20', jsonrpc: '2.0' }));
    await vi.advanceTimersByTimeAsync(0);
    expect(transport.status.activeInFlight).toBe(0);
    await transport.killTunnel();
  });

  it('routes viem custom RPC through the same policy with no retry and rejects mismatched ids', async () => {
    const replies = [
      { jsonrpc: '2.0', id: 1, result: '0x61' },
      { jsonrpc: '2.0', id: 5, result: '0x1' },
      { jsonrpc: '2.0', id: 3, error: { code: 3, message: 'reverted' } },
    ];
    const { transport, events } = fixture({ async mixFetch() { return Response.json(replies.shift()); } });
    await transport.bootstrap();
    const rpc = createNymViemTransport(transport, origin)({});
    expect(rpc.config.retryCount).toBe(0);
    expect(await rpc.request({ method: 'eth_chainId' })).toBe('0x61');
    await expect(transport.guardedJsonRpc(origin, { method: 'eth_blockNumber' })).rejects.toThrow(/mismatched/);
    await expect(transport.guardedJsonRpc(origin, { method: 'eth_call' })).rejects.toThrow(JsonRpcError);
    expect(events.every(e => e.protocol === 'JSON_RPC' && e.verdict === 'ROUTED')).toBe(true);
    await transport.killTunnel();
  });

  it('awaits the WSS handshake and guards payloads and sends on previous sessions', async () => {
    const sent: unknown[] = [];
    class Channel extends EventTarget implements NymSocket {
      url = 'wss://card.example/';
      protocols = [];
      readyState: NymSocket['readyState'] = 0;
      async opened() { this.readyState = 1; }
      async send(data: unknown) { sent.push(data); }
      async close() { this.readyState = 3; }
    }
    const { transport, events } = fixture({ createWebSocket: () => new Channel() });
    await transport.bootstrap();
    const channel = await transport.guardedWebSocket('wss://card.example');
    await expect(channel.send('x'.repeat(8192))).rejects.toThrow(PayloadBudgetExceededError);
    await channel.send('test');
    await transport.rotateSession('fresh backend');
    await expect(channel.send('late')).rejects.toThrow(StaleSessionError);
    expect(sent).toEqual(['test']);
    expect(events.map(event => event.verdict)).toEqual(['ROUTED', 'BLOCKED', 'UNVERIFIED', 'BLOCKED']);
    await transport.killTunnel();
  });

  it('only counts real denials for all five probes', async () => {
    const { transport, events } = fixture({ async mixFetch() { return new Response(null, { status: 302 }); } });
    await transport.bootstrap();
    await expect(transport.probeBypass(origin, 'DISALLOWED_DESTINATION')).rejects.toThrow(/unlisted/);
    await transport.probeBypass('https://denied.invalid', 'DISALLOWED_DESTINATION');
    await transport.probeBypass(origin, 'OVERSIZED_PAYLOAD');
    await transport.probeBypass(origin, 'PRIVACY_DOWNGRADE');
    await transport.probeBypass(origin, 'REDIRECT');
    await transport.killTunnel();
    await transport.probeBypass(origin, 'TUNNEL_DOWN');
    expect(events).toHaveLength(5);
    expect(events.every(e => e.verdict === 'BLOCKED' && e.bytesOut === 0)).toBe(true);
  });
});
