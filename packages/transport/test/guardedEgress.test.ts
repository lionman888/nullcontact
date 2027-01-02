import { afterEach, describe, expect, it, vi } from 'vitest';
import { encodeErrorResult, parseAbiItem } from 'viem';
import { createNymPublicClient, RedirectBlockedError } from '../src/index.js';
import { fixture, origin } from './fixture.js';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

describe('protected egress', () => {
  it.each(['direct', 'nested'])('denies a %s OffchainLookup revert without calling global fetch', async shape => {
    const to = '0x1111111111111111111111111111111111111111';
    const revert = encodeErrorResult({
      abi: [parseAbiItem('error OffchainLookup(address, string[], bytes, bytes4, bytes)')],
      errorName: 'OffchainLookup',
      args: [to, ['https://untrusted.example/{sender}/{data}'], '0x1234', '0x12345678', '0xab'],
    });
    expect(revert.slice(0, 10)).toBe('0x556f1830');
    vi.stubGlobal('fetch', vi.fn(() => { throw new Error('CLEARNET_FETCH_LEAK'); }));
    const { transport, events } = fixture({
      async mixFetch(_url, init) {
        const { id } = JSON.parse(String(init?.body));
        const data = shape === 'direct' ? revert : { data: revert };
        return Response.json({ jsonrpc: '2.0', id, error: { code: 3, message: 'execution reverted', data } });
      },
    });
    await transport.bootstrap();
    try {
      const client = createNymPublicClient({ transport, rpcUrl: origin, meta: { flowStage: 'INTERACT' } });
      expect(client.ccipRead).toBe(false);
      await expect(client.call({ to, data: '0x1234' })).rejects.toThrow(/OffchainLookup denied/);
      expect(events).toMatchObject([{ method: 'eth_call', flowStage: 'INTERACT', protocol: 'JSON_RPC' }]);
      expect(globalThis.fetch).not.toHaveBeenCalled();
    } finally { await transport.killTunnel(); }
  });

  it('records the initial POST body and blocks the redirect with zero follow-up bytes', async () => {
    const send = vi.fn(async () => new Response(null, { status: 302, headers: { Location: origin + '/more' } }));
    const { transport, events } = fixture({ mixFetch: send });
    await transport.bootstrap();
    try {
      await expect(transport.guardedFetch(origin, { method: 'POST', body: 'test' })).rejects.toThrow(RedirectBlockedError);
      expect(send).toHaveBeenCalledOnce();
      expect(events).toMatchObject([{
        verdict: 'BLOCKED', statusCode: 302, bytesOut: 4, evidenceSource: 'POLICY_INTERCEPT',
        reason: 'Redirect follow-up denied (HTTP 302); 0 follow-up bytes sent',
      }]);
      expect((await transport.probeBypass(origin, 'REDIRECT')).bytesOut).toBe(0);
    } finally { await transport.killTunnel(); }
  });

  it.each([300, 304, 305, 306, 399])('returns HTTP %d without classifying it as a redirect', async status => {
    const send = vi.fn(async () => new Response(null, { status, headers: { Location: origin + '/more' } }));
    const { transport, events } = fixture({ mixFetch: send });
    await transport.bootstrap();
    try {
      const response = await transport.guardedFetch(origin);
      expect(response.status).toBe(status);
      expect(response.ok).toBe(false);
      expect(send).toHaveBeenCalledOnce();
      expect(events).toMatchObject([{ statusCode: status, verdict: 'ROUTED', evidenceSource: 'LOCALLY_OBSERVED' }]);
    } finally { await transport.killTunnel(); }
  });

  it.each(['GET', 'POST', 'eth_call'] as const)('retries a stale %s once through the same Nym session', async method => {
    vi.stubGlobal('fetch', vi.fn());
    const error = method === 'POST' ? 'hyper error: operation was canceled' : 'operation was canceled';
    const send = vi.fn(async (_url: string, init?: RequestInit) => {
      const id = init?.body && JSON.parse(String(init.body)).id;
      return Response.json({ jsonrpc: '2.0', id, result: 'ok' });
    }).mockRejectedValueOnce(new Error(error));
    const { transport, events, backends } = fixture({ mixFetch: send });
    await transport.bootstrap();
    try {
      if (method === 'eth_call') {
        expect(await transport.guardedJsonRpc(origin, { method })).toBe('ok');
      } else {
        const response = await transport.guardedFetch(origin + '/a2a?runId=demo', {
          method, body: method === 'POST' ? JSON.stringify({ method: 'ping' }) : undefined,
        });
        expect(response.ok).toBe(true);
      }
      expect(send).toHaveBeenCalledTimes(2);
      expect(send.mock.calls[1]).toEqual(send.mock.calls[0]);
      expect(backends).toHaveLength(1);
      expect(events).toMatchObject([{
        verdict: 'ROUTED', method, stalePoolRetry: { firstError: error }, sessionId: 1,
      }]);
      expect(globalThis.fetch).not.toHaveBeenCalled();
    } finally { await transport.killTunnel(); }
  });

  it.each(['eth_sendRawTransaction', 'eth_sendTransaction', 'unknown'])('never retries %s', async method => {
    vi.stubGlobal('fetch', vi.fn());
    const send = vi.fn(async () => { throw new Error('operation was canceled'); });
    const { transport, events } = fixture({ mixFetch: send });
    await transport.bootstrap();
    try {
      await expect(transport.guardedJsonRpc(origin + '/a2a', { method })).rejects.toThrow('operation was canceled');
      expect(send).toHaveBeenCalledOnce();
      await expect(transport.guardedFetch(origin + '/a2a', { method: 'POST', body: JSON.stringify({ method }) }))
        .rejects.toThrow('operation was canceled');
      expect(send).toHaveBeenCalledTimes(2);
      expect(events.every(e => e.verdict === 'UNVERIFIED' && !e.stalePoolRetry)).toBe(true);
      expect(globalThis.fetch).not.toHaveBeenCalled();
    } finally { await transport.killTunnel(); }
  });

  it.each([
    ['operation was canceled', 2], ['operation was canceled by caller', 1], ['operation timed out', 1],
  ] as const)('limits %s to %i Nym dispatches and never falls back', async (message, attempts) => {
    vi.stubGlobal('fetch', vi.fn());
    const send = vi.fn(async () => { throw new Error(message); });
    const { transport, events } = fixture({ mixFetch: send });
    await transport.bootstrap();
    try {
      await expect(transport.guardedFetch(origin)).rejects.toThrow(message);
      expect(send).toHaveBeenCalledTimes(attempts);
      expect(events).toMatchObject([{ verdict: 'UNVERIFIED', statusCode: null }]);
      expect(globalThis.fetch).not.toHaveBeenCalled();
    } finally { await transport.killTunnel(); }
  });

  it.each(['abort', 'shutdown'])('does not replay after %s between attempts', async action => {
    const caller = new AbortController();
    let ready = true;
    const send = vi.fn(async () => {
      if (action === 'abort') caller.abort();
      else ready = false;
      throw new Error('operation was canceled');
    });
    const { transport } = fixture({
      mixFetch: send, async getTunnelState() { return { state: ready ? 'ready' : 'shutdown' }; },
    });
    await transport.bootstrap();
    try {
      await expect(transport.guardedFetch(origin, { signal: caller.signal })).rejects.toThrow();
      expect(send).toHaveBeenCalledOnce();
      if (action === 'shutdown') expect(transport.status.phase).toBe('FAILED');
    } finally { await transport.killTunnel(); }
  });

  it('reports caller cancellation and queue expiry as unverified and leaves active slots alone', async () => {
    vi.useFakeTimers();
    const send = vi.fn(() => new Promise<Response>(() => {}));
    const { transport, events } = fixture({ mixFetch: send });
    await transport.bootstrap();
    const active = Promise.allSettled([1, 2, 3].map(() => transport.guardedFetch(origin)));
    try {
      const caller = new AbortController();
      const cancelled = expect(transport.guardedFetch(origin, { signal: caller.signal }))
        .rejects.toMatchObject({ name: 'AbortError' });
      const expired = expect(transport.guardedFetch(origin, {}, { timeoutMs: 10 }))
        .rejects.toMatchObject({ name: 'TimeoutError' });
      await vi.advanceTimersByTimeAsync(1);
      caller.abort();
      await vi.advanceTimersByTimeAsync(9);
      await Promise.all([cancelled, expired]);
      expect(events.map(e => e.reason)).toEqual(['AbortError', 'TimeoutError']);
      for (const event of events) {
        expect(event).toMatchObject({ verdict: 'UNVERIFIED', evidenceSource: 'LOCALLY_OBSERVED', bytesOut: 0 });
      }
      expect(send).toHaveBeenCalledTimes(3);
      expect(transport.status).toMatchObject({ activeInFlight: 3, phase: 'READY', sessionId: 1 });
    } finally {
      await transport.killTunnel();
      await active;
    }
  });

  it('retains the hard deadline if a caller aborts after dispatch', async () => {
    vi.useFakeTimers();
    const { transport } = fixture({ mixFetch: () => new Promise<Response>(() => {}) });
    await transport.bootstrap();
    const caller = new AbortController();
    const pending = expect(transport.guardedFetch(origin, { signal: caller.signal }, { timeoutMs: 50 }))
      .rejects.toMatchObject({ name: 'AbortError' });
    await vi.advanceTimersByTimeAsync(1);
    caller.abort();
    await pending;
    await vi.advanceTimersByTimeAsync(49);
    expect(transport.status).toMatchObject({ activeInFlight: 0, phase: 'READY', sessionId: 2 });
    await transport.killTunnel();
  });

  it('isolates event listeners even when an earlier listener throws or rejects', async () => {
    const receive = vi.fn();
    const { transport } = fixture({}, { onEvent() { throw new Error('broken UI'); } });
    transport.subscribe(async () => { throw new Error('failed async listener'); });
    transport.subscribe(receive);
    await transport.bootstrap();
    try {
      expect((await transport.guardedFetch(origin)).ok).toBe(true);
      expect(receive).toHaveBeenCalledWith(expect.objectContaining({ verdict: 'ROUTED' }));
    } finally { await transport.killTunnel(); }
  });

  it.each(['1', '2097153'])('cancels oversized response streams with Content-Length %s', async length => {
    const cancel = vi.fn();
    const { transport, events } = fixture({
      async mixFetch() {
        const body = new ReadableStream({
          start(controller) {
            controller.enqueue(new Uint8Array(2 * 1024 * 1024));
            controller.enqueue(new Uint8Array(1));
          },
          cancel,
        });
        return new Response(body, { headers: { 'Content-Length': length } });
      },
    });
    await transport.bootstrap();
    try {
      await expect(transport.guardedFetch(origin)).rejects.toThrow(/2 MiB/);
      expect(cancel).toHaveBeenCalledOnce();
      expect(transport.status.activeInFlight).toBe(0);
      expect(events.at(-1)?.verdict).toBe('UNVERIFIED');
    } finally { await transport.killTunnel(); }
  });
});
