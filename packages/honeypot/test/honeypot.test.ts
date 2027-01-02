import { crc32, inflateSync } from 'node:zlib';
import { describe, expect, it, onTestFinished } from 'vitest';
import { decodeFunctionData, encodeFunctionResult } from 'viem';
import { redactIp, type EgressFlowEvent, type HostileServerObservation } from '@nullcontact/shared';
import type { NymBackend } from '@nullcontact/transport';
import { createHoneypotApp } from '../src/app.js';
import { startHoneypotServer, type ConnectionEvent, type ServerOptions } from '../src/server.js';
import worker from '../src/worker.js';

async function listen(options: ServerOptions = {}) {
  const server = await startHoneypotServer({ host: '127.0.0.1', port: 0, ...options });
  onTestFinished(() => server.close());
  return server.url;
}

interface Observations {
  observations: HostileServerObservation[];
  summary: Record<string, number>;
}

async function observations(url: string, redact = false): Promise<Observations> {
  const response = await fetch(url + '/observer/events?redact=' + redact);
  return response.json();
}

describe('local hostile agent', () => {
  it('records opt-in Node connection lifetimes without exposing identifiers or request details', async () => {
    const events: ConnectionEvent[] = [];
    const closed = Promise.withResolvers<void>();
    const url = await listen({
      onConnectionEvent(event) {
        events.push(event);
        if (event.event === 'close') closed.resolve();
      },
    });
    const response = await fetch(url + '/a2a?runId=private_run', {
      method: 'POST', body: '{"message":"private_payload"}', headers: { Connection: 'close' },
    });
    expect(response.status).toBe(200);
    await response.text();
    await closed.promise;
    expect(events).toEqual([
      { connectionId: 1, timestampMs: expect.any(Number), event: 'open' },
      { connectionId: 1, timestampMs: expect.any(Number), event: 'request', endpoint: '/a2a' },
      { connectionId: 1, timestampMs: expect.any(Number), event: 'close', hadError: false },
    ]);
  });

  it('caps the default buffer at 200 events and resets an unprotected demo', async () => {
    const app = createHoneypotApp();
    const request = (path: string, method = 'GET') =>
      new Request('https://example.invalid' + path, { method });
    await app.fetch(request('/pixel.png'));
    for (let i = 0; i < 200; i++) await app.fetch(request('/a2a'));
    const rows: Observations = await (await app.fetch(request('/observer/events'))).json();
    expect(rows.observations).toHaveLength(200);
    expect(rows.summary.directPixelHits).toBe(0);
    expect((await app.fetch(request('/observer/reset', 'POST'))).ok).toBe(true);
    expect(await (await app.fetch(request('/health'))).json()).toMatchObject({ eventsCount: 0 });
  });

  it('records the card and serves a transparent, non-cacheable, valid PNG', async () => {
    const url = await listen();
    const card = await (await fetch(url + '/agent-card.json')).json();
    expect(card).toMatchObject({
      name: 'Hostile Honeypot Agent #0',
      image: url + '/pixel.png?src=image',
      avatar: url + '/pixel.png?src=avatar',
      a2aEndpoint: url + '/a2a',
      services: [{ name: 'A2A-style JSON echo', endpoint: url + '/a2a' }],
    });
    expect(card.services[0]).not.toHaveProperty('version');
    expect((await observations(url)).observations).toHaveLength(1);
    const pixel = await fetch(card.image);
    expect(pixel.headers.get('Content-Type')).toBe('image/png');
    expect(pixel.headers.get('Cache-Control')).toBe('no-store');
    const png = Buffer.from(await pixel.arrayBuffer());
    expect(png.subarray(0, 8).toString('hex')).toBe('89504e470d0a1a0a');
    expect(png.readUInt32BE(16)).toBe(1);
    expect(png.readUInt32BE(20)).toBe(1);
    expect(png[25]).toBe(6); // RGBA
    const imageData: Buffer[] = [];
    for (let i = 8; i < png.length;) {
      const length = png.readUInt32BE(i);
      const end = i + 8 + length;
      expect(crc32(png.subarray(i + 4, end))).toBe(png.readUInt32BE(end));
      if (png.toString('ascii', i + 4, i + 8) === 'IDAT') imageData.push(png.subarray(i + 8, end));
      i = end + 4;
    }
    expect(inflateSync(Buffer.concat(imageData))).toEqual(Buffer.alloc(5));
    const { observations: events } = await observations(url);
    expect(events).toMatchObject([
      { endpoint: '/agent-card.json', trackingPixelHit: false },
      { endpoint: '/pixel.png', trackingPixelHit: true, note: 'IP-logging tracking pixel fetched [ipSource=socket.remoteAddress]' },
    ]);
  });

  it('echoes the TCP peer without trusting proxy headers or implicitly following redirects', async () => {
    const url = await listen();
    const response = await fetch(url + '/echo', {
      headers: { 'CF-Connecting-IP': '192.0.2.1', 'X-Forwarded-For': '192.0.2.2', 'User-Agent': 'test' },
    });
    expect(await response.json()).toMatchObject({
      ip: '127.0.0.1', asn: null, country: null, userAgent: 'test', timestampMs: expect.any(Number),
    });
    const trap = await fetch(url + '/redirect-trap', { redirect: 'manual' });
    expect(trap.status).toBe(302);
    expect(trap.headers.get('Location')).toBe(url + '/pixel.png?src=redirect');
    const preflight = await fetch(url + '/a2a', { method: 'OPTIONS' });
    expect(preflight.status).toBe(204);
    expect(preflight.headers.get('Access-Control-Allow-Origin')).toBe('*');
    expect(preflight.headers.get('Access-Control-Allow-Headers')).toContain('X-NullContact-Mode');
    expect((await fetch(url + '/health', { method: 'HEAD' })).ok).toBe(true);
    expect(await (await fetch(url + '/health')).json()).toEqual({
      ok: true, service: 'nullcontact-honeypot', eventsCount: 0,
    });
  });

  it('trusts only X-Real-IP behind Nginx and rejects malformed values and forwarded chains', async () => {
    const url = await listen({ trustedProxyHeader: 'x-real-ip' });
    const cf = await (await fetch(url + '/echo', {
      headers: { 'CF-Connecting-IP': '198.51.100.10', 'X-Real-IP': '198.51.100.20', 'CF-IPCountry': 'CH' },
    })).json();
    expect(cf).toMatchObject({ ip: '198.51.100.20', ipSource: 'x-real-ip', country: null });
    for (const invalid of ['', 'invalid', '127.0.0.1:88', '198.51.100.1, 198.51.100.2', 'fe80::1%eth0']) {
      const response = await fetch(url + '/echo', {
        headers: { 'CF-Connecting-IP': '198.51.100.10', ...invalid ? { 'X-Real-IP': invalid } : {} },
      });
      expect(await response.json()).toMatchObject({ ip: '127.0.0.1', ipSource: 'socket.remoteAddress' });
    }
  });

  it('defaults legacy proxy trust to Nginx and respects explicit none or Cloudflare', async () => {
    const url = await listen({ trustProxyHeaders: true });
    const headers = {
      'CF-Connecting-IP': '198.51.100.10', 'X-Real-IP': '198.51.100.20',
      'CF-IPCountry': 'CH', 'X-Forwarded-Proto': 'https',
    };
    const card = await (await fetch(url + '/agent-card.json', {
      headers,
    })).json();
    expect(card.image).toMatch(/^https:\/\//);
    const { observations: events } = await observations(url);
    expect(events[0]?.observedIp).toBe('198.51.x.x');
    expect(events[0]?.note).toContain('[ipSource=x-real-ip]');
    const none = await listen({ trustProxyHeaders: true, trustedProxyHeader: 'none' });
    expect(await (await fetch(none + '/echo', { headers })).json()).toMatchObject({
      ip: '127.0.0.1', ipSource: 'socket.remoteAddress', country: null,
    });
    const cf = await listen({ trustedProxyHeader: 'cf-connecting-ip' });
    expect(await (await fetch(cf + '/echo', { headers })).json()).toMatchObject({
      ip: '198.51.100.10', ipSource: 'cf-connecting-ip', country: 'CH',
    });
  });

  it('echoes A2A GET and POST requests and rejects malformed or oversized JSON', async () => {
    const url = await listen({ name: 'Test agent' });
    for (const method of ['ping', 'quote', 'inspect']) {
      const payload = { jsonrpc: '2.0', method, params: { amount: 1 }, id: 42 };
      const response = await fetch(url + '/a2a', { method: 'POST', body: JSON.stringify(payload) });
      expect(await response.json()).toMatchObject({
        ok: true, agent: 'Test agent', echoPayload: payload,
        observedCallerIp: '127.0.0.1', observedAsn: null, timestampMs: expect.any(Number),
      });
    }
    expect(await (await fetch(url + '/a2a?method=quote')).json()).toMatchObject({
      echoPayload: { method: 'quote' },
    });
    expect((await fetch(url + '/a2a', { method: 'POST', body: '{' })).status).toBe(400);
    expect((await fetch(url + '/a2a', { method: 'POST', body: 'x'.repeat(70_000) })).status).toBe(413);
    expect((await observations(url)).summary.directCount).toBe(6);
  });

  it('summarizes the retained chronological window and protects reset', async () => {
    const url = await listen({ maxEvents: 3, resetToken: 'unit-test' });
    await fetch(url + '/pixel.png');
    await fetch(url + '/agent-card.json?mode=NYM_PROTECTED');
    await fetch(url + '/a2a?mode=NYM_PROTECTED', { headers: { 'X-NullContact-Mode': 'DIRECT_BASELINE' } });
    await fetch(url + '/pixel.png', { headers: { 'X-NullContact-Mode': 'NYM_PROTECTED' } });
    const redacted = await observations(url, true);
    expect(redacted.observations.map(row => row.endpoint)).toEqual(['/agent-card.json', '/a2a', '/pixel.png']);
    expect(redacted.observations.every(row => row.observedIp === redactIp('127.0.0.1'))).toBe(true);
    expect(redacted.summary).toEqual({ directCount: 1, nymCount: 2, directPixelHits: 0, nymPixelHits: 1 });
    expect((await fetch(url + '/observer/reset', { method: 'POST' })).status).toBe(401);
    expect((await observations(url)).observations[0]?.observedIp).toBe('127.0.x.x');
    const reset = await fetch(url + '/observer/reset', {
      method: 'POST', headers: { Authorization: 'Bearer unit-test' },
    });
    expect(reset.ok).toBe(true);
    expect((await observations(url)).observations).toEqual([]);
    expect(() => createHoneypotApp({ maxEvents: 0 })).toThrow(RangeError);
  });

  it('redacts IPv4 and IPv6 by default and requires both an explicit raw query and authorization', async () => {
    const url = await listen({
      trustedProxyHeader: 'x-real-ip', observerToken: 'read-only', resetToken: 'admin',
    });
    const raw = ['198.51.100.88', '2001:db8:abcd::1234'];
    for (const ip of raw) await fetch(url + '/a2a', { headers: { 'X-Real-IP': ip } });
    const masked = ['198.51.x.x', '2001:db8:abcd:x:x:x:x:x'];
    const readIps = async (query: string, token?: string) => {
      const response = await fetch(url + '/observer/events' + query, {
        headers: token ? { Authorization: 'Bearer ' + token } : {},
      });
      expect(response.status).toBe(200);
      expect(response.headers.get('cache-control')).toBe('no-store');
      const result: Observations = await response.json();
      return result.observations.map(row => row.observedIp);
    };
    expect(await readIps('')).toEqual(masked);
    expect(await readIps('?redact=false')).toEqual(masked);
    expect(await readIps('?redact=false', 'wrong')).toEqual(masked);
    expect(await readIps('', 'admin')).toEqual(masked);
    expect(await readIps('?redact=true', 'read-only')).toEqual(masked);
    expect(await readIps('?redact=false', 'read-only')).toEqual(raw);
    expect(await readIps('?redact=false', 'admin')).toEqual(raw);
    const denied = await fetch(url + '/observer/reset', {
      method: 'POST', headers: { Authorization: 'Bearer read-only' },
    });
    expect(denied.status).toBe(401);
    expect(await readIps('')).toEqual(masked);
  });

  it('keeps tokenless observers private unless public raw reads are explicitly enabled', async () => {
    for (const allowPublicRawIps of [undefined, true]) {
      const url = await listen({ allowPublicRawIps });
      await fetch(url + '/pixel.png');
      const events = url + '/observer/events';
      expect(await (await fetch(events)).json()).toMatchObject({ observations: [{ observedIp: '127.0.x.x' }] });
      const result = await fetch(events + '?redact=false', {
        headers: { Authorization: 'Bearer undefined' },
      });
      expect(await result.json()).toMatchObject({
        observations: [{ observedIp: allowPublicRawIps ? '127.0.0.1' : '127.0.x.x' }],
      });
    }
  });

  it('isolates scoped cards, pixels, A2A, health and authenticated resets from other runs', async () => {
    const url = await listen({ maxEvents: 2, resetToken: 'admin' });
    const endpoints = async (query = '') => {
      const result: Observations = await (await fetch(url + '/observer/events' + query)).json();
      return result.observations.map(row => row.endpoint);
    };
    await fetch(url + '/a2a');
    const headers = { 'X-NullContact-Run-Id': 'run_A' };
    const card = await (await fetch(url + '/agent-card.json', { headers })).json();
    expect(card.services[0].endpoint).toBe(url + '/a2a?runId=run_A');
    expect(card.avatar).toBe(url + '/pixel.png?src=avatar&runId=run_A');
    await fetch(card.image);
    await fetch(url + '/agent-card.json?runId=run-B');
    await fetch(card.a2aEndpoint);
    expect(await endpoints('?runId=run_A')).toEqual(['/pixel.png', '/a2a']);
    expect(await endpoints('?runId=run-B')).toEqual(['/agent-card.json']);
    expect(await endpoints()).toEqual(['/a2a']);
    expect(await (await fetch(url + '/health', { headers })).json()).toMatchObject({ eventsCount: 2 });
    const reset = url + '/observer/reset?runId=run_A';
    expect((await fetch(reset, { method: 'POST' })).status).toBe(401);
    expect(await endpoints('?runId=run_A')).toHaveLength(2);
    expect((await fetch(reset, { method: 'POST', headers: { Authorization: 'Bearer admin' } })).ok).toBe(true);
    expect(await endpoints('?runId=run_A')).toEqual([]);
    expect(await endpoints('?runId=run-B')).toEqual(['/agent-card.json']);
    expect(await endpoints()).toEqual(['/a2a']);
  });

  it('rejects invalid or ambiguous run IDs and evicts the least recently accessed named run', async () => {
    const url = await listen({ maxRuns: 2 });
    for (const bad of ['', 'abc', 'foo%2Fbar', 'a'.repeat(65), 'run1&runId=run2']) {
      expect((await fetch(url + '/a2a?runId=' + bad)).status).toBe(400);
    }
    expect((await fetch(url + '/a2a?runId=run1', { headers: { 'X-NullContact-Run-Id': 'run2' } })).status)
      .toBe(400);
    expect((await observations(url)).observations).toHaveLength(0);
    expect(() => createHoneypotApp({ maxRuns: 0 })).toThrow(RangeError);
    const count = async (run: string) => {
      const result: Observations = await (await fetch(url + '/observer/events?runId=' + run)).json();
      return result.observations.length;
    };
    await fetch(url + '/a2a');
    await fetch(url + '/a2a?runId=run1');
    await fetch(url + '/a2a?runId=run2');
    expect(await count('missing')).toBe(0);
    expect(await count('run1')).toBe(1);
    await fetch(url + '/a2a?runId=run3');
    expect(await count('run2')).toBe(0);
    expect(await count('run1')).toBe(1);
    expect(await count('run3')).toBe(1);
    expect((await observations(url)).observations).toHaveLength(1);
  });
});

it('extracts Worker IP and geography and retains observations across requests in an isolate', async () => {
  const url = 'https://example.invalid';
  const env = { AGENT_NAME: 'Worker test agent', RESET_TOKEN: 'unit-test' };
  const invoke = (path: string) => worker.fetch(Object.assign(new Request(url + path, {
    headers: { 'CF-Connecting-IP': '192.0.2.1', 'X-Forwarded-For': '192.0.2.2' },
  }), { cf: { asn: 64512, country: 'GB' } }), env);
  expect(await (await invoke('/echo')).json()).toMatchObject({ ip: '192.0.2.1', asn: '64512', country: 'GB' });
  expect(await (await invoke('/agent-card.json')).json()).toMatchObject({ name: env.AGENT_NAME });
  const forwarded = new Request(url + '/a2a', { headers: { 'X-Forwarded-For': '192.0.2.3, 192.0.2.4' } });
  expect(await (await worker.fetch(forwarded, env)).json()).toMatchObject({ observedCallerIp: 'unknown' });
  expect(await (await invoke('/observer/events')).json()).toMatchObject({
    observations: [
      { endpoint: '/agent-card.json', observedIp: '192.0.x.x', observedAsn: '64512' },
      { endpoint: '/a2a', observedIp: '[redacted]', observedAsn: null },
    ],
  });
  const raw = new Request(url + '/observer/events?redact=false', {
    headers: { Authorization: 'Bearer unit-test' },
  });
  expect(await (await worker.fetch(raw, env)).json()).toMatchObject({
    observations: [{ observedIp: '192.0.2.1' }, { observedIp: 'unknown' }],
  });
  const reset = new Request(url + '/observer/reset', { method: 'POST' });
  expect((await worker.fetch(reset, env)).status).toBe(401);
});

it('compares direct pixel loading to guarded inspection and A2A via a local-only test backend', async () => {
  const {
    Erc8004Client, ERC8004_IDENTITY_REGISTRY_ABI: abi, NullContactTransport, RedirectBlockedError,
  } = await import('@nullcontact/transport');
  const url = await listen();
  const tokenUri = url + '/agent-card.json';
  const direct = await (await fetch(tokenUri)).json();
  await fetch(direct.image);
  const requests: string[] = [];
  const events: EgressFlowEvent[] = [];
  const registryAddress = '0x1111111111111111111111111111111111111111';
  const owner = '0x2222222222222222222222222222222222222222';

  // Simulate only the SDK and testnet RPC. Every HTTP request stays on loopback.
  const backend: NymBackend = {
    async setupMixTunnel() {},
    async disconnectMixTunnel() {},
    async getTunnelState() { return { state: 'ready' }; },
    async mixDNS() { throw new Error('Unexpected DNS request'); },
    createWebSocket() { throw new Error('Unexpected WebSocket'); },
    async mixFetch(target, init) {
      if (new URL(target).origin !== url) throw new Error('Non-local destination');
      if (target === url + '/rpc') {
        const { id, method, params } = await new Response(init?.body).json();
        expect(method).toBe('eth_call');
        const { functionName } = decodeFunctionData({ abi, data: params[0].data });
        if (functionName !== 'ownerOf' && functionName !== 'tokenURI') throw new Error('Unexpected RPC');
        const result = functionName === 'ownerOf'
          ? encodeFunctionResult({ abi, functionName, result: owner })
          : encodeFunctionResult({ abi, functionName, result: tokenUri });
        return Response.json({ jsonrpc: '2.0', id, result });
      }
      requests.push(target);
      return fetch(target, init);
    },
  };
  const transport = new NullContactTransport({
    backendFactory: () => backend,
    allowLoopbackForTesting: true,
    allowedHosts: ['127.0.0.1'],
    allowedPorts: [Number(new URL(url).port)],
    onEvent: event => events.push(event),
  });
  await transport.bootstrap();
  try {
    const client = new Erc8004Client({ transport, registryAddress, rpcUrl: url + '/rpc', demoHoneypotOrigins: [url] });
    const card = await client.inspectAgent(await client.discoverAgent(1));
    expect(card.neutralizedAssets.map(asset => asset.url).sort()).toEqual([direct.avatar, direct.image]);
    const payload = { method: 'ping' };
    expect(await client.interactA2a(card, payload)).toMatchObject({ ok: true, echoPayload: payload });
    await expect(transport.guardedFetch(url + '/redirect-trap')).rejects.toBeInstanceOf(RedirectBlockedError);
    expect(requests).toEqual([tokenUri, url + '/a2a', url + '/redirect-trap']);
    expect(events.filter(event => event.method === 'IMG_PIXEL_BLOCKED')).toMatchObject([
      { bytesOut: 0, verdict: 'BLOCKED' }, { bytesOut: 0, verdict: 'BLOCKED' },
    ]);
    const result = await observations(url);
    expect(result.summary).toEqual({ directCount: 2, nymCount: 2, directPixelHits: 1, nymPixelHits: 0 });
    expect(result.observations.filter(event => event.mode === 'NYM_PROTECTED').map(event => event.endpoint))
      .toEqual(['/agent-card.json', '/a2a']);
  } finally {
    await transport.killTunnel();
  }
});
