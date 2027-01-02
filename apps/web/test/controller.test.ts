import { afterEach, describe, expect, it, vi } from 'vitest';
import { createHoneypotApp } from '@nullcontact/honeypot';
import {
  createIsolatedNymBackend, ERC8004_IDENTITY_REGISTRY_ABI as abi, type NymBackend,
} from '@nullcontact/transport';
import { decodeFunctionData, encodeFunctionResult, keccak256, type Hex } from 'viem';
import { HISTORICAL_URI_UPDATE_TX_HASH as hash, NullContactController } from '../src/engine/controller.js';
import { buildReportPayload, exportJsonProof, exportMarkdownReport } from '../src/engine/reportExport.js';
import { mergeObservations } from '../src/engine/observations.js';
import type { AppMode, ConsoleSnapshot } from '../src/types.js';

vi.mock('@nullcontact/transport', async importOriginal => ({
  ...await importOriginal<typeof import('@nullcontact/transport')>(),
  createIsolatedNymBackend: vi.fn(),
}));

const receipt = { transactionHash: hash.toUpperCase(), status: '0x1', blockNumber: '0x' + (151825195).toString(16) };
let controller: NullContactController;

afterEach(async () => {
  await controller.reset('LIVE_NYM');
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.resetAllMocks();
});

// Keep signing, RPC encoding, transport, sanitization and server buckets real.
// Both the direct control and the simulated Nym exit terminate in memory.
function fixture(mode: AppMode = 'LIVE_NYM') {
  controller = new NullContactController(mode);
  const { honeypotOrigin, rpcUrl } = controller.getSnapshot();
  const app = createHoneypotApp();
  const urls: URL[] = [];
  const nymRequests: string[] = [];
  const rpc: Array<{ method: string; params: unknown[] }> = [];
  const replies: {
    receipt: unknown;
    badQuote?: boolean;
    observerId?: 'foreign' | 'missing';
    observerOutage?: boolean;
    echoFailure?: 'invalid' | 'unavailable' | 'failed';
    badCard?: boolean;
  } = { receipt };
  const setup = vi.fn(async () => {});
  const disconnect = vi.fn(async () => {});
  const direct = vi.fn((url: string, init: RequestInit) =>
    app.fetch(new Request(url, init), { ip: '203.0.113.4' }));
  vi.stubGlobal('fetch', direct);
  let checkAfterRestart = 0;
  const backend: NymBackend = {
    setupMixTunnel: setup,
    disconnectMixTunnel: disconnect,
    async getTunnelState() {
      if (replies.echoFailure === 'failed' && setup.mock.calls.length > 1) {
        // A fresh worker reached READY at bootstrap and failed before echo.
        if (checkAfterRestart++) return { state: 'failed', reason: { kind: 'exit_silent' } };
      }
      return { state: 'ready' };
    },
    async mixDNS() { throw new Error('Unexpected DNS'); },
    createWebSocket() { throw new Error('Unexpected socket'); },
    async mixFetch(target, init) {
      nymRequests.push(JSON.stringify([target, [...new Headers(init?.headers)], init?.body]));
      const url = new URL(target);
      if (url.href === new URL(rpcUrl).href) {
        const { id, method, params } = JSON.parse(String(init?.body));
        rpc.push({ method, params });
        const ok = (result: unknown) => Response.json({ id, jsonrpc: '2.0', result });
        if (method === 'eth_getTransactionReceipt') return ok(await replies.receipt);
        if (method === 'eth_chainId') return ok('0x61');
        if (method !== 'eth_call') throw new Error('Unexpected RPC ' + method);
        const { functionName } = decodeFunctionData({ abi, data: params[0].data });
        if (functionName === 'ownerOf') {
          return ok(encodeFunctionResult({ abi, functionName, result: '0x1111111111111111111111111111111111111111' }));
        }
        if (functionName !== 'tokenURI') throw new Error('Unexpected registry call');
        return ok(encodeFunctionResult({ abi, functionName, result: honeypotOrigin + '/agent-card.json?v=2' }));
      }
      urls.push(url);
      if (url.pathname === '/agent-card.json' && replies.badCard) return new Response(null, { status: 503 });
      if (url.pathname === '/observer/events' && replies.observerOutage) return new Response(null, { status: 503 });
      if (url.pathname === '/echo' || url.hostname === 'api.ipify.org') {
        if (replies.echoFailure === 'invalid') return Response.json({ ip: 'unknown' });
        if (replies.echoFailure === 'unavailable') throw new Error('Echo unreachable');
      }
      const response = await app.fetch(new Request(url, init), { ip: '198.51.100.7', country: 'DE' });
      if (url.pathname === '/a2a' && replies.badQuote) return Response.json({ ok: false });
      if (url.pathname === '/observer/events' && replies.observerId) {
        const runId = replies.observerId === 'missing' ? undefined : replies.observerId;
        return Response.json({ ...await response.json(), runId });
      }
      return response;
    },
  };
  vi.mocked(createIsolatedNymBackend).mockImplementation(() => ({ ...backend }));
  return { setup, disconnect, app, honeypotOrigin, urls, rpc, replies, direct, nymRequests };
}

describe('NullContactController lifecycle', () => {
  it.each(['OFFLINE_REPLAY', 'LIVE_NYM'] as const)('owns the full %s demo without inter-step unlocks', async mode => {
    vi.useFakeTimers();
    fixture(mode);
    expect(controller.getSnapshot().redact).toBe(true);
    const locks: ConsoleSnapshot['busy'][] = [];
    controller.subscribe(() => locks.push(controller.getSnapshot().busy));
    const demo = controller.runFullDemo(mode, { directBaseline: true });
    expect(controller.getSnapshot().busy).toBe('demo');
    expect(await controller.runStep('sign')).toBe(false);
    expect(await controller.runDirectBaselineLive()).toBe(false);
    await vi.advanceTimersByTimeAsync(mode === 'LIVE_NYM' ? 3_000 : 60_000);
    await demo;
    const { events, observations, stepInfo } = controller.getSnapshot();
    expect(stepInfo.kill?.at).toBeDefined();
    expect(controller.getSnapshot()).toMatchObject({ tunnelDownBlocked: true, rotationVerified: true });
    expect(locks.at(-1)).toBeNull();
    expect(new Set(locks.slice(0, -1))).toEqual(new Set(['demo']));
    expect(events.filter(e => e.sessionId === 0 && e.path !== '/').map(e => e.path))
      .toEqual(mode === 'LIVE_NYM'
        ? ['/echo', '/agent-card.json', '/pixel.png', '/observer/events']
        : ['/echo', '/agent-card.json', '/pixel.png']);
    expect(observations.filter(o => o.mode === 'DIRECT_BASELINE')).toHaveLength(2);
    if (mode === 'OFFLINE_REPLAY') expect(createIsolatedNymBackend).not.toHaveBeenCalled();
  });

  it('serializes teardown and honors the newest mode even when it matches the old snapshot', async () => {
    vi.useFakeTimers();
    const { disconnect } = fixture();
    expect(await controller.runStep('discover')).toBe(true);
    disconnect.mockImplementationOnce(() => new Promise(resolve => setTimeout(resolve, 50)));
    const modes: AppMode[] = [];
    controller.subscribe(() => modes.push(controller.getSnapshot().mode));
    const first = controller.setMode('OFFLINE_REPLAY');
    await vi.advanceTimersByTimeAsync(0);
    expect(disconnect).toHaveBeenCalledOnce();
    const latest = controller.setMode('LIVE_NYM');
    await vi.advanceTimersByTimeAsync(49);
    expect(controller.getSnapshot().busy).toBe('reset');
    await vi.advanceTimersByTimeAsync(1);
    expect(await Promise.all([first, latest])).toEqual([false, true]);
    expect(modes).not.toContain('OFFLINE_REPLAY');
    expect(controller.getSnapshot()).toMatchObject({ mode: 'LIVE_NYM', events: [], busy: null });
  });

  it('drops a delayed live baseline result without releasing the next demo lock', async () => {
    vi.useFakeTimers();
    fixture();
    vi.stubGlobal('fetch', () => new Promise(resolve =>
      setTimeout(() => resolve(Response.json({ ip: '203.0.113.77' })), 100)));
    const stale = controller.runDirectBaselineLive();
    await controller.reset('OFFLINE_REPLAY');
    const demo = controller.runFullDemo();
    await vi.advanceTimersByTimeAsync(0);
    const fresh = controller.getSnapshot();
    await vi.advanceTimersByTimeAsync(100);
    expect(await stale).toBe(false);
    expect(controller.getSnapshot()).toBe(fresh);
    expect(fresh.busy).toBe('demo');
    await controller.reset('LIVE_NYM');
    const empty = controller.getSnapshot();
    await vi.runAllTimersAsync();
    await demo;
    expect(controller.getSnapshot()).toBe(empty);
  });

  it('reports FAILED immediately when Nym setup rejects', async () => {
    const { setup } = fixture();
    setup.mockRejectedValueOnce(new Error('Setup unavailable'));
    expect(await controller.runStep('discover')).toBe(false);
    expect(controller.getSnapshot()).toMatchObject({
      busy: null, tunnel: { phase: 'FAILED' }, outcome: { verdict: 'UNVERIFIED' }, events: [],
    });
  });

  it('discards the historical lookup and all pending transaction state on reset', async () => {
    vi.useFakeTimers();
    const { replies, rpc } = fixture();
    replies.receipt = new Promise(resolve => setTimeout(() => resolve(receipt), 100));
    const signing = controller.runStep('sign');
    await vi.advanceTimersByTimeAsync(0);
    expect(rpc.at(-1)?.method).toBe('eth_getTransactionReceipt');
    expect(controller.getSnapshot().tx.txState).toBe('SIGNED_LOCAL');
    await controller.reset();
    const empty = controller.getSnapshot();
    await vi.advanceTimersByTimeAsync(100);
    expect(await signing).toBe(false);
    expect(controller.getSnapshot()).toBe(empty);
    expect(empty).toMatchObject({
      tx: { txState: 'IDLE' }, verifiedHistoricalTx: null, rawTx: null, events: [], outcome: null, busy: null,
    });
  });
});

describe('live evidence', () => {
  it('keeps the unbroadcast hash and the historical CLI receipt on distinct records and sessions', async () => {
    const { rpc } = fixture();
    expect(await controller.runStep('sign')).toBe(true);
    const { tx, rawTx, verifiedHistoricalTx } = controller.getSnapshot();
    expect(tx).toMatchObject({
      txState: 'SIGNED_LOCAL', precomputedHash: keccak256(rawTx as Hex), blockNumber: null, sessionId: 1,
    });
    expect(tx.precomputedHash).not.toBe(hash);
    expect(verifiedHistoricalTx).toEqual({
      hash, blockNumber: 151825195, status: '0x1', sessionId: 2, verifiedAtMs: expect.any(Number),
    });
    expect(rpc).toEqual([{ method: 'eth_getTransactionReceipt', params: [hash] }]);
  });

  it.each([
    ['null', null], ['reverted', { ...receipt, status: '0x0' }],
    ['wrong hash', { ...receipt, transactionHash: '0x' + '00'.repeat(32) }],
    ['missing block', { ...receipt, blockNumber: undefined }],
  ])('clears historical evidence and fails closed on a %s receipt', async (_, invalid) => {
    const { replies } = fixture();
    controller.setSimulateTimeout(false);
    expect(await controller.runStep('sign')).toBe(true);
    replies.receipt = invalid;
    expect(await controller.runStep('sign')).toBe(false);
    expect(controller.getSnapshot()).toMatchObject({
      tx: { txState: 'SIGNED_LOCAL', blockNumber: null }, verifiedHistoricalTx: null, outcome: { verdict: 'UNVERIFIED' },
    });
  });

  it('scopes card, quote and observer reads to the same run and excludes unrelated traffic', async () => {
    const { app, honeypotOrigin, urls, replies } = fixture();
    await app.fetch(new Request(honeypotOrigin + '/pixel.png?mode=NYM_PROTECTED'));
    expect(await controller.runStep('discover')).toBe(true);
    expect(await controller.runStep('a2a')).toBe(true);
    const evidence = urls.filter(u => u.pathname !== '/echo');
    expect(evidence.map(u => u.pathname)).toEqual(['/agent-card.json', '/observer/events', '/a2a', '/observer/events']);
    const runId = evidence[0]!.searchParams.get('runId');
    expect(runId).toBeTruthy();
    expect(evidence[0]!.searchParams.get('v')).toBe('2');
    expect(evidence.every(u => u.searchParams.get('runId') === runId)).toBe(true);
    expect(controller.getSnapshot().observations).toMatchObject([
      { sessionId: 1, method: 'GET', endpoint: '/agent-card.json' },
      { sessionId: 1, method: 'POST', endpoint: '/a2a' },
    ]);
    expect(await controller.runStep('kill')).toBe(true);
    expect(await controller.runStep('a2a')).toBe(true);
    const rotated = urls.at(-1)!.searchParams.get('runId');
    expect(rotated).toBeTruthy();
    expect(rotated).not.toBe(runId);
    expect(controller.getSnapshot().observations.at(-1)).toMatchObject({ sessionId: 2, endpoint: '/a2a' });
    replies.badQuote = true;
    expect(await controller.runStep('a2a')).toBe(false);
    expect(controller.getSnapshot()).toMatchObject({ outcome: { verdict: 'UNVERIFIED' } });
  });

  it('never sends the direct run ID through Nym, including after rotation', async () => {
    const { direct, nymRequests, urls } = fixture();
    expect(await controller.runDirectBaselineLive()).toBe(true);
    const id = controller.getSnapshot().directRunId!;
    expect(id).toBeTruthy();
    expect(new URL(direct.mock.calls.at(-1)![0]).searchParams.get('runId')).toBe(id);
    expect(nymRequests).toEqual([]);
    for (const step of ['discover', 'a2a', 'kill', 'discover'] as const) {
      expect(await controller.runStep(step)).toBe(true);
    }
    const buckets = urls.filter(u => u.pathname === '/observer/events').map(u => u.searchParams.get('runId'));
    expect(new Set(buckets).size).toBe(2);
    expect(buckets.every(Boolean)).toBe(true);
    expect(nymRequests.join(' ')).not.toContain(id);
    expect(direct).toHaveBeenCalledTimes(4);
  });

  it('counts an untagged pixel against the protected bucket and keeps direct evidence separate', async () => {
    const { app, direct: directFetch, urls, setup } = fixture();
    expect(await controller.runDirectBaselineLive()).toBe(true);
    const directUrls = directFetch.mock.calls.map(([url]) => new URL(url));
    expect(directUrls.map(u => u.pathname)).toEqual(['/echo', '/agent-card.json', '/pixel.png', '/observer/events']);
    expect(setup).not.toHaveBeenCalled();
    expect(controller.getSnapshot().directObserverStatus).toBe('OK');
    expect(await controller.runStep('discover')).toBe(true);
    const { observations, card } = controller.getSnapshot();
    const nym = observations.find(o => o.mode === 'NYM_PROTECTED')!;
    const direct = observations.find(o => o.mode === 'DIRECT_BASELINE')!;
    expect(nym.runId).toBeTruthy();
    expect(direct.runId).not.toBe(nym.runId);
    expect(directUrls.at(-1)!.searchParams.get('runId')).toBe(direct.runId);
    expect(urls.some(url => url.href.includes(direct.runId!))).toBe(false);
    expect(await controller.runDirectBaselineLive()).toBe(false);
    const pixel = card!.neutralizedAssets[0]!.url;
    expect(new URL(pixel).searchParams.get('runId')).toBe(nym.runId);
    await app.fetch(new Request(pixel));
    expect(await controller.runStep('a2a')).toBe(true);
    const hits = controller.getSnapshot().observations.filter(o => o.trackingPixelHit);
    expect(hits.sort((a, b) => a.sessionId - b.sessionId)).toMatchObject([
      { mode: 'DIRECT_BASELINE', sessionId: 0, runId: direct.runId },
      { mode: 'DIRECT_BASELINE', sessionId: 1, runId: nym.runId },
    ]);
  });

  it.each(['foreign', 'missing'] as const)('rejects observer evidence with a %s runId', async observerId => {
    const { replies } = fixture();
    expect(await controller.runStep('discover')).toBe(true);
    expect(controller.getSnapshot().observations).toHaveLength(1);
    replies.observerId = observerId;
    expect(await controller.runStep('discover')).toBe(true);
    expect(controller.getSnapshot().observations).toHaveLength(1);
    expect(controller.getSnapshot().observerStatus).toBe('UNAVAILABLE');
  });

  it('requires consent for the live demo and runs step 1 entirely through Nym', async () => {
    const { direct, setup, urls } = fixture();
    await controller.runFullDemo();
    expect(setup).not.toHaveBeenCalled();
    expect(await controller.runStep('discover')).toBe(true);
    expect(direct).not.toHaveBeenCalled();
    expect(urls.map(u => u.pathname)).toEqual(['/echo', '/agent-card.json', '/observer/events']);
  });

  it('aborts direct requests on reset without reporting stale results', async () => {
    const { direct } = fixture();
    direct.mockImplementationOnce((_url, init) => new Promise((_, reject) => {
      init.signal!.addEventListener('abort', () => reject(init.signal!.reason));
    }));
    const pending = controller.runDirectBaselineLive();
    await controller.reset();
    expect(direct.mock.calls[0]![1].signal?.aborted).toBe(true);
    expect(await pending).toBe(false);
    expect(controller.getSnapshot().events).toEqual([]);
  });

  it('keeps a failed direct log read in the inventory without sending the run ID through Nym', async () => {
    const { direct, urls } = fixture();
    const appFetch = direct.getMockImplementation()!;
    direct.mockImplementation((url, init) => new URL(url).pathname === '/observer/events'
      ? Promise.resolve(new Response(null, { status: 503 }))
      : appFetch(url, init));
    expect(await controller.runDirectBaselineLive()).toBe(false);
    const { directObserverStatus, directRunId, events } = controller.getSnapshot();
    expect(directObserverStatus).toBe('UNAVAILABLE');
    expect(events.at(-1)).toMatchObject({ sessionId: 0, path: '/observer/events', verdict: 'UNVERIFIED' });
    expect(await controller.runStep('discover')).toBe(true);
    expect(urls.some(url => url.href.includes(directRunId!))).toBe(false);
  });

  it('preserves a prior protected hit, claimed mode and redaction across another live demo', async () => {
    vi.useFakeTimers();
    const { app } = fixture();
    expect(await controller.runStep('discover')).toBe(true);
    await app.fetch(new Request(controller.getSnapshot().card!.neutralizedAssets[0]!.url));
    expect(await controller.runStep('a2a')).toBe(true);
    const pixel = controller.getSnapshot().observations.find(o => o.trackingPixelHit)!;
    const demo = controller.runFullDemo('LIVE_NYM', { directBaseline: true });
    await vi.advanceTimersByTimeAsync(3000);
    await demo;
    const snap = controller.getSnapshot();
    expect(snap.stepInfo.kill?.at).toBeDefined();
    expect(snap.observations).toContain(pixel);
    expect(pixel).toMatchObject({ sessionId: 1, mode: 'DIRECT_BASELINE' });
    expect(exportMarkdownReport(snap, 'fixture')).toContain('/pixel.png fetch | FAILED');
    const json = exportJsonProof(snap, 'fixture');
    expect(json).not.toContain(snap.directEchoIp!);
    expect(JSON.parse(json).hostileServerObservations).toContainEqual(pixel);
    await controller.reset();
    expect(controller.getSnapshot().observations).toEqual([]);
  });

  it('retains a protected-bucket pixel hit and FAILED verdict through observer HTTP 503 until reset', async () => {
    const { app, replies } = fixture();
    const pixelResult = () => buildReportPayload(controller.getSnapshot(), 'fixture').bypassProbes.find(p => p.id === 'pixel');
    expect(await controller.runStep('discover')).toBe(true);
    expect(pixelResult()?.result).toBe('BLOCKED');
    await app.fetch(new Request(controller.getSnapshot().card!.neutralizedAssets[0]!.url));
    expect(await controller.runStep('a2a')).toBe(true);
    const evidence = controller.getSnapshot().observations;
    expect(evidence).toHaveLength(3);
    expect(evidence.find(o => o.trackingPixelHit)).toMatchObject({ sessionId: 1, mode: 'DIRECT_BASELINE' });
    expect(pixelResult()).toMatchObject({ result: 'FAILED', bytesOut: null });
    replies.observerOutage = true;
    expect(await controller.runStep('a2a')).toBe(true);
    expect(controller.getSnapshot()).toMatchObject({ observerStatus: 'UNAVAILABLE', observations: evidence });
    expect(pixelResult()?.result).toBe('FAILED');
    replies.observerOutage = false;
    expect(await controller.runStep('a2a')).toBe(true);
    expect(controller.getSnapshot().observations).toHaveLength(5);
    expect(controller.getSnapshot().observerStatus).toBe('OK');
    expect(pixelResult()?.result).toBe('FAILED');
    await controller.setMode('OFFLINE_REPLAY');
    expect(controller.getSnapshot().observations).not.toContain(evidence[0]);
    await controller.setMode('LIVE_NYM');
    expect(pixelResult()?.result).toBe('FAILED');
    await controller.reset();
    expect(controller.getSnapshot()).toMatchObject({ observations: [], observerStatus: 'IDLE' });
    expect(pixelResult()?.result).toBe('NOT_RUN');
  });

  it('deduplicates immutable IDs only within the same run', async () => {
    fixture();
    expect(await controller.runStep('discover')).toBe(true);
    const row = controller.getSnapshot().observations[0]!;
    const original = { ...row, trackingPixelHit: true };
    const other = { ...row, runId: 'another-run' };
    expect(mergeObservations([original], [row, other, other])).toEqual([original, other]);
  });

  it.each(['failed', 'invalid', 'unavailable'] as const)(
    'keeps a verified tunnel-down block separate from a %s post-rotation echo', async echoFailure => {
      const { replies } = fixture();
      expect(await controller.runStep('discover')).toBe(true);
      replies.echoFailure = echoFailure;
      expect(await controller.runStep('kill')).toBe(false);
      expect(controller.getSnapshot()).toMatchObject({
        tunnelDownBlocked: true, rotationVerified: false, nymEchoIp: null,
        tunnel: { phase: echoFailure === 'failed' ? 'FAILED' : 'READY', sessionId: 2 },
        stepInfo: { kill: { error: expect.stringContaining('echo') } },
        outcome: { verdict: 'UNVERIFIED', title: 'rotationFailed' },
      });
      expect(controller.getSnapshot().stepInfo.kill?.at).toBeUndefined();
    },
  );

  it('invalidates step 2 immediately when a rediscovery fails', async () => {
    const { replies, urls } = fixture();
    expect(await controller.runStep('discover')).toBe(true);
    expect(await controller.runStep('a2a')).toBe(true);
    replies.badCard = true;
    const pending = controller.runStep('discover');
    expect(controller.getSnapshot().card).toBeNull();
    expect(controller.getSnapshot().stepInfo.a2a).toBeUndefined();
    expect(await pending).toBe(false);
    expect(await controller.runStep('a2a')).toBe(false);
    expect(urls.filter(u => u.pathname === '/a2a')).toHaveLength(1);
  });

  it('publishes the first keepalive timestamp as soon as its probe completes', async () => {
    vi.useFakeTimers();
    fixture();
    expect(await controller.runStep('discover')).toBe(true);
    const start = controller.getSnapshot().tunnel;
    expect(start.lastKeepaliveAt).toBeNull();
    await vi.advanceTimersByTimeAsync(start.keepaliveIntervalSec * 1000);
    expect(controller.getSnapshot().tunnel.lastKeepaliveAt).toBe(Date.now());
  });
});
