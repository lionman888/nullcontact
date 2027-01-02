import { EventEmitter } from 'node:events';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { createServer, Socket } from 'node:net';
import { join, resolve } from 'node:path';
import tls from 'node:tls';
import { createHoneypotApp } from '@nullcontact/honeypot';
import { ERC8004_IDENTITY_REGISTRY_ABI, NullContactTransport } from '@nullcontact/transport';
import { decodeFunctionData, encodeAbiParameters } from 'viem';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { verifyBenchmark } from '../src/benchmarkProof.js';
import type { Evidence } from '../src/window.js';
import { verifyFleet } from '../src/fleetProof.js';
import { checkRedaction, row, rows } from '../src/proofChecks.js';
import { checkLinks, readArchive, verifyProofs } from '../src/verifyProofs.js';
import { checkReceipt, verifyHostile, verifyWrites } from '../src/writeProof.js';
import { flows, profiles, type BenchmarkWindow } from '../src/benchmark.js';
import { echoes, publicJson, readConfig, sdkVersions } from '../src/config.js';
import { localChecks, type GateResult } from '../src/gate.js';
import { directoryOrigin, gatewayPath, readGatewayDirectory } from '../src/gatewayDirectory.js';
import {
  buildRoutingReport, renderMarkdown, summarizeFlow, summarizeProfile, writeReport,
  type ReportEvidence,
} from '../src/routingReport.js';
import { SocketAudit, type SocketObservation } from '../src/socketAudit.js';
import {
  checkSoakChain, readSoakObserver, runProbe, unavailableObserver, verifySoakEvidence,
} from '../src/soakEvidence.js';

const socket: SocketObservation = {
  timestampMs: 1, transport: 'TLS', host: 'gateway.example', servername: 'gateway.example',
  port: 9001, classification: 'NYM_ENTRY_OR_DIRECTORY', basis: 'DIRECTORY_WSS',
  connected: true, remoteAddress: '203.0.113.123',
};

const directory: SocketObservation = {
  ...socket, host: 'validator.nymtech.net', servername: 'validator.nymtech.net',
  port: 443, basis: 'SDK_DIRECTORY',
};

function fixture(): ReportEvidence {
  const gate: GateResult = {
    failures: [], sockets: [socket], events: [], bootstrapMs: 99,
    probes: [
      ...(['DISALLOWED_DESTINATION', 'OVERSIZED_PAYLOAD', 'PRIVACY_DOWNGRADE',
        'TUNNEL_DOWN', 'REDIRECT'] as const).map(kind => ({
        scope: 'LIVE' as const, kind, verdict: 'BLOCKED' as const, bytesOut: 0, reason: 'Fixture',
      })),
      { scope: 'LOCAL_IN_MEMORY', kind: 'REDIRECT', verdict: 'BLOCKED', bytesOut: 0, reason: 'Fixture' },
    ],
    echoes: echoes.map(service => ({
      service, direct: '203.0.113.22', nym: '198.51.100.42',
    })),
    local: { scope: 'LOCAL_IN_MEMORY', passed: true, intercepted: 2, pixelHits: 0 },
    dns: '192.0.2.8', chainId: '0x61', blockNumber: '0x23', registry: null,
    httpsCheck: 'HONEYPOT_CARD_AND_A2A',
  };
  const windows = flows.flatMap(flow => profiles.map((profile): BenchmarkWindow => ({
    flow, profile, errors: [], events: [], sockets: profile.startsWith('nym') ? [socket] : [],
    timings: [profile.endsWith('Cold') ? 100 : 2],
  })));
  return { gate, windows };
}

describe('Cold and warm measurements', () => {
  it('uses paired samples, nearest rank, and counts timeouts as failures', () => {
    const { row, groups } = summarizeFlow('Test', {
      directCold: [91, 81, 100], directWarm: [4, 2, 3],
      nymCold: [1000, 900, 1100], nymWarm: [15, null, 5],
    });
    expect(groups.directCold).toMatchObject({ p50Ms: 91, p95Ms: 100, failures: 0 });
    expect(groups.directWarm).toMatchObject({ p50Ms: 3, p95Ms: 4 });
    expect(groups.nymCold).toMatchObject({ p50Ms: 1000, p95Ms: 1100 });
    expect(groups.nymWarm).toMatchObject({ p50Ms: 5, p95Ms: 15, failures: 1 });
    expect(groups.nymWarm.failureRatePct).toBeCloseTo(100 / 3);
    expect(row.samples).toBe(3);
    expect(row.directP50Ms).toBe(3);
    expect(row.failureRatePct).toBeCloseTo(100 / 12);
  });

  it('never substitutes zero for missing observations', () => {
    expect(() => summarizeProfile([null])).toThrow(/successful/);
    expect(() => summarizeFlow('Bad pairs', {
      directCold: [1], directWarm: [2, 3], nymCold: [4], nymWarm: [5],
    })).toThrow(/Unbalanced/);
  });
});

describe('Report evidence', () => {
  it('reports gate-only evidence without inventing missing public server timings', () => {
    const { gate } = fixture();
    gate.httpsCheck = 'INERT_IPIFY_JSON';
    gate.probes = gate.probes.filter(probe => probe.scope !== 'LIVE' || probe.kind !== 'REDIRECT');
    const report = buildRoutingReport({ gate, windows: [] });
    expect(report.status).toBe('GATE_ONLY');
    expect(report.benchmarks).toEqual([]);
    expect(renderMarkdown(report)).toContain('No latency benchmarks were collected');
    gate.chainId = '0x1';
    expect(() => buildRoutingReport({ gate, windows: [] })).toThrow(/BSC Testnet/);
  });

  it('renders three paired flows and masks IPs in both output files', async () => {
    const directory = await mkdtemp(join(import.meta.dirname, 'output-'));
    try {
      const evidence = fixture();
      const report = buildRoutingReport(evidence);
      expect(report.benchmarks).toHaveLength(3);
      expect(renderMarkdown(report)).toContain('| Cold | 1 | 100.00 |');
      expect(renderMarkdown(report)).toContain('| Warm | 1 | 2.00 |');
      expect(await writeReport(directory, evidence)).toBe('PASSED');
      const json = await readFile(join(directory, 'proof.json'), 'utf8');
      const md = await readFile(join(directory, 'ROUTING-REPORT.md'), 'utf8');
      expect(json + md).not.toMatch(/203\.0\.113\.22|198\.51\.100\.42|192\.0\.2\.8|203\.0\.113\.123/);
      expect(JSON.parse(json).gate.sockets[0].remoteAddress).toBe('203.0.x.x');
      expect(JSON.parse(json)).toMatchObject({
        directEchoIp: '203.0.x.x', nymEchoIp: '198.51.x.x', audit: { unexpected: 0 },
      });
      expect(md).toContain('203.0.x.x');
      expect(md).toContain('[proof.json](proof.json)');
      expect(md).toContain('0 unexpected clearnet socket observations');
      expect(md).toContain('net.Socket.prototype.connect / tls.connect');
      evidence.gate.sockets = [{ ...socket, classification: 'UNEXPECTED_CLEARNET' }];
      expect(await writeReport(directory, evidence)).toBe('FAILED');
      const failure = JSON.parse(await readFile(join(directory, 'proof.json'), 'utf8'));
      expect(failure.status).toBe('FAILED');
      expect(failure.gate.sockets[0].classification).toBe('UNEXPECTED_CLEARNET');
      expect(failure.benchmarks).toBeUndefined();
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

  it('redacts addresses in diagnostics and nested arrays unless explicitly disabled', () => {
    const records = [{ note: 'Port 10.20.30.40:443 via [2001:db8:1234::abcd]' }, '2001:db8::a', '[2001:db8::]:9001'];
    expect(publicJson(records, true)).not.toMatch(/30\.40|abcd|db8::/);
    expect(JSON.parse(publicJson(records, false))).toEqual(records);
  });

  it('reads installed versions, validates flags, rejects unsafe endpoints', () => {
    expect(sdkVersions()).toEqual({
      '@nymproject/mix-dns': '0.3.7', '@nymproject/mix-tunnel': '0.3.7',
      '@nymproject/mix-fetch': '3.1.2', '@nymproject/mix-websocket': '0.3.7',
    });
    expect(readConfig([], {})).toMatchObject({ samples: 20, redact: true, config: { agentId: '1' } });
    expect(readConfig(['--samples', '3', '--no-redact-ip', '--agent-id', '9'], {}))
      .toMatchObject({ samples: 3, redact: false, config: { agentId: '9' } });
    expect(() => readConfig(['--samples', '0'], {})).toThrow();
    expect(readConfig(['--samples', '200'], {})).toMatchObject({ samples: 200 });
    expect(() => readConfig(['--samples', '201'], {})).toThrow(/sample count/);
    expect(() => readConfig(['--samples', '100000000'], {})).toThrow(/sample count/);
    expect(() => readConfig(['--honeypot-url', 'https://127.0.0.1'], {})).toThrow();
    expect(() => readConfig([], { BSC_TESTNET_RPC_URL: 'http://outside.example' })).toThrow();
  });

  it('uses a distinct report subdirectory unless --out-dir is explicit', () => {
    const first = readConfig([], {}).outDir;
    expect(first.startsWith(resolve('reports/runs') + '/')).toBe(true);
    expect(first).not.toBe(readConfig([], {}).outDir);
    expect(readConfig(['--out-dir', 'custom'], {}).outDir).toBe(resolve('custom'));
    expect(() => readConfig(['--honeypot-url', 'https://demo.invalid/api'], {})).toThrow(/origin/);
  });

  it('passes smoke CLI targets to the gate and redacts both JSON and table by default', async () => {
    const registry = '0x8004A818BFB912233c491871b3d84c89A494BD9e';
    const honeypot = 'https://honeypot.example';
    const isolated = vi.fn().mockResolvedValue(fixture().gate);
    const exit = vi.fn();
    let output = '';
    vi.doMock('../src/jobs.js', () => ({ isolated }));
    vi.stubGlobal('process', {
      env: {}, exit,
      argv: ['node', 'smoke.js', '--registry', registry, '--agent-id', '3535', '--honeypot-url', honeypot],
      stdout: { write(text: string, done: () => void) { output += text; done(); } },
    });
    try {
      await import('../src/smoke.js');
    } finally {
      vi.unstubAllGlobals();
      vi.doUnmock('../src/jobs.js');
    }
    expect(exit).toHaveBeenCalledWith(0);
    expect(isolated).toHaveBeenCalledWith({
      type: 'gate', config: expect.objectContaining({ registry, agentId: '3535', honeypot }),
    });
    expect(output).toContain('203.0.x.x / 198.51.x.x');
    expect(output).not.toMatch(/203\.0\.113\.22|198\.51\.100\.42|192\.0\.2\.8|203\.0\.113\.123/);
  });

  it('keeps fixture requests separate from the live inventory', async () => {
    const { gate } = fixture();
    gate.local = { scope: 'LOCAL_IN_MEMORY', passed: false, intercepted: 0, pixelHits: null };
    await localChecks(gate);
    expect(gate.local).toMatchObject({ passed: true, pixelHits: 0, intercepted: 2 });
    expect(gate.probes.at(-1)).toMatchObject({
      kind: 'REDIRECT', scope: 'LOCAL_IN_MEMORY', verdict: 'BLOCKED', bytesOut: 0,
    });
    expect(gate.events).toEqual([]);
  });

  it('fails closed on incomplete or contradictory gate evidence', () => {
    const cases: Array<(gate: GateResult) => void> = [
      gate => { gate.chainId = '0x38'; },
      gate => { gate.blockNumber = '0x0'; },
      gate => { gate.local.passed = false; },
      gate => { gate.probes[0]!.bytesOut = 1; },
      gate => { gate.probes[1]!.verdict = 'UNVERIFIED'; },
      gate => { gate.probes.splice(0, 1); },
      gate => { gate.echoes[0]!.nym = gate.echoes[0]!.direct; },
      gate => { gate.echoes[1]!.nym = '198.51.100.1'; },
      gate => { gate.sockets = []; },
      gate => { gate.sockets = [directory]; },
      gate => { gate.sockets = [{ ...socket, connected: false }]; },
    ];
    for (const alter of cases) {
      const evidence = fixture();
      alter(evidence.gate);
      expect(() => buildRoutingReport(evidence)).toThrow();
    }
  });

  it('rejects a directory-only protected benchmark even with a verified gate', () => {
    const evidence = fixture();
    evidence.windows.find(window => window.profile === 'nymWarm')!.sockets = [directory];
    expect(() => buildRoutingReport(evidence)).toThrow(/audit/);
  });
});

describe('Soak evidence', () => {
  const runId = 'soak-test';
  const card = { id: 'c1', mode: 'NYM_PROTECTED', method: 'GET', endpoint: '/agent-card.json', trackingPixelHit: false };
  const a2a = { ...card, id: 'a1', endpoint: '/a2a', method: 'POST' };
  const expected = { cards: 1, a2a: 1 };
  const complete = { runId, observations: [card, a2a] };
  const session = {
    bootstrapOk: true, finalA2aOk: true,
    echo: {
      dualEchoAgreed: true, differentFromDirect: true, differentFromSession1: true,
      ipifyRedacted: '192.0.x.x', icanhazipRedacted: '192.0.x.x', exitIpRedacted: '192.0.x.x',
      exitIpFingerprint: 'exit2', error: null,
    },
    observer: readSoakObserver(complete, runId, expected),
  };

  it('deduplicates identical observations and reconciles protected card and A2A operations', () => {
    const parsed = readSoakObserver({
      runId, observations: [card, a2a, { ...card }],
      summary: { nymCount: 2, nymPixelHits: 0, directCount: 0, directPixelHits: 0 },
    }, runId, expected);
    expect(parsed).toMatchObject({
      fetchedOk: true, coverage: 'COMPLETE', nymRequests: 2,
      endpointCounts: { '/agent-card.json': 1, '/a2a': 1 },
    });
    expect(verifySoakEvidence(true, { ...session, observer: parsed }).zeroPixelVerified).toBe(true);
    expect(() => readSoakObserver({ ...complete, summary: { nymCount: 1 } }, runId, expected)).toThrow(/summary/);
    expect(() => readSoakObserver({
      runId, observations: [card, { ...a2a, id: card.id }],
    }, runId, expected)).toThrow(/Conflicting/);
  });

  it('requires a matching run, even in legacy mode when an ID is present', () => {
    const legacy = { observations: complete.observations };
    expect(() => readSoakObserver(legacy, runId, expected)).toThrow(/runId/);
    expect(readSoakObserver(legacy, runId, expected, false).coverage).toBe('PARTIAL');
    expect(() => readSoakObserver(complete, 'unrelated', expected, false)).toThrow(/runId/);
    expect(() => readSoakObserver(complete, 'unrelated', expected)).toThrow(/runId/);
    expect(() => readSoakObserver(complete, runId, { cards: -1, a2a: 1 })).toThrow(/counts/);
  });

  it.each([
    { ...card, runId: 'another-run' }, { ...card, id: '' }, { ...card, id: undefined },
    { ...card, method: undefined }, { ...card, method: 'POST' }, { ...a2a, method: 'GET' },
    { ...card, endpoint: '/other' }, { ...card, trackingPixelHit: true },
    { ...card, endpoint: '/pixel.png', method: 'POST', trackingPixelHit: true },
  ])('rejects malformed observer row %j', row => {
    expect(() => readSoakObserver({ runId, observations: [row] }, runId, expected)).toThrow(/row/);
  });

  it('preserves missing evidence and never credits incomplete or A2A-only coverage', () => {
    const missing = unavailableObserver(expected, 'Offline');
    expect(missing).toMatchObject({ coverage: 'UNAVAILABLE', nymRequests: null, nymPixelHits: null });
    expect(verifySoakEvidence(true, { ...session, observer: missing }).zeroPixelVerified).toBe(false);
    for (const observations of [[], [card], [a2a], [card, { ...a2a, mode: 'DIRECT_BASELINE' }],
      [card, a2a, { ...card, id: 'c2' }]]) {
      const observer = readSoakObserver({ runId, observations }, runId, expected);
      expect(observer.coverage).toBe('PARTIAL');
      expect(verifySoakEvidence(true, { ...session, observer }).zeroPixelVerified).toBe(false);
    }
    const onlyFinal = readSoakObserver({ runId, observations: [a2a] }, runId, { cards: 0, a2a: 1 });
    expect(onlyFinal.coverage).toBe('PARTIAL');
    expect(verifySoakEvidence(true, {
      ...session, observer: { ...onlyFinal, coverage: 'COMPLETE' },
    }).zeroPixelVerified).toBe(false);
    expect(verifySoakEvidence(true, { ...session, observer: onlyFinal }).zeroPixelVerified).toBe(false);
  });

  it.each(['NYM_PROTECTED', 'DIRECT_BASELINE'])('rejects a %s pixel hit', mode => {
    const observer = readSoakObserver({
      runId, observations: [card, a2a, { ...card, id: 'p1', mode, endpoint: '/pixel.png', trackingPixelHit: true }],
    }, runId, expected);
    expect(verifySoakEvidence(true, { ...session, observer }).zeroPixelVerified).toBe(false);
  });

  it('verifies the chain reported by the protected RPC and retains the wrong chain ID', async () => {
    const rpcUrl = 'https://rpc.example';
    const guardedJsonRpc = vi.fn().mockResolvedValueOnce('0x61').mockResolvedValueOnce('0x1')
      .mockResolvedValueOnce(97).mockRejectedValueOnce(new Error('Down'));
    expect(await checkSoakChain({ guardedJsonRpc }, rpcUrl)).toEqual({ chainId: 97, chainIdError: null });
    expect(guardedJsonRpc).toHaveBeenCalledWith(rpcUrl, { method: 'eth_chainId' }, { flowStage: 'DISCOVER' });
    expect(await checkSoakChain({ guardedJsonRpc }, rpcUrl)).toMatchObject({ chainId: 1, chainIdError: expect.any(String) });
    expect(await checkSoakChain({ guardedJsonRpc }, rpcUrl)).toMatchObject({ chainId: null, chainIdError: 'Malformed eth_chainId' });
    expect(await checkSoakChain({ guardedJsonRpc }, rpcUrl)).toEqual({ chainId: null, chainIdError: 'Down' });
  });

  it('reports zero bytes only for proven pre-dispatch blocks', async () => {
    const url = 'https://fixture.example/redirect';
    const mixFetch = vi.fn().mockResolvedValueOnce(new Response(null, { status: 302 }))
      .mockRejectedValueOnce(new Error('backend interrupted'));
    const transport = new NullContactTransport({
      allowedHosts: ['fixture.example'],
      backendFactory: () => ({
        async setupMixTunnel() {}, async disconnectMixTunnel() {},
        async getTunnelState() { return { state: 'ready' }; },
        mixFetch, async mixDNS() { throw new Error('Unexpected DNS'); },
        createWebSocket() { throw new Error('Unexpected socket'); },
      }),
    });
    await transport.bootstrap();
    try {
      expect(await runProbe(transport, url, 'OVERSIZED_PAYLOAD')).toMatchObject({
        passed: true, verdict: 'BLOCKED', dispatch: 'PRE_DISPATCH_BLOCK', bytesOut: 0,
      });
      expect(await runProbe(transport, url, 'REDIRECT')).toMatchObject({
        passed: true, dispatch: 'REDIRECT_NOT_FOLLOWED', bytesOut: null,
      });
      expect(await runProbe(transport, url, 'REDIRECT')).toMatchObject({
        passed: false, verdict: 'ERROR', dispatch: 'AFTER_DISPATCH', bytesOut: null,
      });
      const unknown = { status: transport.status, probeBypass: vi.fn().mockRejectedValue(new Error('Unexpected')) };
      expect(await runProbe(unknown, url, 'REDIRECT')).toMatchObject({
        passed: false, verdict: 'ERROR', dispatch: 'UNKNOWN', bytesOut: null,
      });
    } finally {
      await transport.killTunnel();
    }
    expect(await runProbe(transport, url, 'OVERSIZED_PAYLOAD')).toMatchObject({
      passed: false, verdict: 'UNAVAILABLE', dispatch: 'PRECONDITION_UNAVAILABLE', bytesOut: null,
    });
    expect(await runProbe(transport, url, 'TUNNEL_DOWN')).toMatchObject({
      passed: true, verdict: 'BLOCKED', dispatch: 'PRE_DISPATCH_BLOCK', bytesOut: 0,
    });
    expect(mixFetch).toHaveBeenCalledTimes(2);
  });

  it('retains the first cancellation and probes health only after the single retry', async () => {
    const registry = '0x8004A818BFB912233c491871b3d84c89A494BD9e';
    const rpcUrl = 'https://rpc.example/';
    const honeypot = 'https://demo.example';
    const config = { registry, rpcUrl, honeypot, agentId: '1', entryHosts: [] };
    const app = createHoneypotApp();
    const calls: string[] = [];
    const transport = new NullContactTransport({
      allowedHosts: ['rpc.example', 'demo.example', ...echoes.map(url => new URL(url).hostname)],
      backendFactory: () => ({
        async setupMixTunnel() {}, async disconnectMixTunnel() {},
        async getTunnelState() { return { state: 'ready' }; },
        async mixDNS() { throw new Error('Unexpected DNS'); },
        createWebSocket() { throw new Error('Unexpected socket'); },
        async mixFetch(url, init) {
          const request = new Request(url, init);
          const { hostname, pathname } = new URL(url);
          if (hostname === 'api.ipify.org') return Response.json({ ip: '192.0.2.8' });
          if (hostname === 'icanhazip.com') return new Response('192.0.2.8');
          if (url === rpcUrl) {
            const { id, method, params } = await request.json();
            const reply = (result: string) => Response.json({ jsonrpc: '2.0', id, result });
            if (method === 'eth_chainId') return reply('0x61');
            const { functionName } = decodeFunctionData({ abi: ERC8004_IDENTITY_REGISTRY_ABI, data: params[0].data });
            return reply(functionName === 'ownerOf'
              ? encodeAbiParameters([{ type: 'address' }], [registry])
              : encodeAbiParameters([{ type: 'string' }], [honeypot + '/agent-card.json?v=2']));
          }
          calls.push(request.method + ' ' + pathname);
          if (pathname === '/a2a' && (await request.clone().json()).phase !== 'burst') {
            throw new Error('operation was canceled');
          }
          return app.fetch(request);
        },
      }),
    });
    const parentPort = { postMessage: vi.fn() };
    vi.doMock('node:worker_threads', () => ({
      parentPort,
      workerData: {
        phase: 'session1', config, runId, agentName: 'test', cycles: 1,
        idleSec: 0, postIdleHealth: true, rawDirectIp: null, fpSalt: 'fixture',
      },
    }));
    vi.doMock('../src/window.js', () => ({
      withNym: (_config: unknown, evidence: Evidence, action: (transport: NullContactTransport) => Promise<void>) => {
        transport.subscribe(event => evidence.events.push(event));
        return action(transport);
      },
    }));
    try {
      await import('../src/soakWorker.js');
      expect(parentPort.postMessage).toHaveBeenCalledWith(expect.objectContaining({
        chainId: 97, burstCycles: [expect.objectContaining({ ok: true, neutralizedAssets: 2 })],
        idleSoak: expect.objectContaining({
          postIdleDiscoverOk: true, postIdleA2aOk: false, postIdleA2aRetries: 1, survivedSameSession: false,
          error: 'a2a: operation was canceled', postIdleHealth: expect.objectContaining({ ok: true, httpStatus: 200 }),
        }),
      }));
      expect(parentPort.postMessage.mock.calls[0]![0].stalePoolRetries).toMatchObject([
        { firstError: 'operation was canceled', finalVerdict: 'UNVERIFIED', path: '/a2a' },
      ]);
      expect(calls).toEqual([
        'GET /agent-card.json', 'POST /a2a', 'GET /redirect-trap', 'POST /a2a', 'POST /a2a', 'HEAD /health',
      ]);
    } finally {
      vi.doUnmock('../src/window.js');
      vi.doUnmock('node:worker_threads');
      await transport.killTunnel();
    }
  });

  it('checkpoints Session 1, preserves both OFF events and fails closed on a Session 2 worker error', async () => {
    const directory = await mkdtemp(join(import.meta.dirname, 'checkpoint-'));
    const outputPath = join(directory, 'test-soak.json');
    let output = '';
    const exit = vi.fn();
    const first = {
      bootstrapOk: true, socketAudit: { totalAttempts: 1, unexpectedClearnetCount: 0 },
      idleSoak: { survivedSameSession: false, postIdleA2aOk: false },
      echo: { exitIpFingerprint: 'fixture' },
      burstCycles: [{ ok: true, inspectMs: 2 }, { ok: false, inspectMs: 3 }],
    };
    const jobs: unknown[] = [];
    class TestWorker extends EventEmitter {
      stdout = { resume() {} };
      stderr = { resume() {} };
      constructor(_url: URL, { workerData }: { workerData: { phase: string } }) {
        super();
        jobs.push(workerData);
        queueMicrotask(() => {
          if (workerData.phase === 'session1') this.emit('message', first);
          else this.emit('error', new Error('Session 2 stopped'));
        });
      }
      async terminate() {}
    }
    vi.doMock('node:worker_threads', () => ({ Worker: TestWorker }));
    vi.stubGlobal('fetch', vi.fn(async () => Response.json({ ip: '192.0.2.8' })));
    vi.stubGlobal('process', {
      env: {}, exit, version: process.version,
      argv: ['node', 'soak.js', '--out', outputPath, '--post-idle-health'],
      stderr: { write() {} },
      stdout: { write(text: string, done: () => void) { output += text; done(); } },
    });
    try {
      await import('../src/soak.js');
      expect(exit).toHaveBeenCalledWith(1);
      expect(jobs).toMatchObject([{ postIdleHealth: true }, { expected: { cards: 2, a2a: 1 } }]);
      expect(await readFile(outputPath, 'utf8')).toBe(output);
      expect(output).not.toContain('192.0.2.8');
      expect(JSON.parse(output)).toMatchObject({
        measurementStatus: 'INCOMPLETE', overallPassed: false, session1: first, session2: null,
        directBaseline: { events: [{ host: 'api.ipify.org' }, { host: 'ipinfo.io' }] },
        failure: 'Session 2 stopped',
      });
    } finally {
      vi.unstubAllGlobals();
      vi.doUnmock('node:worker_threads');
      await rm(directory, { recursive: true, force: true });
    }
  });

  it('requires dual echo agreement and an exit distinct from both prior exit and direct IP', () => {
    expect(verifySoakEvidence(true, session).rotationSucceeded).toBe(true);
    for (const key of ['dualEchoAgreed', 'differentFromSession1', 'differentFromDirect']) {
      const echo = { ...session.echo, [key]: false };
      expect(verifySoakEvidence(true, { ...session, echo }).rotationSucceeded).toBe(false);
    }
    expect(verifySoakEvidence(false, session).rotationSucceeded).toBe(false);
    expect(verifySoakEvidence(true, { ...session, finalA2aOk: false }).rotationSucceeded).toBe(false);
  });
});

describe('Socket audit', () => {
  const listener = createServer(connection => connection.destroy());
  let audit: SocketAudit | undefined;
  const trustedUrl = directoryOrigin + gatewayPath + '?page=0';
  const directoryBody = JSON.stringify({
    nodes: { data: [
      { supported_roles: { entry: true }, entry: { hostname: 'Gateway.Example.', wss_port: 9001 } },
      { supported_roles: { entry: true }, entry: { hostname: 'rpc.example', wss_port: 9001 } },
      { supported_roles: { entry: false }, entry: { hostname: 'exit.example', wss_port: 9001 } },
      { supported_roles: { entry: true }, entry: { hostname: 'bad.example', wss_port: 65536 } },
    ] },
  });

  function attempt(host: string, port: number, servername = host) {
    const client = new Socket();
    const options = {
      host, port, servername,
      lookup() { throw new Error('Test stopped before DNS'); },
    };
    try {
      expect(() => client.connect(options)).toThrow('Test stopped before DNS');
    } finally {
      client.destroy();
    }
  }

  function directoryResponse(url: string, redirected = false, body = directoryBody) {
    const response = new Response(body, { headers: { 'Content-Type': 'application/json' } });
    Object.defineProperties(response, { url: { value: url }, redirected: { value: redirected } });
    return response;
  }

  afterEach(() => {
    audit?.stop();
    if (listener.listening) listener.close();
  });

  async function localPort() {
    await new Promise<void>((resolve, reject) => {
      listener.once('error', reject);
      listener.listen(0, '127.0.0.1', resolve);
    });
    const address = listener.address();
    if (!address || typeof address === 'string') throw new Error('No local address');
    return address.port;
  }

  it('observes TCP and TLS, rejects protected hosts even if pinned, and restores both hooks', async () => {
    const tcpOriginal = Socket.prototype.connect;
    const tlsOriginal = tls.connect;
    const port = await localPort();
    audit = new SocketAudit({ protectedHosts: ['127.0.0.1'], entryHosts: ['127.0.0.1:' + port] });
    audit.start();
    expect(() => audit?.assertClean()).toThrow(/inconclusive/);
    expect(() => audit?.start()).toThrow(/already/);
    await new Promise<void>((resolve, reject) => {
      new Socket().connect(port, '127.0.0.1').once('close', () => resolve()).once('error', reject);
    });
    await new Promise<void>(resolve => {
      const client = tls.connect({ host: '127.0.0.1', port, servername: 'rpc.example' });
      client.once('error', () => { /* Plain TCP fixture closes without TLS negotiation. */ });
      client.once('close', () => resolve());
    });
    audit.stop();
    expect(audit.passed).toBe(false);
    expect(() => audit?.assertClean()).toThrow(/Unexpected clearnet/);
    expect(audit.observations).toContainEqual(expect.objectContaining({
      transport: 'TCP', host: '127.0.0.1', port, classification: 'UNEXPECTED_CLEARNET',
    }));
    expect(audit.observations).toContainEqual(expect.objectContaining({
      transport: 'TLS', servername: 'rpc.example', port, classification: 'UNEXPECTED_CLEARNET',
    }));
    expect(audit.diagnostics.protectedHostClearnetConnections).toBeGreaterThan(0);
    expect(audit.diagnostics.protectedHostClearnetAttempts).toBe(audit.observations.length);
    expect(JSON.stringify(audit.diagnostics)).not.toContain('127.0.0.1');
    expect(Socket.prototype.connect).toBe(tcpOriginal);
    expect(tls.connect).toBe(tlsOriginal);
  });

  it('counts unexpected observations by phase and protected SNI without changing trust', () => {
    let ready = false;
    audit = new SocketAudit({ protectedHosts: ['RPC.Example.'], tunnelPhase: () => ready ? 'READY' : 'BOOTSTRAPPING' });
    audit.start();
    audit.observations.push(socket);
    expect(audit.passed).toBe(true);
    attempt('unverified.example', 9001);
    expect(audit.passed).toBe(false);
    attempt('rpc.example', 443);
    attempt('unverified.example', 443, 'rpc.example');
    ready = true;
    attempt('unknown.example', 9001);
    expect(audit.diagnostics).toMatchObject({
      unexpectedClearnetCount: 4, protectedHostClearnetAttempts: 2, protectedHostClearnetConnections: 0,
      unverifiedGatewayHandshakeAttempts: 1, otherUnexpectedAttempts: 1,
    });
    expect(audit.diagnostics.observations[1]).toMatchObject({
      phase: 'BOOTSTRAPPING', destination: 'unverified.example', transport: 'TCP', port: 9001,
      basis: 'UNLISTED', connected: false, classification: 'UNEXPECTED_CLEARNET',
    });
    expect(audit.passed).toBe(false);
    expect(() => audit?.assertClean()).toThrow(/Unexpected clearnet/);
  });

  it('requires a gateway even when an SDK directory connection succeeded', () => {
    audit = new SocketAudit({ protectedHosts: [] });
    audit.observations.push(directory);
    expect(audit.passed).toBe(false);
    expect(() => audit?.assertClean()).toThrow(/gateway.*inconclusive/);
  });

  it('records actual connections and their remote address for an exact host:port pin', async () => {
    const port = await localPort();
    audit = new SocketAudit({ protectedHosts: [], entryHosts: ['127.0.0.1:' + port] });
    audit.start();
    await new Promise<void>((resolve, reject) => {
      new Socket().connect(port, '127.0.0.1').once('close', () => resolve()).once('error', reject);
    });
    audit.stop();
    expect(audit.observations[0]).toMatchObject({
      connected: true, remoteAddress: '127.0.0.1', basis: 'PINNED_ENTRY',
    });
    expect(audit.passed).toBe(true);
    expect(() => audit?.assertClean()).not.toThrow();
  });

  it('can verify a connected gateway against a later directory response', async () => {
    const port = await localPort();
    const target = { host: '127.0.0.1', servername: '127.0.0.1', port };
    audit = new SocketAudit({ protectedHosts: [] });
    audit.start();
    await new Promise<void>((resolve, reject) => {
      new Socket().connect(target).once('close', () => resolve()).once('error', reject);
    });
    expect(audit.passed).toBe(false);
    const body = JSON.stringify({ nodes: { data: [
      { supported_roles: { entry: true }, entry: { hostname: target.host, wss_port: port } },
    ] } });
    await directoryResponse(trustedUrl, false, body).arrayBuffer();
    expect(audit.observations[0]).toMatchObject({ basis: 'DIRECTORY_WSS', connected: true });
    expect(audit.passed).toBe(true);
  });

  it('freezes pending attempts when the observation window closes', async () => {
    const port = await localPort();
    audit = new SocketAudit({ protectedHosts: [], entryHosts: ['127.0.0.1:' + port] });
    audit.start();
    const connection = new Socket().connect(port, '127.0.0.1');
    audit.stop();
    await new Promise<void>((resolve, reject) => {
      connection.once('close', () => resolve()).once('error', reject);
    });
    expect(audit.observations[0]).toMatchObject({ connected: false, remoteAddress: null });
    expect(audit.passed).toBe(false);
  });

  it('rejects unknown names, wrong default ports and unconnected attempts', () => {
    audit = new SocketAudit({ protectedHosts: ['rpc.example'], entryHosts: ['gateway.example'] });
    audit.start();
    attempt('gateway.example', 9001);
    expect(audit.observations[0]).toMatchObject({ basis: 'PINNED_ENTRY', connected: false });
    expect(audit.passed).toBe(false);
    expect(() => audit?.assertClean()).toThrow(/inconclusive/);
    attempt('gateway.example', 9002);
    attempt('gateway.example.invalid', 9001);
    expect(audit.observations.slice(1).map(item => item.classification))
      .toEqual(['UNEXPECTED_CLEARNET', 'UNEXPECTED_CLEARNET']);
    expect(() => audit?.assertClean()).toThrow(/gateway.example:9002/);
  });

  it('never broadens a custom pin to a different port listed in the directory', async () => {
    audit = new SocketAudit({ protectedHosts: [], entryHosts: ['Gateway.Example.:9002'] });
    audit.start();
    attempt('gateway.example', 9002);
    attempt('gateway.example', 9001);
    await directoryResponse(trustedUrl).arrayBuffer();
    expect(audit.observations[0]?.basis).toBe('PINNED_ENTRY');
    expect(audit.observations[1]?.classification).toBe('UNEXPECTED_CLEARNET');
    expect(audit.passed).toBe(false);
  });

  it.each(['gateway.example:65536', 'gateway.example:0', 'gateway.example:xyz', 'wss://gateway.example'])(
    'rejects invalid gateway pin %s',
    pin => expect(() => new SocketAudit({ protectedHosts: [], entryHosts: [pin] })).toThrow(/pin/),
  );

  it('reads entry host and WSS port only from valid directory JSON at the expected origin', () => {
    const bytes = new TextEncoder().encode(directoryBody).buffer;
    expect(readGatewayDirectory(trustedUrl, bytes))
      .toEqual(new Set(['gateway.example:9001', 'rpc.example:9001']));
    for (const url of [
      'https://validator.nymtech.net.example' + gatewayPath,
      directoryOrigin + gatewayPath + '/other',
      trustedUrl + '&output=bincode',
    ]) expect(readGatewayDirectory(url, bytes).size).toBe(0);
    expect(readGatewayDirectory(trustedUrl, new ArrayBuffer(0)).size).toBe(0);
    expect(readGatewayDirectory(trustedUrl, new ArrayBuffer(4_000_001)).size).toBe(0);
  });

  it('rechecks earlier connections against observed directory JSON while protecting application hosts', async () => {
    const original = Response.prototype.arrayBuffer;
    audit = new SocketAudit({ protectedHosts: ['rpc.example'] });
    audit.start();
    attempt('validator.nymtech.net', 443);
    attempt('gateway.example', 9001);
    attempt('rpc.example', 9001);
    attempt('gateway.example', 9002);
    attempt('gateway.example', 9001, 'other.example');
    attempt('validator.nymtech.net', 9001);
    expect(audit.observations.map(item => item.basis)).toEqual([
      'SDK_DIRECTORY', 'UNLISTED', 'UNLISTED', 'UNLISTED', 'UNLISTED', 'UNLISTED',
    ]);
    await directoryResponse(trustedUrl, true).arrayBuffer();
    await directoryResponse('https://other.example' + gatewayPath).arrayBuffer();
    expect(audit.observations[1]?.classification).toBe('UNEXPECTED_CLEARNET');
    const bytes = await directoryResponse(trustedUrl).arrayBuffer();
    expect(new TextDecoder().decode(bytes)).toBe(directoryBody);
    expect(audit.observations.map(item => item.basis)).toEqual([
      'SDK_DIRECTORY', 'DIRECTORY_WSS', 'UNLISTED', 'UNLISTED', 'UNLISTED', 'UNLISTED',
    ]);
    expect(audit.observations[1]?.classification).toBe('NYM_ENTRY_OR_DIRECTORY');
    expect(audit.observations[2]?.classification).toBe('UNEXPECTED_CLEARNET');
    attempt('gateway.example', 9001);
    expect(audit.observations.at(-1)?.basis).toBe('DIRECTORY_WSS');
    audit.stop();
    expect(Response.prototype.arrayBuffer).toBe(original);
    audit.start();
    attempt('gateway.example', 9001);
    expect(audit.passed).toBe(false);
  });
});

describe('Offline proof verification', () => {
  it('recomputes all five immutable archives without a network or wall clock', () => {
    const first = verifyProofs();
    expect(verifyProofs()).toEqual(first);
    expect(first).toMatchObject({
      archives: 5, historicalWrites: 2, observerAgents: 7, cardAgents: 6, zeroPixelCardAgents: 6, cards: 60, posts: 67,
      strictSessionsPassed: 17, tunnelDownBlocked: 9,
      benchmark: {
        totalEvents: 347, routed: 130, blocked: 87, off: 125, unverified: 5, failures: 4,
        gateSockets: 10, benchmarkSockets: 660, directWindows: 63, nymWindows: 63, exceptions: 67,
        cold: [17, 19, 20], cards: 41, decisions: 82, overlap: 4,
      },
      pureVps: { burstCyclesPassed: 70, bypassProbesPassed: 30, overallPassed: 0, unexpectedClearnetSockets: 2 },
      multiRegion: { burstCyclesPassed: 30, serverObservedNymRequests: 55, overallPassed: 0 },
    });
  });

  it('checks the Stage 10 campaign separately from the archived first attempts', () => {
    const { stage10, pureVps } = verifyProofs();
    expect(stage10).toMatchObject({
      agents: 9, burstSucceeded: 90, passedWithoutIdleRetry: 0, passedWithRetryAllowed: 9,
      availability: [{ seconds: 75, firstA2aOk: 0, a2aRetries: 9, finalA2aOk: 9 }],
      observedRequests: 198, pixelHits: 0, zeroPixelCardAgents: 9, unexpectedSockets: 0, observations: 186,
    });
    expect(pureVps).toMatchObject({ overallPassed: 0, unexpectedClearnetSockets: 2, postIdleA2aOk: 0 });
  });

  it('catches a changed sample even if both published percentile tables agree', () => {
    const proof = readArchive('proof.json');
    for (const w of rows(proof.windows)) {
      if (w.profile === 'directCold') w.timings = [1];
    }
    expect(() => verifyBenchmark(proof)).toThrow(/percentiles/);
  });

  it('rejects inconsistent regional counts, duplicated identities and nonoverlapping windows', () => {
    const multi = readArchive('multi-region-soak-proof.json');
    rows(multi.byRegion)[0]!.a2aP50Ms = 0;
    expect(() => verifyFleet(multi, false)).toThrow(/byRegion/);
    const pure = readArchive('pure-vps-soak-proof.json');
    const [a, b] = rows(pure.agents);
    const previous = a!.runId;
    a!.runId = b!.runId;
    expect(() => verifyFleet(pure, true)).toThrow(/Duplicate/);
    a!.runId = previous;
    a!.completedAtIso = '2027-01-02T09:54:41.285Z';
    a!.wallDurationMs = 1000;
    expect(() => verifyFleet(pure, true)).toThrow(/overlap/);
  });

  it('keeps unknown observations distinct from zero and rejects a changed strict result', () => {
    const pure = readArchive('pure-vps-soak-proof.json');
    const tokyo = rows(pure.agents).find(a => a.agentName === 'ap-tokyo-3')!;
    const s = row(tokyo.session2);
    row(s.observer).nymPixelHits = 0;
    expect(() => verifyFleet(pure, true)).toThrow(/nymPixelHits/);
    row(s.observer).nymPixelHits = null;
    row(s.socketAudit).auditPassed = true;
    expect(() => verifyFleet(pure, true)).toThrow(/auditPassed/);
  });

  it('reconciles hostile rows and historical writes, including read-only receipt failures', () => {
    const hostile = readArchive('hostile-server-diff.json');
    const write = readArchive('testnet-write-proof.json');
    row(hostile.serverObservedSummary).directPixelHits = 0;
    expect(() => verifyHostile(hostile, write)).toThrow(/directPixelHits/);
    const tx = verifyWrites(write)[1]!;
    const receipt = {
      status: '0x1', transactionHash: tx.hash, from: tx.from.toLowerCase(), to: tx.to.toLowerCase(),
      blockNumber: '0x' + tx.blockNumber.toString(16), gasUsed: '0x' + Number(tx.gasUsed).toString(16),
    };
    checkReceipt(receipt, tx);
    for (const key of Object.keys(receipt)) {
      expect(() => checkReceipt({ ...receipt, [key]: '0x0' }, tx)).toThrow();
    }
    expect(() => checkReceipt(null, tx)).toThrow();
    row(write.unknownRecoveryDrill).precomputedHash = 'mismatch';
    expect(() => verifyWrites(write)).toThrow(/drill/);
  });

  it('rejects raw addresses in nested data and missing local file links', () => {
    for (const note of ['peer 192.0.2.1:9001', 'https://[2001:db8::1]/', '::1', '::ffff:192.0.2.2']) {
      expect(() => checkRedaction({ nested: [{ note }] })).toThrow(/Unredacted/);
    }
    const file = resolve('README.md');
    expect(checkLinks(file, '[doc](ROUTING-REPORT.md#limits) [external](https://example.org)')).toBe(1);
    expect(() => checkLinks(file, '![missing](assets/absent.png)')).toThrow(/Missing local/);
    expect(() => checkLinks(file, '<img src="missing.png">')).toThrow(/Missing local/);
  });
});

describe('Live report checkpoints', () => {
  it('preserves partial results if a worker stops and redacts the failure', async () => {
    const directory = await mkdtemp(join(import.meta.dirname, 'output-'));
    const { gate, windows } = fixture();
    const isolated = vi.fn().mockResolvedValueOnce(gate).mockResolvedValueOnce(windows[0])
      .mockRejectedValueOnce(new Error('Worker stopped at 192.0.2.133'));
    const exit = vi.fn();
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    vi.doMock('../src/jobs.js', () => ({ isolated }));
    vi.stubGlobal('process', {
      ...process, env: { BSC_TESTNET_RPC_URL: 'https://rpc.example/private-path?project=private-key-id' },
      argv: ['node', 'report.js', '--out-dir', directory, '--honeypot-url', 'https://fixture.example'],
      exit, stderr: { write() {} },
    });
    try {
      await import('../src/report.js');
      expect(exit).toHaveBeenCalledWith(1);
      expect(isolated).toHaveBeenCalledTimes(3);
      const checkpoint = await readFile(join(directory, 'checkpoints', 'DISCOVER-directCold-0.json'), 'utf8');
      expect(JSON.parse(checkpoint)).toMatchObject({ flow: 'DISCOVER', timings: [100] });
      const result = await readFile(join(directory, 'proof.json'), 'utf8');
      const markdown = await readFile(join(directory, 'ROUTING-REPORT.md'), 'utf8');
      expect(result + markdown).not.toMatch(/192\.0\.2\.133|private-path|private-key-id/);
      expect(JSON.parse(result)).toMatchObject({
        status: 'FAILED', measurement: { concurrency: 1, rpcOrigin: 'https://rpc.example' },
        windows: [{ flow: 'DISCOVER' }],
      });
    } finally {
      vi.unstubAllGlobals();
      vi.doUnmock('../src/jobs.js');
      log.mockRestore();
      await rm(directory, { recursive: true, force: true });
    }
  });
});
