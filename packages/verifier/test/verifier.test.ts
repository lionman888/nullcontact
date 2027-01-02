import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { createServer, Socket } from 'node:net';
import { join } from 'node:path';
import tls from 'node:tls';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { flows, profiles, type BenchmarkWindow } from '../src/benchmark.js';
import { echoes, publicJson, readConfig, sdkVersions } from '../src/config.js';
import { localChecks, type GateResult } from '../src/gate.js';
import { directoryOrigin, gatewayPath, readGatewayDirectory } from '../src/gatewayDirectory.js';
import {
  buildRoutingReport, renderMarkdown, summarizeFlow, summarizeProfile, writeReport,
  type ReportEvidence,
} from '../src/routingReport.js';
import { SocketAudit, type SocketObservation } from '../src/socketAudit.js';
import { readSoakObserver, verifySoakEvidence } from '../src/soakEvidence.js';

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
    const records = [{ note: 'Port 10.20.30.40:443 via [2001:db8:1234::abcd]' }, '2001:db8::a'];
    expect(publicJson(records, true)).not.toMatch(/30\.40|abcd|db8::a/);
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
  const card = { mode: 'NYM_PROTECTED', endpoint: '/agent-card.json', trackingPixelHit: false };
  const session = {
    bootstrapOk: true, finalA2aOk: true,
    echo: {
      dualEchoAgreed: true, differentFromDirect: true, differentFromSession1: true,
      ipifyRedacted: '192.0.x.x', icanhazipRedacted: '192.0.x.x', exitIpRedacted: '192.0.x.x',
      exitIpFingerprint: 'exit2', error: null,
    },
    observer: readSoakObserver({ observations: [card] }),
  };

  it('requires at least one protected request, even for a successful observer response', () => {
    const empty = readSoakObserver({ observations: [] });
    expect(empty).toMatchObject({ fetchedOk: true, nymRequests: 0 });
    expect(verifySoakEvidence(true, { ...session, observer: empty }).zeroPixelVerified).toBe(false);
    const direct = readSoakObserver({ observations: [{ ...card, mode: 'DIRECT_BASELINE' }] });
    expect(verifySoakEvidence(true, { ...session, observer: direct }).zeroPixelVerified).toBe(false);
    expect(verifySoakEvidence(true, session).zeroPixelVerified).toBe(true);
    expect(verifySoakEvidence(true, {
      ...session, observer: { ...session.observer, fetchedOk: false },
    }).zeroPixelVerified).toBe(false);
    expect(() => readSoakObserver({ observations: [], summary: { nymCount: 1 } })).toThrow(/summary/);
  });

  it.each(['NYM_PROTECTED', 'DIRECT_BASELINE'])('rejects a %s pixel hit', mode => {
    const observer = readSoakObserver({
      observations: [card, { mode, endpoint: '/pixel.png', trackingPixelHit: true }],
    });
    expect(verifySoakEvidence(true, { ...session, observer }).zeroPixelVerified).toBe(false);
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
    expect(Socket.prototype.connect).toBe(tcpOriginal);
    expect(tls.connect).toBe(tlsOriginal);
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
