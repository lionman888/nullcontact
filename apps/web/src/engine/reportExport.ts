import {
  BSC_TESTNET_CHAIN_ID,
  DEFAULT_BSC_TESTNET_ERC8004_REGISTRY,
} from '@nullcontact/shared';
import { operatorRedactor } from './redact.js';
import { EN_MESSAGES, type Messages } from '../i18n/messages.js';
import type { ConsoleSnapshot, UiFlowEvent } from '../types.js';

export const SDK_VERSIONS: Record<string, string> = {
  '@nymproject/mix-fetch': '3.1.2',
  '@nymproject/mix-tunnel': '0.3.7',
  '@nymproject/mix-dns': '0.3.7',
  '@nymproject/mix-websocket': '0.3.7',
};

export interface BenchmarkRow {
  flowName: 'Discover' | 'Inspect' | 'Interact' | 'Manage';
  temperature: 'Cold' | 'Warm';
  samples: number;
  directP50Ms: number;
  directP95Ms: number;
  nymP50Ms: number;
  nymP95Ms: number;
  overheadP50: number;
  nymFailures: number;
  failureRatePct: number;
}

// Explicitly labeled SIMULATED rows, ONLY displayed when mode === 'OFFLINE_REPLAY'.
// Never displayed or exported as live measurements in LIVE_NYM mode.
export const SIMULATED_REPLAY_BENCHMARKS: BenchmarkRow[] = [
  { flowName: 'Discover', temperature: 'Cold', samples: 20, directP50Ms: 1310, directP95Ms: 2140, nymP50Ms: 8640, nymP95Ms: 12950, overheadP50: 6.6, nymFailures: 2, failureRatePct: 10 },
  { flowName: 'Discover', temperature: 'Warm', samples: 20, directP50Ms: 264, directP95Ms: 431, nymP50Ms: 1180, nymP95Ms: 2210, overheadP50: 4.5, nymFailures: 0, failureRatePct: 0 },
  { flowName: 'Inspect', temperature: 'Cold', samples: 20, directP50Ms: 402, directP95Ms: 688, nymP50Ms: 3980, nymP95Ms: 6420, overheadP50: 9.9, nymFailures: 1, failureRatePct: 5 },
  { flowName: 'Inspect', temperature: 'Warm', samples: 20, directP50Ms: 96, directP95Ms: 171, nymP50Ms: 1020, nymP95Ms: 1890, overheadP50: 10.6, nymFailures: 0, failureRatePct: 0 },
  { flowName: 'Interact', temperature: 'Cold', samples: 20, directP50Ms: 455, directP95Ms: 742, nymP50Ms: 4210, nymP95Ms: 6890, overheadP50: 9.3, nymFailures: 1, failureRatePct: 5 },
  { flowName: 'Interact', temperature: 'Warm', samples: 20, directP50Ms: 138, directP95Ms: 236, nymP50Ms: 1190, nymP95Ms: 2140, overheadP50: 8.6, nymFailures: 0, failureRatePct: 0 },
  { flowName: 'Manage', temperature: 'Cold', samples: 20, directP50Ms: 2480, directP95Ms: 3910, nymP50Ms: 9720, nymP95Ms: 14880, overheadP50: 3.9, nymFailures: 2, failureRatePct: 10 },
  { flowName: 'Manage', temperature: 'Warm', samples: 20, directP50Ms: 1620, directP95Ms: 2390, nymP50Ms: 3240, nymP95Ms: 5620, overheadP50: 2.0, nymFailures: 1, failureRatePct: 5 },
];

export const VERIFIER_COMMAND = 'npm run report -- --honeypot-url https://honeypot.lionmanlabs.top --registry 0x8004A818BFB912233c491871b3d84c89A494BD9e --agent-id 3535 --samples 20';

// The documented connect-src list describes permissions, never observations.
function clearnetExceptions(t: Messages) {
  return [
    { destination: "'self' (https://nullcontact.lionmanlabs.top)", purpose: t.repApp, justification: t.repAppWhy },
    { destination: 'wss:', purpose: t.repGateway, justification: t.repGatewayWhy },
    {
      destination: [
        'https://validator.nymtech.net', 'https://rpc.nymtech.net', 'https://cdn1.media-platform.net',
        'https://nym-frontdoor.global.ssl.fastly.net', 'https://nym-frontdoor.vercel.app',
        'https://nymvpn.com', 'https://edge1.streaming-gateway.com', 'https://nymvpn-frontdoor.global.ssl.fastly.net',
      ].join(' '),
      purpose: t.repDirectory,
      justification: t.repDirectoryWhy,
    },
    { destination: 'https://honeypot.lionmanlabs.top', purpose: t.repBaseline, justification: t.repBaselineWhy },
  ];
}

function unexecutedCapabilities(snap: ConsoleSnapshot, t: Messages) {
  const rpc = new URL(snap.rpcUrl).host;
  const host = new URL(snap.honeypotOrigin).host;
  // Group RPC calls by method. A receipt lookup is never evidence of a broadcast.
  const capabilities = [
    { destination: rpc, method: 'eth_call', purpose: t.repRegistryRead },
    { destination: rpc, method: 'eth_chainId', purpose: t.repKeepalive },
    { destination: rpc, method: 'eth_getTransactionReceipt', purpose: t.repReceipt },
    { destination: rpc, method: 'eth_sendRawTransaction', purpose: t.repSend },
    { destination: host, method: 'GET', path: '/agent-card.json', purpose: t.repCardRead },
    { destination: host, method: 'GET', path: '/observer/events', purpose: t.repLogRead },
    { destination: host, method: 'POST', path: '/a2a', purpose: t.repA2a },
    { destination: host, method: 'GET', path: '/echo', purpose: t.repEcho },
    { destination: 'api.ipify.org', method: 'GET', path: '/', purpose: t.repEcho },
    { destination: '1.1.1.1, 8.8.8.8 (DoH)', method: 'RESOLVE', purpose: t.repDns },
  ];
  return capabilities.filter(c => !snap.events.some(e =>
    e.sessionId > 0 && e.verdict !== 'CLEARNET' && e.protocol !== 'BYPASS_PROBE' &&
    (c.method === 'RESOLVE' ? e.protocol === 'DNS' :
      e.host === c.destination && e.method.split(' ')[0] === c.method &&
      (!c.path || e.path.split('?')[0] === c.path)),
  ));
}

export type ProbeResultStatus = 'BLOCKED' | 'LINT_ENFORCED' | 'NOT_RUN' | 'FAILED';

function bypassMatrix(snap: ConsoleSnapshot, t: Messages) {
  const probes = [
    { id: 'raw-fetch', name: t.repFetchProbe, rule: 'eslint.egress', control: t.repFetchControl, lintStatic: true },
    { id: 'raw-ws', name: t.repWsProbe, rule: 'eslint.egress', control: t.repWsControl, lintStatic: true },
    { id: 'disallowed', name: t.repHostProbe, rule: 'allowlist', control: t.repHostControl, lintStatic: false },
    { id: 'oversized', name: t.repSizeProbe, rule: 'payload.cap', control: t.repSizeControl, lintStatic: false },
    { id: 'redirect', name: t.repRedirectProbe, rule: 'redirect', control: t.repRedirectControl, lintStatic: false },
    { id: 'downgrade', name: t.repDowngradeProbe, rule: 'privacy.downgrade', control: t.repDowngradeControl, lintStatic: false },
    { id: 'tunnelDown', name: t.repDownProbe, rule: 'tunnel.down', control: t.repDownControl, lintStatic: false },
    { id: 'pixel', name: t.repPixelProbe, rule: 'untrusted.asset', control: t.repPixelControl, lintStatic: false },
  ] as const satisfies ReadonlyArray<{
    id: NonNullable<UiFlowEvent['probe']>;
    name: string;
    rule: string;
    control: string;
    lintStatic: boolean;
  }>;

  return probes.map(spec => {
    const attempts = snap.events.filter(e => e.probe === spec.id && !e.pending);
    const pixelHit = spec.id === 'pixel' && snap.observations.some(o =>
      o.sessionId > 0 && (o.trackingPixelHit || o.endpoint === '/pixel.png'),
    );
    const failed = pixelHit || attempts.some(e => e.probeFailed || e.verdict !== 'BLOCKED');
    const result: ProbeResultStatus = failed ? 'FAILED'
      : attempts.length ? 'BLOCKED' : spec.lintStatic ? 'LINT_ENFORCED' : 'NOT_RUN';
    return {
      ...spec,
      result,
      bytesOut: !pixelHit && attempts.length && attempts.every(e => !e.probeFailed) ? attempts.reduce((sum, e) => sum + e.bytesOut, 0) : null,
      seenInThisSession: attempts.length,
    };
  });
}

export function threatDisclosures(t: Messages) {
  return [
    [t.repLogs, t.repLogsDetail],
    [t.repCspRisk, t.repCspDetail],
    [t.repIdle, t.repIdleDetail],
    [t.repShared, t.repSharedDetail],
    [t.repOutbound, t.repOutboundDetail],
    [t.repWallet, t.repWalletDetail],
    [t.repFingerprint, t.repFingerprintDetail],
    [t.repExtensions, t.repExtensionsDetail],
    [t.repSdk, t.repSdkDetail],
  ] as const;
}

export function buildReportPayload(snap: ConsoleSnapshot, generatedAtIso: string, t: Messages = EN_MESSAGES) {
  const isLive = snap.mode === 'LIVE_NYM';
  const mask = operatorRedactor(snap);
  const directIp = snap.directEchoIp;
  const nymIp = snap.tunnel.phase === 'READY' ? snap.tunnel.exitIp ?? snap.nymEchoIp : null;
  const observedFlows = snap.events.map(e => ({
    id: e.id,
    sessionId: e.sessionId,
    stage: e.flowStage,
    destination: mask(e.host + e.path),
    method: e.method,
    verdict: e.pending ? 'UNVERIFIED' as const : e.verdict,
    pending: Boolean(e.pending),
  }));
  const routedFlows = observedFlows.filter(e => e.verdict === 'ROUTED');
  const exceptions = clearnetExceptions(t);
  const bypassProbes = bypassMatrix(snap, t);

  return {
    mode: snap.mode,
    simulated: !isLive,
    notice: isLive ? t.repLiveNotice : t.repReplayNotice,
    verifierCommand: VERIFIER_COMMAND,
    generatedAtIso,
    chainId: BSC_TESTNET_CHAIN_ID,
    registryAddress: DEFAULT_BSC_TESTNET_ERC8004_REGISTRY,
    agentId: snap.agentId,
    sdkVersions: SDK_VERSIONS,
    observerStatus: snap.observerStatus,
    directObserverStatus: snap.directObserverStatus,
    tunnelDownBlocked: snap.tunnelDownBlocked,
    rotationVerified: snap.rotationVerified,
    totalEvents: observedFlows.length,
    routedCount: routedFlows.length,
    blockedBypassCount: observedFlows.filter(e => e.verdict === 'BLOCKED').length,
    clearnetCount: observedFlows.filter(e => e.verdict === 'CLEARNET').length,
    unverifiedCount: observedFlows.filter(e => e.verdict === 'UNVERIFIED').length,
    clearnetExceptionCount: exceptions.length,
    clearnetExceptions: exceptions,
    observedFlows,
    routedFlows,
    configuredCapabilities: unexecutedCapabilities(snap, t),
    directEchoIp: directIp ? mask(directIp) : t.repNone,
    nymEchoIp: nymIp ? mask(nymIp) : t.repNone,
    verifiedHistoricalTx: isLive ? snap.verifiedHistoricalTx : null,
    bypassProbesPassed: bypassProbes.filter(p => p.result === 'BLOCKED').length,
    bypassProbesLintEnforced: bypassProbes.filter(p => p.result === 'LINT_ENFORCED').length,
    bypassProbesTotal: bypassProbes.length,
    runtimeProbesTotal: bypassProbes.filter(p => !p.lintStatic).length,
    bypassProbes,
    benchmarks: isLive ? [] : SIMULATED_REPLAY_BENCHMARKS,
    threatModelDisclosures: threatDisclosures(t).map(([title, detail]) => title + '. ' + detail),
  };
}

export function exportMarkdownReport(snap: ConsoleSnapshot, generatedAtIso: string): string {
  const r = buildReportPayload(snap, generatedAtIso);
  const receipt = r.verifiedHistoricalTx;
  const t = EN_MESSAGES;
  const tbl = (head: string[], rows: Array<Array<string | number>>) => [
    '| ' + head.join(' | ') + ' |',
    '|' + head.map(() => ' --- ').join('|') + '|',
    ...rows.map((row) => '| ' + row.map((c) => String(c).replace(/\|/g, '\\|')).join(' | ') + ' |'),
  ].join('\n');

  const lines = [
    '# NullContact Routing Report',
    '> **' + (r.simulated ? 'OFFLINE REPLAY (SIMULATED): ' : 'LIVE BROWSER SESSION: ') + r.notice + '**',
    '- Mode: ' + r.mode,
    '- Generated: ' + r.generatedAtIso,
    '- Chain: BSC Testnet ' + r.chainId,
    '- IdentityRegistry: ' + r.registryAddress,
    '- Agent ID: #' + r.agentId,
    ...Object.entries(r.sdkVersions).map(([k, v]) => '- ' + k + '@' + v),
    '',
    '## Summary',
    tbl(['Metric', 'Value'], [
      ['Console events', r.totalEvents],
      [t.protectedObserver, r.observerStatus],
      [t.directObserver, r.directObserverStatus],
      [t.tunnelDownBlocked, r.tunnelDownBlocked === null ? '--' : String(r.tunnelDownBlocked)],
      [t.rotationVerified, r.rotationVerified === null ? '--' : String(r.rotationVerified)],
      ['Mixnet routed', r.routedCount],
      ['Blocked', r.blockedBypassCount],
      ['Clearnet (incl. bootstrap/baseline)', r.clearnetCount],
      ['Unverified', r.unverifiedCount],
      ['Runtime bypass probes blocked', r.bypassProbesPassed + '/' + r.runtimeProbesTotal],
      ['Lint-enforced static guards', r.bypassProbesLintEnforced],
      ['Documented clearnet exceptions', r.clearnetExceptionCount],
    ]),
    '',
    '## Proof (a): ' + t.repInventory,
    '### ' + t.repObserved,
    r.observedFlows.length ? tbl(
      ['Verdict', 'Destination', 'Method', 'Stage', 'Session'],
      r.observedFlows.map(f => [f.verdict, f.destination, f.method, f.stage, f.sessionId]),
    ) : t.repNone,
    '',
    '### ' + t.repConfigured,
    r.configuredCapabilities.length ? tbl(
      ['Request', 'Destination', 'Purpose'],
      r.configuredCapabilities.map(c => [c.method, c.destination + (c.path ?? ''), c.purpose]),
    ) : '--',
    '',
    '### ' + t.repKpiClearnet,
    t.repCsp,
    tbl(['Destination', 'Purpose', t.repWhy], r.clearnetExceptions.map(e => [e.destination, e.purpose, e.justification])),
    ...(snap.tx.precomputedHash || receipt ? [
      '',
      '### ' + t.repTransactions,
      tbl(['Evidence', 'Hash', 'Status', 'Block', 'Session'], [
        ...(snap.tx.precomputedHash ? [[
          r.simulated ? t.repTxReplay : t.repTxLocal, snap.tx.precomputedHash, snap.tx.txState, snap.tx.blockNumber ?? '--', snap.tx.sessionId,
        ]] : []),
        ...(receipt ? [[t.repTxHistorical, receipt.hash, receipt.status, receipt.blockNumber, receipt.sessionId]] : []),
      ]),
    ] : []),
    '',
    '## Proof (b): Source IP Comparison',
    tbl(['Mode', 'Observed IP'], [
      [t.directBaseline, r.directEchoIp],
      [t.repIpNym, r.nymEchoIp],
    ]),
    '',
    '## Proof (c): Bypass & Leak Prevention Matrix',
    tbl(
      ['Probe', 'Status', 'Bytes Out', 'Rule', 'Seen in Session'],
      r.bypassProbes.map((p) => [p.name, p.result, p.bytesOut ?? '--', p.rule, p.seenInThisSession]),
    ),
    '',
    '## Proof (d): Paired Latency Benchmarks',
    r.benchmarks.length > 0
      ? tbl(
          ['Workflow', 'Temp', 'Direct p50 (ms)', 'Direct p95 (ms)', 'Nym p50 (ms)', 'Nym p95 (ms)', 'Ratio', 'Nym Failures'],
          r.benchmarks.map((b) => [b.flowName, b.temperature, b.directP50Ms, b.directP95Ms, b.nymP50Ms, b.nymP95Ms, b.overheadP50.toFixed(1) + 'x', b.nymFailures + '/20']),
        )
      : t.repBenchLive,
    '',
    '`' + r.verifierCommand + '`',
    '',
    '## Threat Model & Browser Boundary Disclosures',
    ...r.threatModelDisclosures.map((d) => '- ' + d),
  ];
  return lines.join('\n') + '\n';
}

export function exportJsonProof(snap: ConsoleSnapshot, generatedAtIso: string): string {
  const report = buildReportPayload(snap, generatedAtIso);
  const mask = operatorRedactor(snap);
  const events = snap.events.map((e) => ({
    id: e.id,
    sessionId: e.sessionId,
    timestampMs: e.timestampMs,
    flowStage: e.flowStage,
    protocol: e.protocol,
    method: e.method,
    host: e.host,
    path: e.path,
    verdict: e.pending ? 'UNVERIFIED' : e.verdict,
    pending: e.pending,
    probe: e.probe,
    probeFailed: e.probeFailed,
    reason: e.reason,
    latencyMs: e.latencyMs,
    stalePoolRetry: e.stalePoolRetry,
    bytesOut: e.bytesOut,
    bytesIn: e.bytesIn,
    exitIpObserved: e.exitIpObserved,
    evidenceSource: e.evidenceSource,
    statusCode: e.statusCode,
  }));
  return JSON.stringify({
    report,
    tunnel: snap.tunnel,
    events,
    hostileServerObservations: snap.observations,
    sanitizedAgentCard: snap.card,
    managedTx: snap.tx,
    verifiedHistoricalTx: report.verifiedHistoricalTx,
  }, (_key, value: unknown) => typeof value === 'string' ? mask(value) : value, 2) + '\n';
}
