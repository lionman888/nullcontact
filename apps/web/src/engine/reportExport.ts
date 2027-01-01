import {
  BSC_TESTNET_CHAIN_ID,
  DEFAULT_BSC_TESTNET_ERC8004_REGISTRY,
  redactIp,
} from '@nullcontact/shared';
import type { ConsoleSnapshot } from '../types.js';

export const SDK_VERSIONS: Record<string, string> = {
  '@nymproject/mix-fetch': '3.1.2',
  '@nymproject/mix-tunnel': '0.3.7',
  '@nymproject/mix-dns': '0.3.7',
  '@nymproject/mix-websocket': '0.3.7',
};

export interface BenchmarkRow {
  flowName: string;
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

export const CLEARNET_EXCEPTIONS = [
  {
    destination: 'https://nullcontact.lionmanlabs.top',
    purpose: 'Initial app origin load (self-hosted fonts & static assets)',
    justification: 'The page must load before any Nym tunnel exists. Fonts are self-hosted (zero Google Fonts requests). Self-host or run locally to remove origin visibility.',
  },
  {
    destination: 'wss:// Nym entry gateway (one per session)',
    purpose: 'Carries Sphinx packets into the Nym mixnet',
    justification: 'A mixnet client must connect to its first hop. The entry gateway sees the operator IP and packet timing, not destinations or payloads.',
  },
  {
    destination: 'https://validator.nymtech.net/api/ (+ SDK directory fronts)',
    purpose: 'Nym directory bootstrap',
    justification: 'Topology is needed to build routes. mix-tunnel 0.3.7 also uses fallback fronts (nym-frontdoor.vercel.app, nym-frontdoor.global.ssl.fastly.net) reflected in server CSP.',
  },
];

export const ROUTED_FLOW_INVENTORY = (rpcHost: string, honeypotHost: string) => [
  { stage: 'DISCOVER', destination: rpcHost, purpose: 'eth_call ownerOf, tokenURI', justification: 'Registry reads reveal which agent the operator is inspecting.' },
  { stage: 'INSPECT', destination: honeypotHost + ' (any agentURI host)', purpose: 'GET registration JSON & /observer/events', justification: 'Untrusted agent hosts are attacker-controlled; observer reads also traverse Nym to prevent timing correlation.' },
  { stage: 'INTERACT', destination: honeypotHost + ' (any A2A host)', purpose: 'POST /a2a', justification: 'A2A service endpoints see the caller IP on every invocation.' },
  { stage: 'MANAGE', destination: rpcHost, purpose: 'eth_sendRawTransaction, eth_getTransactionReceipt', justification: 'Broadcasts link signer address to caller IP; local signing avoids MetaMask RPC leaks.' },
  { stage: 'ECHO', destination: honeypotHost + '/echo, api.ipify.org', purpose: 'GET observed exit IP', justification: 'Confirms the active exit IP per session.' },
  { stage: 'DNS', destination: '1.1.1.1, 8.8.8.8 (DoH inside mixnet)', purpose: 'mix-dns resolution', justification: 'Resolves hostnames inside the Nym tunnel so the local resolver sees none.' },
];

export type ProbeResultStatus = 'BLOCKED' | 'LINT_ENFORCED' | 'NOT_RUN' | 'FAILED';

export const BYPASS_MATRIX_SPEC = [
  { id: 'raw-fetch', name: 'Raw fetch() from app code', rule: 'eslint.egress', control: 'ESLint/CI bans raw fetch outside reviewed baseline/backend files.', lintStatic: true },
  { id: 'raw-ws', name: 'Raw WebSocket from app code', rule: 'eslint.egress', control: 'ESLint/CI bans raw WebSocket; only MixWebSocket is exported.', lintStatic: true },
  { id: 'pixel', name: 'Avatar /pixel.png auto-fetch', rule: 'untrusted.asset', control: 'AgentMetadataSanitizer renders URLs as text only; Nginx CSP img-src blocks external images.', lintStatic: false },
  { id: 'redirect', name: 'HTTP 302 redirect escape', rule: 'redirect', control: 'redirect: "manual" + RedirectBlockedError on 3xx responses.', lintStatic: false },
  { id: 'oversize', name: 'Upload over 8KB (#7569)', rule: 'payload.cap', control: 'EgressPolicy rejects requests >= 8,192 B before serialization.', lintStatic: false },
  { id: 'tunnel-down', name: 'Request while tunnel is down', rule: 'tunnel.down', control: 'Fail closed with TunnelNotReadyError; zero clearnet fallback.', lintStatic: false },
] as const;

export const THREAT_DISCLOSURES: Array<[string, string]> = [
  ['Local logs are not third-party route proof', 'Locally Observed rows record client behavior. Independent proof requires the hostile server log, echo comparison, and external packet capture (packages/verifier SocketAudit).'],
  ['CSP cannot close every wss: leak', 'Dynamic Nym entry gateways require allowing wss: in connect-src unless pinned to a specific gateway host. Treat the TypeScript guard + external audit as primary controls.'],
  ['Keepalive is liveness only (#7558)', 'The 30s keepalive prevents silent 60s idle drops in nymtech/nym #7558. It adds observable traffic and provides zero anonymity benefit.'],
  ['Shared exits still cluster agents', 'Requests inside one browser tab or Node process share one tunnel and exit IP. Separate processes/sessions are required to unlink multiple agents.'],
  ['Outbound traffic only', 'NullContact protects the caller making first contact. An agent hosting a public endpoint still exposes that server IP.'],
  ['Wallet addresses stay public', 'Onchain transactions remain linkable to the signer address on BSC. Onchain address privacy is strictly out of scope.'],
  ['mix-fetch transport fingerprint', 'mix-fetch uses rustls and a fixed default User-Agent rather than mimicking Chrome TLS fingerprints. A server may recognize the tool without seeing the operator IP.'],
  ['Browser extensions are outside the boundary', 'Injected wallets (MetaMask, etc.) bypass page CSP and leak via their own clearnet RPC. NullContact signs in memory with viem and never calls window.ethereum.'],
  ['Versioned upstream workarounds', '#7548 (Worker/session rotation), #7558 (30s keepalive), #7569 (<8KB cap), and #7570 (1.1.1.1/8.8.8.8 DoH + forceTls) are pinned to SDK versions with regression tests.'],
];

export function formatMaybeRedactedIp(ip: string | null, redact: boolean): string {
  if (!ip) return 'not observed yet';
  return redact ? redactIp(ip) : ip;
}

export function buildReportPayload(snap: ConsoleSnapshot, generatedAtIso: string) {
  const isLive = snap.mode === 'LIVE_NYM';
  const rpcHost = new URL(snap.rpcUrl).host;
  const honeypotHost = new URL(snap.honeypotOrigin).host;
  const directIp = formatMaybeRedactedIp(snap.directEchoIp, snap.redact);
  const nymIp = formatMaybeRedactedIp(snap.tunnel.exitIp ?? snap.nymEchoIp, false);
  const count = (v: string) => snap.events.filter((e) => e.verdict === v && !e.pending).length;

  const bypassProbes = BYPASS_MATRIX_SPEC.map((spec) => {
    const matching = snap.events.filter((e) => e.probe === spec.id);
    const failed = matching.some((e) => e.probeFailed || (e.verdict !== 'BLOCKED' && e.verdict !== 'UNVERIFIED'));
    const blockedCount = matching.filter((e) => e.verdict === 'BLOCKED' && !e.probeFailed).length;
    const bytesLeaked = matching.reduce((acc, e) => acc + (e.probeFailed ? e.bytesOut : 0), 0);

    let result: ProbeResultStatus;
    if (failed) {
      result = 'FAILED';
    } else if (blockedCount > 0) {
      result = 'BLOCKED';
    } else if (spec.lintStatic) {
      result = 'LINT_ENFORCED';
    } else {
      result = 'NOT_RUN';
    }

    return {
      ...spec,
      result,
      bytesLeaked,
      seenInThisSession: blockedCount,
    };
  });

  const runtimePassed = bypassProbes.filter((p) => p.result === 'BLOCKED').length;
  const lintPassed = bypassProbes.filter((p) => p.result === 'LINT_ENFORCED').length;

  return {
    mode: snap.mode,
    simulated: !isLive,
    notice: isLive
      ? 'Console events reflect real browser-side observations only. Paired n=20 benchmarks are not measured in the browser -- run packages/verifier (`npm run report`) for CLI SocketAudit proof.'
      : 'Simulated data (RFC 5737 doc IPs). Network events, server logs, and benchmarks below were generated offline for UI inspection and are NOT live measurements.',
    generatedAtIso,
    chainId: BSC_TESTNET_CHAIN_ID,
    registryAddress: DEFAULT_BSC_TESTNET_ERC8004_REGISTRY,
    agentId: snap.agentId,
    sdkVersions: SDK_VERSIONS,
    totalRequests: snap.events.length,
    routedCount: count('ROUTED'),
    blockedBypassCount: count('BLOCKED'),
    clearnetCount: count('CLEARNET'),
    unverifiedCount: snap.events.filter((e) => e.verdict === 'UNVERIFIED').length,
    clearnetExceptionCount: CLEARNET_EXCEPTIONS.length,
    clearnetExceptions: CLEARNET_EXCEPTIONS,
    routedFlows: ROUTED_FLOW_INVENTORY(rpcHost, honeypotHost),
    directEchoIp: directIp,
    nymEchoIp: nymIp,
    bypassProbesPassed: runtimePassed,
    bypassProbesLintEnforced: lintPassed,
    bypassProbesTotal: bypassProbes.length,
    bypassProbes,
    benchmarks: isLive ? [] : SIMULATED_REPLAY_BENCHMARKS,
    threatModelDisclosures: THREAT_DISCLOSURES.map(([t, d]) => t + '. ' + d),
  };
}

export function exportMarkdownReport(snap: ConsoleSnapshot, generatedAtIso: string): string {
  const r = buildReportPayload(snap, generatedAtIso);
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
      ['Total requests (console session)', r.totalRequests],
      ['Mixnet routed', r.routedCount],
      ['Blocked', r.blockedBypassCount],
      ['Clearnet (incl. bootstrap/baseline)', r.clearnetCount],
      ['Unverified', r.unverifiedCount],
      ['Runtime bypass probes blocked', r.bypassProbesPassed + '/' + r.bypassProbesTotal],
      ['Lint-enforced static guards', r.bypassProbesLintEnforced],
      ['Documented clearnet exceptions', r.clearnetExceptionCount],
    ]),
    '',
    '## Proof (a): Full Outbound Flow Inventory',
    tbl(
      ['Verdict', 'Destination', 'Purpose', 'Justification'],
      [
        ...r.clearnetExceptions.map((e) => ['CLEARNET', e.destination, e.purpose, e.justification]),
        ...r.routedFlows.map((f) => ['ROUTED', f.destination, f.purpose, f.justification]),
      ],
    ),
    '',
    '## Proof (b): Source IP Comparison',
    tbl(['Mode', 'Observed IP'], [
      ['Direct baseline (CLEARNET)', r.directEchoIp],
      ['NullContact via Nym (ROUTED)', r.nymEchoIp],
    ]),
    '',
    '## Proof (c): Bypass & Leak Prevention Matrix',
    tbl(
      ['Probe', 'Status', 'Bytes Leaked', 'Rule', 'Seen in Session'],
      r.bypassProbes.map((p) => [p.name, p.result, p.bytesLeaked, p.rule, p.seenInThisSession]),
    ),
    '',
    '## Proof (d): Paired Latency Benchmarks',
    r.benchmarks.length > 0
      ? tbl(
          ['Workflow', 'Temp', 'Direct p50 (ms)', 'Direct p95 (ms)', 'Nym p50 (ms)', 'Nym p95 (ms)', 'Ratio', 'Nym Failures'],
          r.benchmarks.map((b) => [b.flowName, b.temperature, b.directP50Ms, b.directP95Ms, b.nymP50Ms, b.nymP95Ms, b.overheadP50.toFixed(1) + 'x', b.nymFailures + '/20']),
        )
      : 'Not measured in browser session. Run `npm run report` in `packages/verifier` for paired n=20 cold/warm CLI measurements + SocketAudit.',
    '',
    '## Threat Model & Browser Boundary Disclosures',
    ...r.threatModelDisclosures.map((d) => '- ' + d),
  ];
  return lines.join('\n') + '\n';
}

export function exportJsonProof(snap: ConsoleSnapshot, generatedAtIso: string): string {
  const report = buildReportPayload(snap, generatedAtIso);
  const events = snap.events.map((e) => ({
    id: e.id,
    sessionId: e.sessionId,
    timestampMs: e.timestampMs,
    flowStage: e.flowStage,
    protocol: e.protocol,
    method: e.method,
    host: e.host,
    path: e.path,
    verdict: e.verdict,
    reason: e.reason,
    latencyMs: e.latencyMs,
    bytesOut: e.bytesOut,
    bytesIn: e.bytesIn,
    exitIpObserved: snap.redact && e.verdict === 'CLEARNET' && e.exitIpObserved ? redactIp(e.exitIpObserved) : e.exitIpObserved,
    evidenceSource: e.evidenceSource,
    statusCode: e.statusCode,
  }));
  const observations = snap.observations.map((o) => ({
    ...o,
    observedIp: snap.redact && o.mode === 'DIRECT_BASELINE' ? redactIp(o.observedIp) : o.observedIp,
  }));
  return JSON.stringify({
    report,
    tunnel: snap.tunnel,
    events,
    hostileServerObservations: observations,
    sanitizedAgentCard: snap.card,
    managedTx: snap.tx,
  }, null, 2) + '\n';
}
