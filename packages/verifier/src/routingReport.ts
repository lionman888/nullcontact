import { mkdir, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import {
  computePercentile, type FlowBenchmarkRow, type RoutingReportSummary,
} from '@nullcontact/shared';
import { publicJson, sdkVersions } from './config.js';
import { flows, profiles, type BenchmarkWindow, type Flow, type Profile } from './benchmark.js';
import { verifyGate, type GateResult } from './gate.js';
import { auditLimitations, hasVerifiedGateway } from './socketAudit.js';

const disclosures = [
  auditLimitations,
  'The client IP is visible to its gateway. Directory lookups, entry links and explicit OFF baselines are clearnet.',
  'TLS protects contents in transit. Operators, collusion, timing, payload identifiers and on-chain activity can still link users.',
  'Echo differences and socket observations are local evidence, not an anonymity guarantee or independent attestation.',
  'Mode headers are caller claims. The local suite uses no network and is excluded from live request counts.',
  'BLOCKED redirects retain the initial body byte count. No follow-up is sent. Byte counts exclude framing.',
  'The 30s keepalive checks liveness (#7558). The request line, headers, body and 512 bytes of headroom must total under 8192 bytes (#7569).',
  'Fresh isolates avoid one-shot WASM reuse (#7548). CLI exit and explicit DoH settings address #7570.',
  'The routing benchmark sends no transactions. A configured HTTPS honeypot is independent of the optional registry checks.',
];
const measurementNotes = [
  'Cold includes client connection setup and Nym bootstrap. OS DNS and upstream caches may persist. Warm means primed client, not guaranteed TCP reuse.',
  'Each warm window includes an untimed successful prime. The OFF metadata body is passed to the sanitizer as inline JSON.',
  'Timings exclude failed observations. Failure rates include unmeasured attempts after setup or priming failure.',
];

export function summarizeProfile(values: Array<number | null>) {
  const hits = values.filter((value): value is number => value !== null);
  if (!hits.length) throw new Error('No successful measurements for a comparison group');
  return {
    p50Ms: computePercentile(hits, 50), p95Ms: computePercentile(hits, 95),
    failures: values.length - hits.length, attempts: values.length,
    failureRatePct: 100 * (values.length - hits.length) / values.length,
  };
}

export function summarizeFlow(flowName: string, timings: Record<Profile, Array<number | null>>) {
  const groups = {
    directCold: summarizeProfile(timings.directCold), directWarm: summarizeProfile(timings.directWarm),
    nymCold: summarizeProfile(timings.nymCold), nymWarm: summarizeProfile(timings.nymWarm),
  };
  const samples = groups.directCold.attempts;
  if (profiles.some(key => groups[key].attempts !== samples)) throw new Error('Unbalanced timings');
  const failures = profiles.reduce((sum, key) => sum + groups[key].failures, 0);
  // Populate both compact warm fields (directP50Ms/directP95Ms) and explicit
  // cold-vs-cold / warm-vs-warm fields for strict UI and report parity.
  const row: FlowBenchmarkRow = {
    flowName,
    samples,
    directP50Ms: groups.directWarm.p50Ms,
    directP95Ms: groups.directWarm.p95Ms,
    directColdP50Ms: groups.directCold.p50Ms,
    directColdP95Ms: groups.directCold.p95Ms,
    directWarmP50Ms: groups.directWarm.p50Ms,
    directWarmP95Ms: groups.directWarm.p95Ms,
    nymColdP50Ms: groups.nymCold.p50Ms,
    nymColdP95Ms: groups.nymCold.p95Ms,
    nymWarmP50Ms: groups.nymWarm.p50Ms,
    nymWarmP95Ms: groups.nymWarm.p95Ms,
    failureRatePct: 100 * failures / (samples * profiles.length),
  };
  return { row, groups };
}

export interface ReportEvidence {
  gate: GateResult;
  windows: BenchmarkWindow[];
  measurement?: {
    node: string;
    platform: string;
    release: string;
    arch: string;
    commit: string | null;
    samples: number;
    concurrency: number;
    rpcOrigin: string;
    honeypot?: string;
    registry?: string;
    agentId: string;
    entryHosts: string[];
    redact: boolean;
  };
  workerFailure?: string;
}

function inventory({ gate, windows }: ReportEvidence) {
  return {
    events: [gate, ...windows].flatMap(item => item.events),
    sockets: [gate, ...windows].flatMap(item => item.sockets),
  };
}

export function buildRoutingReport(evidence: ReportEvidence) {
  const { gate, windows } = evidence;
  if (evidence.workerFailure) throw new Error('Measurement interrupted: ' + evidence.workerFailure);
  const { events, sockets } = inventory(evidence);
  const gateOnly = gate.httpsCheck === 'INERT_IPIFY_JSON' && windows.length === 0;
  verifyGate(gate, !gateOnly);
  if (windows.some(item => item.auditFailure ||
      (item.profile.startsWith('nym') && !hasVerifiedGateway(item.sockets))) ||
      sockets.some(item => item.classification === 'UNEXPECTED_CLEARNET')) {
    throw new Error('Socket audit failed or inconclusive');
  }
  const firstEcho = gate.echoes[0]!;
  const names: Record<Flow, string> = {
    DISCOVER: 'BSC Testnet Discovery (' + (gate.registry ? 'eth_call ownerOf' : 'eth_blockNumber') + ')',
    INSPECT: 'Agent Metadata Inspect (HTTPS)',
    INTERACT: 'A2A-style JSON ping (HTTPS)',
  };
  const details = gateOnly ? [] : flows.map(flow => {
    const times = (profile: Profile) => windows
      .filter(window => window.flow === flow && window.profile === profile)
      .flatMap(window => window.timings);
    return summarizeFlow(names[flow], {
      directCold: times('directCold'), directWarm: times('directWarm'),
      nymCold: times('nymCold'), nymWarm: times('nymWarm'),
    });
  });
  const clearnetExceptions = [
    ...new Set(events.filter(event => event.verdict === 'CLEARNET').map(event => event.host)),
  ].map(destination => ({
    destination, purpose: 'Mixnet-OFF baseline', justification: 'Explicit echo or benchmark comparison',
  }));
  const peers = new Set(sockets.map(item => item.host + ':' + (item.port ?? '?')));
  for (const destination of peers) {
    clearnetExceptions.push({
      destination, purpose: 'NYM_ENTRY_OR_DIRECTORY', justification: 'SDK directory access or gateway link',
    });
  }
  const passedProbes = gate.probes.filter(item => item.verdict === 'BLOCKED' && item.bytesOut === 0);
  const summary: RoutingReportSummary = {
    generatedAtIso: new Date().toISOString(), sdkVersions: sdkVersions(),
    totalEvents: events.length, routedCount: events.filter(item => item.verdict === 'ROUTED').length,
    blockedBypassCount: passedProbes.filter(item => item.scope === 'LIVE').length,
    clearnetExceptionCount: clearnetExceptions.length, clearnetExceptions,
    directEchoIp: firstEcho.direct!, nymEchoIp: firstEcho.nym!,
    bypassProbesPassed: passedProbes.length, bypassProbesTotal: gate.probes.length,
    benchmarks: details.map(detail => detail.row),
    threatModelDisclosures: gateOnly ? [...disclosures] : [...disclosures, ...measurementNotes],
  };
  return {
    schemaVersion: 'routing-report-v2', ...summary, details, ...evidence,
    status: gateOnly ? 'GATE_ONLY' : windows.some(item => item.errors.length || item.timings.includes(null))
      ? 'MEASURED_WITH_FAILURES' : 'PASSED',
    audit: { attempts: sockets.length, unexpected: 0 },
  };
}

export type RoutingReport = ReturnType<typeof buildRoutingReport>;

function cell(value: string) {
  return value.replace(/[^ -~]/g, ' ').replace(/[|<>]/g, '_');
}

export function renderMarkdown(report: RoutingReport) {
  const { events } = inventory(report);
  const counts = new Map<string, number>();
  for (const event of events) {
    const key = [event.flowStage, event.protocol, event.host, event.method, event.verdict].map(cell).join(' | ');
    counts.set(key, (counts.get(key) ?? 0) + 1);
  }
  const lines = [
    '# NullContact routing report', '',
    report.generatedAtIso + ' - ' + report.status, '',
    ...(report.measurement ? [
      'Runtime ' + cell([report.measurement.node, report.measurement.platform, report.measurement.release,
        report.measurement.arch].join(' ')) + ', HEAD ' + (report.measurement.commit ?? 'unknown') +
        ', cold concurrency ' + report.measurement.concurrency + '.', '',
    ] : []),
    '## Live gate', '',
    'BSC Testnet ' + report.gate.chainId + ', block ' + report.gate.blockNumber +
      ', ' + (report.gate.registry ? 'registry ' + report.gate.registry.address : 'registry omitted') + '.',
    'Protected TCP/TLS observations ' + report.audit.attempts + ', ' + report.audit.unexpected +
      ' unexpected clearnet socket observations.',
    'Total events ' + report.totalEvents + ', routed ' + report.routedCount + '.',
    'Echo comparisons used full IP addresses before any masking.', '',
    '| Service | Direct | Nym | Different |', '| --- | --- | --- | --- |',
    ...report.gate.echoes.map(row => '| ' + row.service + ' | ' + row.direct + ' | ' + row.nym + ' | yes |'),
    '', '## Bypass probes', '',
    '| Scope | Probe | Verdict | Denied bytes sent |', '| --- | --- | --- | --- |',
    ...report.gate.probes.map(p => '| ' + [p.scope, p.kind, p.verdict, p.bytesOut].join(' | ') + ' |'),
    '', '## Measurements', '',
  ];
  if (report.status === 'GATE_ONLY') {
    lines.push('No public honeypot was configured. The live HTTPS inspection used ipify JSON as inert data. ' +
      'The redirect and hostile-agent checks ran in memory. No latency benchmarks were collected. ' +
      'Supply `--honeypot-url` for the full three-flow comparison.');
  } else {
    lines.push('Nearest-rank percentiles use successful samples only. Times are in milliseconds. The compact JSON direct percentiles describe warm requests.', '',
      '| Flow | State | N per mode | OFF p50 | OFF p95 | OFF fail % | Nym p50 | Nym p95 | Nym fail % |',
      '| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |');
  }
  for (const { row, groups } of report.details) {
    for (const state of ['Cold', 'Warm'] as const) {
      const direct = groups[`direct${state}`];
      const nym = groups[`nym${state}`];
      const times = [direct.p50Ms, direct.p95Ms, direct.failureRatePct, nym.p50Ms, nym.p95Ms, nym.failureRatePct];
      lines.push('| ' + [row.flowName, state, row.samples, ...times.map(value => value.toFixed(2))].join(' | ') + ' |');
    }
  }
  lines.push('', '## Outbound inventory', '',
    'See [proof.json](proof.json) for every live event, timing, socket attempt and comparison window.', '',
    '| Stage | Protocol | Host | Method | Verdict | Count |', '| --- | --- | --- | --- | --- | ---: |',
    ...[...counts].map(([key, count]) => '| ' + key + ' | ' + count + ' |'),
    '', '## Clearnet exceptions by destination and purpose', '',
    ...report.clearnetExceptions.map(item => '- ' + cell(item.destination) + ' - ' + item.purpose + '. ' + item.justification),
    '', '## Installed SDKs', '',
    ...Object.entries(report.sdkVersions).map(([name, version]) => '- ' + name + ' ' + version),
    '', '## Limits', '', ...report.threatModelDisclosures.map(item => '- ' + item), '');
  return lines.join('\n');
}

export async function writeReport(outDir: string, evidence: ReportEvidence, redact = true) {
  await mkdir(outDir, { recursive: true });
  let proof: string;
  let markdown: string;
  let report: RoutingReport | undefined;
  try {
    report = buildRoutingReport(evidence);
    proof = publicJson(report, redact);
    markdown = renderMarkdown(JSON.parse(proof));
  } catch (error) {
    // Preserve negative evidence, without fabricating percentages or IPs.
    const failure = error instanceof Error ? error.message : 'Incomplete verification';
    report = undefined;
    proof = publicJson({ schemaVersion: 'routing-report-v2', status: 'FAILED', failure, sdkVersions: sdkVersions(), ...evidence }, redact);
    markdown = '# NullContact routing report - FAILED\n\n' + cell(JSON.parse(proof).failure) +
      '. Check [proof.json](proof.json) for available evidence. No complete comparison was verified.\n';
  }
  const options = { flag: evidence.measurement ? 'wx' : 'w', mode: 0o600 };
  await writeFile(join(outDir, 'proof.json'), proof + '\n', options);
  await writeFile(join(outDir, 'ROUTING-REPORT.md'), markdown, options);
  return report?.status ?? 'FAILED';
}
