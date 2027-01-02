import assert from 'node:assert/strict';
import { array, count, duration, fields, percentiles, row, rows, string, time, type Row } from './proofChecks.js';

const names = {
  DISCOVER: 'BSC Testnet Discovery (eth_call ownerOf)',
  INSPECT: 'Agent Metadata Inspect (HTTPS)',
  INTERACT: 'A2A ping (HTTPS)',
};
const groups = ['directCold', 'directWarm', 'nymCold', 'nymWarm'];

function timings(proof: Row, windows: Row[]) {
  const details = rows(proof.details);
  const benchmarks = rows(proof.benchmarks);
  assert.equal(details.length, 3);
  assert.equal(benchmarks.length, 3);
  return Object.entries(names).map(([flow, flowName], index) => {
    let failed = 0;
    const compact: Row = { flowName, samples: 20 };
    const expanded: Row = {};
    let cold = 0;
    for (const profile of groups) {
      const subset = windows.filter(w => w.flow === flow && w.profile === profile);
      assert.equal(subset.length, profile.endsWith('Cold') ? 20 : 1, flow + ' ' + profile);
      const values = subset.flatMap(w => {
        const samples = array(w.timings);
        assert.equal(samples.length, subset.length === 20 ? 1 : 20);
        const missing = samples.filter(t => t === null).length;
        assert.deepEqual(w.errors, Array(missing).fill('operation timed out'));
        return samples.filter(t => t !== null).map(duration);
      });
      const { p50, p95 } = percentiles(values);
      const failures = 20 - values.length;
      failed += failures;
      if (profile === 'nymCold') cold = values.length;
      compact[profile + 'P50Ms'] = p50;
      compact[profile + 'P95Ms'] = p95;
      expanded[profile] = { attempts: 20, failures, failureRatePct: 100 * failures / 20, p50Ms: p50, p95Ms: p95 };
    }
    compact.directP50Ms = compact.directWarmP50Ms;
    compact.directP95Ms = compact.directWarmP95Ms;
    compact.failureRatePct = 100 * failed / 80;
    assert.deepEqual(benchmarks[index], compact, flow + ' benchmark percentiles');
    assert.deepEqual(details[index], { row: compact, groups: expanded }, flow + ' detailed percentiles');
    return cold;
  });
}

function verifyGate(gate: Row) {
  fields(gate, {
    chainId: '0x61', failures: [], httpsCheck: 'HONEYPOT_CARD_AND_A2A',
    local: { scope: 'LOCAL_IN_MEMORY', passed: true, intercepted: 2, pixelHits: 0 },
  }, 'gate');
  duration(gate.bootstrapMs);
  assert.match(string(gate.blockNumber), /^0x[0-9a-f]+$/);
  assert.match(string(gate.dns), /^\d+\.\d+\.x\.x$/);
  const [first, other] = rows(gate.echoes);
  assert.equal(rows(gate.echoes).length, 2);
  assert(first && other && first.service !== other.service);
  assert.notEqual(string(first.direct), string(first.nym));
  fields(other, { direct: first.direct, nym: first.nym }, 'echo');
  const probes = rows(gate.probes);
  const passed = probes.filter(p => p.verdict === 'BLOCKED' && p.bytesOut === 0);
  const live = passed.filter(p => p.scope === 'LIVE');
  assert.deepEqual(live.map(p => p.kind).sort(),
    ['DISALLOWED_DESTINATION', 'OVERSIZED_PAYLOAD', 'PRIVACY_DOWNGRADE', 'REDIRECT', 'TUNNEL_DOWN']);
  assert.equal(passed.filter(p => p.scope === 'LOCAL_IN_MEMORY' && p.kind === 'REDIRECT').length, 1);
  assert.equal(passed.length, probes.length);
  return {
    directEchoIp: first.direct, nymEchoIp: first.nym, blockedBypassCount: live.length,
    bypassProbesPassed: passed.length, bypassProbesTotal: probes.length,
  };
}

export function verifyBenchmark(data: unknown) {
  const p = row(data);
  time(p.generatedAtIso);
  const gate = row(p.gate);
  const windows = rows(p.windows);
  assert.equal(windows.length, 126);
  const cold = timings(p, windows);
  const direct = windows.filter(w => string(w.profile).startsWith('direct'));
  const nym = windows.filter(w => string(w.profile).startsWith('nym'));
  const all = [gate, ...windows];
  const sockets = all.flatMap(w => rows(w.sockets));
  for (const w of direct) assert.deepEqual(w.sockets, []);
  for (const w of [gate, ...nym]) {
    assert(!w.auditFailure && rows(w.sockets).some(s => s.basis === 'DIRECTORY_WSS' && s.connected === true),
      'Missing verified gateway');
  }
  const peers = new Set<string>();
  for (const s of sockets) {
    assert(s.transport === 'TCP' || s.transport === 'TLS');
    fields(s, { connected: true, servername: s.host, remoteAddress: '198.18.x.x' }, 'socket');
    assert(s.basis === 'DIRECTORY_WSS' || s.basis === 'SDK_DIRECTORY');
    peers.add(string(s.host) + ':' + count(s.port));
  }
  const unexpected = sockets.filter(s => s.classification !== 'NYM_ENTRY_OR_DIRECTORY').length;
  assert.equal(unexpected, 0);
  const events = all.flatMap(w => rows(w.events));
  assert.equal(new Set(events.map(e => string(e.id))).size, events.length, 'Duplicate event');
  const byVerdict = (verdict: string) => events.filter(e => e.verdict === verdict);
  const off = byVerdict('CLEARNET');
  const destinations = new Set([...off.map(e => string(e.host)), ...peers]);
  const declared = rows(p.clearnetExceptions);
  assert.equal(declared.length, destinations.size);
  assert.deepEqual(new Set(declared.map(d => d.destination)), destinations);
  const probes = verifyGate(gate);
  const failures = windows.flatMap(w => array(w.errors)).length;
  const routed = byVerdict('ROUTED');
  const blocked = byVerdict('BLOCKED');
  const unverified = byVerdict('UNVERIFIED');
  const cards = routed.filter(e => e.flowStage === 'INSPECT' && e.method === 'GET').length;
  const decisions = blocked.filter(e => e.method === 'IMG_PIXEL_BLOCKED' && e.bytesOut === 0).length;
  assert.equal(decisions, cards * 2);
  assert.equal(blocked.length, decisions + probes.blockedBypassCount);
  assert.equal(unverified.filter(e => e.flowStage === 'BOOTSTRAP' && e.method === 'eth_chainId').length, 1);
  assert.equal(unverified.length, failures + 1);
  assert.equal(events.length, routed.length + blocked.length + off.length + unverified.length);
  fields(p, {
    ...probes, totalRequests: events.length, routedCount: routed.length, clearnetExceptionCount: destinations.size,
    status: failures ? 'MEASURED_WITH_FAILURES' : 'PASSED', audit: { attempts: sockets.length, unexpected },
  }, 'proof');
  // Determine overlap from actual OFF request start times and elapsed times.
  const starts = direct.filter(w => w.profile === 'directCold').flatMap(w => rows(w.events))
    .map(e => ({ start: count(e.timestampMs), length: duration(e.latencyMs) }));
  const overlap = Math.max(...starts.map(({ start }) =>
    starts.filter(t => t.start <= start && t.start + t.length > start).length));
  return {
    cold, failures, cards, decisions, overlap, directWindows: direct.length, nymWindows: nym.length,
    gateSockets: rows(gate.sockets).length, benchmarkSockets: sockets.length - rows(gate.sockets).length,
    exceptions: destinations.size, totalEvents: events.length, routed: routed.length, off: off.length,
    blocked: blocked.length, unverified: unverified.length, ...probes,
  };
}
