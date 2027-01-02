import assert from 'node:assert/strict';
import { array, count, duration, fields, percentiles, row, rows, string, time, type Row } from './proofChecks.js';

const sum = (values: number[]) => values.reduce((a, b) => a + b, 0);
const stages = ['discoverMs', 'inspectMs', 'a2aMs'];
const probeKinds = ['DISALLOWED_DESTINATION', 'OVERSIZED_PAYLOAD', 'REDIRECT', 'TUNNEL_DOWN'];

function session(data: unknown, phase: string, direct: string) {
  const s = row(data);
  const audit = row(s.socketAudit);
  const gateways = array(audit.connectedGateways).map(string);
  const unexpected = count(audit.unexpectedClearnetCount);
  const attempts = count(audit.totalAttempts);
  assert(attempts >= gateways.length + unexpected, 'Inconsistent socket counts');
  const passed = gateways.length > 0 && unexpected === 0;
  fields(audit, { verifiedGatewayCount: new Set(gateways).size, auditPassed: passed }, 'socketAudit');
  const echo = row(s.echo);
  const fp = echo.exitIpFingerprint === null ? null : string(echo.exitIpFingerprint);
  if (fp) {
    assert.match(fp, /^[a-f0-9]{12}$/);
    const prefix = string(echo.exitIpRedacted);
    fields(echo, { ipifyRedacted: prefix, icanhazipRedacted: prefix }, 'echo');
  }
  fields(echo, { dualEchoAgreed: fp !== null, differentFromDirect: !!fp && fp !== direct }, 'echo');
  const bootstrap = s.bootstrapMs === null ? null : duration(s.bootstrapMs);
  fields(s, { phase, bootstrapOk: bootstrap !== null }, phase);
  if (!passed) {
    assert.equal(phase, 'session2');
    assert.equal(bootstrap, null);
    assert.match(string(s.bootstrapError), /gateway selection error.*Connection closed normally/);
    assert.equal(s.routedEvents, 0);
    assert.equal(gateways.length, 0);
    assert.equal(audit.auditError, 'Unexpected clearnet target(s): nym-exit.nl-2.silentriver.foo:9001');
  }
  return { s, bootstrap, gateways, passed, attempts, unexpected, fp, prefix: echo.exitIpRedacted };
}

function agentSummary(a: Row, pure: boolean) {
  const name = string(a.agentName);
  const start = time(a.startedAtIso);
  const end = time(a.completedAtIso);
  assert(start < end && Math.abs(end - start - duration(a.wallDurationMs)) < 100, 'Inconsistent agent span');
  const direct = string(row(a.directBaseline).directIpFingerprint);
  const first = session(a.session1, 'session1', direct);
  const second = session(a.session2, 'session2', direct);
  const pair = [first, second];
  // v1 retained a set of target names in the audit error, not a socket log.
  // Check names only. Do not turn these into per-socket byte or connection counts.
  const targets = row(a.targets);
  const protectedHosts = new Set([
    new URL(string(targets.honeypot)).hostname, new URL('https://' + string(targets.rpcHost)).hostname,
    'api.ipify.org', 'icanhazip.com', 'bsc-dataseed.bnbchain.org',
  ]);
  const namedProtected = pair.flatMap(({ s, unexpected }) => {
    if (!unexpected) return [];
    const list = string(row(s.socketAudit).auditError).replace(/^Unexpected clearnet target\(s\): /, '');
    return list.split(', ').map(peer => new URL('https://' + peer).hostname).filter(host => protectedHosts.has(host));
  });
  const cycles = rows(first.s.burstCycles);
  assert.equal(cycles.length, pure ? 10 : 5);
  for (const [i, c] of cycles.entries()) {
    const ok = c.error === null;
    fields(c, { cycle: i + 1, ok, neutralizedAssets: ok ? 2 : 0 }, name);
    duration(c.totalMs);
    for (const key of stages) {
      if (ok) duration(c[key]);
      else assert.equal(c[key], null);
    }
  }
  const successes = cycles.filter(c => c.ok);
  const errors = cycles.filter(c => !c.ok).map(c => string(c.error));
  const probes = [...rows(first.s.bypasses), row(row(first.s.tunnelKill).downProbe)];
  assert.deepEqual(probes.map(p => p.kind), probeKinds);
  for (const p of probes) {
    assert.equal(p.passed, p.verdict === 'BLOCKED' && p.bytesOut === 0);
    if (!p.passed) fields(p, { verdict: 'ERROR', reason: 'Tunnel is FAILED' }, name);
  }
  const down = probes.at(-1)!.passed === true;
  const idle = row(first.s.idleSoak);
  const ka = count(idle.keepalivesRouted);
  const kaFailed = count(idle.keepalivesFailed);
  const rpc = idle.postIdleDiscoverMs !== null;
  const a2a = idle.postIdleA2aMs !== null;
  if (rpc) duration(idle.postIdleDiscoverMs);
  if (a2a) duration(idle.postIdleA2aMs);
  const survived = rpc && a2a && idle.tunnelPhaseAfterIdle === 'READY' && idle.sessionIdAfterIdle === 1;
  fields(idle, {
    targetIdleSec: 75, keepalivesSent: ka + kaFailed, postIdleDiscoverOk: rpc,
    postIdleA2aOk: a2a, survivedSameSession: survived,
  }, name + '.idle');
  const changed = !!first.fp && !!second.fp && first.fp !== second.fp;
  assert.equal(row(second.s.echo).differentFromSession1, changed);
  const final = second.s.finalA2aMs !== null;
  assert.equal(second.s.finalA2aOk, final);
  const rotated = down && second.bootstrap !== null && changed && second.fp !== direct && final;
  const observer = row(second.s.observer);
  const available = observer.fetchedOk === true;
  const endpoints = row(observer.endpointCounts);
  const cards = available ? count(endpoints['/agent-card.json'] ?? 0) : null;
  const posts = available ? count(endpoints['/a2a'] ?? 0) : null;
  const pixels = available ? count(endpoints['/pixel.png'] ?? 0) : null;
  const requests = cards !== null && posts !== null ? cards + posts : null;
  // Cross-check the archived server totals against the client operations
  // only where the server supplied a response. Never fill a missing bucket.
  if (available) {
    assert.equal(cards, successes.length, name + ' card coverage');
    assert.equal(posts, successes.length + Number(final) + Number(a2a), name + ' A2A coverage');
    assert(Object.keys(endpoints).every(k => ['/agent-card.json', '/a2a', '/pixel.png'].includes(k)));
  } else assert.deepEqual(endpoints, {});
  fields(observer, {
    fetchedOk: available, nymCount: requests !== null && pixels !== null ? requests + pixels : null,
    directCount: available ? 0 : null, directPixelHits: available ? 0 : null,
    nymPixelHits: pixels, ...(pure ? { nymRequests: requests } : {}),
  }, name + '.observer');
  // Reproduce v1 exactly. A final A2A alone did not exercise the card sanitizer.
  const legacyZero = !!requests && pixels === 0;
  const passed = probes.filter(p => p.passed).length;
  const attempts = first.attempts + second.attempts;
  const unexpected = first.unexpected + second.unexpected;
  const clean = first.passed && second.passed;
  const overall = first.bootstrap !== null && !!first.fp && first.fp !== direct && !errors.length &&
    passed === probes.length && survived && rotated && legacyZero && clean;
  assert.equal(a.overallPassed, overall, name + '.overallPassed');
  const events = (key: string) => sum(pair.map(({ s }) => count(s[key])));
  const routedEvents = events('routedEvents');
  const blockedEvents = events('blockedEvents');
  const unverifiedEvents = events('unverifiedEvents');
  fields(a.totals, {
    ...(pure ? { burstCyclesRequested: cycles.length } : {}),
    burstCyclesAttempted: cycles.length, burstCyclesSucceeded: successes.length,
    bypassesPassed: passed - Number(down), bypassesTotal: probes.length - 1, idle75sSurvived: survived,
    tunnelKillDownBlocked: down, session2RotationSucceeded: rotated,
    distinctExitFingerprints: [...new Set(pair.map(s => s.fp).filter(Boolean))],
    observerNymRequests: requests, observerNymPixelHits: pixels, zeroPixelVerified: legacyZero,
    totalSocketAttempts: attempts, unexpectedClearnetCount: unexpected, allAuditsPassed: clean,
    routedEvents, blockedEvents, unverifiedEvents,
  }, name + '.totals');
  return {
    name, namedProtected, runId: string(a.runId), region: string(a.region), start, end, pair, second, idle,
    cycles, successes, errors, probes, passed, down, ka, kaFailed, rpc, a2a, rotated, changed,
    cards, posts, requests, pixels, legacyZero, attempts, unexpected, clean, overall,
    routedEvents, blockedEvents, unverifiedEvents,
  };
}

type Agent = ReturnType<typeof agentSummary>;

function metrics(agents: Agent[]) {
  const sessions = agents.flatMap(a => a.pair);
  const cycles = agents.flatMap(a => a.successes);
  const stage = (key: string) => percentiles(cycles.map(c => duration(c[key])));
  const boots = sessions.flatMap(s => s.bootstrap === null ? [] : [s.bootstrap]);
  return {
    sessions, boots, completed: cycles.length, attempted: sum(agents.map(a => a.cycles.length)),
    boot: percentiles(boots), discover: stage('discoverMs'), inspect: stage('inspectMs'), a2a: stage('a2aMs'),
    sockets: sum(agents.map(a => a.attempts)), unexpected: sum(agents.map(a => a.unexpected)),
  };
}

function regions(data: unknown, agents: Agent[]) {
  const groups = rows(data);
  assert.equal(groups.length, new Set(agents.map(a => a.region)).size);
  assert.equal(new Set(groups.map(r => r.region)).size, groups.length);
  for (const r of groups) {
    const group = agents.filter(a => a.region === r.region);
    const m = metrics(group);
    fields(r, {
      agents: group.map(a => a.name), burstCycles: m.completed + '/' + m.attempted,
      bootstrapP50Ms: m.boot.p50, discoverP50Ms: m.discover.p50, inspectP50Ms: m.inspect.p50,
      a2aP50Ms: m.a2a.p50, socketAttempts: m.sockets, unexpectedClearnetCount: m.unexpected,
    }, 'byRegion');
  }
}

export function verifyFleet(data: unknown, pure: boolean) {
  const f = row(data);
  assert.equal(f.schemaVersion, pure ? 'pure-vps-soak-v1' : '1.0.0');
  const agents = rows(f.agents).map(agent => agentSummary(agent, pure));
  const n = agents.length;
  assert.equal(n, pure ? 9 : 6);
  for (const key of ['name', 'runId'] as const) {
    assert.equal(new Set(agents.map(a => a[key])).size, n, 'Duplicate agent ' + key);
  }
  const starts = agents.map(a => a.start);
  const ends = agents.map(a => a.end);
  const overlap = Math.min(...ends) - Math.max(...starts);
  const span = Math.max(...ends) - Math.min(...starts);
  assert(overlap > 0 && Math.min(...starts) >= time(f.startedAtIso) &&
    Math.max(...ends) <= time(f.completedAtIso), 'Invalid campaign overlap or bounds');
  const m = metrics(agents);
  const gateways = new Set(m.sessions.flatMap(s => s.gateways));
  const exits = new Map(m.sessions.filter(s => s.fp).map(s => [s.fp, s.prefix]));
  const probes = agents.flatMap(a => a.probes);
  const ka = sum(agents.map(a => a.ka));
  const failed = sum(agents.map(a => a.kaFailed));
  const observed = agents.filter(a => a.requests !== null);
  const requests = sum(observed.map(a => count(a.requests)));
  const pixels = sum(observed.map(a => count(a.pixels)));
  const ratio = (value: number) => value + '/' + n;
  const summary = {
    agents: n, continents: new Set(agents.map(a => a.region.split('-')[0])).size,
    sessionsBootstrapped: m.boots.length, sessionsTotal: m.sessions.length,
    distinctEntryGateways: gateways.size, distinctExitFingerprints: exits.size,
    bootstrapP50Ms: m.boot.p50, bootstrapP95Ms: m.boot.p95,
    burstCyclesPassed: m.completed, burstCyclesAttempted: m.attempted,
    discoverP50Ms: m.discover.p50, discoverP95Ms: m.discover.p95,
    inspectP50Ms: m.inspect.p50, inspectP95Ms: m.inspect.p95,
    a2aP50Ms: m.a2a.p50, a2aP95Ms: m.a2a.p95,
    bypassProbesPassed: probes.filter(p => p.passed).length, bypassProbesTotal: probes.length,
    keepalivesRouted: ka, keepalivesFailed: failed,
    postIdleRpcOk: agents.filter(a => a.rpc).length, postIdleA2aOk: agents.filter(a => a.a2a).length,
    rotationsSucceeded: agents.filter(a => a.rotated).length,
    zeroPixelVerifiedAgents: agents.filter(a => a.legacyZero).length,
    serverObservedNymRequests: requests, serverObservedPixelHits: pixels,
    socketAuditObservations: m.sockets, unexpectedClearnetSockets: m.unexpected,
    socketAuditsPassed: agents.filter(a => a.clean).length, overallPassed: agents.filter(a => a.overall).length,
  };
  const fleet = row(f.fleetSummary);
  const down = agents.filter(a => a.down).length;
  if (pure) {
    fields(f, { codeCommit: '5f1df70', cyclesPerAgent: 10, idleSec: 75,
      wallDurationSec: (time(f.completedAtIso) - time(f.startedAtIso)) / 1000 }, 'campaign');
    fields(fleet, summary, 'fleetSummary');
  } else {
    regions(f.byRegion, agents);
    fields(fleet, {
      continents: summary.continents, concurrentAgents: n,
      sessionsBootstrapped: m.boots.length + '/' + m.sessions.length,
      distinctEntryGatewaysConnected: gateways.size, distinctNymExitsObserved: exits.size,
      distinctNymExitPrefixes: [...exits].map(([fingerprint, prefixRedacted]) => ({ fingerprint, prefixRedacted })),
      bootstrapLatencyMs: m.boot,
      burstStress: {
        cyclesSucceeded: m.completed, cyclesAttempted: m.attempted, successRatePct: 100 * m.completed / m.attempted,
        discoverLatencyMs: m.discover, inspectLatencyMs: m.inspect, a2aLatencyMs: m.a2a,
      },
      bypassDrills: { passed: summary.bypassProbesPassed, total: probes.length,
        deniedBytesSent: sum(probes.map(p => count(p.bytesOut))), probesPerAgent: probeKinds },
      socketAudit: {
        auditsPassed: ratio(summary.socketAuditsPassed), totalSocketAttempts: m.sockets,
        unexpectedClearnetCount: m.unexpected, routedEvents: sum(agents.map(a => a.routedEvents)),
        blockedEvents: sum(agents.map(a => a.blockedEvents)), unverifiedEvents: sum(agents.map(a => a.unverifiedEvents)),
      },
    }, 'fleetSummary');
    fields(fleet.idleKeepalive75sSoak, {
      targetIdleSec: 75, upstreamIprDropThresholdSec: 60, keepalivesRouted: ka + '/' + (ka + failed),
      tunnelAliveAndPostIdleDiscoverSurvived: ratio(summary.postIdleRpcOk),
      postIdleDiscoverLatencyMs: percentiles(agents.filter(a => a.rpc).map(a => duration(a.idle.postIdleDiscoverMs))),
      postIdleCrossOriginA2aFirstAttemptSurvived: ratio(summary.postIdleA2aOk),
    }, 'idle');
    fields(fleet.tunnelKillAndRotation7548, {
      killTunnelDownProbeBlocked: ratio(down),
      session2Bootstrapped: ratio(agents.filter(a => a.second.bootstrap !== null).length),
      session2FullRotationAndA2aSucceeded: ratio(summary.rotationsSucceeded),
      session2DistinctExitFromSession1: ratio(agents.filter(a => a.changed).length),
      session2A2aLatencyMs: percentiles(agents.filter(a => a.second.s.finalA2aOk).map(a => duration(a.second.s.finalA2aMs))),
    }, 'rotation');
    const server = row(fleet.honeypotServerVerification);
    const missing = agents.filter(a => a.requests === null);
    assert.equal(missing.length, 1);
    const agent = missing[0]!;
    const extra = agent.successes.length * 2;
    fields(server.outOfBandAuditForTimedOutSession2Agent, {
      agentName: agent.name, runId: agent.runId, nymRequestsObserved: extra,
      directRequestsObserved: 0, trackingPixelHits: 0,
      endpointCounts: { '/agent-card.json': extra / 2, '/a2a': extra / 2 },
    }, 'out-of-band');
    fields(server, {
      inBandNymVerifiedAgents: ratio(observed.length), inBandNymRequestsObserved: requests,
      inBandTrackingPixelHits: pixels, totalServerObservedNymRequestsAll6Agents: requests + extra,
      totalServerObservedPixelHitsAll6Agents: pixels + count(row(server.outOfBandAuditForTimedOutSession2Agent).trackingPixelHits),
    }, 'observer');
  }
  return {
    agents, summary, span, overlap, down, observed: observed.length,
    campaignSeconds: (time(f.completedAtIso) - time(f.startedAtIso)) / 1000,
    protectedTargetsNamed: new Set(agents.flatMap(a => a.namedProtected)).size,
    cleanSessions: m.sessions.filter(s => s.passed).length,
    cards: sum(observed.map(a => count(a.cards))), posts: sum(observed.map(a => count(a.posts))),
    cardAgents: observed.filter(a => a.cards).length,
    zeroPixelCardAgents: observed.filter(a => a.cards && a.pixels === 0).length,
  };
}
