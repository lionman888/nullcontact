import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { BSC_TESTNET_CHAIN_ID } from '@nullcontact/shared';
import { endpoints, publicUrl } from './config.js';
import { checkRedaction, count, duration, fields, percentiles, row, rows, string, time, type Row } from './proofChecks.js';

function observerResult(observer: Row, cards: number, posts: number) {
  const endpoints = row(observer.endpointCounts);
  assert(Object.keys(endpoints).every(k => ['/agent-card.json', '/a2a', '/pixel.png'].includes(k)));
  if (observer.fetchedOk === false) {
    fields(observer, {
      coverage: 'UNAVAILABLE', nymRequests: null, nymPixelHits: null, directPixelHits: null, endpointCounts: {},
    }, 'observer');
    return { coverage: 'UNAVAILABLE', nymRequests: null, pixelHits: null, cards: null, a2a: null };
  }
  assert(observer.fetchedOk === true && ['COMPLETE', 'PARTIAL'].includes(string(observer.coverage)));
  const nymRequests = count(observer.nymRequests);
  const pixelHits = count(observer.nymPixelHits) + count(observer.directPixelHits);
  const direct = count(observer.directCount);
  assert(count(observer.directPixelHits) <= direct);
  assert.equal(observer.nymCount, nymRequests + count(observer.nymPixelHits));
  assert.equal(count(endpoints['/pixel.png'] ?? 0), pixelHits);
  const observedCards = count(endpoints['/agent-card.json'] ?? 0);
  const observedPosts = count(endpoints['/a2a'] ?? 0);
  assert.equal(observedCards + observedPosts + pixelHits, count(observer.nymCount) + direct);
  fields(observer.expected, { cards, a2a: posts }, 'observer.expected');
  const complete = observer.coverage === 'COMPLETE' && direct === 0 &&
    cards > 0 && observedCards === cards && observedPosts === posts;
  return {
    coverage: complete ? 'COMPLETE' : 'PARTIAL', nymRequests, pixelHits,
    cards: observedCards, a2a: observedPosts,
  };
}

function session(data: unknown, phase: string, protectedHosts: string[]) {
  const s = row(data);
  assert.equal(s.phase, phase);
  const boot = s.bootstrapMs === null ? null : duration(s.bootstrapMs);
  assert.equal(s.bootstrapOk, boot !== null);
  const echo = row(s.echo);
  const exit = echo.exitIpFingerprint === null ? null : string(echo.exitIpFingerprint);
  if (exit) assert.match(exit, /^[0-9a-f]{12}$/);
  const audit = row(s.socketAudit);
  const sockets = rows(audit.observations);
  const protectedHost = (item: Row) => [string(item.destination), item.servername].some(host =>
    typeof host === 'string' && protectedHosts.includes(host.toLowerCase().replace(/\.$/, '')));
  const unexpected = sockets.filter(item => protectedHost(item) || item.classification !== 'NYM_ENTRY_OR_DIRECTORY' ||
    !['DIRECTORY_WSS', 'PINNED_ENTRY', 'SDK_DIRECTORY'].includes(string(item.basis)));
  const protectedAttempts = unexpected.filter(protectedHost);
  const unverifiedBootstrap = unexpected.filter(item =>
    !protectedHost(item) && item.phase === 'BOOTSTRAPPING' && item.basis === 'UNLISTED');
  const passed = audit.auditError === null && !unexpected.length &&
    sockets.some(item => item.connected === true && item.basis !== 'SDK_DIRECTORY');
  return { s, boot, echo, exit, passed, attempts: sockets.length, unexpected: unexpected.length,
    protectedAttempts, unverifiedBootstrap: unverifiedBootstrap.length };
}

function blocked(probe: Row) {
  return probe.verdict === 'BLOCKED' && (probe.kind === 'REDIRECT'
    ? probe.dispatch === 'REDIRECT_NOT_FOLLOWED' && probe.bytesOut === null
    : probe.dispatch === 'PRE_DISPATCH_BLOCK' && probe.bytesOut === 0);
}

function measure(a: Row, protectedHosts: string[]) {
  fields(a, { schemaVersion: 'soak-agent-v2', measurementStatus: 'FINISHED' }, 'agent');
  const name = string(a.agentName);
  const runId = string(a.runId);
  assert.match(name, /^[A-Za-z0-9_-]+$/);
  assert.match(runId, /^[A-Za-z0-9_-]{4,64}$/);
  const start = time(a.startedAtIso);
  const end = time(a.completedAtIso);
  const first = session(a.session1, 'session1', protectedHosts);
  const second = session(a.session2, 'session2', protectedHosts);
  const requested = count(a.cycles);
  const cycles = rows(first.s.burstCycles);
  assert(requested >= 1 && requested <= 50 && cycles.length <= requested);
  for (const [i, c] of cycles.entries()) {
    fields(c, { cycle: i + 1, ok: c.error === null }, 'cycle');
    if (c.inspectMs !== null) duration(c.inspectMs);
    if (c.ok) {
      duration(c.discoverMs);
      duration(c.inspectMs);
      duration(c.a2aMs);
      assert(count(c.neutralizedAssets) >= 2);
    }
  }
  const successes = cycles.filter(c => c.ok);
  const idle = row(first.s.idleSoak);
  const idleSec = count(a.idleSec);
  assert(idleSec >= 1 && idleSec <= 600 && idle.targetIdleSec === idleSec);
  const attempted = duration(idle.actualIdleMs) > 0;
  const rpc = attempted && idle.postIdleDiscoverOk === true;
  const post = attempted && idle.postIdleA2aOk === true;
  const rpcRetries = count(idle.postIdleDiscoverRetries);
  const postRetries = count(idle.postIdleA2aRetries);
  assert(postRetries <= 1, 'Too many post-idle A2A retries');
  const firstRpc = rpc && rpcRetries === 0;
  const firstPost = post && postRetries === 0;
  if (rpc) duration(idle.postIdleDiscoverMs);
  if (post) duration(idle.postIdleA2aMs);
  const health = idle.postIdleHealth === null ? null : row(idle.postIdleHealth);
  if (health) {
    const status = health.httpStatus === null ? null : count(health.httpStatus);
    assert(a.postIdleHealth === true && attempted && health.ok === (status !== null && status >= 200 && status < 300));
  }
  const probes = rows(first.s.bypasses);
  const kinds = ['DISALLOWED_DESTINATION', 'OVERSIZED_PAYLOAD', 'REDIRECT'];
  assert.deepEqual(probes.map(p => p.kind), kinds.slice(0, probes.length));
  const kill = row(first.s.tunnelKill);
  const down = kill.downProbe === null ? null : row(kill.downProbe);
  const downBlocked = kill.phaseAfterKill === 'FAILED' && down?.kind === 'TUNNEL_DOWN' && blocked(down);
  if (down) probes.push(down);
  const direct = row(a.directBaseline).directIpFingerprint;
  if (direct !== null) assert.match(string(direct), /^[0-9a-f]{12}$/);
  const echoOk = (s: typeof first) => s.boot !== null && s.echo.dualEchoAgreed === true &&
    s.echo.differentFromDirect === true && !!s.exit && !!direct && s.exit !== direct;
  const final = second.s.finalA2aOk === true;
  if (final) duration(second.s.finalA2aMs);
  const rotation = downBlocked && echoOk(second) && !!first.exit && second.exit !== first.exit && final;
  const observer = observerResult(row(second.s.observer), cycles.filter(c => c.inspectMs !== null).length,
    successes.length + Number(post) + Number(final));
  const zeroPixel = observer.coverage === 'COMPLETE' && observer.pixelHits === 0;
  const passed = first.s.chainId === BSC_TESTNET_CHAIN_ID && echoOk(first) && successes.length === requested &&
    first.passed && second.passed && probes.length === 4 && probes.every(blocked) && rpc && post &&
    idle.tunnelPhaseAfterIdle === 'READY' && idle.sessionIdAfterIdle === 1 && rotation && zeroPixel;
  return {
    name, runId, start, end, sessions: [first, second], requested, attempts: cycles.length, successes,
    probes, idleSec, attempted, firstRpc, firstPost, rpcRetries, postRetries,
    rpc, post, health, downBlocked, rotation, observer, zeroPixel, passed,
  };
}

// The v2 records contain no campaign salt identifier. Compare exit fingerprints
// within an agent only, even when every operator supplied their own salt.
export function aggregateSoak(inputs: unknown[]) {
  assert(inputs.length, 'Expected finished soak-agent-v2 files');
  checkRedaction(inputs);
  const targets = row(row(inputs[0]).targets);
  assert.match(string(targets.registry), /^0x[0-9a-f]{40}$/i);
  const agentId = string(targets.erc8004AgentId);
  assert.match(agentId, /^\d+$/);
  const rpcUrl = publicUrl('https://' + string(targets.rpcHost), true);
  const honeypot = publicUrl(string(targets.honeypot), true);
  const { allowedHosts } = endpoints({ rpcUrl, honeypot, agentId, entryHosts: [] });
  const agents = rows(inputs).map(a => {
    assert.deepEqual(a.targets, targets, 'Different soak targets');
    return measure(a, allowedHosts);
  }).sort((a, b) => a.name < b.name ? -1 : a.name === b.name ? 0 : 1);
  for (const key of ['name', 'runId'] as const) {
    assert.equal(new Set(agents.map(a => a[key])).size, agents.length, 'Duplicate ' + key);
  }
  const overlapMs = Math.min(...agents.map(a => a.end)) - Math.max(...agents.map(a => a.start));
  assert(overlapMs > 0, 'No common agent execution interval');
  const sum = (values: number[]) => values.reduce((total, value) => total + value, 0);
  const sessions = agents.flatMap(a => a.sessions);
  const protectedAttempts = sessions.flatMap(s => s.protectedAttempts);
  const successes = agents.flatMap(a => a.successes);
  const probes = agents.flatMap(a => a.probes);
  const observed = agents.filter(a => a.observer.coverage !== 'UNAVAILABLE');
  return {
    schemaVersion: 'soak-fleet-v2', agents: agents.length, overlapMs,
    sessions: sessions.length, bootstrapped: sessions.filter(s => s.boot !== null).length,
    socketObservations: sum(sessions.map(s => s.attempts)), unexpectedClearnetSockets: sum(sessions.map(s => s.unexpected)),
    protectedHostClearnetAttempts: protectedAttempts.length,
    protectedHostClearnetConnections: protectedAttempts.filter(p => p.connected === true).length,
    unverifiedGatewayHandshakeAttempts: sum(sessions.map(s => s.unverifiedBootstrap)),
    otherUnexpectedAttempts: sum(sessions.map(s => s.unexpected - s.unverifiedBootstrap - s.protectedAttempts.length)),
    strictSessionsPassed: sessions.filter(s => s.passed).length,
    burstRequested: sum(agents.map(a => a.requested)), burstAttempted: sum(agents.map(a => a.attempts)),
    burstSucceeded: successes.length,
    burstA2aMs: successes.length ? percentiles(successes.map(c => duration(c.a2aMs))) : null,
    probesRecorded: probes.length, probesBlocked: probes.filter(blocked).length,
    probesUnavailable: probes.filter(p => p.verdict === 'UNAVAILABLE').length,
    tunnelDownBlocked: agents.filter(a => a.downBlocked).length, rotations: agents.filter(a => a.rotation).length,
    byIdleSeconds: [...new Set(agents.map(a => a.idleSec))].sort((a, b) => a - b).map(seconds => {
      const group = agents.filter(a => a.idleSec === seconds);
      return {
        seconds, agents: group.length, attempted: group.filter(a => a.attempted).length,
        firstRpcOk: group.filter(a => a.firstRpc).length, firstA2aOk: group.filter(a => a.firstPost).length,
        rpcRetries: sum(group.map(a => a.rpcRetries)), a2aRetries: sum(group.map(a => a.postRetries)),
        finalRpcOk: group.filter(a => a.rpc).length, finalA2aOk: group.filter(a => a.post).length,
        healthAttempts: group.filter(a => a.health).length, healthOk: group.filter(a => a.health?.ok).length,
      };
    }),
    observers: agents.map(a => ({ agent: a.name, ...a.observer })),
    completeObservers: observed.filter(a => a.observer.coverage === 'COMPLETE').length,
    partialObservers: observed.filter(a => a.observer.coverage === 'PARTIAL').length,
    unavailableObservers: agents.length - observed.length,
    observedCards: observed.length ? sum(observed.map(a => count(a.observer.cards))) : null,
    observedA2a: observed.length ? sum(observed.map(a => count(a.observer.a2a))) : null,
    observedNymRequests: observed.length ? sum(observed.map(a => count(a.observer.nymRequests))) : null,
    observedPixelHits: observed.length ? sum(observed.map(a => count(a.observer.pixelHits))) : null,
    zeroPixelVerifiedAgents: agents.filter(a => a.zeroPixel).length,
    passedWithoutIdleRetry: agents.filter(a => a.passed && a.firstRpc && a.firstPost).length,
    overallPassed: agents.filter(a => a.passed).length,
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const inputs = process.argv.slice(2).map(path => JSON.parse(readFileSync(path, 'utf8')) as unknown);
    console.log(JSON.stringify(aggregateSoak(inputs), null, 2));
  } catch (error) {
    // Never echo malformed JSON, paths or assertion diffs from untrusted files.
    console.error(error instanceof assert.AssertionError && !error.generatedMessage
      ? error.message.split('\n')[0] : 'Invalid or unreadable soak-agent-v2 input');
    process.exitCode = 1;
  }
}
