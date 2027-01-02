import { describe, expect, it } from 'vitest';
import { aggregateSoak } from '../src/aggregateSoak.js';
import { readSoakObserver, unavailableObserver } from '../src/soakEvidence.js';

function agent(name: string) {
  const runId = 'run-' + name;
  const session = (phase: string, exit: string) => ({
    phase, bootstrapOk: true, bootstrapMs: 20,
    echo: { exitIpFingerprint: exit, dualEchoAgreed: true, differentFromDirect: true },
    socketAudit: {
      auditError: null, auditPassed: true, observations: [{
        destination: 'entry.example', classification: 'NYM_ENTRY_OR_DIRECTORY', basis: 'DIRECTORY_WSS', connected: true,
      }],
    },
  });
  const probe = (kind: string) => ({
    kind, verdict: 'BLOCKED', dispatch: kind === 'REDIRECT' ? 'REDIRECT_NOT_FOLLOWED' : 'PRE_DISPATCH_BLOCK',
    bytesOut: kind === 'REDIRECT' ? null : 0,
  });
  const expected = { cards: 1, a2a: 3 };
  const observer = readSoakObserver({
    runId, observations: Array.from({ length: 4 }, (_, id) => ({
      id: String(id), endpoint: id ? '/a2a' : '/agent-card.json', method: id ? 'POST' : 'GET',
      mode: 'NYM_PROTECTED', trackingPixelHit: false,
    })),
  }, runId, expected);
  return {
    schemaVersion: 'soak-agent-v2', agentName: name, runId, measurementStatus: 'FINISHED',
    startedAtIso: '2026-01-01T00:00:00Z', completedAtIso: '2026-01-01T00:02:00Z',
    targets: { registry: '0x' + 'a'.repeat(40), honeypot: 'https://pot.example', rpcHost: 'rpc.example', erc8004AgentId: '1' },
    cycles: 1, idleSec: 75, postIdleHealth: true,
    directBaseline: { directIpFingerprint: '111111111111' },
    overallPassed: false, totals: { burstCyclesSucceeded: 900 },
    session1: {
      ...session('session1', '222222222222'), chainId: 97,
      burstCycles: [{ cycle: 1, ok: true, error: null, discoverMs: 1, inspectMs: 2, a2aMs: 3, neutralizedAssets: 2 }],
      bypasses: ['DISALLOWED_DESTINATION', 'OVERSIZED_PAYLOAD', 'REDIRECT'].map(probe),
      tunnelKill: { phaseAfterKill: 'FAILED', downProbe: probe('TUNNEL_DOWN') },
      idleSoak: {
        targetIdleSec: 75, actualIdleMs: 75000, sessionIdAfterIdle: 1, tunnelPhaseAfterIdle: 'READY',
        postIdleDiscoverRetries: 0, postIdleA2aRetries: 0, postIdleDiscoverOk: true, postIdleDiscoverMs: 5, postIdleA2aOk: true, postIdleA2aMs: 3,
        postIdleHealth: { httpStatus: 200, ok: true },
      },
    },
    session2: { ...session('session2', '333333333333'), finalA2aOk: true, finalA2aMs: 3, observer },
  };
}

describe('offline v2 fleet aggregation', () => {
  it('uses session observations, preserves first failures and never combines exit fingerprints', () => {
    const a = agent('a');
    const b = agent('b');
    b.session1.idleSoak.postIdleA2aOk = false;
    b.session2.observer.expected.a2a--;
    b.session2.observer.coverage = 'PARTIAL';
    b.session2.socketAudit.observations[0]!.destination = 'rpc.example';
    const report = aggregateSoak([b, a]);
    expect(report).toEqual(aggregateSoak([a, b]));
    expect(report).toMatchObject({
      overallPassed: 1, agents: 2, strictSessionsPassed: 3, unexpectedClearnetSockets: 1,
      protectedHostClearnetAttempts: 1, protectedHostClearnetConnections: 1,
      burstAttempted: 2, burstSucceeded: 2, probesBlocked: 8, zeroPixelVerifiedAgents: 1,
      byIdleSeconds: [{ seconds: 75, firstRpcOk: 2, firstA2aOk: 1, healthAttempts: 2, healthOk: 2 }],
    });
    expect(JSON.stringify(report)).not.toContain('333333333333');
  });

  it('separates a stale pool recovery from first-attempt availability', () => {
    const a = agent('a');
    a.session1.idleSoak.postIdleA2aRetries = 1;
    expect(aggregateSoak([a])).toMatchObject({ overallPassed: 1, passedWithoutIdleRetry: 0 });
    expect(aggregateSoak([a]).byIdleSeconds).toMatchObject([
      { firstA2aOk: 0, finalA2aOk: 1, firstRpcOk: 1, finalRpcOk: 1 },
    ]);
  });

  it('keeps pixel hits independent of complete card and interaction coverage', () => {
    const a = agent('a');
    const observer = a.session2.observer;
    observer.nymCount = 5;
    observer.nymPixelHits = 1;
    observer.endpointCounts['/pixel.png'] = 1;
    expect(aggregateSoak([a])).toMatchObject({
      completeObservers: 1, observedPixelHits: 1, zeroPixelVerifiedAgents: 0, overallPassed: 0,
    });
  });

  it('retains missing evidence and never upgrades partial coverage even with matching counts', () => {
    const a = agent('a');
    a.session2.observer = unavailableObserver({ cards: 1, a2a: 3 }, 'unavailable');
    expect(aggregateSoak([a])).toMatchObject({ observedNymRequests: null, observedPixelHits: null, overallPassed: 0 });
    const b = agent('b');
    b.session2.observer.coverage = 'PARTIAL';
    expect(aggregateSoak([a, b])).toMatchObject({
      observers: [{ coverage: 'UNAVAILABLE', pixelHits: null }, { coverage: 'PARTIAL', nymRequests: 4 }],
      zeroPixelVerifiedAgents: 0, observedNymRequests: 4, overallPassed: 0,
    });
  });

  it('rejects duplicate identities, changed targets, incomplete files and disjoint intervals', () => {
    const a = agent('a');
    const b = agent('b');
    for (const patch of [
      { runId: a.runId }, { agentName: a.agentName }, { targets: { ...b.targets, erc8004AgentId: '2' } },
      { measurementStatus: 'INCOMPLETE' }, { startedAtIso: a.completedAtIso, completedAtIso: '2026-01-01T00:05:00Z' },
    ]) expect(() => aggregateSoak([a, { ...b, ...patch }])).toThrow();
  });
});
