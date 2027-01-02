import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { aggregateSoak } from './aggregateSoak.js';
import { count, fields, row, rows, string } from './proofChecks.js';

// Keep the new measurements separate from the five v1 proofs. Verify each
// final result from its observations before comparing the campaign totals.
export function recheck(directory: string, size: number) {
  const files = readdirSync(directory).filter(name => name.endsWith('.json')).sort();
  assert.equal(files.length, size, 'Unexpected number of measurement files');
  const records = files.map(file => {
    const agent = row(JSON.parse(readFileSync(join(directory, file), 'utf8')));
    assert.equal(file, string(agent.agentName) + '.json');
    const first = row(agent.session1);
    const idle = row(first.idleSoak);
    fields(first, { chainId: 97, chainIdError: null }, file);
    fields(agent, { cycles: size === 9 ? 10 : 1, postIdleHealth: true }, file);
    const retries = rows(first.stalePoolRetries);
    // The only replay recorded in these specific campaigns was post-idle.
    assert.deepEqual(row(agent.session2).stalePoolRetries, []);
    assert.equal(retries.length, count(idle.postIdleA2aRetries));
    assert.equal(idle.postIdleDiscoverRetries, 0);
    for (const retry of retries) {
      fields(retry, {
        method: 'POST', path: '/a2a', stage: 'INTERACT', firstError: 'hyper error: operation was canceled',
        finalVerdict: 'ROUTED', finalStatus: 200,
      }, file);
    }
    const measured = aggregateSoak([agent]);
    fields(agent.totals, {
      burstCyclesAttempted: measured.burstAttempted, burstCyclesSucceeded: measured.burstSucceeded,
      totalSocketAttempts: measured.socketObservations, unexpectedClearnetCount: measured.unexpectedClearnetSockets,
      protectedHostClearnetAttempts: measured.protectedHostClearnetAttempts,
      protectedHostClearnetConnections: measured.protectedHostClearnetConnections,
      unverifiedGatewayHandshakeAttempts: measured.unverifiedGatewayHandshakeAttempts,
      otherUnexpectedAttempts: measured.otherUnexpectedAttempts,
      allAuditsPassed: measured.strictSessionsPassed === 2,
      zeroPixelVerified: measured.zeroPixelVerifiedAgents === 1,
      tunnelKillDownBlocked: measured.tunnelDownBlocked === 1,
      session2RotationSucceeded: measured.rotations === 1,
    }, file);
    assert.equal(agent.overallPassed, measured.overallPassed === 1, file);
    return agent;
  });
  return aggregateSoak(records);
}

export function renderRecheck(fleet: ReturnType<typeof recheck>, control: ReturnType<typeof recheck>) {
  const ratio = (value: number) => value + '/' + fleet.agents;
  return [
    '# Stage 10 read-only measurements - 2027-01-02 UTC', '',
    'These are separate from the [original nine-agent campaign](../pure-vps-soak-proof.json).',
    'Three Linux hosts in Tokyo, Amsterdam and Atlanta each ran three Node 22.24.0 agents.',
    'Each agent requested ten cycles, 75 seconds idle, a health check and fresh-worker rotation.',
    'This measures the verifier and transport. Browser isolation is covered by controller tests.',
    'The clients used independent salts. Exit fingerprints are comparable only within each agent.', '',
    '| Criterion | Recomputed result |', '| --- | --- |',
    '| Common overlap | ' + fleet.overlapMs + ' ms |',
    '| Strict socket audits | ' + fleet.strictSessionsPassed + '/' + fleet.sessions + ' sessions |',
    '| Unexpected observations | ' + fleet.unexpectedClearnetSockets + '/' + fleet.socketObservations + ' |',
    '| Protected-host attempts / connected observations | ' + fleet.protectedHostClearnetAttempts + ' / ' +
      fleet.protectedHostClearnetConnections + ' |',
    '| Burst successes / attempts / requested | ' + [fleet.burstSucceeded, fleet.burstAttempted, fleet.burstRequested].join(' / ') + ' |',
    '| Verified blocks | ' + fleet.probesBlocked + '/' + fleet.probesRecorded + ', ' + fleet.probesUnavailable + ' unavailable |',
    '| Tunnel-down blocks | ' + ratio(fleet.tunnelDownBlocked) + ' |',
    '| Strict rotations | ' + ratio(fleet.rotations) + ' |',
    '| Complete / partial / unavailable observers | ' +
      [fleet.completeObservers, fleet.partialObservers, fleet.unavailableObservers].join(' / ') + ' |',
    '| Server rows | ' + fleet.observedCards + ' cards, ' + fleet.observedA2a + ' A2A, ' + fleet.observedPixelHits + ' pixel hits |',
    '| Complete zero-pixel card coverage | ' + ratio(fleet.zeroPixelVerifiedAgents) + ' agents |',
    '| All criteria without post-idle retry | ' + ratio(fleet.passedWithoutIdleRetry) + ' |',
    '| All criteria allowing the single retry | ' + ratio(fleet.overallPassed) + ' |', '',
    '## Post-idle availability', '',
    'The four additional Atlanta controls used one cycle per agent in a separate group.',
    'Their execution overlapped the tail of the Tokyo fleet run.',
    'Each duration has one sample. Different routes, scheduling and session lifetimes can affect results.', '',
    '| Group | Idle (s) | Agents | RPC first / final | A2A first / final | A2A retries | HEAD successes / attempts |',
    '| --- | --- | --- | --- | --- | --- | --- |',
    ...[fleet, control].flatMap(group => group.byIdleSeconds.map(g =>
      '| ' + [group === fleet ? 'Fleet' : 'Control', g.seconds, g.agents, g.firstRpcOk + ' / ' + g.finalRpcOk,
        g.firstA2aOk + ' / ' + g.finalA2aOk, g.a2aRetries, g.healthOk + ' / ' + g.healthAttempts].join(' | ') + ' |')),
    '', 'The health request followed the A2A call and could use a new connection.',
    'The client records do not identify who closed a socket. No server-side TCP trace was collected.',
    'Observer counts are run-scoped summaries. A missing response supplies no evidence of zero hits.', '',
    '## Recompute from redacted agent files', '',
    'Run these commands from the repository root after building.', '',
    '    npm run aggregate:soak -- reports/stage10/fleet/*.json',
    '    npm run aggregate:soak -- reports/stage10/idle/*.json', '',
    'The per-agent files include socket classifications, observer coverage and any stale-pool retries.', '',
    ...[fleet, control].flatMap(group => group.observers.map(o =>
      '- [' + o.agent + '](' + (group === fleet ? 'fleet/' : 'idle/') + o.agent + '.json) - ' +
      o.coverage + ', observed requests ' + (o.nymRequests ?? 'unknown') + ', hits ' + (o.pixelHits ?? 'unknown'))), '',
  ].join('\n');
}
