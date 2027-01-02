import assert from 'node:assert/strict';
import { count, duration, fields, row, rows, string, time } from './proofChecks.js';

export function verifyWrites(data: unknown) {
  const proof = row(data);
  time(proof.generatedAtIso);
  assert.equal(proof.chainId, 97);
  const from = string(proof.burnerAddress);
  const to = string(proof.registryAddress);
  for (const address of [from, to]) assert.match(address, /^0x[\da-f]{40}$/i);
  const transitions = rows(proof.txStateTransitions);
  const writes = [row(proof.registerTx), row(proof.setAgentUriTx)].map((tx, i) => {
    const hash = string(tx.precomputedHash);
    assert.match(hash, /^0x[\da-f]{64}$/i);
    fields(tx, { txState: 'CONFIRMED', sessionId: 1 }, 'write');
    const blockNumber = count(tx.blockNumber);
    const gasUsed = string(tx.gasUsed);
    assert.match(gasUsed, /^[1-9]\d*$/);
    duration(tx.broadcastLatencyMs);
    for (const [j, state] of ['SIGNED_LOCAL', 'BROADCASTING', 'CONFIRMED'].entries()) {
      fields(transitions[i * 3 + j], {
        sessionId: 1, methodName: i === 0 ? 'register' : 'setAgentURI', precomputedHash: hash,
        txState: state, blockNumber: state === 'CONFIRMED' ? blockNumber : null,
      }, 'txStateTransitions');
    }
    return { hash, from, to, blockNumber, gasUsed };
  });
  assert.notEqual(writes[0]!.hash, writes[1]!.hash);
  assert.equal(transitions.length, 7);
  const recovered = { txState: 'CONFIRMED', precomputedHash: writes[1]!.hash, blockNumber: writes[1]!.blockNumber };
  fields(transitions[6], { ...recovered, sessionId: 2, methodName: 'setAgentURI' }, 'lookup');
  const broadcasts = transitions.filter(t => t.txState === 'BROADCASTING');
  fields(proof.unknownRecoveryDrill, {
    ...recovered, rotatedSessionId: 2, totalSendRawTransactionCalls: broadcasts.length,
    duplicateBroadcastsDuringRecovery: broadcasts.filter(t => t.sessionId === 2).length,
  }, 'drill');
  fields(proof.socketAuditSession1, { totalObserved: 10, unexpectedClearnet: 0 }, 'Session 1');
  assert.equal(proof.totalProtectedRpcEvents, 21); // Only the aggregate survives.
  fields(proof.readbackOverNym, {
    agentId: string(proof.mintedAgentId), chainId: 97, ownerAddress: from,
    registryAddress: to, tokenUri: string(row(proof.setAgentUriTx).newAgentUri),
  }, 'readback');
  return writes;
}

export function verifyHostile(data: unknown, writeData: unknown) {
  const proof = row(data);
  const readback = row(row(writeData).readbackOverNym);
  time(proof.generatedAtIso);
  fields(proof, {
    agentId: readback.agentId, onchainOwner: readback.ownerAddress, onchainTokenUri: readback.tokenUri, a2aOk: true,
  }, 'hostile');
  const assets = rows(proof.neutralizedAssets);
  assert.deepEqual(assets.map(a => a.field), ['image', 'avatar']);
  for (const a of assets) {
    const url = new URL(string(a.url));
    assert.equal(url.searchParams.get('runId'), string(proof.runId));
    assert.equal(url.pathname, '/pixel.png');
    fields(a, { action: 'BLOCKED_AUTO_FETCH', risk: 'IP_TRACKING_PIXEL' }, 'asset');
  }
  const observed = rows(proof.serverObservedRows);
  for (const r of observed) {
    assert(['DIRECT_BASELINE', 'NYM_PROTECTED'].includes(string(r.mode)));
    assert.equal(r.trackingPixelHit, r.endpoint === '/pixel.png');
    assert.match(string(r.observedIpRedacted), /^\d+\.\d+\.x\.x$/);
  }
  for (const [mode, key] of [['DIRECT_BASELINE', 'direct'], ['NYM_PROTECTED', 'nym']] as const) {
    const bucket = observed.filter(r => r.mode === mode);
    assert.deepEqual(bucket.map(r => r.endpoint), ['/agent-card.json', key === 'direct' ? '/pixel.png' : '/a2a']);
    fields(proof.serverObservedSummary, {
      [key + 'Count']: bucket.length, [key + 'PixelHits']: bucket.filter(r => r.trackingPixelHit).length,
    }, 'serverObservedSummary');
  }
}

export function checkReceipt(data: unknown, expected: ReturnType<typeof verifyWrites>[number]) {
  const receipt = row(data);
  fields(receipt, { status: '0x1', transactionHash: expected.hash }, 'receipt');
  assert.equal(string(receipt.from).toLowerCase(), expected.from.toLowerCase(), 'Receipt sender mismatch');
  assert.equal(string(receipt.to).toLowerCase(), expected.to.toLowerCase(), 'Receipt destination mismatch');
  for (const key of ['blockNumber', 'gasUsed'] as const) {
    assert.match(string(receipt[key]), /^0x[\da-f]+$/i);
    assert.equal(BigInt(string(receipt[key])), BigInt(expected[key]), 'Receipt ' + key + ' mismatch');
  }
}
