import { isDeepStrictEqual } from 'node:util';
import { BSC_TESTNET_CHAIN_ID, redactIp } from '@nullcontact/shared';
import { isPostDispatchError, isPreDispatchError, type NullContactTransport } from '@nullcontact/transport';
import { describe } from './config.js';
import type { BypassMetric, SoakSession1Result, SoakSession2Result } from './soakWorker.js';

export interface ExpectedRequests {
  cards: number;
  a2a: number;
}

export interface ObserverSummary {
  fetchedOk: boolean;
  coverage: 'COMPLETE' | 'PARTIAL' | 'UNAVAILABLE';
  expected: ExpectedRequests;
  nymCount: number | null;
  nymRequests: number | null;
  directCount: number | null;
  nymPixelHits: number | null;
  directPixelHits: number | null;
  distinctObservedIpsRedacted: string[];
  endpointCounts: Record<string, number>;
  error: string | null;
}

export function unavailableObserver(expected: ExpectedRequests, error: string): ObserverSummary {
  return {
    fetchedOk: false, coverage: 'UNAVAILABLE', expected,
    nymCount: null, nymRequests: null, directCount: null, nymPixelHits: null, directPixelHits: null,
    distinctObservedIpsRedacted: [], endpointCounts: {}, error,
  };
}

// A successful inspection still needs observer coverage if a later operation
// failed. A server may see a request whose response never reached the client.
// Treat an excess as a mismatch too, without inferring which operation it was.
export function expectedSession1Requests(session: Pick<SoakSession1Result, 'burstCycles' | 'idleSoak'>): ExpectedRequests {
  return {
    cards: session.burstCycles.filter(cycle => cycle.inspectMs !== null).length,
    a2a: session.burstCycles.filter(cycle => cycle.ok).length + Number(session.idleSoak.postIdleA2aOk),
  };
}

const methods = new Map([['/agent-card.json', 'GET'], ['/a2a', 'POST'], ['/pixel.png', 'GET']]);

// The live worker requires the echoed run ID. Optional legacy parsing still
// rejects a mismatched ID. A caller-supplied mode is not route attestation.
export function readSoakObserver(
  data: unknown, expectedRunId: string, expected: ExpectedRequests, strict = true,
): ObserverSummary {
  if (!data || typeof data !== 'object' || !('observations' in data) || !Array.isArray(data.observations)) {
    throw new Error('Missing observer rows');
  }
  if (!/^[A-Za-z0-9_-]{4,64}$/.test(expectedRunId) ||
      ('runId' in data ? data.runId !== expectedRunId : strict)) {
    throw new Error('Missing or mismatched observer runId');
  }
  if (![expected.cards, expected.a2a].every(value => Number.isSafeInteger(value) && value >= 0)) {
    throw new Error('Invalid expected observer counts');
  }
  const counts = { nymCount: 0, directCount: 0, nymPixelHits: 0, directPixelHits: 0 };
  const seen = new Map<string, unknown>();
  const ips = new Set<string>();
  const endpointCounts: Record<string, number> = {};
  for (const row of data.observations) {
    if (!row || typeof row !== 'object' || typeof row.id !== 'string' || !row.id.trim() ||
        ('runId' in row && row.runId !== expectedRunId) ||
        (row.mode !== 'NYM_PROTECTED' && row.mode !== 'DIRECT_BASELINE') ||
        !methods.has(row.endpoint) || methods.get(row.endpoint) !== row.method ||
        row.trackingPixelHit !== (row.endpoint === '/pixel.png')) {
      throw new Error('Invalid observer row');
    }
    if (seen.has(row.id)) {
      if (!isDeepStrictEqual(seen.get(row.id), row)) throw new Error('Conflicting observer id');
      continue;
    }
    seen.set(row.id, row);
    const nym = row.mode === 'NYM_PROTECTED';
    counts[nym ? 'nymCount' : 'directCount']++;
    if (row.trackingPixelHit) counts[nym ? 'nymPixelHits' : 'directPixelHits']++;
    if (typeof row.observedIp === 'string') {
      const masked = /^(?:\d{1,3}\.\d{1,3}\.x\.x|(?:[\da-f]{1,4}:){3}x:x:x:x:x)$/i.test(row.observedIp);
      ips.add(masked ? row.observedIp : redactIp(row.observedIp));
    }
    endpointCounts[row.endpoint] = (endpointCounts[row.endpoint] ?? 0) + 1;
  }
  if ('summary' in data) {
    const summary = data.summary as Record<string, unknown> | null;
    if (Object.entries(counts).some(([key, value]) => summary?.[key] !== value)) {
      throw new Error('Observer summary does not match rows');
    }
  }
  // A2A-only or unscoped rows cannot establish card-pixel suppression.
  const complete = 'runId' in data && expected.cards > 0 && counts.directCount === 0
    && endpointCounts['/agent-card.json'] === expected.cards
    && (endpointCounts['/a2a'] ?? 0) === expected.a2a;
  return {
    fetchedOk: true, coverage: complete ? 'COMPLETE' : 'PARTIAL', expected,
    ...counts, nymRequests: counts.nymCount - counts.nymPixelHits,
    distinctObservedIpsRedacted: [...ips], endpointCounts, error: null,
  };
}

export function verifySoakEvidence(
  downProbePassed: boolean,
  { bootstrapOk, echo, finalA2aOk, observer }: Pick<SoakSession2Result, 'bootstrapOk' | 'echo' | 'finalA2aOk' | 'observer'>,
) {
  const rotationSucceeded = downProbePassed && bootstrapOk && echo.dualEchoAgreed
    && echo.differentFromDirect && echo.differentFromSession1 && finalA2aOk;
  const zeroPixelVerified = observer.fetchedOk && observer.coverage === 'COMPLETE'
    && observer.directCount === 0 && (observer.endpointCounts['/agent-card.json'] ?? 0) > 0
    && observer.nymRequests !== null && observer.nymRequests > 0
    && observer.nymPixelHits === 0 && observer.directPixelHits === 0;
  return { rotationSucceeded, zeroPixelVerified };
}

export function failureDispatch(error: unknown): 'BEFORE_DISPATCH' | 'AFTER_DISPATCH' | 'UNKNOWN' {
  if (isPreDispatchError(error)) return 'BEFORE_DISPATCH';
  if (isPostDispatchError(error)) return 'AFTER_DISPATCH';
  return 'UNKNOWN';
}

export async function runProbe(
  transport: Pick<NullContactTransport, 'status' | 'probeBypass'>,
  url: string,
  kind: BypassMetric['kind'],
): Promise<BypassMetric> {
  const expectedPhase = kind === 'TUNNEL_DOWN' ? 'FAILED' : 'READY';
  const phase = transport.status.phase;
  if (phase !== expectedPhase) {
    return {
      kind, verdict: 'UNAVAILABLE', dispatch: 'PRECONDITION_UNAVAILABLE', bytesOut: null,
      passed: false, reason: 'Probe requires ' + expectedPhase + ', tunnel is ' + phase,
    };
  }
  try {
    const flow = await transport.probeBypass(url, kind);
    const passed = flow.verdict === 'BLOCKED' && flow.bytesOut === 0;
    // A refused redirect has already dispatched its initial GET.
    const dispatch = !passed ? 'UNKNOWN' : kind === 'REDIRECT' ? 'REDIRECT_NOT_FOLLOWED' : 'PRE_DISPATCH_BLOCK';
    return {
      kind, verdict: flow.verdict, passed, dispatch, reason: flow.reason,
      bytesOut: dispatch === 'PRE_DISPATCH_BLOCK' ? 0 : null,
    };
  } catch (error) {
    return { kind, verdict: 'ERROR', dispatch: failureDispatch(error), bytesOut: null, passed: false, reason: describe(error) };
  }
}

export async function checkSoakChain(transport: Pick<NullContactTransport, 'guardedJsonRpc'>, rpcUrl: string) {
  try {
    const result = await transport.guardedJsonRpc(rpcUrl, { method: 'eth_chainId' }, { flowStage: 'DISCOVER' });
    if (typeof result !== 'string' || !/^0x(?:0|[1-9a-f][0-9a-f]*)$/i.test(result) || !Number.isSafeInteger(Number(result))) {
      throw new Error('Malformed eth_chainId');
    }
    const chainId = Number(result);
    return { chainId, chainIdError: chainId === BSC_TESTNET_CHAIN_ID ? null : 'RPC is not BSC Testnet' };
  } catch (error) {
    return { chainId: null, chainIdError: describe(error) };
  }
}
