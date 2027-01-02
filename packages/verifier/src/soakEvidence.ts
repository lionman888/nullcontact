import type { ObserverSummary, SoakSession2Result } from './soakWorker.js';

// Count the scoped rows themselves. A summary cannot prove a request on its own.
export function readSoakObserver(data: unknown): ObserverSummary {
  if (!data || typeof data !== 'object' || !('observations' in data) || !Array.isArray(data.observations)) {
    throw new Error('Missing observer rows');
  }
  const counts = { nymCount: 0, directCount: 0, nymPixelHits: 0, directPixelHits: 0 };
  const ips = new Set<string>();
  const endpointCounts: Record<string, number> = {};
  for (const row of data.observations) {
    if (!row || (row.mode !== 'NYM_PROTECTED' && row.mode !== 'DIRECT_BASELINE') ||
        !['/agent-card.json', '/a2a', '/pixel.png'].includes(row.endpoint) ||
        row.trackingPixelHit !== (row.endpoint === '/pixel.png')) {
      throw new Error('Invalid observer row');
    }
    const nym = row.mode === 'NYM_PROTECTED';
    counts[nym ? 'nymCount' : 'directCount']++;
    if (row.trackingPixelHit) counts[nym ? 'nymPixelHits' : 'directPixelHits']++;
    if (typeof row.observedIp === 'string') ips.add(row.observedIp);
    endpointCounts[row.endpoint] = (endpointCounts[row.endpoint] ?? 0) + 1;
  }
  if ('summary' in data) {
    const summary = data.summary as Record<string, unknown> | null;
    if (Object.entries(counts).some(([key, value]) => summary?.[key] !== value)) {
      throw new Error('Observer summary does not match rows');
    }
  }
  return {
    fetchedOk: true, ...counts, nymRequests: counts.nymCount - counts.nymPixelHits,
    distinctObservedIpsRedacted: [...ips], endpointCounts, error: null,
  };
}

export function verifySoakEvidence(
  downProbePassed: boolean,
  { bootstrapOk, echo, finalA2aOk, observer }: Pick<SoakSession2Result, 'bootstrapOk' | 'echo' | 'finalA2aOk' | 'observer'>,
) {
  const rotationSucceeded = downProbePassed && bootstrapOk && echo.dualEchoAgreed
    && echo.differentFromDirect && echo.differentFromSession1 && finalA2aOk;
  const zeroPixelVerified = observer.fetchedOk
    && observer.nymRequests !== null && observer.nymRequests > 0
    && observer.nymPixelHits === 0 && observer.directPixelHits === 0;
  return { rotationSucceeded, zeroPixelVerified };
}
