import type { UiObservation } from '../types.js';

// Server IDs are scoped to a run. Keep the server's original ID and mode in
// exports, and use the scoped key for selection and first-seen deduplication.
export function observationKey(row: UiObservation): string {
  return row.runId ? row.runId + '/' + row.id : row.id;
}

export function mergeObservations(previous: UiObservation[], rows: UiObservation[]): UiObservation[] {
  const keys = new Set(previous.map(observationKey));
  const merged = [...previous];
  for (const row of rows) {
    const key = observationKey(row);
    if (keys.has(key)) continue;
    keys.add(key);
    merged.push(row);
  }
  return merged.sort((a, b) => a.timestampMs - b.timestampMs);
}

// Session 0 is the direct control. All other buckets are protected, even for
// pixels fetched without a mode header. The caller-supplied mode proves no route.
export function readObservations(data: unknown, runId: string, sessionId: number): UiObservation[] {
  if (!data || typeof data !== 'object' || !('runId' in data) || data.runId !== runId ||
      !('observations' in data) || !Array.isArray(data.observations)) {
    throw new Error('Missing or mismatched observation bucket');
  }
  return data.observations.map((row): UiObservation => {
    if (!row || typeof row !== 'object' || ('runId' in row && row.runId !== runId) ||
        typeof row.id !== 'string' || !row.id || typeof row.timestampMs !== 'number' ||
        !Number.isFinite(new Date(row.timestampMs).getTime()) ||
        (row.mode !== 'NYM_PROTECTED' && row.mode !== 'DIRECT_BASELINE') ||
        typeof row.observedIp !== 'string' || typeof row.userAgent !== 'string' ||
        !(row.observedAsn === null || typeof row.observedAsn === 'string') ||
        typeof row.note !== 'string' || typeof row.trackingPixelHit !== 'boolean' ||
        !(row.method === 'GET' && (row.endpoint === '/agent-card.json' || row.endpoint === '/pixel.png') ||
          row.method === 'POST' && row.endpoint === '/a2a')) {
      throw new Error('Invalid observation');
    }
    return {
      id: row.id, timestampMs: row.timestampMs, runId, sessionId,
      mode: row.mode, method: row.method, endpoint: row.endpoint, observedIp: row.observedIp,
      observedAsn: row.observedAsn, userAgent: row.userAgent, trackingPixelHit: row.trackingPixelHit, note: row.note,
    };
  });
}
