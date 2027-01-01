import { DEFAULT_RPC_TIMEOUT_MS, type EgressFlowEvent } from '@nullcontact/shared';

// Explicit Mixnet-OFF comparisons only. No protected code catches errors and
// invokes this path. The caller must run this outside every socket audit.
export async function directBaseline(
  url: string,
  stage: EgressFlowEvent['flowStage'],
  events: EgressFlowEvent[],
  body?: string,
): Promise<string> {
  const target = new URL(url);
  if (target.protocol !== 'https:') throw new Error('Baseline requires HTTPS');
  const timestampMs = Date.now();
  const method = body === undefined ? 'GET' : 'POST';
  const start = performance.now();
  let statusCode: number | null = null;
  let bytesIn = 0;
  let completed = false;
  try {
    // ESLint exception: the user explicitly requested an OFF baseline.
    const response = await fetch(url, {
      method, body, redirect: 'manual', signal: AbortSignal.timeout(DEFAULT_RPC_TIMEOUT_MS),
      headers: {
        ...(stage === 'INSPECT' || stage === 'INTERACT' ? { 'X-NullContact-Mode': 'DIRECT_BASELINE' } : {}),
        ...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
      },
    });
    statusCode = response.status;
    const text = await response.text();
    bytesIn = Buffer.byteLength(text);
    if (!response.ok) throw new Error('Baseline HTTP ' + statusCode);
    completed = true;
    return text;
  } finally {
    events.push({
      id: crypto.randomUUID(), sessionId: 0, timestampMs, flowStage: stage,
      protocol: stage === 'DISCOVER' ? 'JSON_RPC' : 'HTTPS',
      method, host: target.host, path: stage === 'DISCOVER' ? '[RPC]' : target.pathname,
      verdict: 'CLEARNET',
      reason: 'Explicit Mixnet-OFF baseline' + (completed ? '' : ' (attempt failed)'),
      latencyMs: performance.now() - start, statusCode, bytesIn,
      bytesOut: Buffer.byteLength(body ?? ''), evidenceSource: 'LOCALLY_OBSERVED',
      exitIpObserved: null,
    });
  }
}
