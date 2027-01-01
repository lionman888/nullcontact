/**
 * Explicit, ESLint-allowlisted clearnet baseline helper.
 * ONLY used when the operator explicitly triggers the Mixnet-OFF Direct Baseline
 * control run against our own honeypot.
 *
 * NOTE: /observer/events is NEVER fetched over clearnet here (reading it over
 * clearnet right after Nym calls would let the hostile server correlate real IP
 * and Nym exit IP by timing). Observer reads go strictly through Nym mixFetch.
 */
export interface DirectEchoReply {
  ip: string;
  ipSource: string | null;
  asn: string | null;
  country: string | null;
  userAgent: string;
  timestampMs: number;
  latencyMs: number;
  bytesIn: number;
}

export interface DirectStepResult {
  status: number;
  latencyMs: number;
  bytesIn: number;
  bodyText: string;
}

function assertHoneypotOrigin(origin: string): URL {
  const parsed = new URL(origin);
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error('Unsupported honeypot protocol');
  }
  return parsed;
}

export async function runDirectEcho(origin: string): Promise<DirectEchoReply> {
  const base = assertHoneypotOrigin(origin);
  const start = performance.now();
  const res = await fetch(new URL('/echo', base).href, {
    method: 'GET',
    cache: 'no-store',
    redirect: 'error',
  });
  const text = await res.text();
  const latencyMs = Math.round(performance.now() - start);
  if (!res.ok) throw new Error('Direct echo HTTP ' + res.status);
  const data = JSON.parse(text) as Partial<DirectEchoReply>;
  return {
    ip: typeof data.ip === 'string' ? data.ip : 'unknown',
    ipSource: typeof data.ipSource === 'string' ? data.ipSource : null,
    asn: data.asn == null ? null : String(data.asn),
    country: typeof data.country === 'string' ? data.country : null,
    userAgent: typeof data.userAgent === 'string' ? data.userAgent : navigator.userAgent,
    timestampMs: typeof data.timestampMs === 'number' ? data.timestampMs : Date.now(),
    latencyMs,
    bytesIn: new TextEncoder().encode(text).byteLength,
  };
}

export async function runDirectBaselineFetch(
  origin: string,
  path: '/agent-card.json' | '/pixel.png',
  runId: string,
): Promise<DirectStepResult> {
  const base = assertHoneypotOrigin(origin);
  const url = new URL(path, base);
  url.searchParams.set('mode', 'DIRECT_BASELINE');
  url.searchParams.set('runId', runId);
  const start = performance.now();
  const res = await fetch(url.href, {
    method: 'GET',
    cache: 'no-store',
    redirect: 'error',
    headers: {
      'X-NullContact-Mode': 'DIRECT_BASELINE',
      'X-NullContact-Run-Id': runId,
    },
  });
  const buf = await res.arrayBuffer();
  const latencyMs = Math.round(performance.now() - start);
  const bodyText = path === '/pixel.png'
    ? '(1x1 transparent PNG, ' + buf.byteLength + ' bytes)'
    : new TextDecoder('utf-8').decode(buf);
  return {
    status: res.status,
    latencyMs,
    bytesIn: buf.byteLength,
    bodyText,
  };
}
