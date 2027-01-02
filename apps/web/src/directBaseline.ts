/**
 * Deliberate Mixnet-OFF control. Read the direct bucket here before starting
 * Nym. Sending this run ID through the tunnel would link both addresses.
 */
export interface DirectEchoReply {
  status: number;
  ip: string;
  ipSource: string | null;
  asn: string | null;
  userAgent: string;
  latencyMs: number;
  bytesIn: number;
}

export interface DirectStepResult {
  status: number;
  latencyMs: number;
  bytesIn: number;
  bodyText: string;
}

export type DirectPath = '/agent-card.json' | '/pixel.png' | '/observer/events';

async function directGet(
  origin: string, path: DirectPath | '/echo', runId?: string, signal?: AbortSignal,
): Promise<DirectStepResult> {
  const url = new URL(path, origin);
  if (url.protocol !== 'https:' || url.username || url.password) throw new Error('Expected an HTTPS honeypot');
  if (path !== '/echo') {
    if (!runId) throw new Error('Missing direct run ID');
    url.searchParams.set('mode', 'DIRECT_BASELINE');
    url.searchParams.set('runId', runId);
  }
  const start = performance.now();
  const deadline = new AbortController();
  const timer = setTimeout(() => deadline.abort(new DOMException('Direct control timed out', 'TimeoutError')), 15_000);
  try {
    const combined = signal ? AbortSignal.any([signal, deadline.signal]) : deadline.signal;
    combined.throwIfAborted();
    const res = await fetch(url.href, {
      method: 'GET', cache: 'no-store', redirect: 'error', credentials: 'omit', referrerPolicy: 'no-referrer',
      signal: combined,
    });
    if (!res.ok) throw new Error(path + ' HTTP ' + res.status);
    const expected = path === '/pixel.png' ? 'image/png' : 'application/json';
    const actual = res.headers.get('content-type')?.split(';')[0]?.trim().toLowerCase();
    if (actual !== expected) throw new Error(path + ' expected ' + expected);
    const buf = await res.arrayBuffer();
    return {
      status: res.status,
      latencyMs: Math.round(performance.now() - start),
      bytesIn: buf.byteLength,
      bodyText: path === '/pixel.png'
        ? '(PNG, ' + buf.byteLength + ' bytes)'
        : new TextDecoder().decode(buf),
    };
  } finally {
    clearTimeout(timer);
  }
}

export async function runDirectEcho(origin: string, signal?: AbortSignal): Promise<DirectEchoReply> {
  const { status, latencyMs, bytesIn, bodyText } = await directGet(origin, '/echo', undefined, signal);
  const data = JSON.parse(bodyText) as Partial<DirectEchoReply>;
  if (!data?.ip || typeof data.ip !== 'string' || data.ip === 'unknown') throw new Error('Missing direct echo IP');
  return {
    status, latencyMs, bytesIn,
    ip: data.ip,
    ipSource: typeof data.ipSource === 'string' ? data.ipSource : null,
    asn: data.asn == null ? null : String(data.asn),
    userAgent: typeof data.userAgent === 'string' ? data.userAgent : '',
  };
}

export function runDirectBaselineFetch(
  origin: string, path: DirectPath, runId: string, signal?: AbortSignal,
): Promise<DirectStepResult> {
  return directGet(origin, path, runId, signal);
}
