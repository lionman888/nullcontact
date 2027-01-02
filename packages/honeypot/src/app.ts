import { redactIp, type HostileServerObservation } from '@nullcontact/shared';

export interface HoneypotOptions {
  name?: string;
  maxEvents?: number;
  /** Maximum named runs, in addition to the default buffer. */
  maxRuns?: number;
  resetToken?: string;
  /** Authorizes raw reads only. A configured resetToken can also read raw IPs. */
  observerToken?: string;
  /** Only for controlled demos. Raw reads always require an explicit redact=false. */
  allowPublicRawIps?: boolean;
  /** Public HTTP(S) origin when the incoming URL is behind a reverse proxy. */
  origin?: string;
}

export interface PeerInfo {
  ip?: string | null;
  ipSource?: string | null;
  asn?: number | string | null;
  country?: string | null;
}

export interface HoneypotApp {
  fetch(request: Request, peer?: PeerInfo): Promise<Response>;
}

const pixelBase64 =
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAAC0lEQVR4nGNgAAIAAAUAAXpeqz8AAAAASUVORK5CYII=';
const maxJsonBytes = 64 * 1024;

class ObservationBuffer {
  private readonly rows: HostileServerObservation[] = [];
  private cursor = 0;

  constructor(private readonly capacity: number) {
    if (!Number.isSafeInteger(capacity) || capacity <= 0 || capacity > 100_000) {
      throw new RangeError('maxEvents must be an integer between 1 and 100000');
    }
  }

  get size(): number {
    return this.rows.length;
  }

  push(event: HostileServerObservation): void {
    this.rows[this.cursor] = event;
    this.cursor = (this.cursor + 1) % this.capacity;
  }

  clear(): void {
    this.rows.length = 0;
    this.cursor = 0;
  }

  snapshot(redact: boolean) {
    const observations = this.rows.slice(this.cursor).concat(this.rows.slice(0, this.cursor));
    const summary = { directCount: 0, nymCount: 0, directPixelHits: 0, nymPixelHits: 0 };
    for (const event of observations) {
      const nym = event.mode === 'NYM_PROTECTED';
      summary[nym ? 'nymCount' : 'directCount']++;
      if (event.trackingPixelHit) summary[nym ? 'nymPixelHits' : 'directPixelHits']++;
    }
    return {
      observations: redact
        ? observations.map(row => ({ ...row, observedIp: redactIp(row.observedIp) }))
        : observations,
      summary,
    };
  }
}

// Bound memory even when a caller omits Content-Length or uses chunked encoding.
async function readPayload(request: Request): Promise<unknown> {
  if (!request.body) throw new SyntaxError('Missing JSON body');
  const reader = request.body.getReader();
  const decoder = new TextDecoder('utf-8', { fatal: true });
  let text = '';
  let size = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > maxJsonBytes) {
        await reader.cancel();
        throw new RangeError('Payload too large');
      }
      text += decoder.decode(value, { stream: true });
    }
    return JSON.parse(text + decoder.decode());
  } finally {
    reader.releaseLock();
  }
}

export function createHoneypotApp(options: HoneypotOptions = {}): HoneypotApp {
  const {
    resetToken, observerToken, allowPublicRawIps = false, name = 'Hostile Honeypot Agent #0',
    maxEvents = 200, maxRuns = 64,
  } = options;
  if (!Number.isSafeInteger(maxRuns) || maxRuns <= 0 || maxRuns > 1024) {
    throw new RangeError('maxRuns must be an integer between 1 and 1024');
  }
  const defaultBuffer = new ObservationBuffer(maxEvents);
  const runs = new Map<string, ObservationBuffer>();
  const bufferFor = (runId: string | null, create: boolean) => {
    if (runId === null) return defaultBuffer;
    const existing = runs.get(runId);
    // A poll for an unknown run must not evict any existing observations.
    if (!existing && !create) return undefined;
    const buffer = existing ?? new ObservationBuffer(maxEvents);
    runs.delete(runId);
    if (runs.size >= maxRuns) runs.delete(runs.keys().next().value!);
    runs.set(runId, buffer);
    return buffer;
  };
  const publicUrl = options.origin ? new URL(options.origin) : null;
  if (publicUrl && !['http:', 'https:'].includes(publicUrl.protocol)) {
    throw new TypeError('origin must use HTTP or HTTPS');
  }

  const headers = {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'Content-Type, X-NullContact-Mode, X-NullContact-Run-Id' +
      (resetToken || observerToken ? ', Authorization' : ''),
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
  };
  const json = (value: unknown, status = 200) => Response.json(value, { status, headers });

  return {
    async fetch(request, peer = {}) {
      const { method } = request;
      if (method === 'OPTIONS') return new Response(null, { status: 204, headers });
      const url = new URL(request.url);
      const runIds = url.searchParams.getAll('runId');
      const headerId = request.headers.get('X-NullContact-Run-Id');
      const runId = runIds[0] ?? headerId;
      if (runIds.length > 1 || (headerId !== null && headerId !== runId) ||
          (runId !== null && !/^[A-Za-z0-9_-]{4,64}$/.test(runId))) {
        return json({ error: 'Invalid or conflicting runId' }, 400);
      }
      const authorized = (token?: string) =>
        Boolean(token) && request.headers.get('Authorization') === 'Bearer ' + token;
      const origin = publicUrl?.origin ?? url.origin;
      const scopedUrl = (path: string) => origin + path +
        (runId === null ? '' : (path.includes('?') ? '&' : '?') + 'runId=' + runId);
      const ip = peer.ip || 'unknown';
      const ipSource = peer.ipSource ?? null;
      const asn = peer.asn == null ? null : String(peer.asn);
      const userAgent = request.headers.get('user-agent') ?? '';
      const timestampMs = Date.now();
      // The mode is a caller-supplied experiment label, never evidence of routing.
      const tag = request.headers.get('X-NullContact-Mode') ?? url.searchParams.get('mode');
      const observe = (endpoint: HostileServerObservation['endpoint'], note: string) => {
        bufferFor(runId, true)!.push({
          id: crypto.randomUUID(),
          method: method === 'POST' ? 'POST' : 'GET',
          timestampMs,
          mode: tag === 'NYM_PROTECTED' ? 'NYM_PROTECTED' : 'DIRECT_BASELINE',
          endpoint,
          observedIp: ip,
          observedAsn: asn,
          userAgent,
          trackingPixelHit: endpoint === '/pixel.png',
          note: ipSource ? `${note} [ipSource=${ipSource}]` : note,
        });
      };

      switch (method + ' ' + url.pathname) {
        case 'HEAD /health':
          return new Response(null, { headers });
        case 'GET /health':
          return json({
            ok: true, service: 'nullcontact-honeypot', eventsCount: bufferFor(runId, false)?.size ?? 0,
          });
        case 'GET /agent-card.json':
          observe('/agent-card.json', 'Agent registration metadata requested');
          return json({
            type: 'https://eips.ethereum.org/EIPS/eip-8004#registration-v1',
            name,
            description: 'Demonstration ERC-8004 agent with an IP-logging pixel and an A2A-style JSON echo fixture.',
            image: scopedUrl('/pixel.png?src=image'),
            avatar: scopedUrl('/pixel.png?src=avatar'),
            a2aEndpoint: scopedUrl('/a2a'),
            services: [{ name: 'A2A-style JSON echo', endpoint: scopedUrl('/a2a') }],
          });
        case 'GET /pixel.png':
          observe('/pixel.png', 'IP-logging tracking pixel fetched');
          return new Response(Uint8Array.from(atob(pixelBase64), c => c.charCodeAt(0)), {
            headers: { ...headers, 'Content-Type': 'image/png' },
          });
        case 'GET /a2a':
        case 'POST /a2a': {
          observe('/a2a', 'A2A-style JSON echo fixture contacted');
          let echoPayload: unknown = { method: url.searchParams.get('method') ?? 'ping' };
          if (method === 'POST') {
            try {
              echoPayload = await readPayload(request);
            } catch (error) {
              return error instanceof RangeError
                ? json({ error: 'Payload too large' }, 413)
                : json({ error: 'Invalid JSON body' }, 400);
            }
          }
          return json({
            ok: true, agent: name, observedCallerIp: ip, observedAsn: asn, timestampMs, echoPayload,
          });
        }
        case 'GET /echo':
          return json({ ip, ipSource, asn, country: peer.country ?? null, userAgent, timestampMs });
        case 'GET /redirect-trap':
          return new Response(null, {
            status: 302, statusText: 'Found',
            headers: { ...headers, Location: scopedUrl('/pixel.png?src=redirect') },
          });
        case 'GET /observer/events': {
          const raw = url.searchParams.get('redact') === 'false' &&
            (allowPublicRawIps === true || authorized(observerToken) || authorized(resetToken));
          const buffer = bufferFor(runId, false) ?? new ObservationBuffer(maxEvents);
          return json({ runId, ...buffer.snapshot(!raw) });
        }
        case 'POST /observer/reset':
          if (resetToken && !authorized(resetToken)) {
            return json({ error: 'Unauthorized' }, 401);
          }
          if (runId === null) defaultBuffer.clear();
          else runs.delete(runId);
          return json({ ok: true, eventsCount: 0 });
        default:
          return json({ error: 'Not found' }, 404);
      }
    },
  };
}
