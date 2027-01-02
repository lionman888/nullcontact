import { createServer, type IncomingMessage } from 'node:http';
import { isIP } from 'node:net';
import { createHoneypotApp, type HoneypotApp, type HoneypotOptions } from './app.js';

export type ConnectionEvent = { connectionId: number; timestampMs: number } & (
  | { event: 'open' }
  | { event: 'request'; endpoint: string }
  | { event: 'close'; hadError: boolean }
);

export interface ServerOptions extends HoneypotOptions {
  host?: string;
  port?: number;
  /** Legacy Nginx setting. Enables X-Real-IP and forwarded origin handling. */
  trustProxyHeaders?: boolean;
  /** Only trust a header overwritten by a controlled proxy on every request. */
  trustedProxyHeader?: 'none' | 'x-real-ip' | 'cf-connecting-ip';
  /** Node TCP lifecycle only. Never exposed through the public observer. */
  onConnectionEvent?: (event: ConnectionEvent) => void;
}

export interface HoneypotServer {
  url: string;
  port: number;
  close(): Promise<void>;
  app: HoneypotApp;
}

// Keep the socket writable for a 413 response when the app rejects a large body.
function requestBody(message: IncomingMessage): ReadableStream<Uint8Array> {
  const chunks = message.iterator({ destroyOnReturn: false });
  return new ReadableStream({
    async pull(controller) {
      const chunk = await chunks.next();
      if (chunk.done) controller.close();
      else controller.enqueue(chunk.value);
    },
    async cancel() {
      await chunks.return?.();
      message.resume();
    },
  });
}

export async function startHoneypotServer(options: ServerOptions = {}): Promise<HoneypotServer> {
  const { host = '127.0.0.1', port = 0, trustProxyHeaders = false } = options;
  const proxyHeader = options.trustedProxyHeader ?? (trustProxyHeaders ? 'x-real-ip' : 'none');
  if (!['none', 'x-real-ip', 'cf-connecting-ip'].includes(proxyHeader)) {
    throw new TypeError('Expected trustedProxyHeader to be none, x-real-ip or cf-connecting-ip');
  }
  const app = createHoneypotApp(options);
  const server = createServer(async (incoming, outgoing) => {
    try {
      const { method = 'GET', rawHeaders, url: path } = incoming;
      if (!path?.startsWith('/')) {
        outgoing.writeHead(400).end();
        return;
      }
      const headers = new Headers();
      for (let i = 0; i < rawHeaders.length; i += 2) {
        headers.append(rawHeaders[i]!, rawHeaders[i + 1]!);
      }
      const init: RequestInit & { duplex?: 'half' } = { method, headers };
      if (method === 'POST' && path.split('?')[0] === '/a2a') {
        init.body = requestBody(incoming);
        init.duplex = 'half';
      } else {
        incoming.resume();
      }
      let baseOrigin = url;
      let peerIp = incoming.socket.remoteAddress;
      let ipSource = 'socket.remoteAddress';
      let country: string | null = null;
      if (proxyHeader !== 'none') {
        const value = headers.get(proxyHeader)?.trim();
        if (value && !value.includes('%') && isIP(value)) {
          peerIp = value;
          ipSource = proxyHeader;
          if (proxyHeader === 'cf-connecting-ip') country = headers.get('cf-ipcountry')?.trim() || null;
        }
        if (trustProxyHeaders && !options.origin) {
          const forwardedProto = headers.get('x-forwarded-proto')?.split(',')[0]?.trim();
          const forwardedHost = headers.get('host')?.trim();
          if (forwardedHost && (forwardedProto === 'https' || forwardedProto === 'http')) {
            try {
              baseOrigin = new URL(`${forwardedProto}://${forwardedHost}`).origin;
            } catch {
              baseOrigin = url;
            }
          }
        }
      }
      const request = new Request(baseOrigin + path, init);
      const response = await app.fetch(request, { ip: peerIp, ipSource, country });
      response.headers.forEach((value, key) => outgoing.setHeader(key, value));
      outgoing.writeHead(response.status).end(Buffer.from(await response.arrayBuffer()));
    } catch {
      if (!outgoing.headersSent) outgoing.writeHead(500);
      outgoing.end();
    }
  });
  const { onConnectionEvent } = options;
  if (onConnectionEvent) {
    let sequence = 0;
    const ids = new WeakMap<IncomingMessage['socket'], number>();
    const known = new Set(['/health', '/agent-card.json', '/a2a', '/pixel.png']);
    const emit = (event: ConnectionEvent) => {
      try {
        void Promise.resolve(onConnectionEvent(event)).catch(() => undefined);
      } catch { /* Diagnostics must not interrupt the listener. */ }
    };
    server.on('connection', socket => {
      const connectionId = ++sequence;
      ids.set(socket, connectionId);
      emit({ connectionId, timestampMs: Date.now(), event: 'open' });
      socket.once('close', hadError => {
        emit({ connectionId, timestampMs: Date.now(), event: 'close', hadError });
      });
    });
    server.on('request', incoming => {
      const connectionId = ids.get(incoming.socket);
      if (connectionId === undefined) return;
      const path = incoming.url?.split('?', 1)[0] ?? '';
      emit({
        connectionId, timestampMs: Date.now(), event: 'request',
        endpoint: known.has(path) ? path : 'other',
      });
    });
  }
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => {
      server.off('error', reject);
      resolve();
    });
  });
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('Missing TCP listener address');
  const url = 'http://' + (host.includes(':') ? '[' + host + ']' : host) + ':' + address.port;
  return {
    app, url, port: address.port,
    close: () => new Promise<void>((resolve, reject) => {
      server.close(error => error ? reject(error) : resolve());
    }),
  };
}
