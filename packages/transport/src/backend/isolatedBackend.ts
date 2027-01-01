import type { NymBackend, NymSocket, TunnelState } from './nymBackend.js';
import { inNode, type Job, type Command, type Reply, type SocketPayload, type WireResponse } from './messages.js';

interface WorkerHandle {
  postMessage(job: Job): void;
  terminate(): void | Promise<number>;
}

async function startWorker(receive: (data: Reply) => void, fail: (error: Error) => void): Promise<WorkerHandle> {
  if (inNode) {
    const threads = await import('node:worker_threads');
    const worker = new threads.Worker(new URL('./tunnelWorker.js', import.meta.url));
    worker.on('error', fail).on('message', receive).on('exit', () => fail(new Error('Nym worker exited')));
    return worker;
  }
  const worker = new Worker(new URL('./tunnelWorker.js', import.meta.url), { type: 'module' });
  worker.onmessage = event => receive(event.data);
  worker.onerror = event => fail(new Error(event.message));
  return worker;
}

// A dedicated realm per session avoids reusing the disconnected WASM singleton (#7548).
export function createIsolatedNymBackend(): NymBackend {
  let sequence = 0;
  let worker: WorkerHandle | undefined;
  let failure: Error | undefined;
  const pending = new Map<number, { resolve(value: unknown): void; reject(error: Error): void }>();
  const sockets = new Map<number, RemoteSocket>();

  function fail(error: Error): void {
    failure = error;
    pending.forEach(call => call.reject(error));
    pending.clear();
    sockets.forEach(socket => socket.receive('close'));
    sockets.clear();
  }

  function receive(reply: Reply): void {
    if ('socket' in reply) {
      sockets.get(reply.socket)?.receive(reply.event, reply.data);
      return;
    }
    const call = pending.get(reply.id);
    pending.delete(reply.id);
    if ('failure' in reply) call?.reject(new Error(reply.failure));
    else call?.resolve(reply.value);
  }

  function request<T>(command: Command): Promise<T> {
    return new Promise((resolve, reject) => {
      if (failure || !worker) throw failure ?? new Error('Nym worker unavailable');
      const id = ++sequence;
      worker.postMessage({ id, command });
      pending.set(id, { resolve: value => resolve(value as T), reject });
    });
  }

  class RemoteSocket extends EventTarget implements NymSocket {
    readyState: NymSocket['readyState'] = 0;
    readonly id = ++sequence;
    readonly opening: Promise<void>;
    constructor(readonly url: string, readonly protocols: string[]) {
      super();
      sockets.set(this.id, this);
      this.opening = request<void>({ op: 'open', socket: this.id, url, protocols }).then(() => {
        if (this.readyState === 0) {
          this.readyState = 1;
          this.dispatchEvent(new Event('open'));
        }
      }, error => {
        this.receive('close');
        throw error;
      });
    }
    opened() { return this.opening; }
    send(data: SocketPayload) { return request<void>({ op: 'send', socket: this.id, data }); }
    close(code?: number, reason?: string) {
      if (this.readyState >= 2) return Promise.resolve();
      this.readyState = 2;
      return request<void>({ op: 'close', socket: this.id, code, reason });
    }
    receive(name: string, data?: SocketPayload) {
      if (name === 'close') {
        this.readyState = 3;
        sockets.delete(this.id);
      }
      this.dispatchEvent(name === 'message' ? new MessageEvent(name, { data }) : new Event(name));
    }
  }

  return {
    async setupMixTunnel(options) {
      const handle = await startWorker(receive, fail);
      if (failure) {
        await handle.terminate();
        throw failure;
      }
      worker = handle;
      await request<void>({ op: 'setup', options });
    },
    async disconnectMixTunnel() {
      let timer: ReturnType<typeof setTimeout> | undefined;
      try {
        if (worker && !failure) {
          await Promise.race([
            request<void>({ op: 'disconnect' }),
            new Promise<void>(resolve => { timer = setTimeout(resolve, 3000); }),
          ]);
        }
      } catch {
        // The old WASM realm can already be dead. Retire its handle anyway.
      } finally {
        clearTimeout(timer);
        fail(new Error('Nym session ended'));
        const handle = worker;
        worker = undefined;
        try { await handle?.terminate(); } catch { /* Already detached. */ }
      }
    },
    getTunnelState: () => request<TunnelState>({ op: 'state' }),
    mixDNS: hostname => request<string>({ op: 'dns', hostname }),
    async mixFetch(url, init = {}) {
      const headers: [string, string][] = [];
      new Headers(init.headers).forEach((value, name) => headers.push([name, value]));
      const response = await request<WireResponse>({
        op: 'fetch', url, init: { method: init.method, redirect: 'manual', headers, body: init.body },
      });
      return new Response(response.body, response.init);
    },
    createWebSocket(url, protocols = []) {
      return new RemoteSocket(url, typeof protocols === 'string' ? [protocols] : protocols);
    },
  };
}
