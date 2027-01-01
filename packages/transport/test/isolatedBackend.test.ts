import { EventEmitter } from 'node:events';
import { afterEach, expect, it, vi } from 'vitest';
import { createIsolatedNymBackend } from '../src/backend/isolatedBackend.js';
import type { Job, Reply } from '../src/backend/messages.js';

afterEach(() => {
  vi.doUnmock('node:worker_threads');
  vi.doUnmock('../src/backend/nymBackend.js');
  vi.useRealTimers();
});

it.each(['rejected', 'stalled'])('terminates the worker after a %s disconnect', async mode => {
  vi.useFakeTimers();
  const terminate = vi.fn(async () => { throw new Error('worker already exited'); });
  class Worker extends EventEmitter {
    terminate = terminate;
    postMessage({ id, command }: Job) {
      if (command.op === 'disconnect' && mode === 'stalled') return;
      const reply: Reply = command.op === 'setup' ? { id, value: undefined } : { id, failure: 'worker failed' };
      queueMicrotask(() => this.emit('message', reply));
    }
  }
  vi.doMock('node:worker_threads', () => ({ Worker }));
  const backend = createIsolatedNymBackend();
  await backend.setupMixTunnel({});
  const detached = backend.disconnectMixTunnel();
  await vi.advanceTimersByTimeAsync(3000);
  await expect(detached).resolves.toBeUndefined();
  expect(terminate).toHaveBeenCalledOnce();
  await expect(backend.getTunnelState()).rejects.toThrow('session ended');
});

it('bounds streamed responses inside the worker before sending a reply to its parent', async () => {
  const parent = new EventEmitter();
  const response = () => Promise.withResolvers<Reply>();
  let result = response();
  const parentPort = Object.assign(parent, { postMessage: (value: Reply) => result.resolve(value) });
  vi.doMock('node:worker_threads', () => ({ parentPort }));
  const limit = 2 * 1024 * 1024;
  const mixFetch = vi.fn()
    .mockResolvedValueOnce(new Response(new Uint8Array(limit + 1)))
    .mockResolvedValueOnce(new Response(new Uint8Array(limit)));
  vi.doMock('../src/backend/nymBackend.js', () => ({ createRealNymBackend: () => ({ mixFetch }) }));
  await import('../src/backend/tunnelWorker.js');
  const command = { op: 'fetch', url: 'https://card.example/', init: {} } as const;
  parent.emit('message', { id: 1, command });
  expect(await result.promise).toEqual({ id: 1, failure: 'Response exceeds 2 MiB' });
  result = response();
  parent.emit('message', { id: 2, command });
  expect(await result.promise).toMatchObject({ id: 2, value: { body: expect.any(ArrayBuffer) } });
});
