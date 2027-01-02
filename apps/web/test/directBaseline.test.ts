import { afterEach, describe, expect, it, vi } from 'vitest';
import { runDirectBaselineFetch, runDirectEcho } from '../src/directBaseline.js';

const origin = 'https://honeypot.example';
afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals(); });

describe('explicit direct control', () => {
  it.each(['/echo', '/pixel.png', '/agent-card.json'] as const)('rejects bad HTTP or content type on %s', async path => {
    const read = () => path === '/echo' ? runDirectEcho(origin) : runDirectBaselineFetch(origin, path, 'test-run');
    vi.stubGlobal('fetch', vi.fn()
      .mockResolvedValueOnce(Response.json({ error: 'unavailable' }, { status: 503 }))
      .mockResolvedValueOnce(new Response('<html>proxy page</html>', { headers: { 'Content-Type': 'text/html' } })));
    await expect(read()).rejects.toThrow('HTTP 503');
    await expect(read()).rejects.toThrow('expected ' + (path === '/pixel.png' ? 'image/png' : 'application/json'));
  });

  it('accepts JSON with a charset and records the actual status', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(Response.json({ ip: '203.0.113.9' }, {
      status: 203, headers: { 'Content-Type': 'application/json; charset=utf-8' },
    })));
    expect(await runDirectEcho(origin)).toMatchObject({ status: 203, ip: '203.0.113.9', userAgent: '' });
  });

  it.each(['/echo', '/agent-card.json', '/pixel.png', '/observer/events'] as const)(
    'cancels %s on caller abort or a 15-second deadline', async path => {
      vi.useFakeTimers();
      vi.stubGlobal('fetch', (_: string, { signal }: { signal: AbortSignal }) =>
        new Promise((_, reject) => signal.addEventListener('abort', () => reject(signal.reason))));
      const read = (signal?: AbortSignal) =>
        path === '/echo' ? runDirectEcho(origin, signal) : runDirectBaselineFetch(origin, path, 'test-run', signal);
      const controller = new AbortController();
      const aborted = expect(read(controller.signal)).rejects.toMatchObject({ name: 'AbortError' });
      controller.abort();
      await aborted;
      expect(vi.getTimerCount()).toBe(0);
      const timed = expect(read()).rejects.toMatchObject({ name: 'TimeoutError' });
      await vi.advanceTimersByTimeAsync(15_000);
      await timed;
      expect(vi.getTimerCount()).toBe(0);
    },
  );
});
