import { afterEach, describe, expect, it, vi } from 'vitest';
import { runDirectBaselineFetch, runDirectEcho } from '../src/directBaseline.js';

const origin = 'https://honeypot.example';
afterEach(() => { vi.unstubAllGlobals(); });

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
});
