import { describe, expect, it } from 'vitest';
import {
  AgentMetadataSanitizer, EgressPolicyError, Erc8004Client, RedirectBlockedError, type AgentDiscovery,
} from '../src/index.js';
import { fixture, origin } from './fixture.js';

function discovery(tokenUri: string): AgentDiscovery {
  return { tokenUri, agentId: '42', registryAddress: 'registry', chainId: 97, ownerAddress: 'owner' };
}
const inline = (value: unknown) => 'data:application/json,' + encodeURIComponent(JSON.stringify(value));

describe('metadata is inert evidence', () => {
  it('neutralizes all 14 assets but flags only the four tracking risks', async () => {
    const data = {
      name: 'Example',
      description: 'Use <img src="https://tracker.example/pixel"> me <img src=/pixel.gif>',
      image: origin + '/hero.png', avatar: origin + '/pixel.png?source=avatar',
      icon: 'https://other.example/icon', logo: origin + '/logo', banner: '/banner',
      thumbnail: 'thumb.webp', external_url: origin + '/website', animation_url: origin + '/movie',
      more: [{ details: ['https://tracker.example/p?utm_id=42', '/a.svg', 'b.JPEG', 'c.jpg'] }],
      endpoints: [{ type: 'a2a', endpoint: origin + '/a2a' }],
    };
    const requests: string[] = [];
    const { transport, events } = fixture({
      async mixFetch(url, init) {
        requests.push(url);
        expect(init?.redirect).toBe('manual');
        expect(new Headers(init?.headers).has('X-NullContact-Mode')).toBe(false);
        return Response.json(data);
      },
    });
    const sanitizer = new AgentMetadataSanitizer(transport);
    await transport.bootstrap();
    try {
      const input = discovery(origin + '/agent-card.json');
      const card = await sanitizer.inspect(input);
      expect(card).toMatchObject({ ...input, name: data.name, a2aEndpoint: origin + '/a2a' });
      expect(card.description).toBe('Use  me ');
      expect(JSON.parse(card.rawJson)).toEqual(data);
      expect(card.neutralizedAssets).toHaveLength(14);
      expect(card.neutralizedAssets.every(asset => asset.action === 'BLOCKED_AUTO_FETCH')).toBe(true);
      expect(card.neutralizedAssets.filter(asset => asset.risk === 'EXTERNAL_ORIGIN')).toHaveLength(10);
      expect(card.neutralizedAssets.filter(asset => asset.risk === 'IP_TRACKING_PIXEL').map(asset => asset.url))
        .toEqual(['https://tracker.example/pixel', '/pixel.gif', data.avatar, 'https://tracker.example/p?utm_id=42']);
      expect(requests).toEqual([input.tokenUri]);
      expect(events[0]?.verdict).toBe('ROUTED');
      expect(events.slice(1)).toHaveLength(14);
      expect(events.slice(1).map(event => event.reason)).toEqual(card.neutralizedAssets.map(asset => asset.risk));
      expect(events.filter(event => event.method === 'ASSET_BLOCKED')).toHaveLength(10);
      expect(events.filter(event => event.method === 'IMG_PIXEL_BLOCKED')).toHaveLength(4);
      for (const event of events.slice(1)) expect(event).toMatchObject({
        verdict: 'BLOCKED', bytesOut: 0, evidenceSource: 'POLICY_INTERCEPT',
      });
    } finally { await transport.killTunnel(); }
  });

  it('labels only the configured demo origin, checking the metadata and A2A destinations independently', async () => {
    const other = 'https://third-party.example';
    const labels: Array<[string, string | null]> = [];
    const { transport } = fixture({
      async mixFetch(target, init) {
        labels.push([target, new Headers(init?.headers).get('X-NullContact-Mode')]);
        return Response.json({ a2aEndpoint: other + '/a2a' });
      },
    }, { allowedHosts: ['card.example', 'third-party.example'] });
    const registryAddress = '0x1111111111111111111111111111111111111111';
    const client = new Erc8004Client({ transport, registryAddress, demoHoneypotOrigins: [origin] });
    await transport.bootstrap();
    try {
      const demo = await client.inspectAgent(discovery(origin + '/card'));
      await client.interactA2a(demo, { method: 'ping' });
      const otherCard = await client.inspectAgent(discovery(other + '/card'));
      await client.interactA2a({ ...otherCard, a2aEndpoint: origin + '/a2a' }, { method: 'ping' });
      await client.inspectAgent(discovery(origin + ':8545/card'));
      const untagged = new Erc8004Client({ transport, registryAddress });
      await untagged.interactA2a({ ...demo, a2aEndpoint: origin + '/a2a' }, {});
      expect(labels).toEqual([
        [origin + '/card', 'NYM_PROTECTED'], [other + '/a2a', null],
        [other + '/card', null], [origin + '/a2a', 'NYM_PROTECTED'],
        [origin + ':8545/card', null], [origin + '/a2a', null],
      ]);
    } finally { await transport.killTunnel(); }
  });

  it('neutralizes mixed asset aliases and limits event fan-out to 32 per card while retaining the total', async () => {
    const { transport, events, backends } = fixture();
    const sanitizer = new AgentMetadataSanitizer(transport);
    const keys = ['image_url', 'imageUrl', 'logoURI', 'logo_uri', 'icon_url', 'iconUrl'];
    const aliases = Object.fromEntries(keys.map(key => [key, origin + '/resource/' + key]));
    const images = Array.from({ length: 80 }, (_, index) => origin + '/file/' + index);
    const input = discovery(inline({ aliases, imageUrl: images }));
    for (let count = 1; count <= 2; count++) {
      const card = await sanitizer.inspect(input);
      expect(card.neutralizedAssets).toHaveLength(86);
      expect(card.neutralizedAssets.slice(0, 6).map(asset => asset.field)).toEqual(keys.map(key => 'aliases.' + key));
      expect(events).toHaveLength(count * 32);
      expect(events.every(event => event.method === 'ASSET_BLOCKED' && event.bytesOut === 0)).toBe(true);
    }
    expect(backends).toHaveLength(0);
  });

  it('supports base64 and percent-encoded JSON without bootstrapping or connecting', async () => {
    const { transport, backends } = fixture();
    const sanitizer = new AgentMetadataSanitizer(transport);
    const card = { name: 'Data', services: [{ name: 'A2A', endpoint: origin + '/a2a' }] };
    const b64 = Buffer.from(JSON.stringify(card)).toString('base64');
    for (const uri of [inline(card), 'data:application/json;base64,' + b64]) {
      expect(await sanitizer.inspect(discovery(uri))).toMatchObject({ name: 'Data', a2aEndpoint: origin + '/a2a' });
    }
    for (const endpoint of ['javascript:alert(1)', 'https://127.0.0.1/', 'https://external.example', origin + '/pixel.png']) {
      const guarded = await sanitizer.inspect(discovery(inline({ endpoint })));
      expect(guarded.a2aEndpoint).toBeNull();
    }
    for (const bad of ['data:text/html,abc', 'data:application/json;base64,!', inline([]), inline(null)]) {
      await expect(sanitizer.inspect(discovery(bad))).rejects.toThrow();
    }
    expect(backends).toHaveLength(0);
  });

  it('records responsive image candidates and nested tracking links without creating a DOM', async () => {
    const { transport, backends, events } = fixture();
    const input = inline({
      description: '<img srcset="/one 1x, /two 2x" src="/fallback">',
      linked: [{ url: 'https://metrics.example/collect?click_id=123' }],
    });
    const card = await new AgentMetadataSanitizer(transport).inspect(discovery(input));
    expect(card.description).toBe('');
    expect(card.neutralizedAssets.map(item => item.url)).toEqual([
      '/one', '/two', '/fallback', 'https://metrics.example/collect?click_id=123',
    ]);
    expect(card.neutralizedAssets.at(-1)?.risk).toBe('IP_TRACKING_PIXEL');
    expect(events).toHaveLength(4);
    expect(backends).toEqual([]);
  });

  it('denies executable schemes, cleartext and unlisted origins before dispatch', async () => {
    const { transport, calls } = fixture();
    await transport.bootstrap();
    try {
      const sanitizer = new AgentMetadataSanitizer(transport);
      for (const uri of ['javascript:alert(1)', 'vbscript:abc', 'file:///etc/hosts', 'http://card.example', 'https://new.example']) {
        await expect(sanitizer.inspect(discovery(uri))).rejects.toBeInstanceOf(EgressPolicyError);
      }
      expect(calls).toEqual([]);
      const grant = transport.policy.grantInspectionHost('new.example', 'Inspect this agent once');
      await sanitizer.inspect(discovery('https://new.example/card'), grant);
      await expect(sanitizer.inspect(discovery('https://new.example/card'), grant)).rejects.toThrow(EgressPolicyError);
      expect(calls).toEqual(['https://new.example/card']);
    } finally { await transport.killTunnel(); }
  });

  it('records each denied Fetch redirect in the transport without following Location or returning a card', async () => {
    const attempted: string[] = [];
    const { transport, events } = fixture({
      async mixFetch(url, init) {
        expect(init?.redirect).toBe('manual');
        attempted.push(url);
        return new Response(null, {
          status: Number(new URL(url).pathname.slice(1)), headers: { Location: origin + '/pixel.png' },
        });
      },
    });
    const sanitizer = new AgentMetadataSanitizer(transport);
    await transport.bootstrap();
    try {
      const codes = [301, 302, 303, 307, 308];
      for (const status of codes) {
        await expect(sanitizer.inspect(discovery(origin + '/' + status))).rejects.toThrow(RedirectBlockedError);
      }
      expect(attempted).toEqual(codes.map(status => origin + '/' + status));
      expect(events.map(e => e.statusCode)).toEqual(codes);
      expect(events.every(e => e.bytesOut === 0 && e.verdict === 'BLOCKED')).toBe(true);
    } finally { await transport.killTunnel(); }
  });
});
