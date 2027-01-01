import { describe, expect, it } from 'vitest';
import { DEFAULT_BSC_TESTNET_RPC_URL, DEFAULT_DOH_ENDPOINTS, type EgressFlowEvent } from '@nullcontact/shared';
import type { NymBackend } from '../src/backend/nymBackend.js';
import {
  EgressPolicy, EgressPolicyError, PayloadBudgetExceededError, PrivacyDowngradeError, secureTunnelOptions,
} from '../src/policy/egressPolicy.js';
import { NullContactTransport } from '../src/transport/nullContactTransport.js';
import { fixture, origin } from './fixture.js';

describe('EgressPolicy destination checks', () => {
  it('matches exact names and wildcard subdomains at label boundaries without relying on browser CORS', () => {
    const policy = new EgressPolicy({ allowedHosts: ['echo.example', '*.bnbchain.org'] });
    expect(policy.assertDestination(DEFAULT_BSC_TESTNET_RPC_URL).port).toBe('8545');
    expect(policy.assertDestination('https://ECHO.EXAMPLE./echo?x=1#fragment').href).toBe('https://echo.example/echo?x=1');
    expect(policy.assertHostname('a.b.bnbchain.org')).toBe('a.b.bnbchain.org');
    for (const host of ['agent.example', 'sub.echo.example', 'echo.example.evil', 'bnbchain.org', 'notbnbchain.org']) {
      expect(() => policy.assertDestination('https://' + host)).toThrow(EgressPolicyError);
      expect(() => policy.assertHostname(host)).toThrow(EgressPolicyError);
    }
    expect(() => new EgressPolicy({ allowedHosts: ['*'] })).toThrow(EgressPolicyError);
    expect(() => new EgressPolicy({ allowedHosts: [] }).assertDestination(DEFAULT_BSC_TESTNET_RPC_URL)).toThrow(EgressPolicyError);
  });

  it('checks scheme, authority and port independently for HTTPS and WSS', () => {
    const policy = new EgressPolicy({ allowedHosts: ['agent.example'] });
    expect(policy.assertDestination('wss://agent.example/stream', 'wss:').pathname).toBe('/stream');
    expect(() => policy.assertDestination('https://agent.example', 'wss:')).toThrow(EgressPolicyError);
    expect(() => policy.assertDestination('ws://agent.example', 'wss:')).toThrow(EgressPolicyError);
    for (const url of [
      'wss://agent.example', 'http://agent.example', 'ftp://agent.example',
      'https://agent.example:80', 'https://agent.example:8443', 'https://user:pass@agent.example',
      'https://agent.example@evil.example', 'https://agent.example\\@evil.example',
      'https://agent.\nexample', '//agent.example', 'invalid',
    ]) {
      expect(() => policy.assertDestination(url)).toThrow(EgressPolicyError);
    }
    const custom = new EgressPolicy({ allowedHosts: ['agent.example'], allowedPorts: [8443] });
    expect(custom.assertDestination('https://agent.example:8443').port).toBe('8443');
    expect(() => custom.assertDestination('https://agent.example')).toThrow(EgressPolicyError);
  });

  it('binds each inspection grant to one policy, host, reason and use', () => {
    const policy = new EgressPolicy();
    const host = 'unlisted.example';
    const url = 'https://' + host;
    expect(() => policy.grantInspectionHost(host, '  ')).toThrow(EgressPolicyError);
    const grant = policy.grantInspectionHost(host, '  Inspect selected card  ');
    expect(grant.reason).toBe('Inspect selected card');
    expect(Object.isFrozen(grant)).toBe(true);
    expect(() => policy.assertHostname(host, { ...grant })).toThrow(EgressPolicyError);
    expect(() => policy.assertHostname('sub.' + host, grant)).toThrow(EgressPolicyError);
    expect(() => new EgressPolicy().assertHostname(host, grant)).toThrow(EgressPolicyError);
    expect(() => policy.assertDestination(url + ':80', 'https:', grant)).toThrow(EgressPolicyError);
    expect(policy.assertDestination(url, 'https:', grant).hostname).toBe(host);
    expect(() => policy.assertHostname(host, grant)).toThrow(EgressPolicyError);
    expect(() => policy.assertHostname(host)).toThrow(EgressPolicyError);
  });

  it('blocks private, local and reserved addresses even if explicitly allowlisted or requested via a grant', () => {
    for (const host of [
      'localhost', 'LOCALHOST.', 'dev.localhost', 'printer.local', 'private.internal.', 'desk.home.arpa', 'intranet',
      '0.0.0.0', '127.0.0.1', '127.255.255.255', '127.1', '2130706433', '0x7f000001', '0177.0.0.1',
      '10.0.0.1', '10.255.255.255', '172.16.0.1', '172.31.255.255', '192.168.0.1', '169.254.169.254',
      '100.64.0.1', '100.127.255.255', '198.18.1.1', '224.0.0.1', '255.255.255.255',
      '[::]', '[::1]', '[0:0:0:0:0:0:0:1]', '[::ffff:127.0.0.1]', '[::ffff:0a00:0001]',
      '[fc00::1]', '[fdff::1]', '[fe80::1]', '[febf::1]', '[ff02::1]', '[64:ff9b::a00:1]', '[2002:7f00:1::]',
    ]) {
      const policy = new EgressPolicy({ allowedHosts: [host] });
      expect(() => policy.assertDestination('https://' + host), host).toThrow(EgressPolicyError);
      expect(() => policy.assertHostname(host), host).toThrow(EgressPolicyError);
      expect(() => policy.grantInspectionHost(host, 'inspect'), host).toThrow(EgressPolicyError);
    }
    const publicHosts = ['172.15.255.255', '172.32.0.1', '1.1.1.1', '[2001:4860:4860::8888]'];
    const policy = new EgressPolicy({ allowedHosts: publicHosts });
    for (const host of publicHosts) expect(policy.assertHostname(host)).toBe(host);
  });

  it('requires explicit loopback mode, allowlisted names and ports for local HTTP tests', () => {
    const opts = {
      allowedHosts: ['localhost', '127.0.0.1', '[::1]', '192.168.1.1', 'agent.example'],
      allowedPorts: [8080],
    };
    const policy = new EgressPolicy({ ...opts, allowLoopbackForTesting: true });
    for (const host of ['localhost', '127.0.0.1', '[::1]']) {
      const url = 'http://' + host + ':8080';
      expect(() => new EgressPolicy(opts).assertDestination(url)).toThrow(EgressPolicyError);
      expect(policy.assertDestination(url).hostname).toBe(host);
    }
    for (const url of ['http://localhost', 'http://127.0.0.2:8080', 'http://agent.example:8080', 'https://192.168.1.1:8080']) {
      expect(() => policy.assertDestination(url)).toThrow(EgressPolicyError);
    }
  });
});

describe('Nym safeguards', () => {
  it('rejects unapproved CORS-bypassing calls, cross-protocol grants and oversized UTF-8 before dispatch', async () => {
    const events: EgressFlowEvent[] = [];
    const calls: string[] = [];
    const backendFactory = (): NymBackend => ({
      async setupMixTunnel() {},
      async disconnectMixTunnel() {},
      async getTunnelState() { return { state: 'ready' }; },
      async mixFetch(url) { calls.push(url); return Response.json({}); },
      async mixDNS(host) { calls.push(host); throw new Error('Unexpected DNS'); },
      createWebSocket(url) { calls.push(url); throw new Error('Unexpected WSS'); },
    });
    const transport = new NullContactTransport({ backendFactory, onEvent: event => events.push(event) });
    await transport.bootstrap();
    try {
      const target = 'https://unlisted.example/card';
      const grant = transport.policy.grantInspectionHost('unlisted.example', 'Inspect metadata only');
      const meta = { flowStage: 'INSPECT', inspectionGrant: grant } as const;
      await expect(transport.guardedFetch(target)).rejects.toThrow(EgressPolicyError);
      await expect(transport.guardedDns('unlisted.example', meta)).rejects.toThrow(EgressPolicyError);
      await expect(transport.guardedWebSocket('wss://unlisted.example', [], meta)).rejects.toThrow(EgressPolicyError);
      await expect(transport.guardedJsonRpc(target, { method: 'eth_blockNumber' }, meta)).rejects.toThrow(EgressPolicyError);
      const post = (body: string) => transport.guardedFetch(DEFAULT_BSC_TESTNET_RPC_URL, { method: 'POST', body });
      await expect(post('\u00e9'.repeat(4096))).rejects.toThrow(PayloadBudgetExceededError);
      expect(events).toHaveLength(5);
      for (const event of events) {
        expect(event).toMatchObject({ verdict: 'BLOCKED', evidenceSource: 'POLICY_INTERCEPT', bytesOut: 0 });
      }
      expect(calls).toEqual([]);
      await transport.guardedFetch(target, {}, meta);
      await expect(transport.guardedFetch(target, {}, meta)).rejects.toThrow(EgressPolicyError);
      await expect(post('\u00e9'.repeat(4095) + 'x')).rejects.toThrow(PayloadBudgetExceededError);
      await post('\u00e9'.repeat(3500) + 'x');
      expect(events.at(-1)).toMatchObject({ verdict: 'ROUTED', bytesOut: 7001 });
      expect(calls).toEqual([target, DEFAULT_BSC_TESTNET_RPC_URL + '/']);
    } finally {
      await transport.killTunnel();
    }
  });

  it('budgets serialized paths, query, host, caller headers, SDK allowance and body together', async () => {
    const { transport, calls, events } = fixture();
    await transport.bootstrap();
    try {
      for (const path of ['/' + 'a'.repeat(12_000), '/?q=' + '\u00e9'.repeat(400)]) {
        await expect(transport.guardedFetch(origin + path)).rejects.toThrow(PayloadBudgetExceededError);
      }
      await expect(transport.guardedFetch(origin, { headers: { 'X-Extra': 'a'.repeat(7700) } }))
        .rejects.toThrow(PayloadBudgetExceededError);
      const head = 'POST /path?q=1 HTTP/1.1\r\nHost: card.example\r\nx-check: abc\r\n\r\n';
      const send = (size: number) => transport.guardedFetch(origin + '/path?q=1', {
        method: 'POST', headers: { 'X-Check': 'abc' }, body: new Uint8Array(size),
      });
      const max = 8191 - 512 - new TextEncoder().encode(head).length;
      await expect(send(max + 1)).rejects.toThrow(PayloadBudgetExceededError);
      expect(calls).toEqual([]);
      expect(events.every(e => e.verdict === 'BLOCKED' && e.bytesOut === 0)).toBe(true);
      await send(max);
      expect(events.at(-1)).toMatchObject({ verdict: 'ROUTED', bytesOut: max });
      expect(calls).toEqual([origin + '/path?q=1']);
    } finally { await transport.killTunnel(); }
  });

  it('uses an exclusive 8192-byte upload budget (#7569)', () => {
    const policy = new EgressPolicy();
    expect(() => policy.assertPayload(0)).not.toThrow();
    expect(() => policy.assertPayload(8191)).not.toThrow();
    for (const bytes of [8192, 8193, 11_000, -1, 0.5, Infinity, NaN]) {
      expect(() => policy.assertPayload(bytes)).toThrow(PayloadBudgetExceededError);
    }
  });

  it('rejects non-numeric and private mixDNS answers', () => {
    const policy = new EgressPolicy();
    expect(() => policy.assertDnsAnswer('2001:4860:4860::8888')).not.toThrow();
    for (const value of [
      'example.com', '127.0.0.1', '::1', '::ffff:192.168.1.1', 'fe80::1', 'fc00::1', 'fd12::1',
      '::ffff:8.8.8.8', '0:0:0:0:0:ffff:7f00:1', '100.64.0.0', '100.127.255.255', '0.8.8.8',
      '172.16.1.1', '172.31.1.1', '192.168.1.1', '169.254.169.254', '10.0.0.1',
    ]) {
      expect(() => policy.assertDnsAnswer(value)).toThrow(EgressPolicyError);
    }
  });

  it('checks fresh mixDNS results before HTTPS, RPC and WSS on the same backend', async () => {
    const answers = ['1.1.1.1', '169.254.169.254', '10.0.0.1', 'fd00::1'];
    const { transport, calls, events } = fixture({
      async mixDNS(hostname) {
        expect(hostname).toBe('card.example');
        return answers.shift()!;
      },
    }, { verifyHostDnsResolution: true });
    await transport.bootstrap();
    try {
      await transport.guardedFetch(origin + '/first');
      await expect(transport.guardedFetch(origin)).rejects.toThrow(EgressPolicyError);
      await expect(transport.guardedJsonRpc(origin, { method: 'eth_chainId' })).rejects.toThrow(EgressPolicyError);
      await expect(transport.guardedWebSocket('wss://card.example')).rejects.toThrow(EgressPolicyError);
      expect(answers).toHaveLength(0);
      expect(calls).toEqual([origin + '/first']);
      expect(events.slice(1).every(e => e.verdict === 'BLOCKED' && e.bytesOut === 0)).toBe(true);
    } finally { await transport.killTunnel(); }
  });

  it('pins secure defaults, disables SDK redirects and copies DoH settings', () => {
    expect(secureTunnelOptions({ maxRedirects: 5 })).toMatchObject({
      maxRedirects: 0, forceTls: true, disablePoissonTraffic: false, disableCoverTraffic: false,
      dohEndpoints: DEFAULT_DOH_ENDPOINTS,
    });
    const endpoints = ['https://1.1.1.1/dns-query'];
    const config = secureTunnelOptions({ dohEndpoints: endpoints });
    endpoints.length = 0;
    expect(config.dohEndpoints).toEqual(['https://1.1.1.1/dns-query']);
    const named = ['https://dns.google/dns-query', 'https://cloudflare-dns.com/dns-query'];
    expect(secureTunnelOptions({ dohEndpoints: named }).dohEndpoints).toEqual(named);
  });

  it('rejects traffic protection downgrades and unsafe DoH endpoints (#7570)', () => {
    for (const options of [
      { forceTls: false }, { disablePoissonTraffic: true }, { disableCoverTraffic: true }, { dohEndpoints: [] },
    ]) expect(() => secureTunnelOptions(options)).toThrow(PrivacyDowngradeError);
    for (const endpoint of [
      'https://9.9.9.9/dns-query', 'https://149.112.112.112/dns-query', 'https://[2620:fe::fe]/dns-query',
      'https://dns.quad9.net./dns-query', 'http://1.1.1.1/dns-query', 'https://user@1.1.1.1/dns-query',
      'https://127.0.0.1/dns-query', 'https://private.internal/dns-query', '',
      'https://9.9.9.10/dns-query', 'https://9.9.9.11/dns-query', 'https://rogue.example/dns-query',
      'https://dns.google/dns-query?custom=true', 'https://1.1.1.1/other',
    ]) {
      expect(() => secureTunnelOptions({ dohEndpoints: [...DEFAULT_DOH_ENDPOINTS, endpoint] }), endpoint)
        .toThrow(PrivacyDowngradeError);
    }
  });
});
