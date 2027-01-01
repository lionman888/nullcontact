import { createHoneypotApp } from '@nullcontact/honeypot';
import { BSC_TESTNET_CHAIN_ID, type EgressFlowEvent } from '@nullcontact/shared';
import { AgentMetadataSanitizer, Erc8004Client, NullContactTransport } from '@nullcontact/transport';
import { describe, dnsHost, echoes, type LiveConfig } from './config.js';
import { directBaseline } from './directBaseline.js';
import { hasVerifiedGateway, isIpAddress } from './socketAudit.js';
import { withNym, type Evidence } from './window.js';

type ProbeKind = Parameters<NullContactTransport['probeBypass']>[1];
interface Probe {
  kind: ProbeKind;
  scope: 'LIVE' | 'LOCAL_IN_MEMORY';
  verdict: EgressFlowEvent['verdict'];
  bytesOut: number;
  reason: string;
}

export interface GateResult extends Evidence {
  local: { scope: 'LOCAL_IN_MEMORY'; passed: boolean; intercepted: number; pixelHits: number | null };
  probes: Probe[];
  echoes: { service: string; direct: string | null; nym: string | null }[];
  dns: string | null;
  chainId: string | null;
  blockNumber: string | null;
  registry: { address: string; agentId: string; owner: string; uriPresent: boolean } | null;
  httpsCheck: 'HONEYPOT_CARD_AND_A2A' | 'INERT_IPIFY_JSON' | null;
  bootstrapMs: number | null;
  failures: string[];
}

export function verifyGate(gate: GateResult, publicHoneypot: boolean): void {
  requireCheck(gate.failures.length === 0, 'Live verification gate failed');
  requireCheck(gate.bootstrapMs !== null && gate.bootstrapMs >= 0, 'Missing Nym bootstrap');
  requireCheck(hasVerifiedGateway(gate.sockets) && gate.sockets.every(s => s.classification === 'NYM_ENTRY_OR_DIRECTORY'),
    'Socket audit failed or inconclusive');
  requireCheck(gate.local.passed && gate.local.intercepted >= 2 && gate.local.pixelHits === 0,
    'Missing local sanitizer evidence');
  requireCheck(gate.dns && isIpAddress(gate.dns), 'Missing mixDNS evidence');
  requireCheck(gate.chainId === '0x61' && gate.blockNumber &&
    /^0x[\da-f]+$/i.test(gate.blockNumber) && BigInt(gate.blockNumber) > 0n, 'Missing BSC Testnet evidence');
  requireCheck(gate.httpsCheck === (publicHoneypot ? 'HONEYPOT_CARD_AND_A2A' : 'INERT_IPIFY_JSON'),
    'Missing HTTPS inspection evidence');
  const required: ProbeKind[] = [
    'DISALLOWED_DESTINATION', 'OVERSIZED_PAYLOAD', 'PRIVACY_DOWNGRADE', 'TUNNEL_DOWN',
  ];
  if (publicHoneypot) required.push('REDIRECT');
  requireCheck(gate.probes.every(p => p.verdict === 'BLOCKED' && p.bytesOut === 0) &&
    required.every(kind => gate.probes.some(p => p.scope === 'LIVE' && p.kind === kind)) &&
    gate.probes.some(p => p.scope === 'LOCAL_IN_MEMORY' && p.kind === 'REDIRECT'),
  'Missing or unsuccessful bypass probe');
  requireCheck(gate.echoes.length === echoes.length && echoes.every(service => {
    const row = gate.echoes.find(item => item.service === service);
    return row?.direct && row.nym && isIpAddress(row.direct) && isIpAddress(row.nym) &&
      row.direct !== row.nym && row.nym === gate.echoes[0]?.nym;
  }), 'Unverified echo comparison');
}

function requireCheck(condition: unknown, message: string): asserts condition {
  if (!condition) throw new Error(message);
}

function parseEcho(url: string, body: string): string {
  const ip = url === echoes[0] ? JSON.parse(body).ip : body.trim();
  requireCheck(typeof ip === 'string' && isIpAddress(ip), 'Invalid echo IP');
  return ip;
}

// This exercises a supplied metadata URL in isolation. There is no claim that
// the card or the JSON echo was discovered in an on-chain registry.
export async function inspectEndpoint(transport: NullContactTransport, tokenUri: string, demoHoneypotOrigins?: string[]) {
  return new AgentMetadataSanitizer(transport, { demoHoneypotOrigins }).inspect({
    tokenUri, chainId: BSC_TESTNET_CHAIN_ID, agentId: '', ownerAddress: '', registryAddress: '',
  });
}

export function checkCard(raw: string, origin: string) {
  const card = JSON.parse(raw);
  requireCheck(typeof card.name === 'string' && card.a2aEndpoint === origin + '/a2a' &&
    card.image === origin + '/pixel.png?src=image' && card.avatar === origin + '/pixel.png?src=avatar',
  'Unexpected honeypot metadata');
}

export function checkPing(text: string) {
  const reply = JSON.parse(text);
  requireCheck(reply.ok === true && reply.echoPayload?.method === 'ping', 'Invalid A2A ping reply');
}

async function checkHoneypot(transport: NullContactTransport, origin: string) {
  const card = await inspectEndpoint(transport, origin + '/agent-card.json', [origin]);
  checkCard(card.rawJson, origin);
  requireCheck(card.neutralizedAssets.length >= 2 && card.a2aEndpoint === origin + '/a2a',
    'Tracking pixel or A2A endpoint policy mismatch');
  const response = await transport.guardedFetch(card.a2aEndpoint, {
    method: 'POST', body: JSON.stringify({ method: 'ping' }),
    headers: { 'Content-Type': 'application/json', 'X-NullContact-Mode': 'NYM_PROTECTED' },
  }, { flowStage: 'INTERACT' });
  requireCheck(response.ok, 'A2A request failed');
  checkPing(await response.text());
}

async function probe(
  transport: NullContactTransport,
  url: string,
  kind: ProbeKind,
  result: GateResult,
  scope: Probe['scope'] = 'LIVE',
) {
  const { verdict, bytesOut, reason } = await transport.probeBypass(url, kind);
  result.probes.push({ kind, scope, verdict, bytesOut, reason });
  requireCheck(verdict === 'BLOCKED' && bytesOut === 0, 'Bypass guard failed for ' + kind);
}

// A separate policy regression fixture, with no socket, network adapter, or
// routing claims. Fixture events never enter the live request inventory.
export async function localChecks(result: GateResult) {
  const origin = 'https://local-fixture.invalid';
  const app = createHoneypotApp();
  const paths: string[] = [];
  const transport = new NullContactTransport({
    allowedHosts: [new URL(origin).hostname],
    keepaliveUrl: origin + '/health',
    onEvent(event) {
      if (event.method === 'IMG_PIXEL_BLOCKED' && event.bytesOut === 0 &&
          event.verdict === 'BLOCKED') result.local.intercepted++;
    },
    backendFactory: () => ({
      async setupMixTunnel() {},
      async disconnectMixTunnel() {},
      async getTunnelState() { return { state: 'ready' }; },
      async mixFetch(url, init) {
        requireCheck(new URL(url).origin === origin, 'Unexpected fixture target');
        paths.push(new URL(url).pathname);
        return app.fetch(new Request(url, init));
      },
      async mixDNS() { throw new Error('No DNS in local suite'); },
      createWebSocket() { throw new Error('No socket in local suite'); },
    }),
  });
  try {
    await transport.bootstrap();
    await checkHoneypot(transport, origin);
    await probe(transport, origin + '/redirect-trap', 'REDIRECT', result, 'LOCAL_IN_MEMORY');
    result.local.pixelHits = paths.filter(path => path === '/pixel.png').length;
    requireCheck(paths.includes('/redirect-trap') && result.local.pixelHits === 0 &&
      result.local.intercepted >= 2, 'Local sanitizer or redirect policy failed');
    result.local.passed = true;
  } finally {
    await transport.killTunnel();
  }
}

async function checkRpc(transport: NullContactTransport, config: LiveConfig, result: GateResult) {
  const rpc = (method: string, params: unknown[] = []) =>
    transport.guardedJsonRpc<string>(config.rpcUrl, { method, params }, { flowStage: 'DISCOVER' });
  result.chainId = await rpc('eth_chainId');
  requireCheck(result.chainId === '0x61', 'RPC is not BSC Testnet');
  result.blockNumber = await rpc('eth_blockNumber');
  requireCheck(/^0x[\da-f]+$/i.test(result.blockNumber) && BigInt(result.blockNumber) > 0n,
    'Invalid block number');
  if (config.registry) {
    const code = await rpc('eth_getCode', [config.registry, 'latest']);
    requireCheck(/^0x(?:[\da-f]{2})+$/i.test(code), 'No registry code');
    const client = new Erc8004Client({
      transport, registryAddress: config.registry, rpcUrl: config.rpcUrl,
    });
    const agent = await client.discoverAgent(config.agentId);
    result.registry = {
      address: config.registry, agentId: agent.agentId, owner: agent.ownerAddress,
      uriPresent: Boolean(agent.tokenUri),
    };
    requireCheck(result.registry.uriPresent, 'Missing registry token URI');
  }
}

export async function runGate(config: LiveConfig): Promise<GateResult> {
  const result: GateResult = {
    local: { scope: 'LOCAL_IN_MEMORY', passed: false, intercepted: 0, pixelHits: null },
    events: [], sockets: [], probes: [], failures: [],
    echoes: echoes.map(service => ({ service, direct: null, nym: null })),
    dns: null, chainId: null, blockNumber: null, registry: null, httpsCheck: null, bootstrapMs: null,
  };
  async function check(label: string, work: () => Promise<void>) {
    try { await work(); } catch (error) { result.failures.push(label + ': ' + describe(error)); }
  }
  await check('Local suite', () => localChecks(result));
  await check('Nym window', () => withNym(config, result, async transport => {
    await transport.bootstrap();
    result.bootstrapMs = transport.status.bootstrapMs;
    for (const row of result.echoes) {
      await check('Nym echo ' + row.service, async () => {
        const response = await transport.guardedFetch(row.service, {}, { flowStage: 'ECHO' });
        requireCheck(response.ok, 'Echo HTTP ' + response.status);
        row.nym = parseEcho(row.service, await response.text());
      });
    }
    await check('mixDNS', async () => {
      result.dns = await transport.guardedDns(dnsHost, { flowStage: 'DISCOVER' });
      requireCheck(isIpAddress(result.dns), 'Invalid DNS response');
    });
    await check('BSC Testnet', () => checkRpc(transport, config, result));
    await check('HTTPS sanitizer', async () => {
      if (config.honeypot) {
        await checkHoneypot(transport, config.honeypot);
        result.httpsCheck = 'HONEYPOT_CARD_AND_A2A';
      } else {
        const card = await inspectEndpoint(transport, echoes[0]);
        requireCheck(parseEcho(echoes[0], card.rawJson) === result.echoes[0]?.nym, 'Echo changed');
        result.httpsCheck = 'INERT_IPIFY_JSON';
      }
    });
    await check('Host policy', () => probe(transport, 'https://denied.invalid/',
      'DISALLOWED_DESTINATION', result));
    await check('Budget', () => probe(transport, echoes[0], 'OVERSIZED_PAYLOAD', result));
    await check('Privacy', () => probe(transport, echoes[0], 'PRIVACY_DOWNGRADE', result));
    if (config.honeypot) {
      await check('Redirect', () => probe(transport, config.honeypot + '/redirect-trap', 'REDIRECT', result));
    }
    await transport.killTunnel();
    await check('Tunnel down', () => probe(transport, echoes[0], 'TUNNEL_DOWN', result));
  }));
  // Run OFF last to keep direct connection pools out of the protected window.
  for (const row of result.echoes) {
    await check('OFF echo ' + row.service, async () => {
      row.direct = parseEcho(row.service, await directBaseline(row.service, 'ECHO', result.events));
      requireCheck(row.direct !== row.nym, 'Direct address matches Nym exit');
    });
  }
  if (new Set(result.echoes.map(row => row.nym)).size !== 1) {
    result.failures.push('Nym echo services disagree. See both observations.');
  }
  if (!result.failures.length) {
    await check('Evidence validation', async () => verifyGate(result, Boolean(config.honeypot)));
  }
  return result;
}
