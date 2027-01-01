import { ERC8004_IDENTITY_REGISTRY_ABI, NullContactTransport } from '@nullcontact/transport';
import { decodeFunctionResult, encodeFunctionData, isHex } from 'viem';
import { describe, endpoints, type LiveConfig } from './config.js';
import { directBaseline } from './directBaseline.js';
import { checkCard, checkPing, inspectEndpoint } from './gate.js';
import { withNym, type Evidence } from './window.js';
import { hasVerifiedGateway } from './socketAudit.js';

export const flows = ['DISCOVER', 'INSPECT', 'INTERACT'] as const;
export const profiles = ['directCold', 'nymCold', 'directWarm', 'nymWarm'] as const;
export type Profile = typeof profiles[number];
export type Flow = typeof flows[number];
export interface BenchmarkJob {
  config: LiveConfig;
  flow: Flow;
  profile: Profile;
  samples: number;
}

export interface BenchmarkWindow extends Evidence {
  profile: Profile;
  flow: Flow;
  timings: Array<number | null>;
  errors: string[];
  auditFailure?: string;
}

function request(config: LiveConfig, flow: Flow) {
  if (!config.honeypot) throw new Error('Live benchmarks require a public HTTPS honeypot');
  if (flow === 'INSPECT') return { url: config.honeypot + '/agent-card.json' };
  if (flow === 'INTERACT') {
    return { url: config.honeypot + '/a2a', body: JSON.stringify({ method: 'ping' }) };
  }
  const payload = config.registry ? {
    method: 'eth_call',
    params: [{
      to: config.registry,
      data: encodeFunctionData({
        abi: ERC8004_IDENTITY_REGISTRY_ABI, functionName: 'ownerOf', args: [BigInt(config.agentId)],
      }),
    }, 'latest'],
  } : { method: 'eth_blockNumber', params: [] };
  return { url: config.rpcUrl, body: JSON.stringify({ jsonrpc: '2.0', id: 1, ...payload }), payload };
}

function verifyDiscovery(value: unknown, config: LiveConfig) {
  if (!isHex(value)) throw new Error('Invalid RPC response');
  if (config.registry) {
    decodeFunctionResult({ abi: ERC8004_IDENTITY_REGISTRY_ABI, functionName: 'ownerOf', data: value });
  } else if (BigInt(value) <= 0n) throw new Error('No block number');
}

function operation(job: BenchmarkJob, evidence: Evidence, transport?: NullContactTransport) {
  const { config, flow } = job;
  const { url, body, payload } = request(config, flow);
  // A direct response is inspected as inert inline JSON using the same
  // sanitizer. This additional instance never bootstraps or opens a socket.
  const inert = !transport && flow === 'INSPECT' ? new NullContactTransport(endpoints(config)) : undefined;
  return async () => {
    if (!transport) {
      const raw = await directBaseline(url, flow, evidence.events, body);
      if (flow === 'DISCOVER') {
        const rpc = JSON.parse(raw);
        if (rpc.id !== 1 || rpc.error) throw new Error('Baseline RPC failed');
        verifyDiscovery(rpc.result, config);
      } else if (flow === 'INTERACT') checkPing(raw);
      else {
        const card = await inspectEndpoint(inert!, 'data:application/json,' + encodeURIComponent(raw));
        checkCard(card.rawJson, config.honeypot!);
      }
    } else if (payload) {
      verifyDiscovery(await transport.guardedJsonRpc(url, payload, { flowStage: flow }), config);
    } else if (flow === 'INSPECT') {
      checkCard((await inspectEndpoint(transport, url, [config.honeypot!])).rawJson, config.honeypot!);
    } else {
      const response = await transport.guardedFetch(url, {
        method: 'POST', body,
        headers: { 'Content-Type': 'application/json', 'X-NullContact-Mode': 'NYM_PROTECTED' },
      }, { flowStage: flow });
      if (!response.ok) throw new Error('A2A HTTP ' + response.status);
      checkPing(await response.text());
    }
  };
}

export async function runBenchmark(job: BenchmarkJob): Promise<BenchmarkWindow> {
  const { flow, profile, samples } = job;
  const cold = profile.endsWith('Cold');
  if (cold && samples !== 1) throw new Error('Each cold measurement requires a fresh isolate');
  const window: BenchmarkWindow = { flow, profile, timings: [], errors: [], events: [], sockets: [] };
  const measure = async (transport?: NullContactTransport) => {
    const run = operation(job, window, transport);
    if (!cold) {
      await transport?.bootstrap();
      await run(); // One successful untimed prime. Evidence includes this request.
    }
    for (let index = 0; index < samples; index++) {
      const start = performance.now();
      try {
        if (cold) await transport?.bootstrap();
        await run();
        window.timings.push(performance.now() - start);
      } catch (error) {
        window.errors.push(describe(error));
        window.timings.push(null);
      }
    }
  };
  const protectedMode = profile.startsWith('nym');
  try {
    if (protectedMode) await withNym(job.config, window, measure);
    else await measure();
  } catch (error) {
    window.errors.push(describe(error));
    while (window.timings.length < samples) window.timings.push(null);
  }
  if (protectedMode && (!hasVerifiedGateway(window.sockets) ||
      window.sockets.some(socket => socket.classification === 'UNEXPECTED_CLEARNET'))) {
    window.auditFailure = 'Unexpected clearnet or no verified gateway connection observed';
  }
  return window;
}
