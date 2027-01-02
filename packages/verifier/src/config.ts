import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { resolve } from 'node:path';
import { parseArgs } from 'node:util';
import { DEFAULT_BSC_TESTNET_RPC_URL, redactIp } from '@nullcontact/shared';
import { EgressPolicy } from '@nullcontact/transport';
import { isAddress, type Address } from 'viem';
import { isIpAddress } from './socketAudit.js';

export const echoes = ['https://api.ipify.org?format=json', 'https://icanhazip.com'] as const;
export const dnsHost = 'bsc-dataseed.bnbchain.org';

export interface LiveConfig {
  rpcUrl: string;
  honeypot?: string;
  registry?: Address;
  agentId: string;
  entryHosts: string[];
}

export function publicUrl(input: string, originOnly = false): string {
  const url = new URL(input);
  if (url.protocol !== 'https:' || url.username || url.password || url.hash) {
    throw new Error('Expected an HTTPS URL without credentials or fragments');
  }
  if (originOnly && (url.pathname !== '/' || url.search)) {
    throw new Error('Expected a honeypot origin without path or query');
  }
  new EgressPolicy({
    allowedHosts: [url.hostname], allowedPorts: [Number(url.port || 443)],
  }).assertDestination(url.href);
  return originOnly ? url.origin : url.href;
}

export function readConfig(args: string[], env = process.env) {
  const { values } = parseArgs({
    args,
    options: {
      samples: { type: 'string', default: '20' },
      concurrency: { type: 'string', default: '1' },
      'out-dir': { type: 'string' },
      'redact-ip': { type: 'boolean', default: true },
      'honeypot-url': { type: 'string' },
      registry: { type: 'string' },
      'agent-id': { type: 'string' },
    },
    allowNegative: true,
  });
  const registry = values.registry ?? env.ERC8004_REGISTRY_ADDRESS;
  const agentId = values['agent-id'] ?? env.ERC8004_AGENT_ID ?? '1';
  const honeypot = values['honeypot-url'] ?? env.HONEYPOT_URL;
  const samples = Number(values.samples);
  const concurrency = Number(values.concurrency);
  if (registry !== undefined && !isAddress(registry)) throw new Error('Invalid registry address');
  if (!/^\d+$/.test(agentId) || BigInt(agentId) >= 2n ** 256n) throw new Error('Invalid agent ID');
  if (!Number.isSafeInteger(samples) || samples < 1 || samples > 200) {
    throw new Error('Invalid sample count (expected 1..200)');
  }
  if (!Number.isSafeInteger(concurrency) || concurrency < 1 || concurrency > 6) {
    throw new Error('Invalid concurrency (expected 1..6)');
  }
  const config: LiveConfig = {
    rpcUrl: publicUrl(env.BSC_TESTNET_RPC_URL ?? DEFAULT_BSC_TESTNET_RPC_URL),
    honeypot: honeypot && publicUrl(honeypot, true),
    registry, agentId,
    entryHosts: (env.NYM_ENTRY_HOSTS ?? '').split(',').map(name => name.trim()).filter(Boolean),
  };
  const outDir = values['out-dir'] === undefined
    ? resolve('reports/runs', new Date().toISOString().replace(/[:.]/g, '-') + '-' + randomBytes(4).toString('hex'))
    : resolve(values['out-dir']);
  return { config, samples, concurrency, redact: values['redact-ip'], outDir };
}

export function endpoints(config: LiveConfig) {
  const urls = [config.rpcUrl, ...echoes];
  if (config.honeypot) urls.push(config.honeypot);
  return {
    allowedHosts: [dnsHost, ...urls.map(uri => new URL(uri).hostname)],
    allowedPorts: [...new Set(urls.map(uri => Number(new URL(uri).port || 443)))],
  };
}

export function sdkVersions(): Record<string, string> {
  // Resolve from the transport workspace under both Node and Vitest's
  // module runner, which may not implement import.meta.resolve.
  const require = createRequire(new URL('../../transport/package.json', import.meta.url));
  return Object.fromEntries(['mix-tunnel', 'mix-fetch', 'mix-dns', 'mix-websocket'].map(name => {
    const id = '@nymproject/' + name;
    const path = require.resolve(id + '/package.json');
    const { version } = JSON.parse(readFileSync(path, 'utf8'));
    if (typeof version !== 'string') throw new Error('Missing SDK version for ' + id);
    return [id, version];
  }));
}

export function describe(error: unknown): string {
  const message = error instanceof Error ? error.message : String(error);
  return message.replace(/https?:\/\/\S+/gi, '[URL]').replace(/[^ -~]/g, ' ').slice(0, 240);
}

// Redact string values recursively, including nested socket records and errors.
// The boolean echo comparison is computed before masking either address.
export function publicJson(data: unknown, redact: boolean): string {
  return JSON.stringify(data, (_key, value: unknown) => {
    if (!redact || typeof value !== 'string') return value;
    if (isIpAddress(value)) return redactIp(value);
    return value.replace(/[a-f\d:.]+/gi, segment => {
      // Strip punctuation, preserving the double colon in compressed IPv6.
      const ip = segment.replace(/^:(?!:)|(?<!:):$|^\.|\.$/g, '');
      if (isIpAddress(ip)) return segment.replace(ip, redactIp(ip));
      return segment.replace(/(?:\d{1,3}\.){3}\d{1,3}/g, redactIp);
    });
  }, 2).replace(/[\x80-\uFFFF]/g, c => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'));
}
