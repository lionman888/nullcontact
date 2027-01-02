import { describe, publicJson, readConfig, sdkVersions } from './config.js';
import { isolated } from './jobs.js';

async function main(): Promise<number> {
  const { config, redact } = readConfig(process.argv.slice(2));
  const gate = await isolated({ type: 'gate', config });
  const passed = gate.failures.length === 0;
  const json = publicJson({ passed, sdkVersions: sdkVersions(), ...gate }, redact);
  // Build both outputs from the same redacted evidence.
  const result = JSON.parse(json) as typeof gate;
  const unexpected = result.sockets.filter(item => item.classification === 'UNEXPECTED_CLEARNET');
  const table = {
    'Local in-memory sanitizer': result.local.passed,
    'Mainnet bootstrap ms': result.bootstrapMs,
    'Live HTTPS check': result.httpsCheck,
    'Mix DNS': result.dns,
    'Testnet chain': result.chainId,
    'Testnet block': result.blockNumber,
    'Registry ID': result.registry?.agentId ?? (config.registry ? 'failed' : 'not configured'),
    'Direct / Nym echo': result.echoes.map(row => (row.direct ?? '?') + ' / ' + (row.nym ?? '?')).join(', '),
    'Blocked probes': result.probes.filter(p => p.verdict === 'BLOCKED' && p.bytesOut === 0).length,
    'Unexpected TCP/TLS': result.sockets.length ? unexpected.length : 'inconclusive',
    Passed: passed,
  };
  const lines = [
    json, '',
    '| Check                     | Result |',
    '| ------------------------- | ------ |',
    ...Object.entries(table).map(([key, value]) =>
      '| ' + key.padEnd(25) + ' | ' + (value ?? 'unavailable') + ' |'),
  ];
  await new Promise<void>(resolve => process.stdout.write(lines.join('\n') + '\n', () => resolve()));
  return passed ? 0 : 1;
}

// The SDK's long-lived WASM timers require explicit termination (#7570).
process.exit(await main().catch(error => {
  console.error(publicJson({ passed: false, failure: describe(error) }, true));
  return 1;
}));
