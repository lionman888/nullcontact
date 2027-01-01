import { fileURLToPath } from 'node:url';
import { ESLint } from 'eslint';
import { describe, expect, it } from 'vitest';

// Lint snippets in memory. No snippet is executed or written to disk.
const eslint = new ESLint({ cwd: fileURLToPath(new URL('../../../', import.meta.url)) });
const source = 'packages/transport/src/transport/nullContactTransport.ts';
const backend = 'packages/transport/src/backend/nymBackend.ts';
const isolated = 'packages/transport/src/backend/isolatedBackend.ts';
const server = 'packages/honeypot/src/server.ts';
const baseline = 'packages/verifier/src/directBaseline.ts';
const webBaseline = 'apps/web/src/directBaseline.ts';
const audit = 'packages/verifier/src/socketAudit.ts';
const config = 'packages/verifier/src/config.ts';
const web = 'apps/web/src/components/card.tsx';

async function findings(code: string, filePath = source) {
  const [result] = await eslint.lintText(code, { filePath });
  if (!result || result.fatalErrorCount) throw new Error('Snippet was ignored or failed to parse');
  return result.messages.map(message => message.ruleId);
}

describe('production egress lint guard', () => {
  it.each([
    'fetch', 'WebSocket', 'XMLHttpRequest', 'EventSource', 'WebTransport',
    'RTCPeerConnection', 'webkitRTCPeerConnection', 'Image', 'Worker', 'SharedWorker',
  ])('blocks global %s and property aliases', async name => {
    expect(await findings('void ' + name)).toContain('no-restricted-globals');
    expect(await findings('export const Card = () => <div>{new ' + name + '()}</div>', web))
      .toContain('no-restricted-globals');
    for (const object of ['globalThis', 'window', 'self', 'global']) {
      expect(await findings('void ' + object + "['" + name + "']")).toContain('no-restricted-properties');
    }
  });

  it('guards app entrypoints and restricts the web baseline exception to the reviewed file', async () => {
    for (const path of ['apps/web/src/index.ts', 'apps/demo/src/directBaseline.ts', web]) {
      expect(await findings('fetch(url)', path)).toContain('no-restricted-globals');
      expect(await findings('window.Image', path)).toContain('no-restricted-properties');
      expect(await findings("import 'node:net'", path)).toContain('no-restricted-imports');
      expect(await findings("await import('child_process')", path)).toContain('no-restricted-syntax');
    }
    expect(await eslint.isPathIgnored('ui-prototypes/src/index.ts')).toBe(true);
  });

  it('blocks beacon, direct viem transports, aliases, re-exports and non-literal imports', async () => {
    expect(await findings('navigator.sendBeacon(url)')).toContain('no-restricted-properties');
    expect(await findings('/* eslint-disable no-restricted-globals */ fetch(url)')).toContain('no-restricted-globals');
    for (const code of [
      "import { http as direct } from 'viem'; direct()",
      "export { webSocket } from 'viem'",
      "import * as viem from 'viem'; viem.http()",
    ]) {
      expect(await findings(code)).toContain('no-restricted-imports');
    }
    expect(await findings("await import('viem')")).toContain('no-restricted-syntax');
    expect(await findings('await import(packageName)')).toContain('no-restricted-syntax');
    expect(await findings("import { custom } from 'viem'; custom(provider)")).toEqual([]);
  });

  it.each([
    'node:http', 'node:https', 'http', 'https', 'undici', 'axios', 'node-fetch', 'ethers',
    'net', 'node:net', 'tls', 'node:tls', 'dgram', 'node:dgram', 'child_process', 'node:child_process',
    '@nymproject/mix-fetch', '@nymproject/mix-tunnel',
    '@nymproject/mix-dns', '@nymproject/mix-websocket', 'ethers/providers',
  ])('blocks static and dynamic access to %s', async name => {
    expect(await findings("import '" + name + "'")).toContain('no-restricted-imports');
    expect(await findings("await import('" + name + "')")).toContain('no-restricted-syntax');
  });

  it.each(['node:module', 'module'])('blocks createRequire through %s', async name => {
    for (const code of [
      "import { createRequire as make } from '" + name + "'; make(import.meta.url)",
      "export { createRequire } from '" + name + "'",
      "import * as mod from '" + name + "'; mod.createRequire(import.meta.url)",
      "import Module from '" + name + "'; Module.createRequire(import.meta.url)",
    ]) {
      expect(await findings(code)).toContain('no-restricted-imports');
    }
    expect(await findings("await import('" + name + "')")).toContain('no-restricted-syntax');
  });

  it('limits each reviewed exception to its own capability', async () => {
    const sdk = "await import('@nymproject/mix-fetch')";
    const listener = "import { createServer } from 'node:http'; createServer()";
    const observe = "import tls from 'node:tls'; import { Socket } from 'node:net'; void tls.connect; void Socket";
    const resolveSdk = "import { createRequire } from 'node:module'; createRequire(import.meta.url)";
    const worker = "new Worker(new URL('./tunnelWorker.js', import.meta.url))";
    expect(await findings(sdk, backend)).toEqual([]);
    expect(await findings(listener, server)).toEqual([]);
    expect(await findings("import { isIP } from 'node:net'; isIP(ip)", server)).toEqual([]);
    expect(await findings("import { connect } from 'node:net'; connect()", server)).toContain('no-restricted-imports');
    expect(await findings(observe, audit)).toEqual([]);
    expect(await findings(resolveSdk, config)).toEqual([]);
    expect(await findings(worker, isolated)).toEqual([]);
    expect(await findings('fetch(url)', baseline)).toEqual([]);
    expect(await findings('fetch(url)', webBaseline)).toEqual([]);
    expect(await findings("import { get } from 'node:http'; get(url)", server)).toContain('no-restricted-imports');
    for (const path of [source, backend, isolated, server, audit, config, baseline, webBaseline, web]) {
      if (path !== backend) expect(await findings(sdk, path)).toContain('no-restricted-syntax');
      if (path !== config) expect(await findings(resolveSdk, path)).toContain('no-restricted-imports');
      if (path !== isolated) expect(await findings(worker, path)).toContain('no-restricted-globals');
      if (path !== server) expect(await findings(listener, path)).toContain('no-restricted-imports');
      if (path !== audit) expect(await findings(observe, path)).toContain('no-restricted-imports');
      if (path !== baseline && path !== webBaseline) {
        expect(await findings('fetch(url)', path)).toContain('no-restricted-globals');
      }
      expect(await findings("import 'node:child_process'", path)).toContain('no-restricted-imports');
      expect(await findings('new SharedWorker(url)', path)).toContain('no-restricted-globals');
      expect(await findings('new WebSocket(url)', path)).toContain('no-restricted-globals');
    }
    expect(await findings('fetch(url)', 'packages/shared/test/example.test.ts')).toEqual([]);
  });
});
