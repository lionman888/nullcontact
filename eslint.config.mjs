import js from '@eslint/js';
import { defineConfig } from 'eslint/config';
import tseslint from 'typescript-eslint';

const production = ['packages/*/src/**/*.ts', 'apps/*/src/**/*.{ts,tsx}'];
const tests = ['packages/*/test/**/*.ts', 'apps/web/test/**/*.{ts,tsx}'];
const message = 'Use the guarded NullContact transport. Clearnet requires an explicit, reviewed exception.';

// Each exception rebuilds the same restrictions with a single capability added.
// Instance methods like app.fetch(Request) are inbound Web Fetch API handlers.
function egressRules({ nym, worker, baseline, server, audit, config } = {}) {
  const globals = [
    'WebSocket', 'XMLHttpRequest', 'EventSource', 'WebTransport',
    'RTCPeerConnection', 'webkitRTCPeerConnection', 'Image', 'SharedWorker',
  ];
  if (!worker) globals.push('Worker');
  if (!baseline) globals.push('fetch');
  const objects = ['globalThis', 'window', 'self', 'global'];
  const forbidden = [
    'http', 'net', 'tls', '(?:node:)?(?:https|http2|dns|dgram|child_process)',
    'axios', 'undici', 'node-fetch', 'ethers', 'ws',
  ];
  if (!server) forbidden.push('node:http');
  if (!audit && !server) forbidden.push('node:net');
  if (!audit) forbidden.push('node:tls');
  if (!nym) forbidden.push('@nymproject');

  // Match the package and all subpaths. ESQuery needs a slash escape in regexes.
  const sources = '^(' + forbidden.join('|') + ')(?:/|$)';
  const dynamic = sources.replace('/', '\\u002f');
  const paths = [
    { name: 'viem', importNames: ['http', 'webSocket'], message },
    { name: 'module', importNames: ['createRequire', 'default', 'Module'], message },
    config
      ? { name: 'node:module', allowImportNames: ['createRequire'], message }
      : { name: 'node:module', importNames: ['createRequire', 'default', 'Module'], message },
  ];
  if (server) {
    paths.push({ name: 'node:http', allowImportNames: ['createServer', 'IncomingMessage'], message });
    paths.push({ name: 'node:net', allowImportNames: ['isIP'], message });
  }
  if (audit) {
    paths.push({ name: 'node:net', allowImportNames: ['isIP', 'Socket'], message });
    paths.push({ name: 'node:tls', allowImportNames: ['default'], message });
  }

  return {
    'no-restricted-globals': ['error', ...globals.map(name => ({ name, message }))],
    'no-restricted-properties': ['error',
      { property: 'sendBeacon', message },
      ...objects.flatMap(object => globals.map(property => ({ object, property, message }))),
    ],
    'no-restricted-imports': ['error', { paths, patterns: [{ regex: sources, message }] }],
    // Dynamic imports cannot be checked for allowed named exports.
    'no-restricted-syntax': ['error',
      { selector: 'ImportExpression[source.type!="Literal"]', message: 'Use a statically auditable import.' },
      { selector: 'ImportExpression[source.value=/' + dynamic + '/]', message },
      { selector: 'ImportExpression[source.value=/^(viem|node:http|node:tls|node:net|(?:node:)?module)$/]', message },
    ],
  };
}

export default defineConfig(
  { ignores: ['**/node_modules/**', '**/dist/**', 'ui-prototypes/**', '**/coverage/**'] },
  {
    files: [...production, ...tests],
    extends: [js.configs.recommended, tseslint.configs.recommended],
  },
  // Tests may use real local sockets, HTTP and controlled mock backends.
  { files: production, linterOptions: { noInlineConfig: true }, rules: egressRules() },
  // SDK binding only. The backend cannot use raw browser networking.
  { files: ['packages/transport/src/backend/nymBackend.ts'], rules: egressRules({ nym: true }) },
  // One dedicated worker per tunnel session.
  { files: ['packages/transport/src/backend/isolatedBackend.ts'], rules: egressRules({ worker: true }) },
  // Inbound Node HTTP listener only.
  { files: ['packages/honeypot/src/server.ts'], rules: egressRules({ server: true }) },
  // Deliberately direct, Mixnet-OFF measurements outside the audited window.
  {
    files: ['packages/verifier/src/directBaseline.ts', 'apps/web/src/directBaseline.ts'],
    rules: egressRules({ baseline: true }),
  },
  // Observe process socket entry points during the protected window.
  { files: ['packages/verifier/src/socketAudit.ts'], rules: egressRules({ audit: true }) },
  // Resolve installed SDK package versions.
  { files: ['packages/verifier/src/config.ts'], rules: egressRules({ config: true }) },
);
