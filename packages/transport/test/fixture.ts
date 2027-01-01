import type { EgressFlowEvent } from '@nullcontact/shared';
import { NullContactTransport, type NymBackend, type TransportOptions } from '../src/index.js';

export const origin = 'https://card.example';
export function fixture(overrides: Partial<NymBackend> = {}, options: TransportOptions = {}) {
  const events: EgressFlowEvent[] = [];
  const calls: string[] = [];
  const backends: NymBackend[] = [];
  const transport = new NullContactTransport({
    allowedHosts: ['card.example'],
    onEvent: event => events.push(event),
    backendFactory() {
      const instance: NymBackend = {
        async setupMixTunnel() {},
        async disconnectMixTunnel() {},
        async getTunnelState() { return { state: 'ready' }; },
        async mixFetch(url) {
          calls.push(url);
          return Response.json({ name: 'Example' });
        },
        async mixDNS(host) { calls.push(host); return '203.0.113.12'; },
        createWebSocket() { throw new Error('No socket configured'); },
        ...overrides,
      };
      backends.push(instance);
      return instance;
    },
    ...options,
  });
  return { transport, events, calls, backends };
}
