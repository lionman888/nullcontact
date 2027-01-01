import type { MixWebSocket } from '@nymproject/mix-websocket';

// 0.3.7's extensionless re-export of "./types" is unresolved under NodeNext.
// Describe only the SDK options and states consumed at this boundary.
export interface SetupMixTunnelOpts {
  preferredGateway?: string;
  preferredIpr?: string;
  clientId?: string;
  forceTls?: boolean;
  disablePoissonTraffic?: boolean;
  disableCoverTraffic?: boolean;
  dohEndpoints?: string[];
  connectTimeoutMs?: number;
  dnsTimeoutMs?: number;
  iprAttemptTimeoutMs?: number;
  iprMaxAttempts?: number;
  maxRedirects?: number;
}
export type TunnelState =
  | { state: 'connecting' | 'ready' | 'shutting_down' | 'shutdown' }
  | { state: 'failed'; reason: { kind: 'task_exited' | 'task_panicked' | 'exit_silent' } };
export type NymSocket = Pick<MixWebSocket,
  'url' | 'protocols' | 'readyState' | 'opened' | 'send' | 'close' |
  'addEventListener' | 'removeEventListener'>;

export interface NymBackend {
  setupMixTunnel(options: SetupMixTunnelOpts): Promise<void>;
  disconnectMixTunnel(): Promise<void>;
  getTunnelState(): Promise<TunnelState>;
  mixFetch(url: string, init?: RequestInit): Promise<Response>;
  mixDNS(hostname: string): Promise<string>;
  createWebSocket(url: string, protocols?: string | string[]): NymSocket;
}
export type NymBackendFactory = () => NymBackend;

// The SDK holds one WASM singleton per JS realm. Use this directly only in
// a fresh realm (including the verifier's socket-audited Node isolate).
export function createRealNymBackend(): NymBackend {
  let socketClass: typeof MixWebSocket | undefined;
  return {
    async setupMixTunnel(options) {
      const [tunnel, ws] = await Promise.all([
        import('@nymproject/mix-tunnel'), import('@nymproject/mix-websocket'),
      ]);
      socketClass = ws.MixWebSocket;
      await tunnel.setupMixTunnel(options);
    },
    async disconnectMixTunnel() {
      await (await import('@nymproject/mix-tunnel')).disconnectMixTunnel();
    },
    async getTunnelState() {
      return (await import('@nymproject/mix-tunnel')).getTunnelState();
    },
    async mixFetch(url, init) {
      return (await import('@nymproject/mix-fetch')).mixFetch(url, init);
    },
    async mixDNS(hostname) {
      return (await import('@nymproject/mix-dns')).mixDNS(hostname);
    },
    createWebSocket(url, protocols) {
      if (!socketClass) throw new Error('Nym has not been initialized');
      return new socketClass(url, protocols);
    },
  };
}
