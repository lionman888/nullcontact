import { DEFAULT_DOH_ENDPOINTS, type EgressFlowEvent } from '@nullcontact/shared';
import { createRealNymBackend, NullContactTransport } from '@nullcontact/transport';
import { endpoints, type LiveConfig } from './config.js';
import { SocketAudit, type SocketObservation } from './socketAudit.js';

export interface Evidence {
  events: EgressFlowEvent[];
  sockets: SocketObservation[];
}

export function recorder(evidence: Evidence, rpcUrl: string) {
  const rpcHost = new URL(rpcUrl).hostname;
  return (event: EgressFlowEvent) => {
    // RPC URLs can contain a provider key. Do not publish queries or RPC paths.
    const path = event.host === rpcHost || event.protocol === 'JSON_RPC'
      ? '[RPC]' : event.path.split('?')[0]!;
    evidence.events.push({ ...event, path });
  };
}

// One SDK singleton per fresh verifier isolate. Install hooks in that same
// isolate before setup. No direct request is allowed during this window.
export async function withNym(
  config: LiveConfig,
  evidence: Evidence,
  action: (transport: NullContactTransport) => Promise<void>,
): Promise<void> {
  const targets = endpoints(config);
  const transport = new NullContactTransport({
    ...targets,
    backendFactory: createRealNymBackend,
    keepaliveRpcUrl: config.rpcUrl,
    onEvent: recorder(evidence, config.rpcUrl),
    tunnelOptions: { forceTls: true, dohEndpoints: [...DEFAULT_DOH_ENDPOINTS] },
  });
  const audit = new SocketAudit({
    protectedHosts: targets.allowedHosts, entryHosts: config.entryHosts,
    tunnelPhase: () => transport.status.phase,
  });
  audit.start();
  try {
    await action(transport);
  } finally {
    try {
      await transport.killTunnel();
    } finally {
      audit.stop();
      evidence.sockets.push(...audit.observations);
    }
  }
  audit.assertClean();
}
