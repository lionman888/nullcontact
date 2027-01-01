import { createRealNymBackend, type NymSocket } from './nymBackend.js';
import { readBoundedBody } from './responseBody.js';
import { inNode, type Command, type Job, type Reply, type WireResponse } from './messages.js';

const backend = createRealNymBackend();
const sockets = new Map<number, NymSocket>();
const port = inNode ? (await import('node:worker_threads')).parentPort : null;
if (inNode && !port) throw new Error('Tunnel backend requires a dedicated worker');
function reply(value: Reply): void {
  if (port) port.postMessage(value);
  else globalThis.postMessage(value);
}

async function run(command: Command): Promise<unknown> {
  switch (command.op) {
    case 'setup': return backend.setupMixTunnel(command.options);
    case 'disconnect': return backend.disconnectMixTunnel();
    case 'state': return backend.getTunnelState();
    case 'dns': return backend.mixDNS(command.hostname);
    case 'fetch': {
      const response = await backend.mixFetch(command.url, command.init);
      const headers: [string, string][] = [];
      response.headers.forEach((value, name) => headers.push([name, value]));
      return {
        body: await readBoundedBody(response),
        init: { status: response.status, statusText: response.statusText, headers },
      } satisfies WireResponse;
    }
    case 'open': {
      const socket = command.socket;
      const channel = backend.createWebSocket(command.url, command.protocols);
      sockets.set(socket, channel);
      channel.addEventListener('message', event => {
        reply({ socket, event: 'message', data: (event as MessageEvent).data });
      });
      channel.addEventListener('close', () => {
        sockets.delete(socket);
        reply({ socket, event: 'close' });
      });
      channel.addEventListener('error', () => reply({ socket, event: 'error' }));
      await channel.opened();
      if (channel.readyState !== 1) {
        sockets.delete(socket);
        throw new Error('Nym socket did not open');
      }
      return;
    }
    case 'send':
    case 'close': {
      const channel = sockets.get(command.socket);
      if (!channel) throw new Error('Socket closed');
      if (command.op === 'send') return channel.send(command.data);
      return channel.close(command.code, command.reason);
    }
  }
}

function receive({ id, command }: Job): void {
  void run(command).then(
    value => reply({ id, value }),
    error => reply({ id, failure: error instanceof Error ? error.message : 'Nym worker failure' }),
  );
}
if (port) port.on('message', receive);
else globalThis.onmessage = (event: MessageEvent<Job>) => receive(event.data);
