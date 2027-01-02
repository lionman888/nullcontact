import { parentPort, workerData } from 'node:worker_threads';
import { runBenchmark } from './benchmark.js';
import { runGate } from './gate.js';
import { describe } from './config.js';
import { withNym } from './window.js';
import { checkReceipt } from './writeProof.js';
import type { Job, ReceiptJob, ReceiptResult } from './jobs.js';

async function receipts({ config, writes }: ReceiptJob) {
  const result: ReceiptResult = { passed: false, verified: [], sockets: [], events: [] };
  try {
    await withNym(config, result, async transport => {
      await transport.bootstrap();
      const rpc = (method: string, params: string[] = []) =>
        transport.guardedJsonRpc(config.rpcUrl, { method, params }, { flowStage: 'MANAGE' });
      if (await rpc('eth_chainId') !== '0x61') throw new Error('Expected BSC Testnet');
      for (const write of writes) {
        checkReceipt(await rpc('eth_getTransactionReceipt', [write.hash]), write);
        result.verified.push(write.hash);
      }
    });
    result.passed = true;
  } catch (error) {
    result.failure = describe(error);
  }
  return result;
}

const job: Job = workerData;
if (!parentPort) throw new Error('Expected a verifier worker');
switch (job.type) {
  case 'receipts': parentPort.postMessage(await receipts(job)); break;
  case 'gate': parentPort.postMessage(await runGate(job.config)); break;
  case 'benchmark': parentPort.postMessage(await runBenchmark(job)); break;
}
