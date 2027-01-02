import { Worker } from 'node:worker_threads';
import type { BenchmarkJob, BenchmarkWindow } from './benchmark.js';
import type { LiveConfig } from './config.js';
import type { GateResult } from './gate.js';
import type { verifyWrites } from './writeProof.js';
import type { Evidence } from './window.js';

export interface ReceiptJob {
  type: 'receipts';
  config: LiveConfig;
  writes: ReturnType<typeof verifyWrites>;
}

export interface ReceiptResult extends Evidence {
  passed: boolean;
  verified: string[];
  failure?: string;
}

export type Job = ReceiptJob | { type: 'gate'; config: LiveConfig } | ({ type: 'benchmark' } & BenchmarkJob);

// A fresh JS realm, SDK, IndexedDB, socket pool, and hooks for each job. OS and
// upstream resolver caches may remain warm. Suppress unstructured SDK output.
export function isolated(job: ReceiptJob): Promise<ReceiptResult>;
export function isolated(job: Job & { type: 'gate' }): Promise<GateResult>;
export function isolated(job: Job & { type: 'benchmark' }): Promise<BenchmarkWindow>;
export function isolated(job: Job): Promise<GateResult | BenchmarkWindow | ReceiptResult> {
  return new Promise((resolve, reject) => {
    const worker = new Worker(new URL('./worker.js', import.meta.url), {
      workerData: job, stdout: true, stderr: true,
    });
    worker.stdout.resume();
    worker.stderr.resume();
    const budget = job.type !== 'benchmark' ? 1_200_000 : 240_000 + 70_000 * job.samples;
    const timeout = setTimeout(() => {
      reject(new Error('Verifier isolate exceeded its deadline'));
      void worker.terminate();
    }, budget);
    worker.once('message', result => {
      clearTimeout(timeout);
      resolve(result);
      // #7570: stale WASM timers can otherwise keep the isolate alive for hours.
      void worker.terminate();
    });
    worker.once('error', reject);
    worker.once('exit', code => {
      clearTimeout(timeout);
      reject(new Error('Verifier isolate exited without a result (code ' + code + ')'));
    });
  });
}
