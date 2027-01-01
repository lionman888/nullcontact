import { parentPort, workerData } from 'node:worker_threads';
import { runBenchmark } from './benchmark.js';
import { runGate } from './gate.js';
import type { Job } from './jobs.js';

const job: Job = workerData;
if (!parentPort) throw new Error('Expected a verifier worker');
parentPort.postMessage(job.type === 'gate' ? await runGate(job.config) : await runBenchmark(job));
