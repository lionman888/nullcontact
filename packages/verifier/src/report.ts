import { existsSync, readFileSync } from 'node:fs';
import { mkdir, writeFile } from 'node:fs/promises';
import { release } from 'node:os';
import { join } from 'node:path';
import { flows, profiles, type BenchmarkWindow } from './benchmark.js';
import { describe, publicJson, readConfig } from './config.js';
import { isolated } from './jobs.js';
import { writeReport, type ReportEvidence } from './routingReport.js';

function revision(): string | null {
  // A source-only checkout may lack Git metadata. Never invoke a shell or
  // publish the contents of an arbitrary ref or environment variable.
  try {
    const head = readFileSync('.git/HEAD', 'utf8').trim();
    const ref = /^ref: (refs\/heads\/[\w./-]+)$/.exec(head)?.[1];
    let sha = head;
    if (ref && !ref.includes('..')) {
      const path = join('.git', ref);
      sha = existsSync(path) ? readFileSync(path, 'utf8').trim()
        : readFileSync('.git/packed-refs', 'utf8').split('\n').find(line => line.endsWith(' ' + ref))?.split(' ')[0] ?? '';
    }
    if (/^[a-f0-9]{40}$/.test(sha)) return sha;
  } catch { /* Unknown revision. */ }
  return null;
}

async function main(): Promise<number> {
  const { config, samples, concurrency, outDir, redact } = readConfig(process.argv.slice(2));
  await mkdir(outDir, { recursive: true });
  for (const file of ['proof.json', 'ROUTING-REPORT.md']) {
    if (existsSync(join(outDir, file))) throw new Error('Use a fresh --out-dir to preserve existing evidence');
  }
  const measurement = {
    node: process.version, platform: process.platform, release: release(), arch: process.arch,
    commit: revision(), samples, concurrency, redact, rpcOrigin: new URL(config.rpcUrl).origin,
    honeypot: config.honeypot, registry: config.registry, agentId: config.agentId, entryHosts: config.entryHosts,
  };
  // Each result gets a separate file so concurrent writers never interleave.
  const checkpoints = join(outDir, 'checkpoints');
  await mkdir(checkpoints, { mode: 0o700 });
  const save = (name: string, data: unknown) => writeFile(join(checkpoints, name + '.json'),
    publicJson(data, redact) + '\n', { flag: 'wx', mode: 0o600 });
  await save('measurement', measurement);
  process.stderr.write('[report] running live verification gate...\n');
  const gate = await isolated({ type: 'gate', config });
  await save('gate', gate);
  const windows: BenchmarkWindow[] = [];
  const evidence: ReportEvidence = { gate, windows, measurement };
  if (config.honeypot && !gate.failures.length) {
    outer: for (const flow of flows) {
      for (const profile of profiles) {
        const cold = profile.endsWith('Cold');
        const total = cold ? samples : 1;
        const limit = cold ? Math.min(concurrency, total) : 1;
        let nextIndex = 0;
        let stopped = false;
        let ok = 0;
        const runner = async () => {
          while (!stopped && nextIndex < total) {
            const current = nextIndex++;
            try {
              const window = await isolated({
                type: 'benchmark', config, flow, profile, samples: cold ? 1 : samples,
              });
              windows.push(window);
              if (window.auditFailure) stopped = true;
              ok += window.timings.filter(t => t !== null).length;
              await save([flow, profile, current].join('-'), window);
            } catch (error) {
              stopped = true;
              evidence.workerFailure ??= flow + ' ' + profile + ' ' + current + ': ' + describe(error);
            }
          }
        };
        // Drain in-flight workers even if a sibling fails.
        await Promise.all(Array.from({ length: limit }, runner));
        process.stderr.write('[report] ' + flow + ' ' + profile + ': ' + ok + '/' + samples + ' ok\n');
        if (stopped) break outer;
      }
    }
  }
  const status = await writeReport(outDir, evidence, redact);
  console.log(publicJson({
    status, outDir, requestedSamples: samples, completedWindows: windows.length,
    failures: gate.failures, workerFailure: evidence.workerFailure,
    note: status === 'GATE_ONLY' ? 'Supply --honeypot-url or HONEYPOT_URL for live metadata and A2A benchmarks' : undefined,
  }, redact));
  return status === 'PASSED' ? 0 : 1;
}

process.exit(await main().catch(error => {
  console.error(publicJson({ status: 'FAILED', failure: describe(error) }, true));
  return 1;
}));
