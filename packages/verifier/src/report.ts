import { flows, profiles, type BenchmarkWindow } from './benchmark.js';
import { describe, publicJson, readConfig } from './config.js';
import { isolated } from './jobs.js';
import { writeReport } from './routingReport.js';

async function main(): Promise<number> {
  const { config, samples, concurrency, outDir, redact } = readConfig(process.argv.slice(2));
  process.stderr.write('[report] running live verification gate...\n');
  const gate = await isolated({ type: 'gate', config });
  const windows: BenchmarkWindow[] = [];
  if (config.honeypot && !gate.failures.length) {
    outer: for (const flow of flows) {
      for (const profile of profiles) {
        const cold = profile.endsWith('Cold');
        const total = cold ? samples : 1;
        const limit = cold ? Math.min(concurrency, total) : 1;
        let nextIndex = 0;
        let auditFailed = false;
        const collected: BenchmarkWindow[] = [];
        const runner = async () => {
          while (!auditFailed) {
            const current = nextIndex++;
            if (current >= total) break;
            const window = await isolated({
              type: 'benchmark', config, flow, profile, samples: cold ? 1 : samples,
            });
            collected.push(window);
            if (window.auditFailure) auditFailed = true;
          }
        };
        await Promise.all(Array.from({ length: limit }, runner));
        windows.push(...collected);
        const ok = collected.flatMap(w => w.timings).filter(t => t !== null).length;
        process.stderr.write(`[report] ${flow} ${profile}: ${ok}/${samples} ok\n`);
        if (auditFailed) break outer;
      }
    }
  }
  const status = await writeReport(outDir, { gate, windows }, redact);
  console.log(publicJson({
    status, requestedSamples: samples, completedWindows: windows.length, failures: gate.failures,
    note: status === 'GATE_ONLY' ? 'Supply --honeypot-url or HONEYPOT_URL for live metadata and A2A benchmarks' : undefined,
  }, redact));
  return status === 'PASSED' ? 0 : 1;
}

process.exit(await main().catch(error => {
  console.error(publicJson({ status: 'FAILED', failure: describe(error) }, true));
  return 1;
}));
