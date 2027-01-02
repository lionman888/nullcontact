import { createHash, randomBytes } from 'node:crypto';
import { mkdir, rename, writeFile } from 'node:fs/promises';
import os from 'node:os';
import { dirname, resolve } from 'node:path';
import { parseArgs } from 'node:util';
import { Worker } from 'node:worker_threads';
import {
  BSC_TESTNET_CHAIN_ID,
  DEFAULT_BSC_TESTNET_ERC8004_AGENT_ID,
  DEFAULT_BSC_TESTNET_ERC8004_REGISTRY,
  DEFAULT_BSC_TESTNET_RPC_URL,
  type EgressFlowEvent,
} from '@nullcontact/shared';
import { isAddress } from 'viem';
import { describe, echoes, publicJson, publicUrl, sdkVersions, type LiveConfig } from './config.js';
import { directBaseline } from './directBaseline.js';
import { expectedSession1Requests, verifySoakEvidence } from './soakEvidence.js';
import { isIpAddress } from './socketAudit.js';
import type {
  SoakSession1Job,
  SoakSession1Result,
  SoakSession2Job,
  SoakSession2Result,
  SoakWorkerJob,
} from './soakWorker.js';

const defaultHoneypot = 'https://honeypot.lionmanlabs.top';

function runSoakWorker(job: SoakSession1Job, budgetMs: number): Promise<SoakSession1Result>;
function runSoakWorker(job: SoakSession2Job, budgetMs: number): Promise<SoakSession2Result>;
function runSoakWorker(job: SoakWorkerJob, budgetMs: number): Promise<SoakSession1Result | SoakSession2Result> {
  return new Promise((resolvePromise, reject) => {
    const worker = new Worker(new URL('./soakWorker.js', import.meta.url), {
      workerData: job,
      stdout: true,
      stderr: true,
    });
    worker.stdout.resume();
    worker.stderr.resume();
    let settled = false;
    const timeout = setTimeout(() => {
      if (settled) return;
      settled = true;
      reject(new Error('Soak isolate exceeded its deadline (' + job.phase + ')'));
      void worker.terminate();
    }, budgetMs);
    worker.once('message', (result: SoakSession1Result | SoakSession2Result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timeout);
      resolvePromise(result);
      // #7570: stale WASM timers can keep the isolate alive after disconnect.
      void worker.terminate();
    });
    worker.once('error', error => {
      if (settled) return;
      settled = true;
      clearTimeout(timeout);
      reject(error);
    });
    worker.once('exit', code => {
      if (settled) return;
      settled = true;
      clearTimeout(timeout);
      reject(new Error('Soak isolate exited without a result (code ' + code + ')'));
    });
  });
}

async function captureDirectBaseline(fallbackAsn: string | null, fpSalt: string) {
  const baselineEvents: EgressFlowEvent[] = [];
  let rawIp: string | null = null;
  let asn: string | null = fallbackAsn;
  let city: string | null = null;
  let country: string | null = null;
  const errors: string[] = [];

  try {
    const body = await directBaseline(echoes[0], 'ECHO', baselineEvents);
    const parsed = (JSON.parse(body) as { ip?: unknown }).ip;
    if (typeof parsed === 'string' && isIpAddress(parsed)) rawIp = parsed;
    else errors.push('ipify returned invalid IP');
  } catch (error) {
    errors.push('ipify: ' + describe(error));
  }

  try {
    const body = await directBaseline('https://ipinfo.io/json', 'ECHO', baselineEvents);
    const info = JSON.parse(body) as { ip?: unknown; org?: unknown; city?: unknown; country?: unknown };
    if (!rawIp && typeof info.ip === 'string' && isIpAddress(info.ip)) rawIp = info.ip;
    if (typeof info.org === 'string' && info.org.trim()) asn = info.org.trim();
    if (typeof info.city === 'string' && info.city.trim()) city = info.city.trim();
    if (typeof info.country === 'string' && info.country.trim()) country = info.country.trim();
  } catch (error) {
    errors.push('ipinfo: ' + describe(error));
  }

  const fingerprint = rawIp
    ? createHash('sha256').update(fpSalt + ':' + rawIp.trim()).digest('hex').slice(0, 12)
    : null;

  return {
    rawIp,
    summary: {
      events: baselineEvents,
      directIpRedacted: rawIp,
      directIpFingerprint: fingerprint,
      asn,
      city,
      country,
      error: errors.length ? errors.join('; ') : null,
    },
  };
}

async function main(): Promise<number> {
  const { values } = parseArgs({
    args: process.argv.slice(2),
    options: {
      'agent-name': { type: 'string', default: 'agent-1' },
      region: { type: 'string', default: 'unknown' },
      location: { type: 'string', default: 'unknown' },
      asn: { type: 'string' },
      'run-id': { type: 'string' },
      'fp-salt': { type: 'string' },
      cycles: { type: 'string', default: '5' },
      'idle-sec': { type: 'string', default: '75' },
      'post-idle-health': { type: 'boolean', default: false },
      'honeypot-url': { type: 'string', default: process.env.HONEYPOT_URL ?? defaultHoneypot },
      registry: { type: 'string', default: process.env.ERC8004_REGISTRY_ADDRESS ?? DEFAULT_BSC_TESTNET_ERC8004_REGISTRY },
      'agent-id': { type: 'string', default: process.env.ERC8004_AGENT_ID ?? DEFAULT_BSC_TESTNET_ERC8004_AGENT_ID },
      out: { type: 'string' },
    },
  });

  const agentName = values['agent-name'].replace(/[^A-Za-z0-9_-]/g, '-');
  const cycles = Number(values.cycles);
  const idleSec = Number(values['idle-sec']);
  if (!Number.isSafeInteger(cycles) || cycles < 1 || cycles > 50) {
    throw new Error('Invalid --cycles (expected 1..50)');
  }
  if (!Number.isSafeInteger(idleSec) || idleSec < 1 || idleSec > 600) {
    throw new Error('Invalid --idle-sec (expected 1..600)');
  }
  if (!isAddress(values.registry)) throw new Error('Invalid --registry address');
  if (!/^\d+$/.test(values['agent-id']) || BigInt(values['agent-id']) >= 2n ** 256n) {
    throw new Error('Invalid --agent-id');
  }

  const runId = values['run-id'] ?? 'nc-' + agentName.slice(0, 32) + '-' + randomBytes(12).toString('hex');
  if (!/^[A-Za-z0-9_-]{4,64}$/.test(runId)) throw new Error('Invalid --run-id');
  const suppliedSalt = values['fp-salt'] ?? process.env.SOAK_FP_SALT;
  if (suppliedSalt !== undefined && !suppliedSalt.trim()) throw new Error('Empty fingerprint salt');
  const fpSalt = suppliedSalt ?? randomBytes(16).toString('hex');

  const config: LiveConfig = {
    rpcUrl: publicUrl(process.env.BSC_TESTNET_RPC_URL ?? DEFAULT_BSC_TESTNET_RPC_URL),
    honeypot: publicUrl(values['honeypot-url'], true),
    registry: values.registry,
    agentId: values['agent-id'],
    entryHosts: (process.env.NYM_ENTRY_HOSTS ?? '').split(',').map(v => v.trim()).filter(Boolean),
  };

  const startedAtIso = new Date().toISOString();
  const wallStart = performance.now();
  const metadata = {
    schemaVersion: 'soak-agent-v2',
    fingerprintSaltScope: suppliedSalt === undefined ? 'PER_INVOCATION' : 'OPERATOR_SUPPLIED',
    cycles, idleSec, postIdleHealth: values['post-idle-health'],
    agentName,
    region: values.region,
    location: values.location,
    runId,
    hostRuntime: {
      platform: os.platform(),
      release: os.release(),
      arch: os.arch(),
      nodeVersion: process.version,
    },
    sdkVersions: sdkVersions(),
    targets: {
      registry: config.registry,
      erc8004AgentId: config.agentId,
      honeypot: config.honeypot,
      rpcHost: new URL(config.rpcUrl).host,
    },
    startedAtIso,
  };
  // Reserve a new filename before starting OFF traffic. Replace checkpoints
  // atomically so a crash cannot truncate the last complete measurement.
  const outPath = values.out ? resolve(values.out) : undefined;
  const pending = { ...metadata, measurementStatus: 'INCOMPLETE', overallPassed: false };
  if (outPath) {
    await mkdir(dirname(outPath), { recursive: true });
    await writeFile(outPath, publicJson(pending, true) + '\n', { flag: 'wx', mode: 0o600 });
  }
  async function publish(data: object, print = true) {
    const serialized = publicJson(data, true) + '\n';
    if (outPath) {
      const temp = outPath + '.' + randomBytes(8).toString('hex') + '.tmp';
      await writeFile(temp, serialized, { flag: 'wx', mode: 0o600 });
      await rename(temp, outPath);
    }
    if (print) await new Promise<void>(done => process.stdout.write(serialized, () => done()));
  }

  process.stderr.write(`[soak:${agentName}] step 1/7 direct baseline (runId=${runId})...\n`);
  const baseline = await captureDirectBaseline(values.asn ?? null, fpSalt);

  const base = { ...metadata, directBaseline: baseline.summary };
  const incomplete = { ...pending, directBaseline: baseline.summary, session1: null, session2: null };
  let session1: SoakSession1Result | null = null;
  let session2: SoakSession2Result;
  let burstOk: number;
  try {
    process.stderr.write(`[soak:${agentName}] steps 2-6a Session #1 isolate (cycles=${cycles}, idle=${idleSec}s)...\n`);
    session1 = await runSoakWorker({
      phase: 'session1',
      config,
      agentName,
      runId,
      cycles,
      idleSec,
      postIdleHealth: values['post-idle-health'],
      rawDirectIp: baseline.rawIp,
      fpSalt,
    }, (idleSec + 360) * 1000);

    if (outPath) await publish({ ...incomplete, session1 }, false);
    burstOk = session1.burstCycles.filter(c => c.ok).length;
    process.stderr.write(
      `[soak:${agentName}] Session #1 done (boot=${session1.bootstrapOk}, burst=${burstOk}/${session1.burstCycles.length}, idleSurvived=${session1.idleSoak.survivedSameSession}, sockets=${session1.socketAudit.totalAttempts}, unexpected=${session1.socketAudit.unexpectedClearnetCount}).\n`,
    );

    process.stderr.write(`[soak:${agentName}] steps 6b-7 Session #2 isolate (rotation + observer)...\n`);
    session2 = await runSoakWorker({
      phase: 'session2',
      config,
      agentName,
      runId,
      rawDirectIp: baseline.rawIp,
      expected: expectedSession1Requests(session1),
      session1ExitFp: session1.echo.exitIpFingerprint,
      fpSalt,
    }, 300_000);
  } catch (error) {
    await publish({ ...incomplete, session1, failure: describe(error) });
    return 1;
  }

  const burstAttempted = session1.burstCycles.length;
  const wallDurationMs = Math.round(performance.now() - wallStart);
  const completedAtIso = new Date().toISOString();

  const totalSocketAttempts = session1.socketAudit.totalAttempts + session2.socketAudit.totalAttempts;
  const unexpectedClearnetCount = session1.socketAudit.unexpectedClearnetCount + session2.socketAudit.unexpectedClearnetCount;
  const allAuditsPassed = session1.socketAudit.auditPassed && session2.socketAudit.auditPassed;

  const bypassesPassed = session1.bypasses.filter(b => b.passed).length;
  const downProbePassed = session1.tunnelKill.downProbe?.passed === true;
  const { rotationSucceeded, zeroPixelVerified } = verifySoakEvidence(downProbePassed, session2);

  const overallPassed = session1.bootstrapOk
    && session1.chainId === BSC_TESTNET_CHAIN_ID
    && session1.echo.dualEchoAgreed
    && session1.echo.differentFromDirect
    && burstOk === cycles
    && bypassesPassed === 3
    && session1.idleSoak.survivedSameSession
    && rotationSucceeded
    && zeroPixelVerified
    && allAuditsPassed
    && unexpectedClearnetCount === 0;

  const summary = {
    ...base,
    measurementStatus: 'FINISHED',
    completedAtIso,
    wallDurationMs,
    overallPassed,
    session1,
    session2,
    totals: {
      burstCyclesRequested: cycles,
      burstCyclesAttempted: burstAttempted,
      burstCyclesSucceeded: burstOk,
      bypassesPassed,
      bypassesTotal: session1.bypasses.length,
      [`idle${idleSec}sSurvived`]: session1.idleSoak.survivedSameSession,
      tunnelKillDownBlocked: downProbePassed,
      session2RotationSucceeded: rotationSucceeded,
      distinctExitFingerprints: [...new Set([
        session1.echo.exitIpFingerprint,
        session2.echo.exitIpFingerprint,
      ].filter((value): value is string => value !== null))],
      observerCoverage: session2.observer.coverage,
      observerNymRequests: session2.observer.nymRequests,
      observerNymPixelHits: session2.observer.nymPixelHits,
      zeroPixelVerified,
      totalSocketAttempts,
      unexpectedClearnetCount,
      protectedHostClearnetAttempts: session1.socketAudit.protectedHostClearnetAttempts
        + session2.socketAudit.protectedHostClearnetAttempts,
      protectedHostClearnetConnections: session1.socketAudit.protectedHostClearnetConnections
        + session2.socketAudit.protectedHostClearnetConnections,
      unverifiedGatewayHandshakeAttempts: session1.socketAudit.unverifiedGatewayHandshakeAttempts
        + session2.socketAudit.unverifiedGatewayHandshakeAttempts,
      otherUnexpectedAttempts: session1.socketAudit.otherUnexpectedAttempts + session2.socketAudit.otherUnexpectedAttempts,
      allAuditsPassed,
      routedEvents: session1.routedEvents + session2.routedEvents,
      blockedEvents: session1.blockedEvents + session2.blockedEvents,
      unverifiedEvents: session1.unverifiedEvents + session2.unverifiedEvents,
    },
  };

  await publish(summary);
  process.stderr.write(
    `[soak:${agentName}] finished overallPassed=${overallPassed} wall=${Math.round(wallDurationMs / 1000)}s sockets=${totalSocketAttempts} unexpected=${unexpectedClearnetCount}\n`,
  );
  return overallPassed ? 0 : 1;
}

process.exit(await main().catch(error => {
  console.error(publicJson({ overallPassed: false, failure: describe(error) }, true));
  return 1;
}));
