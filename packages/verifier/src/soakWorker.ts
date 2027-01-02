import { createHash } from 'node:crypto';
import { parentPort, workerData } from 'node:worker_threads';
import { BSC_TESTNET_CHAIN_ID, type EgressFlowEvent } from '@nullcontact/shared';
import { Erc8004Client, type NullContactTransport } from '@nullcontact/transport';
import { describe, echoes, endpoints, type LiveConfig } from './config.js';
import {
  checkSoakChain, failureDispatch, readSoakObserver, runProbe, unavailableObserver,
  type ExpectedRequests, type ObserverSummary,
} from './soakEvidence.js';
import { hasVerifiedGateway, isIpAddress, socketDiagnostics } from './socketAudit.js';
import { withNym, type Evidence } from './window.js';

export interface SoakSession1Job {
  phase: 'session1';
  config: LiveConfig;
  agentName: string;
  runId: string;
  cycles: number;
  idleSec: number;
  postIdleHealth: boolean;
  rawDirectIp: string | null;
  fpSalt: string;
}

export interface SoakSession2Job {
  phase: 'session2';
  config: LiveConfig;
  agentName: string;
  runId: string;
  rawDirectIp: string | null;
  session1ExitFp: string | null;
  expected: ExpectedRequests;
  fpSalt: string;
}

export type SoakWorkerJob = SoakSession1Job | SoakSession2Job;

export interface CycleMetric {
  cycle: number;
  ok: boolean;
  discoverMs: number | null;
  inspectMs: number | null;
  a2aMs: number | null;
  totalMs: number;
  neutralizedAssets: number;
  // Applies only to the failing operation, never to the entire cycle.
  failureDispatch: ReturnType<typeof failureDispatch> | null;
  error: string | null;
}

export interface BypassMetric {
  kind: 'DISALLOWED_DESTINATION' | 'OVERSIZED_PAYLOAD' | 'REDIRECT' | 'TUNNEL_DOWN';
  verdict: EgressFlowEvent['verdict'] | 'ERROR' | 'UNAVAILABLE';
  dispatch: 'PRE_DISPATCH_BLOCK' | 'REDIRECT_NOT_FOLLOWED' | 'PRECONDITION_UNAVAILABLE' | ReturnType<typeof failureDispatch>;
  bytesOut: number | null;
  passed: boolean;
  reason: string;
}

export interface EchoSummary {
  ipifyRedacted: string | null;
  icanhazipRedacted: string | null;
  exitIpRedacted: string | null;
  exitIpFingerprint: string | null;
  dualEchoAgreed: boolean;
  differentFromDirect: boolean;
  error: string | null;
}

export interface IdleSoakMetric {
  targetIdleSec: number;
  actualIdleMs: number;
  keepalivesSent: number;
  keepalivesRouted: number;
  keepalivesFailed: number;
  lastKeepaliveUpdated: boolean;
  tunnelPhaseAfterIdle: string;
  sessionIdAfterIdle: number;
  postIdleDiscoverMs: number | null;
  postIdleDiscoverOk: boolean;
  postIdleDiscoverRetries: number;
  postIdleA2aRetries: number;
  postIdleA2aMs: number | null;
  postIdleA2aOk: boolean;
  postIdleHealth: { ok: boolean; elapsedMs: number; httpStatus: number | null; error: string | null } | null;
  survivedSameSession: boolean;
  error: string | null;
}

export interface SocketSummary extends ReturnType<typeof socketDiagnostics> {
  totalAttempts: number;
  auditPassed: boolean;
  auditError: string | null;
}

export interface SoakSession1Result {
  phase: 'session1';
  bootstrapOk: boolean;
  bootstrapMs: number | null;
  bootstrapError: string | null;
  echo: EchoSummary;
  chainId: number | null;
  chainIdError: string | null;
  burstCycles: CycleMetric[];
  bypasses: BypassMetric[];
  idleSoak: IdleSoakMetric;
  tunnelKill: {
    phaseAfterKill: string;
    downProbe: BypassMetric | null;
  };
  socketAudit: SocketSummary;
  stalePoolRetries: ReturnType<typeof retryEvidence>;
  routedEvents: number;
  blockedEvents: number;
  unverifiedEvents: number;
}

export interface SoakSession2Result {
  phase: 'session2';
  bootstrapOk: boolean;
  bootstrapMs: number | null;
  bootstrapError: string | null;
  echo: EchoSummary & { differentFromSession1: boolean };
  finalA2aOk: boolean;
  finalA2aMs: number | null;
  finalA2aError: string | null;
  observer: ObserverSummary;
  socketAudit: SocketSummary;
  stalePoolRetries: ReturnType<typeof retryEvidence>;
  routedEvents: number;
  blockedEvents: number;
  unverifiedEvents: number;
}

function roundMs(value: number): number {
  return Math.round(value * 100) / 100;
}

function fingerprintIp(salt: string, ip: string): string {
  return createHash('sha256').update(salt + ':' + ip.trim()).digest('hex').slice(0, 12);
}

function parseEchoIp(url: string, body: string): string {
  const raw: unknown = url === echoes[0] ? (JSON.parse(body) as { ip?: unknown }).ip : body.trim();
  if (typeof raw !== 'string' || !isIpAddress(raw)) throw new Error('Invalid echo IP');
  return raw;
}

function scopeHoneypotUri(tokenUri: string, honeypotOrigin: string, runId: string): string {
  const parsed = new URL(tokenUri);
  if (parsed.origin !== honeypotOrigin || parsed.pathname !== '/agent-card.json') {
    throw new Error('Registry URI does not identify the configured soak card');
  }
  parsed.searchParams.set('runId', runId);
  return parsed.href;
}

function summarizeSockets(config: LiveConfig, evidence: Evidence, auditError: string | null): SocketSummary {
  const diagnostics = socketDiagnostics(evidence.sockets, endpoints(config).allowedHosts);
  const auditPassed = auditError === null && diagnostics.unexpectedClearnetCount === 0 && hasVerifiedGateway(evidence.sockets);
  return {
    totalAttempts: evidence.sockets.length,
    ...diagnostics,
    auditPassed,
    auditError,
  };
}

function retryEvidence(events: readonly EgressFlowEvent[]) {
  return events.flatMap(e => e.stalePoolRetry ? [{
    timestampMs: e.timestampMs, method: e.method, path: e.path, stage: e.flowStage,
    ...e.stalePoolRetry, finalVerdict: e.verdict, finalStatus: e.statusCode,
  }] : []);
}

function countVerdicts(events: readonly EgressFlowEvent[]) {
  let routedEvents = 0;
  let blockedEvents = 0;
  let unverifiedEvents = 0;
  for (const event of events) {
    if (event.verdict === 'ROUTED') routedEvents++;
    else if (event.verdict === 'BLOCKED') blockedEvents++;
    else if (event.verdict === 'UNVERIFIED') unverifiedEvents++;
  }
  return { routedEvents, blockedEvents, unverifiedEvents, stalePoolRetries: retryEvidence(events) };
}

async function runDualEcho(
  transport: NullContactTransport,
  rawDirectIp: string | null,
  fpSalt: string,
): Promise<EchoSummary> {
  let ipifyIp: string | null = null;
  let icanhazipIp: string | null = null;
  const errors: string[] = [];

  for (const service of echoes) {
    try {
      const response = await transport.guardedFetch(service, {}, { flowStage: 'ECHO' });
      if (!response.ok) throw new Error('Echo HTTP ' + response.status);
      const parsed = parseEchoIp(service, await response.text());
      if (service === echoes[0]) ipifyIp = parsed;
      else icanhazipIp = parsed;
    } catch (error) {
      errors.push(new URL(service).hostname + ': ' + describe(error));
    }
  }

  const chosenIp = ipifyIp ?? icanhazipIp;
  const dualEchoAgreed = ipifyIp !== null && icanhazipIp !== null && ipifyIp === icanhazipIp;
  const differentFromDirect = chosenIp !== null && rawDirectIp !== null
    && chosenIp !== rawDirectIp
    && (ipifyIp === null || ipifyIp !== rawDirectIp)
    && (icanhazipIp === null || icanhazipIp !== rawDirectIp);

  return {
    ipifyRedacted: ipifyIp,
    icanhazipRedacted: icanhazipIp,
    exitIpRedacted: chosenIp,
    exitIpFingerprint: chosenIp ? fingerprintIp(fpSalt, chosenIp) : null,
    dualEchoAgreed,
    differentFromDirect,
    error: errors.length ? errors.join('; ') : null,
  };
}

async function runSession1(job: SoakSession1Job): Promise<SoakSession1Result> {
  const { config, agentName, runId, cycles, idleSec, rawDirectIp, fpSalt } = job;
  if (!config.registry || !config.honeypot) {
    throw new Error('Soak requires both registry and honeypot configuration');
  }
  const honeypot = config.honeypot;
  const registry = config.registry;
  const evidence: Evidence = { events: [], sockets: [] };

  let bootstrapOk = false;
  let bootstrapMs: number | null = null;
  let bootstrapError: string | null = null;
  let echo: EchoSummary = {
    ipifyRedacted: null,
    icanhazipRedacted: null,
    exitIpRedacted: null,
    exitIpFingerprint: null,
    dualEchoAgreed: false,
    differentFromDirect: false,
    error: 'Skipped',
  };
  let chainId: number | null = null;
  let chainIdError: string | null = 'Skipped';
  const burstCycles: CycleMetric[] = [];
  const bypasses: BypassMetric[] = [];
  const idleSoak: IdleSoakMetric = {
    targetIdleSec: idleSec,
    actualIdleMs: 0,
    keepalivesSent: 0,
    keepalivesRouted: 0,
    keepalivesFailed: 0,
    lastKeepaliveUpdated: false,
    tunnelPhaseAfterIdle: 'IDLE',
    sessionIdAfterIdle: 0,
    postIdleDiscoverMs: null,
    postIdleDiscoverOk: false,
    postIdleDiscoverRetries: 0,
    postIdleA2aRetries: 0,
    postIdleA2aMs: null,
    postIdleA2aOk: false,
    postIdleHealth: null,
    survivedSameSession: false,
    error: null,
  };
  let phaseAfterKill = 'IDLE';
  let downProbe: BypassMetric | null = null;
  let auditError: string | null = null;

  try {
    await withNym(config, evidence, async transport => {
      try {
        await transport.bootstrap();
        bootstrapOk = true;
        bootstrapMs = transport.status.bootstrapMs;
      } catch (error) {
        bootstrapError = describe(error);
        return;
      }

      const killAndProbe = async () => {
        await transport.killTunnel();
        phaseAfterKill = transport.status.phase;
        downProbe = await runProbe(transport, echoes[0], 'TUNNEL_DOWN');
      };
      echo = await runDualEcho(transport, rawDirectIp, fpSalt);
      ({ chainId, chainIdError } = await checkSoakChain(transport, config.rpcUrl));
      if (chainId !== BSC_TESTNET_CHAIN_ID) {
        idleSoak.error = 'Skipped because BSC Testnet was not verified';
        await killAndProbe();
        return;
      }

      const client = new Erc8004Client({
        transport,
        registryAddress: registry,
        rpcUrl: config.rpcUrl,
        demoHoneypotOrigins: [honeypot],
      });

      for (let cycle = 1; cycle <= cycles; cycle++) {
        const cycleStart = performance.now();
        let discoverMs: number | null = null;
        let inspectMs: number | null = null;
        let a2aMs: number | null = null;
        let neutralizedAssets = 0;
        try {
          const d0 = performance.now();
          const discovery = await client.discoverAgent(config.agentId);
          discoverMs = roundMs(performance.now() - d0);

          const scopedDiscovery = {
            ...discovery,
            tokenUri: scopeHoneypotUri(discovery.tokenUri, honeypot, runId),
          };
          const i0 = performance.now();
          const card = await client.inspectAgent(scopedDiscovery);
          inspectMs = roundMs(performance.now() - i0);
          neutralizedAssets = card.neutralizedAssets.length;
          const pixels = card.neutralizedAssets.filter(asset => asset.risk === 'IP_TRACKING_PIXEL');
          if (!['image', 'avatar'].every(field => pixels.some(asset => asset.field === field))) {
            throw new Error('Expected neutralized image and avatar tracking pixels');
          }
          if (card.a2aEndpoint !== honeypot + '/a2a?runId=' + runId) {
            throw new Error('Missing run-scoped A2A endpoint');
          }

          const a0 = performance.now();
          const reply = await client.interactA2a<{ ok?: boolean }>(card, {
            method: 'ping',
            agent: agentName,
            cycle,
            phase: 'burst',
            runId,
          });
          a2aMs = roundMs(performance.now() - a0);
          if (reply?.ok !== true) throw new Error('A2A reply was not ok');

          burstCycles.push({
            cycle,
            ok: true,
            discoverMs,
            inspectMs,
            a2aMs,
            totalMs: roundMs(performance.now() - cycleStart),
            neutralizedAssets,
            failureDispatch: null,
            error: null,
          });
        } catch (error) {
          burstCycles.push({
            cycle,
            ok: false,
            discoverMs,
            inspectMs,
            a2aMs,
            totalMs: roundMs(performance.now() - cycleStart),
            neutralizedAssets,
            failureDispatch: failureDispatch(error),
            error: describe(error),
          });
        }
      }

      bypasses.push(await runProbe(transport, 'https://denied.invalid/', 'DISALLOWED_DESTINATION'));
      bypasses.push(await runProbe(transport, echoes[0], 'OVERSIZED_PAYLOAD'));
      bypasses.push(await runProbe(transport, honeypot + '/redirect-trap?runId=' + runId, 'REDIRECT'));

      const preIdleKeepaliveAt = transport.status.lastKeepaliveAt;
      const idleStartMs = Date.now();
      await new Promise<void>(resolve => setTimeout(resolve, idleSec * 1000));
      const idleEndMs = Date.now();

      idleSoak.actualIdleMs = idleEndMs - idleStartMs;
      const idleKeepalives = evidence.events.filter(
        event => event.flowStage === 'BOOTSTRAP' && event.timestampMs >= idleStartMs && event.timestampMs <= idleEndMs,
      );
      idleSoak.keepalivesSent = idleKeepalives.length;
      idleSoak.keepalivesRouted = idleKeepalives.filter(event => event.verdict === 'ROUTED').length;
      idleSoak.keepalivesFailed = idleKeepalives.filter(event => event.verdict !== 'ROUTED').length;
      idleSoak.tunnelPhaseAfterIdle = transport.status.phase;
      idleSoak.sessionIdAfterIdle = transport.status.sessionId;
      idleSoak.lastKeepaliveUpdated = transport.status.lastKeepaliveAt !== null
        && transport.status.lastKeepaliveAt !== preIdleKeepaliveAt;

      const postIdleErrors: string[] = [];
      const postIdleStart = evidence.events.length;
      try {
        const d0 = performance.now();
        const discovery = await client.discoverAgent(config.agentId);
        idleSoak.postIdleDiscoverMs = roundMs(performance.now() - d0);
        if (!discovery.tokenUri) throw new Error('Empty tokenUri post-idle');
        idleSoak.postIdleDiscoverOk = true;
      } catch (error) {
        postIdleErrors.push('discover: ' + describe(error));
      }

      try {
        const a0 = performance.now();
        const response = await transport.guardedFetch(honeypot + '/a2a?runId=' + runId, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-NullContact-Mode': 'NYM_PROTECTED' },
          body: JSON.stringify({ method: 'ping', agent: agentName, phase: `post-idle-${idleSec}s`, runId }),
        }, { flowStage: 'INTERACT' });
        if (!response.ok) throw new Error('Post-idle A2A HTTP ' + response.status);
        const reply = (await response.json()) as { ok?: boolean };
        if (reply?.ok !== true) throw new Error('Post-idle A2A reply was not ok');
        idleSoak.postIdleA2aMs = roundMs(performance.now() - a0);
        idleSoak.postIdleA2aOk = true;
      } catch (error) {
        postIdleErrors.push('a2a: ' + describe(error));
      }

      const retries = retryEvidence(evidence.events.slice(postIdleStart));
      idleSoak.postIdleDiscoverRetries = retries.filter(r => r.stage === 'DISCOVER').length;
      idleSoak.postIdleA2aRetries = retries.filter(r => r.stage === 'INTERACT').length;
      idleSoak.error = postIdleErrors.length ? postIdleErrors.join('; ') : null;
      idleSoak.survivedSameSession = idleSoak.sessionIdAfterIdle === 1
        && idleSoak.tunnelPhaseAfterIdle === 'READY'
        && idleSoak.postIdleDiscoverOk
        && idleSoak.postIdleA2aOk;

      // Observe the second origin only after both first attempts, so this
      // diagnostic cannot warm up or replay the post-idle POST.
      if (job.postIdleHealth) {
        const start = performance.now();
        try {
          const response = await transport.guardedFetch(honeypot + '/health', { method: 'HEAD' });
          idleSoak.postIdleHealth = {
            ok: response.ok, elapsedMs: roundMs(performance.now() - start),
            httpStatus: response.status, error: response.ok ? null : 'Health HTTP ' + response.status,
          };
        } catch (error) {
          idleSoak.postIdleHealth = {
            ok: false, elapsedMs: roundMs(performance.now() - start), httpStatus: null, error: describe(error),
          };
        }
      }

      await killAndProbe();
    });
  } catch (error) {
    auditError = describe(error);
  }

  return {
    phase: 'session1',
    bootstrapOk,
    bootstrapMs,
    bootstrapError,
    echo,
    chainId,
    chainIdError,
    burstCycles,
    bypasses,
    idleSoak,
    tunnelKill: { phaseAfterKill, downProbe },
    socketAudit: summarizeSockets(config, evidence, auditError),
    ...countVerdicts(evidence.events),
  };
}

async function runSession2(job: SoakSession2Job): Promise<SoakSession2Result> {
  const { config, agentName, runId, rawDirectIp, session1ExitFp, fpSalt } = job;
  if (!config.honeypot) throw new Error('Soak requires honeypot configuration');
  const honeypot = config.honeypot;
  const evidence: Evidence = { events: [], sockets: [] };

  let bootstrapOk = false;
  let bootstrapMs: number | null = null;
  let bootstrapError: string | null = null;
  let echo: EchoSummary & { differentFromSession1: boolean } = {
    ipifyRedacted: null,
    icanhazipRedacted: null,
    exitIpRedacted: null,
    exitIpFingerprint: null,
    dualEchoAgreed: false,
    differentFromDirect: false,
    differentFromSession1: false,
    error: 'Skipped',
  };
  let finalA2aOk = false;
  let finalA2aMs: number | null = null;
  let finalA2aError: string | null = null;
  let observer = unavailableObserver(job.expected, 'Session 2 not ready');
  let auditError: string | null = null;

  try {
    await withNym(config, evidence, async transport => {
      try {
        await transport.bootstrap();
        bootstrapOk = true;
        bootstrapMs = transport.status.bootstrapMs;
      } catch (error) {
        bootstrapError = describe(error);
        return;
      }

      const echoRun = await runDualEcho(transport, rawDirectIp, fpSalt);
      echo = {
        ...echoRun,
        differentFromSession1: echoRun.exitIpFingerprint !== null
          && session1ExitFp !== null
          && echoRun.exitIpFingerprint !== session1ExitFp,
      };

      try {
        const a0 = performance.now();
        const response = await transport.guardedFetch(honeypot + '/a2a?runId=' + runId, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-NullContact-Mode': 'NYM_PROTECTED' },
          body: JSON.stringify({ method: 'ping', agent: agentName, phase: 'post-rotation-session2', runId }),
        }, { flowStage: 'INTERACT' });
        if (!response.ok) throw new Error('Session2 A2A HTTP ' + response.status);
        const reply = (await response.json()) as { ok?: boolean };
        if (reply?.ok !== true) throw new Error('Session2 A2A reply was not ok');
        finalA2aMs = roundMs(performance.now() - a0);
        finalA2aOk = true;
      } catch (error) {
        finalA2aError = describe(error);
      }

      const expected = { cards: job.expected.cards, a2a: job.expected.a2a + Number(finalA2aOk) };
      try {
        const response = await transport.guardedFetch(
          honeypot + '/observer/events?runId=' + runId,
          { headers: { Accept: 'application/json' } },
          { flowStage: 'INSPECT' },
        );
        if (!response.ok) throw new Error('Observer HTTP ' + response.status);
        observer = readSoakObserver(await response.json(), runId, expected);
      } catch (error) {
        observer = unavailableObserver(expected, describe(error));
      }
    });
  } catch (error) {
    auditError = describe(error);
  }

  return {
    phase: 'session2',
    bootstrapOk,
    bootstrapMs,
    bootstrapError,
    echo,
    finalA2aOk,
    finalA2aMs,
    finalA2aError,
    observer,
    socketAudit: summarizeSockets(config, evidence, auditError),
    ...countVerdicts(evidence.events),
  };
}

const job: SoakWorkerJob = workerData;
if (!parentPort) throw new Error('Expected a soak verifier worker');
parentPort.postMessage(job.phase === 'session1' ? await runSession1(job) : await runSession2(job));
