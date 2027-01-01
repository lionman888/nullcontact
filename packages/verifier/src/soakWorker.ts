import { createHash } from 'node:crypto';
import { parentPort, workerData } from 'node:worker_threads';
import { type EgressFlowEvent } from '@nullcontact/shared';
import { Erc8004Client, type NullContactTransport } from '@nullcontact/transport';
import { describe, echoes, type LiveConfig } from './config.js';
import { hasVerifiedGateway, isIpAddress } from './socketAudit.js';
import { withNym, type Evidence } from './window.js';

export interface SoakSession1Job {
  phase: 'session1';
  config: LiveConfig;
  agentName: string;
  runId: string;
  cycles: number;
  idleSec: number;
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
  error: string | null;
}

export interface BypassMetric {
  kind: 'DISALLOWED_DESTINATION' | 'OVERSIZED_PAYLOAD' | 'REDIRECT' | 'TUNNEL_DOWN';
  verdict: EgressFlowEvent['verdict'] | 'ERROR';
  bytesOut: number;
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
  postIdleA2aMs: number | null;
  postIdleA2aOk: boolean;
  survivedSameSession: boolean;
  error: string | null;
}

export interface SocketSummary {
  totalAttempts: number;
  verifiedGatewayCount: number;
  connectedGateways: string[];
  unexpectedClearnetCount: number;
  auditPassed: boolean;
  auditError: string | null;
}

export interface SoakSession1Result {
  phase: 'session1';
  bootstrapOk: boolean;
  bootstrapMs: number | null;
  bootstrapError: string | null;
  echo: EchoSummary;
  burstCycles: CycleMetric[];
  bypasses: BypassMetric[];
  idleSoak: IdleSoakMetric;
  tunnelKill: {
    phaseAfterKill: string;
    downProbe: BypassMetric | null;
  };
  socketAudit: SocketSummary;
  routedEvents: number;
  blockedEvents: number;
  unverifiedEvents: number;
}

export interface ObserverSummary {
  fetchedOk: boolean;
  nymCount: number | null;
  directCount: number | null;
  nymPixelHits: number | null;
  directPixelHits: number | null;
  distinctObservedIpsRedacted: string[];
  endpointCounts: Record<string, number>;
  error: string | null;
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
  if (parsed.origin !== honeypotOrigin) return tokenUri;
  parsed.searchParams.set('runId', runId);
  return parsed.href;
}

function summarizeSockets(evidence: Evidence, auditError: string | null): SocketSummary {
  const unexpected = evidence.sockets.filter(item => item.classification === 'UNEXPECTED_CLEARNET');
  const gateways = [...new Set(
    evidence.sockets
      .filter(item => item.connected && item.classification === 'NYM_ENTRY_OR_DIRECTORY' &&
        (item.basis === 'DIRECTORY_WSS' || item.basis === 'PINNED_ENTRY'))
      .map(item => item.host + ':' + String(item.port ?? '')),
  )];
  const auditPassed = auditError === null && unexpected.length === 0 && hasVerifiedGateway(evidence.sockets);
  return {
    totalAttempts: evidence.sockets.length,
    verifiedGatewayCount: gateways.length,
    connectedGateways: gateways,
    unexpectedClearnetCount: unexpected.length,
    auditPassed,
    auditError,
  };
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
  return { routedEvents, blockedEvents, unverifiedEvents };
}

async function runDualEcho(
  transport: NullContactTransport,
  rawDirectIp: string | null,
  fpSalt: string,
): Promise<{ summary: EchoSummary; rawIp: string | null }> {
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
    rawIp: chosenIp,
    summary: {
      ipifyRedacted: ipifyIp,
      icanhazipRedacted: icanhazipIp,
      exitIpRedacted: chosenIp,
      exitIpFingerprint: chosenIp ? fingerprintIp(fpSalt, chosenIp) : null,
      dualEchoAgreed,
      differentFromDirect,
      error: errors.length ? errors.join('; ') : null,
    },
  };
}

async function runProbe(
  transport: NullContactTransport,
  url: string,
  kind: BypassMetric['kind'],
): Promise<BypassMetric> {
  try {
    const flow = await transport.probeBypass(url, kind);
    return {
      kind,
      verdict: flow.verdict,
      bytesOut: flow.bytesOut,
      passed: flow.verdict === 'BLOCKED' && flow.bytesOut === 0,
      reason: flow.reason,
    };
  } catch (error) {
    return {
      kind,
      verdict: 'ERROR',
      bytesOut: 0,
      passed: false,
      reason: describe(error),
    };
  }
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
    postIdleA2aMs: null,
    postIdleA2aOk: false,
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

      const echoRun = await runDualEcho(transport, rawDirectIp, fpSalt);
      echo = echoRun.summary;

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
          if (neutralizedAssets < 2) throw new Error('Expected >= 2 neutralized pixel assets');
          if (card.redirectsBlocked !== 0) throw new Error('Unexpected redirect during card inspect');
          if (!card.a2aEndpoint) throw new Error('Missing permitted A2A endpoint');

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
          body: JSON.stringify({ method: 'ping', agent: agentName, phase: 'post-idle-75s', runId }),
        }, { flowStage: 'INTERACT' });
        if (!response.ok) throw new Error('Post-idle A2A HTTP ' + response.status);
        const reply = (await response.json()) as { ok?: boolean };
        if (reply?.ok !== true) throw new Error('Post-idle A2A reply was not ok');
        idleSoak.postIdleA2aMs = roundMs(performance.now() - a0);
        idleSoak.postIdleA2aOk = true;
      } catch (error) {
        postIdleErrors.push('a2a: ' + describe(error));
      }

      idleSoak.error = postIdleErrors.length ? postIdleErrors.join('; ') : null;
      idleSoak.survivedSameSession = idleSoak.sessionIdAfterIdle === 1
        && idleSoak.tunnelPhaseAfterIdle === 'READY'
        && idleSoak.postIdleDiscoverOk
        && idleSoak.postIdleA2aOk;

      await transport.killTunnel();
      phaseAfterKill = transport.status.phase;
      downProbe = await runProbe(transport, echoes[0], 'TUNNEL_DOWN');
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
    burstCycles,
    bypasses,
    idleSoak,
    tunnelKill: { phaseAfterKill, downProbe },
    socketAudit: summarizeSockets(evidence, auditError),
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
  const observer: ObserverSummary = {
    fetchedOk: false,
    nymCount: null,
    directCount: null,
    nymPixelHits: null,
    directPixelHits: null,
    distinctObservedIpsRedacted: [],
    endpointCounts: {},
    error: null,
  };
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
        ...echoRun.summary,
        differentFromSession1: echoRun.summary.exitIpFingerprint !== null
          && session1ExitFp !== null
          && echoRun.summary.exitIpFingerprint !== session1ExitFp,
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

      try {
        const response = await transport.guardedFetch(
          honeypot + '/observer/events?runId=' + runId,
          { headers: { Accept: 'application/json' } },
          { flowStage: 'INSPECT' },
        );
        if (!response.ok) throw new Error('Observer HTTP ' + response.status);
        const data = (await response.json()) as {
          observations?: Array<{ endpoint?: string; observedIp?: string }>;
          summary?: {
            nymCount?: number;
            directCount?: number;
            nymPixelHits?: number;
            directPixelHits?: number;
          };
        };
        observer.fetchedOk = true;
        observer.nymCount = data.summary?.nymCount ?? 0;
        observer.directCount = data.summary?.directCount ?? 0;
        observer.nymPixelHits = data.summary?.nymPixelHits ?? 0;
        observer.directPixelHits = data.summary?.directPixelHits ?? 0;
        const ips = new Set<string>();
        const counts: Record<string, number> = {};
        for (const row of data.observations ?? []) {
          if (typeof row.observedIp === 'string') ips.add(row.observedIp);
          if (typeof row.endpoint === 'string') counts[row.endpoint] = (counts[row.endpoint] ?? 0) + 1;
        }
        observer.distinctObservedIpsRedacted = [...ips];
        observer.endpointCounts = counts;
      } catch (error) {
        observer.error = describe(error);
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
    socketAudit: summarizeSockets(evidence, auditError),
    ...countVerdicts(evidence.events),
  };
}

const job: SoakWorkerJob = workerData;
if (!parentPort) throw new Error('Expected a soak verifier worker');
parentPort.postMessage(job.phase === 'session1' ? await runSession1(job) : await runSession2(job));
