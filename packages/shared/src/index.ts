export const BSC_TESTNET_CHAIN_ID = 97;
export const DEFAULT_BSC_TESTNET_RPC_URL = 'https://data-seed-prebsc-1-s1.bnbchain.org:8545';
export const DEFAULT_BSC_TESTNET_ERC8004_REGISTRY = '0x8004A818BFB912233c491871b3d84c89A494BD9e';
export const DEFAULT_BSC_MAINNET_ERC8004_REGISTRY = '0x8004A169FB4a3325136EB29fA0ceB6D2e539a432';
export const DEFAULT_BSC_TESTNET_ERC8004_AGENT_ID = '3535';
export const DEFAULT_DOH_ENDPOINTS = ['https://1.1.1.1/dns-query', 'https://8.8.8.8/dns-query'];
export const DEFAULT_KEEPALIVE_INTERVAL_SEC = 30;
export const DEFAULT_PAYLOAD_BUDGET_BYTES = 8192;
export const DEFAULT_MAX_CONCURRENT = 3;
export const DEFAULT_RPC_TIMEOUT_MS = 60_000;

/** Fetch redirect statuses. Other 3xx responses, including 304, carry no redirect decision. */
export function isRedirectStatus(status: number): boolean {
  return status === 301 || status === 302 || status === 303 || status === 307 || status === 308;
}

export type RequestVerdict = 'ROUTED' | 'BLOCKED' | 'CLEARNET' | 'UNVERIFIED';
export type TunnelPhase = 'IDLE' | 'BOOTSTRAPPING' | 'READY' | 'DEGRADED' | 'FAILED' | 'ROTATING';
export type TxState = 'IDLE' | 'SIGNED_LOCAL' | 'BROADCASTING' | 'UNKNOWN' | 'CONFIRMED' | 'FAILED';

export interface TunnelStatus {
  phase: TunnelPhase;
  sessionId: number;
  entryGateway: string | null;
  exitIp: string | null;
  exitCountry: string | null;
  bootstrapMs: number | null;
  lastKeepaliveAt: number | null;
  keepaliveIntervalSec: number; // #7558: liveness only, no anonymity benefit.
  payloadBudgetBytes: number; // #7569: exclusive upper bound.
  activeInFlight: number;
  maxConcurrent: number;
}

export interface EgressFlowEvent {
  id: string;
  sessionId: number;
  timestampMs: number;
  flowStage: 'BOOTSTRAP' | 'DISCOVER' | 'INSPECT' | 'INTERACT' | 'MANAGE' | 'ECHO' | 'LEAK_TEST';
  protocol: 'JSON_RPC' | 'HTTPS' | 'DNS' | 'WSS' | 'BYPASS_PROBE';
  method: string;
  host: string;
  path: string;
  verdict: RequestVerdict;
  reason: string;
  latencyMs: number | null;
  /** Original mixFetch failure, retained even when the single retry succeeds. */
  stalePoolRetry?: { firstError: string; firstLatencyMs: number };
  bytesOut: number;
  bytesIn: number;
  exitIpObserved: string | null;
  evidenceSource: 'LOCALLY_OBSERVED' | 'SERVER_OBSERVED' | 'POLICY_INTERCEPT';
  statusCode: number | null;
}

export interface HostileServerObservation {
  method?: 'GET' | 'POST';
  id: string;
  timestampMs: number;
  mode: 'DIRECT_BASELINE' | 'NYM_PROTECTED';
  endpoint: '/agent-card.json' | '/pixel.png' | '/a2a';
  observedIp: string;
  observedAsn: string | null;
  userAgent: string;
  trackingPixelHit: boolean;
  note: string;
}

export interface SanitizedAgentCard {
  agentId: string;
  registryAddress: string;
  chainId: number;
  ownerAddress: string;
  tokenUri: string;
  name: string;
  description: string;
  a2aEndpoint: string | null;
  neutralizedAssets: Array<{
    field: string;
    url: string;
    action: 'BLOCKED_AUTO_FETCH';
    risk: 'IP_TRACKING_PIXEL' | 'EXTERNAL_ORIGIN';
  }>;
  rawJson: string;
}

export interface ManagedTxRecord {
  txState: TxState;
  precomputedHash: string | null;
  sessionId: number;
  fromAddress: string;
  contractAddress: string;
  methodName: string;
  newAgentUri: string;
  blockNumber: number | null;
  broadcastLatencyMs: number | null;
  recoveryNote: string | null;
}

export interface FlowBenchmarkRow {
  flowName: string;
  samples: number;
  directP50Ms: number;
  directP95Ms: number;
  directColdP50Ms?: number;
  directColdP95Ms?: number;
  directWarmP50Ms?: number;
  directWarmP95Ms?: number;
  nymColdP50Ms: number;
  nymColdP95Ms?: number;
  nymWarmP50Ms: number;
  nymWarmP95Ms: number;
  failureRatePct: number;
}

export interface RoutingReportSummary {
  generatedAtIso: string;
  sdkVersions: Record<string, string>;
  totalEvents: number;
  routedCount: number;
  blockedBypassCount: number;
  clearnetExceptionCount: number;
  clearnetExceptions: Array<{
    destination: string;
    purpose: string;
    justification: string;
  }>;
  directEchoIp: string;
  nymEchoIp: string;
  bypassProbesPassed: number;
  bypassProbesTotal: number;
  benchmarks: FlowBenchmarkRow[];
  threatModelDisclosures: string[];
}

/** Retain at most a /16 or /48 prefix. Never pass unparseable input through. */
export function redactIp(ip: string): string {
  const input = ip.trim();
  const v4 = /^(?:::ffff:)?(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/i.exec(input);
  if (v4 && v4.slice(1).every(part => Number(part) <= 255)) return `${v4[1]}.${v4[2]}.x.x`;
  if (/^[a-f\d:.]+$/i.test(input) && input.includes(':')) {
    try {
      const canonical = new URL(`https://[${input}]`).hostname.slice(1, -1);
      const [left, right] = canonical.split('::');
      const start = left ? left.split(':') : [];
      const end = right ? right.split(':') : [];
      const groups = [...start, ...Array<string>(8 - start.length - end.length).fill('0'), ...end];
      return groups.slice(0, 3).join(':') + ':x:x:x:x:x';
    } catch {
      return '[redacted]';
    }
  }
  return '[redacted]';
}

/** Nearest rank percentile in [0, 100]. An empty measurement is not a zero. */
export function computePercentile(values: number[], p: number): number {
  if (!values.length || !values.every(Number.isFinite) || !Number.isFinite(p) || p < 0 || p > 100) {
    throw new RangeError('Expected finite samples and a percentile between 0 and 100');
  }
  const sorted = values.slice().sort((a, b) => a - b);
  return sorted[Math.max(0, Math.ceil(p * sorted.length / 100) - 1)]!;
}

export function isAsciiOnly(text: string): boolean {
  return !/[\x80-\uffff]/.test(text);
}
