import type { MessageKey } from './i18n/messages.js';
import type {
  EgressFlowEvent,
  HostileServerObservation,
  ManagedTxRecord,
  RequestVerdict,
  SanitizedAgentCard,
  TunnelStatus,
} from '@nullcontact/shared';

export type AppMode = 'LIVE_NYM' | 'OFFLINE_REPLAY';
export type ViewTab = 'console' | 'report';
export type InspectorTab = 'request' | 'card' | 'tx';
export type PayloadTab = 'request' | 'response' | 'sanitized';
export type StepId = 'discover' | 'a2a' | 'sign' | 'bypass' | 'kill';

export interface UiFlowEvent extends EgressFlowEvent {
  pending?: boolean;
  probe?: 'raw-fetch' | 'raw-ws' | 'pixel' | 'redirect' | 'oversized' | 'tunnelDown' | 'disallowed' | 'downgrade';
  probeFailed?: boolean;
  attemptedBytes?: number | null;
  breakdown?: Array<[string, number]> | null;
  requestText?: string;
  responseText?: string;
  sanitizedText?: string;
  basis?: string;
}

export interface UiObservation extends HostileServerObservation {
  runId?: string; // Present on matched live rows only. Replay uses fixtures.
  sessionId: number;
  method: 'GET' | 'POST';
}

export interface StepState {
  running?: boolean;
  ms?: number;
  at?: number;
  error?: string;
}

export interface OutcomeBanner {
  verdict: RequestVerdict | null;
  title: MessageKey;
  values?: Record<string, string | number>;
  code: string;
  tab: InspectorTab;
  rowId?: string;
  link: MessageKey;
}

export type ObserverStatus = 'IDLE' | 'OK' | 'UNAVAILABLE';

export interface ConsoleSnapshot {
  mode: AppMode;
  view: ViewTab;
  filter: 'ALL' | RequestVerdict;
  redact: boolean;
  simulateTimeout: boolean;
  tunnel: TunnelStatus;
  events: UiFlowEvent[];
  observations: UiObservation[];
  card: SanitizedAgentCard | null;
  tx: ManagedTxRecord;
  verifiedHistoricalTx: {
    hash: string;
    blockNumber: number;
    status: '0x1';
    verifiedAtMs: number;
    sessionId: number;
  } | null;
  txLog: Partial<Record<ManagedTxRecord['txState'], number>>;
  rawTx: string | null;
  observerStatus: ObserverStatus;
  observerCardRunId: string | null;
  directObserverStatus: ObserverStatus;
  directRunId: string | null;
  tunnelDownBlocked: boolean | null;
  rotationVerified: boolean | null;
  busy: StepId | 'demo' | 'baseline' | 'reset' | null;
  stepInfo: Partial<Record<StepId, StepState>>;
  outcome: OutcomeBanner | null;
  selectedId: string | null;
  inspectorTab: InspectorTab;
  payloadTab: PayloadTab;
  directEchoIp: string | null;
  directEchoAsn: string | null;
  directUserAgent: string;
  nymEchoIp: string | null;
  nymEchoCountry: string | null;
  agentId: string;
  honeypotOrigin: string;
  rpcUrl: string;
}
