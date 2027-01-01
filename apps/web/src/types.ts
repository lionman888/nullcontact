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
  probe?: 'raw-fetch' | 'raw-ws' | 'pixel' | 'redirect' | 'oversize' | 'tunnel-down' | 'disallowed' | 'downgrade';
  probeFailed?: boolean;
  attemptedBytes?: number | null;
  breakdown?: Array<[string, number]> | null;
  requestText?: string;
  responseText?: string;
  sanitizedText?: string;
  basis?: string;
  observationId?: string | null;
}

export interface UiObservation extends HostileServerObservation {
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
  title: string;
  code: string;
  tab: InspectorTab;
  rowId?: string;
  link: string;
}

export interface A2aQuoteResult {
  agent: string;
  observedCallerIp: string;
  observedAsn: string | null;
  timestampMs: number;
  rawJson: string;
  verifiedSignature?: string | null;
}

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
  txLog: Partial<Record<ManagedTxRecord['txState'], number>>;
  rawTx: string | null;
  quote: A2aQuoteResult | null;
  busy: StepId | 'demo' | 'bootstrap' | 'baseline' | null;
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
