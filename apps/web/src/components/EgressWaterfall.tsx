import type { RequestVerdict } from '@nullcontact/shared';
import type { ConsoleSnapshot, UiFlowEvent } from '../types.js';

const VERDICTS: Array<'ALL' | RequestVerdict> = ['ALL', 'ROUTED', 'BLOCKED', 'CLEARNET', 'UNVERIFIED'];
const LATENCY_MAX = 15_000;

function clockSec(ms: number): string {
  return new Date(ms).toISOString().slice(11, 19);
}

function formatLatency(ms: number): string {
  if (ms >= 10_000) return `${(ms / 1000).toFixed(1)} s`;
  return `${Math.round(ms).toLocaleString('en-US')} ms`;
}

function formatRequestCell(e: UiFlowEvent): { primary: string; host: string } {
  if (e.method === 'IMG_BLOCKED' || e.method === 'IMG_PIXEL_BLOCKED') {
    return { primary: `IMG ${e.path || '/pixel.png'}`, host: e.host };
  }
  if (e.protocol === 'JSON_RPC') {
    return { primary: e.method, host: e.host };
  }
  if (e.protocol === 'BYPASS_PROBE') {
    return { primary: `${e.method}${e.path && e.path !== '/' ? ' ' + e.path : ''}`, host: e.host };
  }
  const pathPart = e.path && e.path !== '/' ? ` ${e.path}` : '';
  return { primary: `${e.method}${pathPart}`, host: e.host };
}

interface EgressWaterfallProps {
  snap: ConsoleSnapshot;
  nowMs: number;
  onFilter: (filter: 'ALL' | RequestVerdict) => void;
  onSelect: (id: string) => void;
}

export function EgressWaterfall({ snap, nowMs, onFilter, onSelect }: EgressWaterfallProps) {
  const visible = snap.events
    .filter((e) => snap.filter === 'ALL' || e.verdict === snap.filter)
    .slice()
    .reverse();

  const honeypotHost = new URL(snap.honeypotOrigin).host;
  const rpcHost = new URL(snap.rpcUrl).host;

  const plannedRows: Array<{ channel: string; target: string; detail: string }> = [
    { channel: 'Clearnet', target: 'validator.nymtech.net + wss://', detail: 'Nym directory bootstrap and entry gateway' },
    { channel: 'Via Nym', target: 'GET /echo', detail: `${honeypotHost} (confirm active exit IP)` },
    { channel: 'Via Nym', target: `ownerOf(${snap.agentId}), tokenURI(${snap.agentId})`, detail: `${rpcHost} (BSC Testnet ERC-8004)` },
    { channel: 'Via Nym', target: 'GET /agent-card.json', detail: `${honeypotHost} (redirects denied, parsed as text)` },
    { channel: 'Via Nym', target: 'POST /a2a', detail: `${honeypotHost} (live agent capability call)` },
    { channel: 'Never sent', target: 'IMG /pixel.png', detail: 'Tracking pixels neutralized before egress (0 bytes)' },
  ];

  return (
    <section className="panel waterfall" aria-labelledby="flow-title">
      <div className="panel-head">
        <h2 id="flow-title">
          {snap.mode === 'LIVE_NYM' ? 'Live Egress Waterfall' : 'Egress Waterfall (Replay)'}
        </h2>
        <span className="prov">Locally observed</span>
        <span className="prov-sep" aria-hidden="true">/</span>
        <span className="prov">Policy intercept</span>
        <div className="spacer" />
        <div className="chips" role="group" aria-label="Filter by verdict">
          {VERDICTS.map((v) => {
            const count = v === 'ALL'
              ? snap.events.length
              : snap.events.filter((e) => e.verdict === v).length;
            return (
              <button
                key={v}
                type="button"
                aria-pressed={snap.filter === v}
                onClick={() => onFilter(v)}
              >
                {v === 'ALL' ? 'All' : v}
                <span>{count}</span>
              </button>
            );
          })}
        </div>
      </div>

      <div className="flow-wrap scrolls">
        {snap.events.length === 0 ? (
          <div className="plan-wrap" aria-label="Planned egress route">
            <p className="plan-caption">Planned route. Nothing sent yet.</p>
            <ul className="plan-list">
              {plannedRows.map((row) => (
                <li key={row.target} className="plan-row">
                  <span className="plan-channel">{row.channel}</span>
                  <span className="plan-target">
                    <b>{row.target}</b>
                    <span>{row.detail}</span>
                  </span>
                  <span className="plan-status">
                    <span className="plan-ring" aria-hidden="true" />
                    Planned
                  </span>
                </li>
              ))}
            </ul>
          </div>
        ) : (
          <>
            <div className="flow-head flow-cols" aria-hidden="true">
              <span>Time</span>
              <span>Sess</span>
              <span>Stage</span>
              <span>Request</span>
              <span>Verdict</span>
              <span>Latency, 0 to 15 s</span>
              <span className="r">Out / In</span>
            </div>

            <div
              className="flow-list"
              id="flows"
              role="listbox"
              tabIndex={0}
              aria-label="Egress events, newest first"
            >
              {visible.map((e) => {
                const sent = e.verdict !== 'BLOCKED';
                const latency = e.pending ? Math.max(0, nowMs - e.timestampMs) : (e.latencyMs ?? 0);
                const width = Math.min(100, (latency / LATENCY_MAX) * 100);
                const cell = formatRequestCell(e);
                const isObserver = e.path.startsWith('/observer/events');
                return (
                  <div
                    key={e.id}
                    id={'ev-' + e.id}
                    role="option"
                    aria-selected={snap.selectedId === e.id}
                    className={'flow flow-cols' + (e.pending ? ' pending' : '') + (isObserver ? ' muted' : '')}
                    onClick={() => onSelect(e.id)}
                  >
                    <span className="dim">{clockSec(e.timestampMs)}</span>
                    <span>{e.sessionId ? `#${e.sessionId}` : 'dir'}</span>
                    <span className="dim">{e.flowStage}</span>
                    <span className="req" title={`${e.method} ${e.host}${e.path}`}>
                      <span className="req-primary">{cell.primary}</span>
                      <span className="req-host">{cell.host}</span>
                    </span>
                    <span><span className={'badge ' + e.verdict}>{e.verdict}</span></span>
                    <span className="lat">
                      <span className="lat-track">
                        {e.pending ? (
                          <span className="lat-wait" />
                        ) : sent ? (
                          <span className={'lat-bar v-' + e.verdict} style={{ width: `${width}%` }} />
                        ) : null}
                      </span>
                      <span className="r ms">
                        {e.pending
                          ? formatLatency(latency)
                          : sent
                            ? formatLatency(e.latencyMs ?? 0)
                            : 'not sent'}
                      </span>
                    </span>
                    <span className="r dim">
                      {e.bytesOut.toLocaleString('en-US')} / {e.bytesIn.toLocaleString('en-US')}
                    </span>
                  </div>
                );
              })}
            </div>

            {visible.length === 0 && (
              <p className="empty">No requests with this verdict yet.</p>
            )}
          </>
        )}
      </div>
    </section>
  );
}
