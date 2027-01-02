import type { RequestVerdict } from '@nullcontact/shared';
import { operatorRedactor } from '../engine/redact.js';
import type { Messages } from '../i18n/messages.js';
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
  t: Messages;
  nowMs: number;
  onFilter: (filter: 'ALL' | RequestVerdict) => void;
  onSelect: (id: string) => void;
}

export function EgressWaterfall({ snap, t, nowMs, onFilter, onSelect }: EgressWaterfallProps) {
  const mask = operatorRedactor(snap);
  const visible = snap.events
    .filter((e) => snap.filter === 'ALL' || e.verdict === snap.filter)
    .slice()
    .reverse();

  const honeypotHost = new URL(snap.honeypotOrigin).host;
  const rpcHost = new URL(snap.rpcUrl).host;

  const plannedRows: Array<{ channel: string; target: string; detail: string }> = [
    { channel: t.clearnet, target: 'validator.nymtech.net + wss://', detail: t.plan1Detail },
    { channel: t.viaNym, target: 'GET /echo', detail: `${honeypotHost} (${t.plan2Detail})` },
    { channel: t.viaNym, target: `ownerOf(${snap.agentId}), tokenURI(${snap.agentId})`, detail: `${rpcHost} (${t.plan3Detail})` },
    { channel: t.viaNym, target: 'GET /agent-card.json', detail: `${honeypotHost} (${t.plan4Detail})` },
    { channel: t.viaNym, target: 'POST /a2a', detail: `${honeypotHost} (${t.plan5Detail})` },
    { channel: t.neverSent, target: 'IMG /pixel.png', detail: t.plan6Detail },
  ];

  return (
    <section className="panel waterfall" aria-labelledby="flow-title">
      <div className="panel-head">
        <h2 id="flow-title">
          {snap.mode === 'LIVE_NYM' ? t.waterfallLive : t.waterfallReplay}
        </h2>
        <span className="prov">{t.locallyObserved}</span>
        <span className="prov-sep" aria-hidden="true">/</span>
        <span className="prov">{t.policyIntercept}</span>
        <div className="spacer" />
        <div className="chips" role="group" aria-label={t.filterLabel}>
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
                {v === 'ALL' ? t.all : v}
                <span>{count}</span>
              </button>
            );
          })}
        </div>
      </div>

      <div className="flow-wrap scrolls">
        {snap.events.length === 0 ? (
          <div className="plan-wrap" aria-label={t.plannedRoute}>
            <p className="plan-caption">{t.plannedCaption}</p>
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
                    {t.plannedTag}
                  </span>
                </li>
              ))}
            </ul>
          </div>
        ) : (
          <>
            <div className="flow-head flow-cols" aria-hidden="true">
              <span>{t.colTime}</span>
              <span>{t.colSess}</span>
              <span>{t.colStage}</span>
              <span>{t.colRequest}</span>
              <span>{t.colVerdict}</span>
              <span>{t.colLatency}</span>
              <span className="r">{t.colBytes}</span>
            </div>

            <div
              className="flow-list"
              id="flows"
              role="listbox"
              tabIndex={0}
              aria-label={t.eventsLabel}
            >
              {visible.map((e) => {
                const redirect = e.statusCode !== null && e.statusCode >= 300 && e.statusCode < 400;
                const denied = e.verdict === 'BLOCKED' && (e.bytesOut > 0 || redirect);
                const sent = e.verdict !== 'BLOCKED' || denied;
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
                    <span>{e.sessionId ? `#${e.sessionId}` : t.direct}</span>
                    <span className="dim">{e.flowStage}</span>
                    <span className="req" title={mask(`${e.method} ${e.host}${e.path}`)}>
                      <span className="req-primary">{denied ? t.redirectDenied : mask(cell.primary)}</span>
                      <span className="req-host">{mask(denied ? cell.primary : cell.host)}</span>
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
                        {!sent ? t.notSent : e.pending || e.latencyMs !== null ? formatLatency(latency) : '--'}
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
              <p className="empty">{t.noneWithVerdict}</p>
            )}
          </>
        )}
      </div>
    </section>
  );
}
