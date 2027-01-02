import { useState } from 'react';
import { operatorRedactor } from '../engine/redact.js';
import { DEFAULT_PAYLOAD_BUDGET_BYTES } from '@nullcontact/shared';
import type { Messages } from '../i18n/messages.js';
import type { ConsoleSnapshot, InspectorTab, PayloadTab, UiFlowEvent, UiObservation } from '../types.js';
import { Icon } from './Icons.js';

const SHADES = ['#6B7280', '#9CA3AF', '#E5E7EB', '#4B5563'];

function clock(ms: number, frac = false): string {
  return new Date(ms).toISOString().slice(11, frac ? 23 : 19);
}

interface ForensicInspectorProps {
  snap: ConsoleSnapshot;
  t: Messages;
  onTab: (tab: InspectorTab) => void;
  onPayloadTab: (tab: PayloadTab) => void;
}

export function ForensicInspector({ snap, t, onTab, onPayloadTab }: ForensicInspectorProps) {
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const copyText = async (id: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      setTimeout(() => setCopiedId((prev) => (prev === id ? null : prev)), 1800);
    } catch {
      // Clipboard blocked in headless context
    }
  };

  const mask = operatorRedactor(snap);
  const sourceLabels = {
    LOCALLY_OBSERVED: t.locallyObserved,
    SERVER_OBSERVED: t.serverObserved,
    POLICY_INTERCEPT: t.policyIntercept,
  };

  const selectedFlow = snap.events.find((e) => e.id === snap.selectedId) ?? null;
  const selectedObs = snap.observations.find((o) => o.id === snap.selectedId) ?? null;

  const renderPolicySheet = () => (
    <div className="policy-sheet">
      <h3>{t.policyTitle}</h3>
      <p>{t.policySub}</p>
      <ul className="policy-rows">
        <li><span>{t.policyTransportK}</span><strong>{t.policyTransportV}</strong></li>
        <li><span>{t.policyRedirectsK}</span><strong>{t.policyRedirectsV}</strong></li>
        <li><span>{t.policyCapK}</span><strong>{t.policyCapV}</strong></li>
        <li><span>{t.policyKeepaliveK}</span><strong>{t.policyKeepaliveV}</strong></li>
        <li><span>{t.policyImagesK}</span><strong>{t.policyImagesV}</strong></li>
      </ul>
    </div>
  );

  const renderFlow = (e: UiFlowEvent) => {
    const attempted = e.attemptedBytes ?? 0;
    const size = attempted || e.bytesOut;
    const over = size >= DEFAULT_PAYLOAD_BUDGET_BYTES;
    const timingLabels: Record<string, string> = {
      'DNS in tunnel': t.tunnelDns, 'First byte': t.firstByte, Body: t.body,
    };
    const parts = (e.breakdown ?? []).filter((p) => p[1] > 0);
    const notSent = e.verdict === 'BLOCKED' && !e.bytesOut && e.statusCode === null;
    const hasLatency = e.pending || (!notSent && e.latencyMs !== null);
    const hasBytes = attempted > 0 || e.bytesOut > 0 || e.bytesIn > 0;
    const shortId = e.id.length > 10 ? e.id.slice(0, 8) : e.id;
    const ipDisplay = e.exitIpObserved ? mask(e.exitIpObserved) : notSent ? t.notSentIp : t.none;
    const tabs: Array<[PayloadTab, string]> = [
      ['request', t.request],
      ['response', t.response],
      ...(e.sanitizedText ? [['sanitized', t.sanitized] as [PayloadTab, string]] : []),
    ];
    const currentTab: PayloadTab = tabs.some(([k]) => k === snap.payloadTab) ? snap.payloadTab : 'response';
    const payloadText = mask(currentTab === 'request'
      ? (e.requestText ?? `${e.method} https://${e.host}${e.path}`)
      : currentTab === 'sanitized'
        ? (e.sanitizedText ?? t.none)
        : e.pending
          ? t.waitingResponse
          : (e.responseText ?? (notSent ? t.noBytes : t.bodyMissing)));

    return (
      <>
        <div className="ins-badges">
          <span className={'badge ' + e.verdict}>{e.verdict}</span>
          <span className="prov">{snap.mode === 'OFFLINE_REPLAY' ? t.simulated : sourceLabels[e.evidenceSource]}</span>
          <button
            type="button"
            className="ins-id"
            title={t.copyFullId + ' ' + e.id}
            onClick={() => void copyText('id-' + e.id, e.id)}
          >
            {copiedId === 'id-' + e.id ? t.copied : shortId}
          </button>
        </div>
        <h3 className="ins-title">{e.method}</h3>
        <p className="ins-url">{mask(e.host + e.path)}</p>
        <div className={'reason ' + e.verdict}>
          <b>{mask(e.reason)}</b>
          <span>{mask(e.basis ?? t.transportObserved)}</span>
        </div>
        <dl className="facts quad">
          <div><dt>{t.protocol}</dt><dd>{e.protocol}</dd></div>
          <div><dt>{t.session}</dt><dd>{e.sessionId ? `#${e.sessionId}` : t.direct}</dd></div>
          <div><dt>{t.colStage}</dt><dd>{e.flowStage}</dd></div>
          <div><dt>{t.status}</dt><dd>{e.pending ? t.pending : (e.statusCode ?? t.none)}</dd></div>
        </dl>
        <dl className="facts joined">
          <div>
            <dt>{e.evidenceSource === 'SERVER_OBSERVED' ? t.ipServer : t.echoExit}</dt>
            <dd>{ipDisplay}</dd>
          </div>
          <div>
            <dt>{t.timeUtc}</dt>
            <dd>{clock(e.timestampMs, true)}</dd>
          </div>
        </dl>

        {hasLatency && (
          <div className="budget">
            <div className="budget-top">
              <span>{t.latency}</span>
              <span className="mono">
                {e.pending ? t.inFlight : `${(e.latencyMs ?? 0).toLocaleString('en-US')} ms`}
              </span>
            </div>
            {parts.length > 0 && (
              <>
                <div className="budget-track split">
                  {parts.map((p, idx) => (
                    <i
                      key={p[0]}
                      style={{
                        width: `${e.latencyMs ? (p[1] / e.latencyMs) * 100 : 0}%`,
                        background: SHADES[idx % SHADES.length],
                      }}
                    />
                  ))}
                </div>
                <div className="split-key">
                  {parts.map((p, idx) => (
                    <span key={p[0]}>
                      <i style={{ background: SHADES[idx % SHADES.length] }} />
                      {timingLabels[p[0]] ?? p[0]} <span className="mono">{p[1].toLocaleString('en-US')}</span>
                    </span>
                  ))}
                </div>
              </>
            )}
          </div>
        )}

        {hasBytes && (
          <div className="budget">
            <div className="budget-top">
              <span>
                {attempted
                  ? t.attempted
                  : `${t.bytes} ${e.bytesOut.toLocaleString('en-US')} / ${e.bytesIn.toLocaleString('en-US')}`}
              </span>
              <span className="mono">
                {size.toLocaleString('en-US')} / 8,192 B{over ? ', ' + t.refused : ''}
              </span>
            </div>
            <div className="budget-track">
              <div
                className={'budget-fill' + (over ? ' over' : '')}
                style={{ width: `${Math.min(100, (size / DEFAULT_PAYLOAD_BUDGET_BYTES) * 100)}%` }}
              />
            </div>
          </div>
        )}

        <div className="payload">
          <div className="payload-head" role="tablist" aria-label={t.payload}>
            {tabs.map(([k, label]) => (
              <button
                key={k}
                type="button"
                role="tab"
                aria-selected={k === currentTab}
                onClick={() => onPayloadTab(k)}
              >
                {label}
              </button>
            ))}
            <button
              type="button"
              className="copy"
              onClick={() => void copyText('flow-' + currentTab, payloadText)}
            >
              <Icon name="copy" />
              <span>{copiedId === 'flow-' + currentTab ? t.copied : t.copy}</span>
            </button>
          </div>
          <pre>{payloadText}</pre>
        </div>
      </>
    );
  };

  const renderObs = (o: UiObservation) => {
    const nym = o.mode === 'NYM_PROTECTED';
    const verdict = nym ? 'ROUTED' : 'CLEARNET';
    const displayIp = mask(o.observedIp);
    const jsonText = mask(JSON.stringify({ ...o, observedIp: displayIp }, null, 2));
    const shortId = o.id.length > 10 ? o.id.slice(0, 8) : o.id;
    return (
      <>
        <div className="ins-badges">
          <span className={'badge ' + verdict}>{verdict}</span>
          <span className="prov">{snap.mode === 'OFFLINE_REPLAY' ? t.simulated : t.serverObserved}</span>
          <button
            type="button"
            className="ins-id"
            title={t.copyFullId + ' ' + o.id}
            onClick={() => void copyText('obs-id-' + o.id, o.id)}
          >
            {copiedId === 'obs-id-' + o.id ? t.copied : shortId}
          </button>
        </div>
        <h3 className="ins-title">{o.method} {o.endpoint}</h3>
        <p className="ins-url">{t.accessLog} / {new URL(snap.honeypotOrigin).host}</p>
        <div className={'reason ' + verdict}>
          <b>{nym ? t.serverSawExit : t.serverSawOperator}</b>
          <span>
            {nym
              ? t.serverScope
              : t.serverExposure}
          </span>
        </div>
        <dl className="facts">
          <div><dt>{t.sourceIp}</dt><dd>{displayIp}</dd></div>
          <div><dt>ASN</dt><dd>{o.observedAsn ?? t.noLookup}</dd></div>
          <div><dt>{t.logTime}</dt><dd>{clock(o.timestampMs, true)}</dd></div>
          <div><dt>{t.clientSession}</dt><dd>{o.sessionId ? `#${o.sessionId}` : t.direct}</dd></div>
          <div><dt>{t.trackerHit}</dt><dd>{o.trackingPixelHit ? t.yes : t.no}</dd></div>
          <div><dt>{t.httpStatus}</dt><dd>--</dd></div>
          <div className="wide"><dt>User-Agent</dt><dd>{mask(o.userAgent || '--')}</dd></div>
        </dl>
        <div className="payload">
          <div className="payload-head">
            <span className="payload-name">{t.logEntry}</span>
            <button type="button" className="copy" onClick={() => void copyText('obs', jsonText)}>
              <Icon name="copy" /><span>{copiedId === 'obs' ? t.copied : t.copy}</span>
            </button>
          </div>
          <pre>{jsonText}</pre>
        </div>
      </>
    );
  };

  const renderCard = () => {
    const c = snap.card;
    if (!c) {
      return <p className="none">{t.noCard.replace('{id}', snap.agentId)}</p>;
    }
    return (
      <>
        <div className="ins-badges">
          <span className="prov">{t.locallyObserved}</span>
          <span className="prov-sep" aria-hidden="true">/</span>
          <span className="prov">{t.textOnly}</span>
        </div>
        <h3 className="card-name">{mask(c.name) || `${t.repAgent} #${c.agentId}`}</h3>
        <p className="card-desc">{mask(c.description)}</p>
        <div className="neutral">
          <h3><Icon name="stop" />{t.neutralized}</h3>
          <ul>
            {c.neutralizedAssets.length > 0 ? c.neutralizedAssets.map((a, i) => (
              <li key={i}>
                {a.field} -&gt; {mask(a.url)}<br />
                <em>{a.action}</em> ({a.risk}, {t.zeroSent})
              </li>
            )) : <li>{t.noAssets}</li>}
          </ul>
        </div>
        <dl className="facts">
          <div><dt>{t.agentIdLabel}</dt><dd>{c.agentId}</dd></div>
          <div><dt>{t.chain}</dt><dd>{t.testnet} {c.chainId}</dd></div>
          <div className="wide"><dt>IdentityRegistry</dt><dd>{c.registryAddress}</dd></div>
          <div className="wide"><dt>{t.owner}</dt><dd>{c.ownerAddress}</dd></div>
          <div className="wide"><dt>agentURI</dt><dd>{mask(c.tokenUri)}</dd></div>
          <div className="wide"><dt>{t.a2aEndpoint}</dt><dd>{mask(c.a2aEndpoint ?? t.none)}</dd></div>
          <div><dt>{t.redirects}</dt><dd>{c.redirectsBlocked ? `${c.redirectsBlocked} ${t.denied}` : t.noRedirects}</dd></div>
          <div><dt>{t.assets}</dt><dd>{t.assetCount.replace('{n}', String(c.neutralizedAssets.length))}</dd></div>
        </dl>
        <div className="payload">
          <div className="payload-head">
            <span className="payload-name">{t.untrustedCard}</span>
            <button type="button" className="copy" onClick={() => void copyText('card', mask(c.rawJson))}>
              <Icon name="copy" /><span>{copiedId === 'card' ? t.copied : t.copy}</span>
            </button>
          </div>
          <pre>{mask(c.rawJson)}</pre>
        </div>
      </>
    );
  };

  const renderTx = () => {
    const x = snap.tx;
    const live = snap.mode === 'LIVE_NYM';
    const receipt = live ? snap.verifiedHistoricalTx : null;
    const order: Array<typeof x.txState> = live ? ['IDLE', 'SIGNED_LOCAL'] : ['IDLE', 'SIGNED_LOCAL', 'BROADCASTING', 'UNKNOWN', 'CONFIRMED'];
    const at = order.indexOf(x.txState);
    const notes: Record<string, string> = {
      IDLE: t.txIdle,
      SIGNED_LOCAL: t.txSigned,
      BROADCASTING: t.txBroadcast,
      UNKNOWN: snap.txLog.UNKNOWN ? t.txTimeout : t.txUnknown,
      CONFIRMED: x.blockNumber ? t.txConfirmed.replace('{n}', x.blockNumber.toLocaleString('en-US')) : t.txReceiptNeeded,
    };
    return (
      <>
        <div className="ins-badges">
          <span className={'badge ' + (x.txState === 'CONFIRMED' ? 'ROUTED' : 'UNVERIFIED')} id="tx-state">
            {x.txState}
          </span>
          <span className="prov">{t.locallyObserved}</span>
        </div>
        <h3 className="ins-title">{x.methodName}</h3>
        <p className="ins-url">{live ? t.txInfo : t.repTxReplay}</p>
        <ol className="machine">
          {order.map((s, i) => {
            const seen = s === 'IDLE' || Boolean(snap.txLog[s]);
            const cls = i === at ? 'now' : i < at && seen ? 'past' : '';
            const ts = snap.txLog[s];
            return (
              <li key={s} className={cls}>
                <span className="node">
                  {(cls === 'past' || (cls === 'now' && s === 'CONFIRMED')) ? <Icon name="check" /> : cls === 'now' ? <Icon name="dot" /> : null}
                </span>
                <b>{s}</b>
                <time>{ts ? clock(ts) : ''}</time>
                <p>{notes[s]}</p>
              </li>
            );
          })}
        </ol>
        {!live && x.recoveryNote && (
          <div className="reason UNVERIFIED">
            <b>{t.txRecovery}</b>
            <span>{x.recoveryNote}</span>
          </div>
        )}
        <dl className="facts">
          <div className="wide"><dt>{t.txHash}</dt><dd>{x.precomputedHash ?? t.unsigned}</dd></div>
          <div><dt>{t.session}</dt><dd>#{x.sessionId}</dd></div>
          <div><dt>{t.repTxBlock}</dt><dd>{x.blockNumber ? x.blockNumber.toLocaleString('en-US') : t.none}</dd></div>
          <div className="wide"><dt>{t.fromBurner}</dt><dd>{x.fromAddress}</dd></div>
          <div className="wide"><dt>{t.contract}</dt><dd>{x.contractAddress}</dd></div>
          <div className="wide"><dt>{t.newUri}</dt><dd>{x.newAgentUri || t.unsigned}</dd></div>
        </dl>
        {receipt && (
          <section>
            <h3 className="ins-title">{t.repTxHistorical}</h3>
            <dl className="facts">
              <div className="wide"><dt>{t.repTxHash}</dt><dd>{receipt.hash}</dd></div>
              <div><dt>{t.repTxBlock}</dt><dd>{receipt.blockNumber.toLocaleString('en-US')}</dd></div>
              <div><dt>{t.status}</dt><dd>{receipt.status}</dd></div>
              <div><dt>{t.session}</dt><dd>#{receipt.sessionId}</dd></div>
              <div><dt>{t.verifiedAt}</dt><dd>{clock(receipt.verifiedAtMs, true)}</dd></div>
            </dl>
          </section>
        )}
        {snap.rawTx && (
          <div className="payload">
            <div className="payload-head">
              <span className="payload-name">{t.signedRaw}</span>
              <button type="button" className="copy" onClick={() => void copyText('rawtx', snap.rawTx ?? '')}>
                <Icon name="copy" /><span>{copiedId === 'rawtx' ? t.copied : t.copy}</span>
              </button>
            </div>
            <pre>{snap.rawTx}</pre>
          </div>
        )}
      </>
    );
  };

  return (
    <aside className="panel inspector" aria-label={t.inspector}>
      <div className="ins-tabs" role="tablist" aria-label={t.inspector}>
        <button type="button" role="tab" aria-selected={snap.inspectorTab === 'request'} onClick={() => onTab('request')}>
          {t.insTabReq}
        </button>
        <button type="button" role="tab" aria-selected={snap.inspectorTab === 'card'} onClick={() => onTab('card')}>
          {t.insTabCard} <span className="mono">{snap.card ? `#${snap.card.agentId}` : ''}</span>
        </button>
        <button type="button" role="tab" aria-selected={snap.inspectorTab === 'tx'} onClick={() => onTab('tx')}>
          {t.insTabTx} <span className="mono">{snap.tx.txState}</span>
        </button>
      </div>
      <div className="ins-body scrolls" role="tabpanel" tabIndex={0}>
        {snap.inspectorTab === 'card'
          ? renderCard()
          : snap.inspectorTab === 'tx'
            ? renderTx()
            : selectedFlow
              ? renderFlow(selectedFlow)
              : selectedObs
                ? renderObs(selectedObs)
                : renderPolicySheet()}
      </div>
    </aside>
  );
}
