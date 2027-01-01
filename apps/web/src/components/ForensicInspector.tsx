import { useState } from 'react';
import { DEFAULT_PAYLOAD_BUDGET_BYTES, redactIp } from '@nullcontact/shared';
import type { ConsoleSnapshot, InspectorTab, PayloadTab, UiFlowEvent, UiObservation } from '../types.js';
import { Icon } from './Icons.js';

const SOURCE_LABELS: Record<UiFlowEvent['evidenceSource'], string> = {
  LOCALLY_OBSERVED: 'Locally observed',
  SERVER_OBSERVED: 'Server observed',
  POLICY_INTERCEPT: 'Policy intercept',
};

const SHADES = ['#6B7280', '#9CA3AF', '#E5E7EB', '#4B5563'];

function clock(ms: number, frac = false): string {
  return new Date(ms).toISOString().slice(11, frac ? 23 : 19);
}

interface ForensicInspectorProps {
  snap: ConsoleSnapshot;
  onTab: (tab: InspectorTab) => void;
  onPayloadTab: (tab: PayloadTab) => void;
}

export function ForensicInspector({ snap, onTab, onPayloadTab }: ForensicInspectorProps) {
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

  const maybeRedact = (ip: string | null, isClearnet: boolean): string => {
    if (!ip) return 'none';
    return snap.redact && isClearnet ? redactIp(ip) : ip;
  };

  const selectedFlow = snap.events.find((e) => e.id === snap.selectedId) ?? null;
  const selectedObs = snap.observations.find((o) => o.id === snap.selectedId) ?? null;

  const renderPolicySheet = () => (
    <div className="policy-sheet">
      <h3>Egress policy</h3>
      <p>
        Enforced fail-closed before every outbound call. Select any request once the
        tunnel runs to inspect timing, payloads, and exit evidence.
      </p>
      <ul className="policy-rows">
        <li><span>Transport</span><strong>Nym only, no fallback</strong></li>
        <li><span>Redirects</span><strong>Denied (manual + error)</strong></li>
        <li><span>Upload cap (#7569)</span><strong>&lt; 8,192 B head + body</strong></li>
        <li><span>Keepalive (#7558)</span><strong>30 s, liveness only</strong></li>
        <li><span>Remote images</span><strong>Never loaded (text + CSP)</strong></li>
      </ul>
    </div>
  );

  const renderFlow = (e: UiFlowEvent) => {
    const attempted = e.attemptedBytes ?? 0;
    const size = attempted || e.bytesOut;
    const over = size >= DEFAULT_PAYLOAD_BUDGET_BYTES;
    const parts = (e.breakdown ?? []).filter((p) => p[1] > 0);
    const hasLatency = e.pending || (e.verdict !== 'BLOCKED' && e.latencyMs !== null);
    const hasBytes = attempted > 0 || e.bytesOut > 0 || e.bytesIn > 0;
    const shortId = e.id.length > 10 ? e.id.slice(0, 8) : e.id;
    const ipDisplay = e.exitIpObserved
      ? maybeRedact(e.exitIpObserved, e.verdict === 'CLEARNET')
      : e.verdict === 'BLOCKED'
        ? 'none, not sent'
        : 'none';
    const tabs: Array<[PayloadTab, string]> = [
      ['request', 'Request'],
      ['response', 'Response'],
      ...(e.sanitizedText ? [['sanitized', 'Sanitized JSON'] as [PayloadTab, string]] : []),
    ];
    const currentTab: PayloadTab = tabs.some(([k]) => k === snap.payloadTab) ? snap.payloadTab : 'response';
    const payloadText = currentTab === 'request'
      ? (e.requestText ?? `${e.method} https://${e.host}${e.path}`)
      : currentTab === 'sanitized'
        ? (e.sanitizedText ?? 'None.')
        : e.pending
          ? 'Waiting for response...'
          : (e.responseText ?? (e.verdict === 'BLOCKED' ? 'None. 0 bytes sent.' : 'Body not retained.'));

    return (
      <>
        <div className="ins-badges">
          <span className={'badge ' + e.verdict}>{e.verdict}</span>
          <span className="prov">{SOURCE_LABELS[e.evidenceSource]}</span>
          <button
            type="button"
            className="ins-id"
            title={'Click to copy full ID: ' + e.id}
            onClick={() => void copyText('id-' + e.id, e.id)}
          >
            {copiedId === 'id-' + e.id ? 'copied' : shortId}
          </button>
        </div>
        <h3 className="ins-title">{e.method}</h3>
        <p className="ins-url">{e.host}{e.path}</p>
        <div className={'reason ' + e.verdict}>
          <b>{e.reason}</b>
          <span>{e.basis ?? 'Observed by NullContact transport.'}</span>
        </div>
        <dl className="facts quad">
          <div><dt>Protocol</dt><dd>{e.protocol}</dd></div>
          <div><dt>Session</dt><dd>{e.sessionId ? `#${e.sessionId}` : 'direct'}</dd></div>
          <div><dt>Stage</dt><dd>{e.flowStage}</dd></div>
          <div><dt>Status</dt><dd>{e.pending ? 'waiting' : (e.statusCode ?? 'none')}</dd></div>
        </dl>
        <dl className="facts joined">
          <div>
            <dt>{e.evidenceSource === 'SERVER_OBSERVED' ? 'Source IP (server)' : 'Exit IP (echo check)'}</dt>
            <dd>{ipDisplay}</dd>
          </div>
          <div>
            <dt>Time (UTC)</dt>
            <dd>{clock(e.timestampMs, true)}</dd>
          </div>
        </dl>

        {hasLatency && (
          <div className="budget">
            <div className="budget-top">
              <span>Latency</span>
              <span className="mono">
                {e.pending ? 'in flight' : `${(e.latencyMs ?? 0).toLocaleString('en-US')} ms`}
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
                      {p[0]} <span className="mono">{p[1].toLocaleString('en-US')}</span>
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
                  ? 'Attempted upload, 0 B sent'
                  : `Bytes out / in ${e.bytesOut.toLocaleString('en-US')} / ${e.bytesIn.toLocaleString('en-US')}`}
              </span>
              <span className="mono">
                {size.toLocaleString('en-US')} of 8,192 B{over ? ', refused' : ''}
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
          <div className="payload-head" role="tablist" aria-label="Payload">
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
              <span>{copiedId === 'flow-' + currentTab ? 'Copied' : 'Copy'}</span>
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
    const displayIp = maybeRedact(o.observedIp, !nym);
    const jsonText = JSON.stringify({ ...o, observedIp: displayIp }, null, 2);
    const shortId = o.id.length > 10 ? o.id.slice(0, 8) : o.id;
    return (
      <>
        <div className="ins-badges">
          <span className={'badge ' + verdict}>{verdict}</span>
          <span className="prov">Server observed</span>
          <button
            type="button"
            className="ins-id"
            title={'Click to copy full ID: ' + o.id}
            onClick={() => void copyText('obs-id-' + o.id, o.id)}
          >
            {copiedId === 'obs-id-' + o.id ? 'copied' : shortId}
          </button>
        </div>
        <h3 className="ins-title">{o.method} {o.endpoint}</h3>
        <p className="ins-url">Access log of {new URL(snap.honeypotOrigin).host}</p>
        <div className={'reason ' + verdict}>
          <b>{nym ? 'Server logged the Nym exit IP' : 'Server logged the operator IP'}</b>
          <span>
            {nym
              ? 'Operator IP hidden behind 3-hop Sphinx mixnet. User-Agent is mix-fetch default.'
              : 'Any stranger who registers an ERC-8004 agent can harvest this on first contact.'}
          </span>
        </div>
        <dl className="facts">
          <div><dt>Observed source IP</dt><dd>{displayIp}</dd></div>
          <div><dt>ASN</dt><dd>{o.observedAsn ?? 'not looked up'}</dd></div>
          <div><dt>Log time (UTC)</dt><dd>{clock(o.timestampMs, true)}</dd></div>
          <div><dt>Client session</dt><dd>{o.sessionId ? `#${o.sessionId}` : 'direct'}</dd></div>
          <div><dt>Tracking pixel hit</dt><dd>{o.trackingPixelHit ? 'yes' : 'no'}</dd></div>
          <div><dt>HTTP status</dt><dd>200</dd></div>
          <div className="wide"><dt>User-Agent</dt><dd>{o.userAgent}</dd></div>
        </dl>
        <div className="payload">
          <div className="payload-head">
            <span className="payload-name">Log entry</span>
            <button type="button" className="copy" onClick={() => void copyText('obs', jsonText)}>
              <Icon name="copy" /><span>{copiedId === 'obs' ? 'Copied' : 'Copy'}</span>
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
      return <p className="none">No agent inspected yet. Run step 1 to read ERC-8004 Agent #{snap.agentId} and sanitize its agentURI.</p>;
    }
    return (
      <>
        <div className="ins-badges">
          <span className="prov">Locally observed</span>
          <span className="prov-sep" aria-hidden="true">/</span>
          <span className="prov">Text only</span>
        </div>
        <h3 className="card-name">{c.name || `Agent #${c.agentId}`}</h3>
        <p className="card-desc">{c.description}</p>
        <div className="neutral">
          <h3><Icon name="stop" />Neutralized Untrusted Assets</h3>
          <ul>
            {c.neutralizedAssets.length > 0 ? c.neutralizedAssets.map((a, i) => (
              <li key={i}>
                {a.field} -&gt; {a.url}<br />
                <em>{a.action}</em> ({a.risk}, 0 bytes sent)
              </li>
            )) : <li>No external image or tracking pixel URLs detected.</li>}
          </ul>
        </div>
        <dl className="facts">
          <div><dt>Agent ID</dt><dd>{c.agentId}</dd></div>
          <div><dt>Chain</dt><dd>BSC Testnet {c.chainId}</dd></div>
          <div className="wide"><dt>IdentityRegistry</dt><dd>{c.registryAddress}</dd></div>
          <div className="wide"><dt>Owner</dt><dd>{c.ownerAddress}</dd></div>
          <div className="wide"><dt>agentURI</dt><dd>{c.tokenUri}</dd></div>
          <div className="wide"><dt>A2A endpoint</dt><dd>{c.a2aEndpoint ?? 'none'}</dd></div>
          <div><dt>Redirects</dt><dd>{c.redirectsBlocked ? `${c.redirectsBlocked} denied` : 'denied, none seen'}</dd></div>
          <div><dt>External assets</dt><dd>{c.neutralizedAssets.length} neutralized</dd></div>
        </dl>
        <div className="payload">
          <div className="payload-head">
            <span className="payload-name">Untrusted registration file</span>
            <button type="button" className="copy" onClick={() => void copyText('card', c.rawJson)}>
              <Icon name="copy" /><span>{copiedId === 'card' ? 'Copied' : 'Copy'}</span>
            </button>
          </div>
          <pre>{c.rawJson}</pre>
        </div>
      </>
    );
  };

  const renderTx = () => {
    const x = snap.tx;
    const order: Array<typeof x.txState> = ['IDLE', 'SIGNED_LOCAL', 'BROADCASTING', 'UNKNOWN', 'CONFIRMED'];
    const at = order.indexOf(x.txState);
    const notes: Record<string, string> = {
      IDLE: 'Nothing signed.',
      SIGNED_LOCAL: 'Burner key signs in memory with viem. Hash is known before broadcast.',
      BROADCASTING: 'eth_sendRawTransaction through Nym.',
      UNKNOWN: snap.txLog.UNKNOWN ? 'Timed out. Not signed again, not sent again.' : 'Entered only after a timeout.',
      CONFIRMED: x.blockNumber ? `Receipt verified in block ${x.blockNumber.toLocaleString('en-US')}.` : 'Needs a receipt for the original hash.',
    };
    return (
      <>
        <div className="ins-badges">
          <span className={'badge ' + (x.txState === 'CONFIRMED' ? 'ROUTED' : 'UNVERIFIED')} id="tx-state">
            {x.txState}
          </span>
          <span className="prov">Locally observed</span>
        </div>
        <h3 className="ins-title">{x.methodName}</h3>
        <p className="ins-url">Signed locally in memory. Zero MetaMask RPC leak.</p>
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
        {x.recoveryNote && (
          <div className="reason UNVERIFIED">
            <b>Recovery note</b>
            <span>{x.recoveryNote}</span>
          </div>
        )}
        <dl className="facts">
          <div className="wide"><dt>Precomputed tx hash</dt><dd>{x.precomputedHash ?? 'not signed yet'}</dd></div>
          <div><dt>Session</dt><dd>#{x.sessionId}</dd></div>
          <div><dt>Block</dt><dd>{x.blockNumber ? x.blockNumber.toLocaleString('en-US') : 'none'}</dd></div>
          <div className="wide"><dt>From (burner)</dt><dd>{x.fromAddress}</dd></div>
          <div className="wide"><dt>Contract</dt><dd>{x.contractAddress}</dd></div>
          <div className="wide"><dt>New agentURI</dt><dd>{x.newAgentUri || 'not signed yet'}</dd></div>
        </dl>
        {snap.rawTx && (
          <div className="payload">
            <div className="payload-head">
              <span className="payload-name">Signed raw transaction</span>
              <button type="button" className="copy" onClick={() => void copyText('rawtx', snap.rawTx ?? '')}>
                <Icon name="copy" /><span>{copiedId === 'rawtx' ? 'Copied' : 'Copy'}</span>
              </button>
            </div>
            <pre>{snap.rawTx}</pre>
          </div>
        )}
      </>
    );
  };

  return (
    <aside className="panel inspector" aria-label="Forensic request inspector">
      <div className="ins-tabs" role="tablist" aria-label="Inspector">
        <button type="button" role="tab" aria-selected={snap.inspectorTab === 'request'} onClick={() => onTab('request')}>
          Request
        </button>
        <button type="button" role="tab" aria-selected={snap.inspectorTab === 'card'} onClick={() => onTab('card')}>
          Agent card <span className="mono">{snap.card ? `#${snap.card.agentId}` : ''}</span>
        </button>
        <button type="button" role="tab" aria-selected={snap.inspectorTab === 'tx'} onClick={() => onTab('tx')}>
          Tx <span className="mono">{snap.tx.txState}</span>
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
