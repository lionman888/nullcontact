import { redactIp } from '@nullcontact/shared';
import type { ConsoleSnapshot, UiObservation } from '../types.js';
import { Icon } from './Icons.js';

function clock(ms: number): string {
  return new Date(ms).toISOString().slice(11, 19);
}

function compactUa(ua: string): string {
  return ua
    .replace('Mozilla/5.0 ', '')
    .replace('AppleWebKit/537.36 (KHTML, like Gecko) ', '')
    .replace(' Safari/537.36', '')
    .slice(0, 56);
}

interface HostileServerHeroProps {
  snap: ConsoleSnapshot;
  onSelectObs: (id: string) => void;
  onRunDemo: () => void;
  onReset: () => void;
}

export function HostileServerHero({ snap, onSelectObs, onRunDemo, onReset }: HostileServerHeroProps) {
  const host = new URL(snap.honeypotOrigin).host;
  const log = (mode: 'DIRECT_BASELINE' | 'NYM_PROTECTED', ep?: UiObservation['endpoint']) =>
    snap.observations.filter((o) => o.mode === mode && (!ep || o.endpoint === ep));
  const last = (mode: 'DIRECT_BASELINE' | 'NYM_PROTECTED', ep?: UiObservation['endpoint']) => {
    const arr = log(mode, ep);
    return arr[arr.length - 1];
  };

  const directCard = last('DIRECT_BASELINE', '/agent-card.json');
  const directPixel = last('DIRECT_BASELINE', '/pixel.png');
  const nymLast = last('NYM_PROTECTED');
  const nymCard = last('NYM_PROTECTED', '/agent-card.json');
  const nymA2a = last('NYM_PROTECTED', '/a2a');
  const nymPixelHits = log('NYM_PROTECTED', '/pixel.png').length;
  const pixelBlockedLocally = snap.events.some(
    (e) => e.probe === 'pixel' || e.method === 'IMG_BLOCKED' || e.method === 'IMG_PIXEL_BLOCKED',
  );
  // Strict evidence rule: only claim server-confirmed 0 pixel hits when the server log
  // actually recorded this run's Nym card request (or A2A) with 0 pixel hits.
  const serverConfirmedZeroPixels = Boolean((nymCard || nymA2a) && nymPixelHits === 0);

  const directIpRaw = snap.directEchoIp ?? directCard?.observedIp ?? null;
  const directIpDisplay = directIpRaw
    ? (snap.redact ? redactIp(directIpRaw) : directIpRaw)
    : null;
  const directAsn = snap.directEchoAsn ?? directCard?.observedAsn;

  const nymIpRaw = nymLast?.observedIp ?? snap.nymEchoIp ?? snap.tunnel.exitIp ?? null;
  const nymAsn = nymLast?.observedAsn
    ? `${nymLast.observedAsn}${snap.nymEchoCountry ? ' ' + snap.nymEchoCountry : ''}, Nym exit`
    : nymIpRaw
      ? `Nym exit${snap.tunnel.exitCountry ? ' ' + snap.tunnel.exitCountry : ''}`
      : 'Run step 1';

  const renderRow = (opts: {
    key: string;
    obs?: UiObservation;
    label: string;
    code: string | number;
    note: string;
    tone?: 'hit' | 'waiting' | '';
  }) => {
    if (opts.obs) {
      const obs = opts.obs;
      return (
        <li key={opts.key}>
          <button
            type="button"
            className={'entry ' + (opts.tone ?? '')}
            aria-pressed={snap.selectedId === obs.id}
            onClick={() => onSelectObs(obs.id)}
          >
            <span className="t">{clock(obs.timestampMs)}</span>
            <span>{opts.label}</span>
            <span className="code">{opts.code}</span>
            <span className="note">{opts.note}</span>
          </button>
        </li>
      );
    }
    return (
      <li key={opts.key}>
        <div className={'entry ' + (opts.tone ?? '')}>
          <span className="t">--:--:--</span>
          <span>{opts.label}</span>
          <span className="code">{opts.code}</span>
          <span className="note">{opts.note}</span>
        </div>
      </li>
    );
  };

  return (
    <section className="panel" id="hero" aria-labelledby="hero-title">
      <div className="panel-head">
        <h2 id="hero-title">What the Hostile Agent Server Saw</h2>
        <span className="prov"><Icon name="eye" />Server observed</span>
        <span className="mono" style={{ fontSize: '11px', color: 'var(--ink-3)' }}>
          {host} / Agent #{snap.agentId}
        </span>
        <div className="spacer" />
        <button
          type="button"
          className="btn primary"
          id="btn-demo"
          disabled={Boolean(snap.busy)}
          onClick={onRunDemo}
        >
          <Icon name="play" />
          <span>{snap.busy === 'demo' ? 'Demo running' : 'Run full demo'}</span>
          <kbd>D</kbd>
        </button>
        <button type="button" className="btn" id="btn-reset" onClick={onReset}>
          <Icon name="reset" />
          Reset
          <kbd>R</kbd>
        </button>
      </div>

      <div className="panes">
        <div className="pane">
          <div className="pane-id">
            <div className="pane-name">
              <h3>Direct baseline</h3>
              {directIpDisplay && <span className="badge CLEARNET">CLEARNET</span>}
            </div>
            {directIpDisplay ? (
              <>
                <div className="seen-ip">{directIpDisplay}</div>
                <div className="seen-as">
                  {directAsn ? `${snap.redact ? 'AS[redacted]' : directAsn}, ` : ''}operator IP
                </div>
                <div className="seen-ua" title={snap.directUserAgent}>
                  UA {compactUa(snap.directUserAgent)}
                </div>
              </>
            ) : (
              <>
                <div className="seen-ip idle">Not run yet</div>
                <div className="seen-as">Control run with Mixnet off</div>
              </>
            )}
          </div>
          <div>
            <ul className="access">
              {renderRow({
                key: 'd-card',
                obs: directCard,
                label: 'GET /agent-card.json',
                code: directCard ? 200 : '--',
                note: directCard ? 'Real IP logged' : 'Run full demo to capture',
                tone: directCard ? '' : 'waiting',
              })}
              {renderRow({
                key: 'd-pixel',
                obs: directPixel,
                label: 'GET /pixel.png',
                code: directPixel ? 200 : '--',
                note: directPixel ? 'Pixel served' : 'Not run yet',
                tone: directPixel ? 'hit' : 'waiting',
              })}
              {renderRow({
                key: 'd-a2a',
                label: 'POST /a2a',
                code: '--',
                note: 'Not in baseline run',
                tone: 'waiting',
              })}
            </ul>
            <div className="pane-foot">
              {directPixel ? (
                <span className="outcome exposed">
                  <Icon name="eye" />TRACKING PIXEL HIT - OPERATOR IP EXPOSED
                </span>
              ) : (
                <span className="outcome">
                  <Icon name="dot" />Awaiting direct baseline comparison
                </span>
              )}
            </div>
          </div>
        </div>

        <div className="pane">
          <div className="pane-id">
            <div className="pane-name">
              <h3>NullContact via Nym</h3>
              {nymIpRaw && <span className="badge ROUTED">ROUTED</span>}
            </div>
            {nymIpRaw ? (
              <>
                <div className="seen-ip">{nymIpRaw}</div>
                <div className="seen-as">{nymAsn}</div>
                <div className="seen-ua">UA (X11; Linux x86_64) mix-fetch 3.1.2</div>
              </>
            ) : (
              <>
                <div className="seen-ip idle">No request yet</div>
                <div className="seen-as">Run step 1 to bootstrap Nym</div>
              </>
            )}
          </div>
          <div>
            <ul className="access">
              {renderRow({
                key: 'n-card',
                obs: nymCard,
                label: 'GET /agent-card.json',
                code: nymCard ? 200 : '--',
                note: nymCard ? 'Exit IP logged' : 'Waiting for step 1',
                tone: nymCard ? '' : 'waiting',
              })}
              {renderRow({
                key: 'n-pixel',
                label: nymPixelHits > 0 ? 'GET /pixel.png' : 'No pixel request',
                code: nymPixelHits > 0 ? `${nymPixelHits} hits` : '--',
                note: nymPixelHits > 0
                  ? 'UNEXPECTED PIXEL HIT'
                  : serverConfirmedZeroPixels
                    ? '0 in server log'
                    : pixelBlockedLocally
                      ? 'Blocked locally'
                      : 'Waiting for step 1',
                tone: nymPixelHits > 0 ? 'hit' : serverConfirmedZeroPixels ? '' : 'waiting',
              })}
              {renderRow({
                key: 'n-a2a',
                obs: nymA2a,
                label: 'POST /a2a',
                code: nymA2a ? 200 : '--',
                note: nymA2a ? `Via Nym exit #${nymA2a.sessionId}` : 'Waiting for step 2',
                tone: nymA2a ? '' : 'waiting',
              })}
            </ul>
            <div className="pane-foot">
              {serverConfirmedZeroPixels ? (
                <span className="outcome safe">
                  <Icon name="shield" />PIXEL 0 HITS - VERIFIED IN SERVER LOG
                </span>
              ) : pixelBlockedLocally ? (
                <span className="outcome">
                  <Icon name="dot" />Neutralized locally; server log not received yet
                </span>
              ) : (
                <span className="outcome">
                  <Icon name="dot" />Nothing requested through Nym yet
                </span>
              )}
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
