import { observationKey } from '../engine/observations.js';
import { operatorRedactor } from '../engine/redact.js';
import type { Messages } from '../i18n/messages.js';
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
  t: Messages;
  onSelectObs: (id: string) => void;
  onRunDemo: () => void;
  onReset: () => void;
}

export function HostileServerHero({ snap, t, onSelectObs, onRunDemo, onReset }: HostileServerHeroProps) {
  const host = new URL(snap.honeypotOrigin).host;
  const replay = snap.mode === 'OFFLINE_REPLAY';
  const direct = snap.observations.filter(o => o.sessionId === 0 && (replay || o.runId === snap.directRunId));
  const protectedRows = snap.observations.filter(o => o.sessionId > 0);
  const directCard = direct.findLast(o => o.endpoint === '/agent-card.json');
  const directPixel = direct.findLast(o => o.endpoint === '/pixel.png');
  const nymLast = protectedRows.at(-1);
  const nymCard = protectedRows.findLast(o => o.endpoint === '/agent-card.json');
  const nymA2a = protectedRows.findLast(o => o.endpoint === '/a2a');
  const nymPixels = protectedRows.filter(o => o.endpoint === '/pixel.png' || o.trackingPixelHit);
  const nymPixelHits = nymPixels.length;
  const pixelBlockedLocally = snap.events.some(
    (e) => e.verdict === 'BLOCKED' && e.probe === 'pixel' && !e.probeFailed,
  );
  // A successful poll without a matching card cannot establish pixel coverage.
  const matchedCard = nymCard?.method === 'GET' &&
    (replay || (snap.observerStatus === 'OK' && nymCard.runId && snap.observerCardRunId === nymCard.runId));
  const serverConfirmedZeroPixels = nymPixelHits === 0 && matchedCard;

  const mask = operatorRedactor(snap);
  const directIpDisplay = mask(snap.directEchoIp ?? directCard?.observedIp ?? '');
  const directAsn = snap.directEchoAsn ?? directCard?.observedAsn;
  const directUa = mask(directCard?.userAgent || snap.directUserAgent || '--');
  const active = snap.tunnel.phase === 'READY';
  const exit = active ? snap.tunnel.exitIp ?? snap.nymEchoIp : null;
  const country = snap.tunnel.exitIp ? snap.tunnel.exitCountry : snap.nymEchoCountry;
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
            aria-pressed={snap.selectedId === observationKey(obs)}
            onClick={() => onSelectObs(observationKey(obs))}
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
        <h2 id="hero-title">{t.heroTitle}</h2>
        {(replay || snap.observations.length > 0) && (
          <span className="prov"><Icon name="eye" />{replay ? t.simulated : t.serverObserved}</span>
        )}
        {snap.observerStatus === 'UNAVAILABLE' && <span role="status" className="outcome exposed">{t.observerUnavailable}</span>}
        <span className="mono" style={{ fontSize: '11px', color: 'var(--ink-3)' }}>
          {host} / {t.repAgent} #{snap.agentId}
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
          <span>{snap.busy === 'demo' ? t.demoRunning : replay ? t.runReplayDemo : t.runFullDemo}</span>
          <kbd>D</kbd>
        </button>
        <button type="button" className="btn" id="btn-reset" onClick={onReset}>
          <Icon name="reset" />
          {t.reset}
          <kbd>R</kbd>
        </button>
      </div>

      <div className="panes">
        <div className="pane">
          <div className="pane-id">
            <div className="pane-name">
              <h3>{t.directBaseline}</h3>
              {directIpDisplay && <span className="badge CLEARNET">CLEARNET</span>}
            </div>
            {directIpDisplay ? (
              <>
                <div className="seen-ip">{directIpDisplay}</div>
                <div className="seen-as">
                  {directAsn ? `${snap.redact ? 'AS[' + t.redacted + ']' : directAsn}, ` : ''}{t.operatorIp}
                </div>
                <div className="seen-ua" title={directUa}>
                  UA {compactUa(directUa)}
                </div>
              </>
            ) : (
              <>
                <div className="seen-ip idle">{t.notRunYet}</div>
                <div className="seen-as">{t.controlOff}</div>
              </>
            )}
          </div>
          <div>
            <ul className="access">
              {renderRow({
                key: 'd-card',
                obs: directCard,
                label: 'GET /agent-card.json',
                code: '--',
                note: directCard ? t.loggedIp : t.runToCapture,
                tone: directCard ? '' : 'waiting',
              })}
              {renderRow({
                key: 'd-pixel',
                obs: directPixel,
                label: 'GET /pixel.png',
                code: '--',
                note: directPixel ? t.pixelServed : t.notRunYet,
                tone: directPixel ? 'hit' : 'waiting',
              })}
              {renderRow({
                key: 'd-a2a',
                label: 'POST /a2a',
                code: '--',
                note: t.notBaseline,
                tone: 'waiting',
              })}
            </ul>
            <div className="pane-foot">
              {directPixel ? (
                <span className="outcome exposed">
                  <Icon name="eye" />{replay ? t.replayExposed : t.exposedBanner}
                </span>
              ) : (
                <span className="outcome">
                  <Icon name="dot" />{snap.directObserverStatus === 'UNAVAILABLE' ? t.observerUnavailable : t.awaitingDirect}
                </span>
              )}
            </div>
          </div>
        </div>

        <div className="pane">
          <div className="pane-id">
            <div className="pane-name">
              <h3>{t.nymVia}</h3>
              {exit && <span className="badge ROUTED">ROUTED</span>}
            </div>
            {exit ? (
              <>
                <div className="seen-ip">{mask(exit)}</div>
                <div className="seen-as">{t.activeExit} #{snap.tunnel.sessionId} {country ?? ''}</div>
              </>
            ) : (
              <div className="seen-ip idle">{active ? t.pending : t.noRequestYet}</div>
            )}
            {nymLast ? (
              <>
                <div className="seen-as">{t.lastObserved} #{nymLast.sessionId} / {mask(nymLast.observedIp)}</div>
                <div className="seen-ua">UA {compactUa(mask(nymLast.userAgent || '--'))}</div>
              </>
            ) : !active && <div className="seen-as">{t.runStep1}</div>}
          </div>
          <div>
            <ul className="access">
              {renderRow({
                key: 'n-card',
                obs: nymCard,
                label: 'GET /agent-card.json',
                code: nymCard ? '#' + nymCard.sessionId : '--',
                note: nymCard ? t.loggedExit : t.waitingOne,
                tone: nymCard ? '' : 'waiting',
              })}
              {renderRow({
                key: 'n-pixel',
                obs: nymPixels.at(-1),
                label: 'GET /pixel.png',
                code: nymPixelHits > 0 ? t.pixelHits.replace('{count}', String(nymPixelHits)) : '--',
                note: nymPixelHits > 0
                  ? t.unexpectedPixel
                  : serverConfirmedZeroPixels
                    ? t.zeroInLog
                    : pixelBlockedLocally
                      ? t.localBlock
                      : t.waitingOne,
                tone: nymPixelHits > 0 ? 'hit' : serverConfirmedZeroPixels ? '' : 'waiting',
              })}
              {renderRow({
                key: 'n-a2a',
                obs: nymA2a,
                label: 'POST /a2a',
                code: nymA2a ? '#' + nymA2a.sessionId : '--',
                note: nymA2a ? t.loggedExit : t.waitingTwo,
                tone: nymA2a ? '' : 'waiting',
              })}
            </ul>
            <div className="pane-foot">
              {nymPixelHits > 0 ? (
                <span className="outcome exposed"><Icon name="eye" />{t.unexpectedPixel}</span>
              ) : serverConfirmedZeroPixels ? (
                <span className="outcome safe">
                  <Icon name="shield" />{replay ? t.replayZero : t.safeBanner} #{nymCard?.sessionId}
                </span>
              ) : pixelBlockedLocally ? (
                <span className="outcome">
                  <Icon name="dot" />{t.localNeutralized}
                </span>
              ) : (
                <span className="outcome">
                  <Icon name="dot" />{t.nothingNym}
                </span>
              )}
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
