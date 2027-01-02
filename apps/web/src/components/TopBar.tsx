import { operatorRedactor } from '../engine/redact.js';
import type { TunnelPhase } from '@nullcontact/shared';
import type { Lang, Messages } from '../i18n/messages.js';
import type { AppMode, ConsoleSnapshot, ViewTab } from '../types.js';

const PHASE_LOOK: Record<TunnelPhase, string> = {
  IDLE: 'UNVERIFIED',
  BOOTSTRAPPING: 'UNVERIFIED',
  READY: 'ROUTED',
  ROTATING: 'UNVERIFIED',
  DEGRADED: 'CLEARNET',
  FAILED: 'BLOCKED',
};

interface TopBarProps {
  snap: ConsoleSnapshot;
  t: Messages;
  lang: Lang;
  guideOpen: boolean;
  onView: (view: ViewTab) => void;
  onMode: (mode: AppMode) => void;
  onLang: (lang: Lang) => void;
  onToggleGuide: () => void;
}

export function TopBar({
  snap,
  t,
  lang,
  guideOpen,
  onView,
  onMode,
  onLang,
  onToggleGuide,
}: TopBarProps) {
  const { tunnel, view, mode, busy } = snap;
  const mask = operatorRedactor(snap);
  const isIdle = tunnel.phase === 'IDLE' && tunnel.sessionId === 0;

  return (
    <header className="topbar">
      <div className="brand">
        <img
          className="brand-logo"
          src="/brand/nullcontact-logo-white.png"
          alt="NullContact"
          width={131}
          height={16}
        />
        <h1 className="visually-hidden">NullContact</h1>
        <span className="brand-divider" aria-hidden="true" />
        <span className="brand-chain">BSC 97 / ERC-8004</span>
      </div>

      <div className="views" role="tablist" aria-label={t.viewLabel}>
        <button
          id="tab-console"
          type="button"
          role="tab"
          aria-selected={view === 'console'}
          onClick={() => onView('console')}
        >
          {t.tabConsole}
        </button>
        <button
          id="tab-report"
          type="button"
          role="tab"
          aria-selected={view === 'report'}
          onClick={() => onView('report')}
        >
          {t.tabReport}
        </button>
      </div>

      <div className="mode-switch" role="group" aria-label={t.modeLabel}>
        <button
          type="button"
          aria-pressed={mode === 'LIVE_NYM'}
          disabled={Boolean(busy) && busy !== 'reset'}
          onClick={() => onMode('LIVE_NYM')}
          title={t.modeLiveTitle}
        >
          {t.modeLive}
        </button>
        <button
          type="button"
          aria-pressed={mode === 'OFFLINE_REPLAY'}
          disabled={Boolean(busy) && busy !== 'reset'}
          onClick={() => onMode('OFFLINE_REPLAY')}
          title={t.modeReplayTitle}
        >
          {t.modeReplay}
        </button>
      </div>

      <button
        type="button"
        id="btn-guide"
        className="guide-trigger"
        aria-expanded={guideOpen}
        onClick={onToggleGuide}
      >
        <span>{t.guideBtn}</span>
        <kbd>G</kbd>
      </button>

      <div className="mode-switch lang-switch" role="group" aria-label={t.languageLabel}>
        <button
          type="button"
          id="btn-lang-en"
          aria-pressed={lang === 'en'}
          onClick={() => onLang('en')}
        >
          {t.languageEn}
        </button>
        <button
          type="button"
          id="btn-lang-zh"
          aria-pressed={lang === 'zh'}
          onClick={() => onLang('zh')}
        >
          {t.languageZh}
        </button>
      </div>

      {isIdle ? (
        <div className="tunnel">
          <div className="tunnel-idle">
            <span className="badge phase UNVERIFIED" id="phase">{t.phaseIDLE}</span>
            <span>{t.tunnelIdle}</span>
          </div>
        </div>
      ) : (
        <dl className="tunnel" aria-label={t.tunnelLabel}>
          <div>
            <dt className="visually-hidden">{t.phaseLabel}</dt>
            <dd style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
              <span className={'badge phase ' + PHASE_LOOK[tunnel.phase]} id="phase">
                {t[`phase${tunnel.phase}`]}
              </span>
              {mode === 'OFFLINE_REPLAY' && (
                <span className="badge UNVERIFIED" title={t.modeReplayTitle}>
                  {t.simulated}
                </span>
              )}
            </dd>
          </div>
          <div title={t.sessionHint}>
            <dt>{t.session}</dt>
            <dd style={{ minWidth: 32 }}>#{tunnel.sessionId}</dd>
          </div>
          {tunnel.entryGateway && (
            <div title={t.gatewayHint}>
              <dt>{t.gateway}</dt>
              <dd style={{ minWidth: 74 }}>{tunnel.entryGateway}</dd>
            </div>
          )}
          <div title={t.exitHint}>
            <dt>{t.exitIp}</dt>
            <dd style={{ minWidth: 112 }}>
              {tunnel.phase === 'READY' && tunnel.exitIp ? `${mask(tunnel.exitIp)}${tunnel.exitCountry ? ' ' + tunnel.exitCountry : ''}` : t.pending}
            </dd>
          </div>
          <div title={t.concurrency.replace('{max}', String(tunnel.maxConcurrent))}>
            <dt>{t.inFlight}</dt>
            <dd style={{ minWidth: 28 }}>{tunnel.activeInFlight}/{tunnel.maxConcurrent}</dd>
          </div>
        </dl>
      )}
    </header>
  );
}
