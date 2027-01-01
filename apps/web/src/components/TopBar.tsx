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

      <div className="views" role="tablist" aria-label="View">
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

      <div className="mode-switch" role="group" aria-label="Transport mode">
        <button
          type="button"
          aria-pressed={mode === 'LIVE_NYM'}
          disabled={Boolean(busy)}
          onClick={() => onMode('LIVE_NYM')}
          title="Real browser Nym WASM mix-tunnel + BSC Testnet ERC-8004"
        >
          {t.modeLive}
        </button>
        <button
          type="button"
          aria-pressed={mode === 'OFFLINE_REPLAY'}
          disabled={Boolean(busy)}
          onClick={() => onMode('OFFLINE_REPLAY')}
          title="Offline RFC-5737 replay mode (clearly labeled simulated)"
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

      <div className="mode-switch lang-switch" role="group" aria-label="Language">
        <button
          type="button"
          id="btn-lang-en"
          aria-pressed={lang === 'en'}
          onClick={() => onLang('en')}
        >
          EN
        </button>
        <button
          type="button"
          id="btn-lang-zh"
          aria-pressed={lang === 'zh'}
          onClick={() => onLang('zh')}
        >
          {'\u4E2D\u6587'}
        </button>
      </div>

      {isIdle ? (
        <div className="tunnel">
          <div className="tunnel-idle">
            <span className="badge phase UNVERIFIED" id="phase">IDLE</span>
            <span>{t.tunnelIdle}</span>
          </div>
        </div>
      ) : (
        <dl className="tunnel" aria-label="Nym tunnel status">
          <div>
            <dt className="visually-hidden">Phase</dt>
            <dd style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
              <span className={'badge phase ' + PHASE_LOOK[tunnel.phase]} id="phase">
                {tunnel.phase}
              </span>
              {mode === 'OFFLINE_REPLAY' && (
                <span className="badge UNVERIFIED" title="Simulated offline replay data">
                  SIMULATED
                </span>
              )}
            </dd>
          </div>
          <div title="Monotonic session id. Responses tagged with older sessions are dropped (#7548).">
            <dt>Session</dt>
            <dd style={{ minWidth: 32 }}>#{tunnel.sessionId}</dd>
          </div>
          {tunnel.entryGateway && (
            <div title="First mixnet hop reached over clearnet wss:// (documented exception).">
              <dt>Entry gateway</dt>
              <dd style={{ minWidth: 74 }}>{tunnel.entryGateway}</dd>
            </div>
          )}
          <div title="Exit address confirmed by session echo check.">
            <dt>Exit IP</dt>
            <dd style={{ minWidth: 112 }}>
              {tunnel.exitIp ? `${tunnel.exitIp}${tunnel.exitCountry ? ' ' + tunnel.exitCountry : ''}` : 'pending'}
            </dd>
          </div>
          <div title={'Concurrent requests in flight out of ' + tunnel.maxConcurrent}>
            <dt>In flight</dt>
            <dd style={{ minWidth: 28 }}>{tunnel.activeInFlight}/{tunnel.maxConcurrent}</dd>
          </div>
        </dl>
      )}
    </header>
  );
}
