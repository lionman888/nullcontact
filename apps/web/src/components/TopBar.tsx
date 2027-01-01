import type { TunnelPhase } from '@nullcontact/shared';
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
  onView: (view: ViewTab) => void;
  onMode: (mode: AppMode) => void;
}

export function TopBar({ snap, onView, onMode }: TopBarProps) {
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
          Live Console
        </button>
        <button
          id="tab-report"
          type="button"
          role="tab"
          aria-selected={view === 'report'}
          onClick={() => onView('report')}
        >
          Audit Report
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
          Live Nym
        </button>
        <button
          type="button"
          aria-pressed={mode === 'OFFLINE_REPLAY'}
          disabled={Boolean(busy)}
          onClick={() => onMode('OFFLINE_REPLAY')}
          title="Offline RFC-5737 replay mode (clearly labeled simulated)"
        >
          Replay
        </button>
      </div>

      {isIdle ? (
        <div className="tunnel">
          <div className="tunnel-idle">
            <span className="badge phase UNVERIFIED" id="phase">IDLE</span>
            <span>Tunnel not started</span>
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
