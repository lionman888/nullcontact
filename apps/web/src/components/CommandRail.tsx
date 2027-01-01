import type { ConsoleSnapshot, InspectorTab, StepId } from '../types.js';

function clock(ms: number): string {
  return new Date(ms).toISOString().slice(11, 19);
}

interface CommandRailProps {
  snap: ConsoleSnapshot;
  onRunStep: (step: StepId) => void;
  onToggleTimeout: (checked: boolean) => void;
  onOpenOutcome: (tab: InspectorTab, rowId?: string) => void;
}

const STEP_META: Array<{
  id: StepId;
  keyNum: string;
  title: string;
  desc: string;
}> = [
  { id: 'discover', keyNum: '1', title: '1 Discover', desc: 'Read registry, fetch card' },
  { id: 'a2a', keyNum: '2', title: '2 Call', desc: 'POST /a2a through Nym' },
  { id: 'sign', keyNum: '3', title: '3 Sign', desc: 'Local key, no wallet RPC' },
  { id: 'bypass', keyNum: '4', title: '4 Bypass', desc: 'Four probes, all must fail' },
  { id: 'kill', keyNum: '5', title: '5 Kill', desc: 'Drop tunnel, then rotate' },
];

export function CommandRail({ snap, onRunStep, onToggleTimeout, onOpenOutcome }: CommandRailProps) {
  const locked = Boolean(snap.busy);
  const outcome = snap.outcome;

  return (
    <section className={'panel rail' + (locked ? ' busy' : '')} id="rail" aria-label="Workflow steps and adversarial drills">
      {STEP_META.map((step) => {
        const info = snap.stepInfo[step.id];
        const running = Boolean(info?.running);
        const stateText = running
          ? 'Running'
          : info?.error
            ? 'Stopped'
            : info?.at && info.ms !== undefined
              ? `Done ${clock(info.at)}, ${(info.ms / 1000).toFixed(1)} s`
              : 'Ready';

        return (
          <div
            key={step.id}
            id={'step-' + step.id}
            className={'step' + (running ? ' running' : '')}
          >
            <button
              type="button"
              id={'btn-' + step.id}
              data-step={step.id}
              disabled={locked}
              onClick={() => onRunStep(step.id)}
            >
              {step.title}
            </button>
            <p>{step.desc}</p>
            {step.id === 'sign' && (
              <label className="toggle">
                <input
                  type="checkbox"
                  id="opt-timeout"
                  checked={snap.simulateTimeout}
                  disabled={snap.busy === 'sign'}
                  onChange={(e) => onToggleTimeout(e.target.checked)}
                />
                Simulate timeout
              </label>
            )}
            <div className="step-foot">
              <span className="step-state">{stateText}</span>
              <kbd>{step.keyNum}</kbd>
            </div>
          </div>
        );
      })}

      <div className="result" id="outcome" aria-live="polite">
        {outcome ? (
          <>
            <span className={'badge ' + (outcome.verdict ?? 'UNVERIFIED')}>
              {outcome.verdict ?? 'LOCAL'}
            </span>
            <b>{outcome.title}</b>
            <span className="mono">{outcome.code}</span>
            <button
              type="button"
              onClick={() => onOpenOutcome(outcome.tab, outcome.rowId)}
            >
              {outcome.link}
            </button>
          </>
        ) : (
          <>
            <span className="badge UNVERIFIED">READY</span>
            <b>Awaiting first contact</b>
            <span className="mono">
              Press 1 or D to query BSC Testnet ERC-8004 Agent #{snap.agentId} over Nym.
            </span>
          </>
        )}
      </div>
    </section>
  );
}
