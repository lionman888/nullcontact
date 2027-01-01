import type { Messages } from '../i18n/messages.js';
import type { ConsoleSnapshot, InspectorTab, StepId } from '../types.js';

function clock(ms: number): string {
  return new Date(ms).toISOString().slice(11, 19);
}

interface CommandRailProps {
  snap: ConsoleSnapshot;
  t: Messages;
  onRunStep: (step: StepId) => void;
  onToggleTimeout: (checked: boolean) => void;
  onOpenOutcome: (tab: InspectorTab, rowId?: string) => void;
}

export function CommandRail({ snap, t, onRunStep, onToggleTimeout, onOpenOutcome }: CommandRailProps) {
  const locked = Boolean(snap.busy);
  const outcome = snap.outcome;
  const steps: Array<{ id: StepId; keyNum: string; title: string; desc: string }> = [
    { id: 'discover', keyNum: '1', title: t.step1Title, desc: t.step1Desc },
    { id: 'a2a', keyNum: '2', title: t.step2Title, desc: t.step2Desc },
    { id: 'sign', keyNum: '3', title: t.step3Title, desc: t.step3Desc },
    { id: 'bypass', keyNum: '4', title: t.step4Title, desc: t.step4Desc },
    { id: 'kill', keyNum: '5', title: t.step5Title, desc: t.step5Desc },
  ];

  return (
    <section className={'panel rail' + (locked ? ' busy' : '')} id="rail" aria-label="Workflow steps and adversarial drills">
      {steps.map((step) => {
        const info = snap.stepInfo[step.id];
        const running = Boolean(info?.running);
        const stateText = running
          ? t.stateRunning
          : info?.error
            ? t.stateStopped
            : info?.at && info.ms !== undefined
              ? `Done ${clock(info.at)}, ${(info.ms / 1000).toFixed(1)} s`
              : t.stateReady;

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
                {t.simTimeout}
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
            <b>{t.awaitingFirstContact}</b>
            <span className="mono">
              {t.awaitingHint.replace('{id}', snap.agentId)}
            </span>
          </>
        )}
      </div>
    </section>
  );
}
