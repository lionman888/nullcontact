import { operatorRedactor } from '../engine/redact.js';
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
  const mask = operatorRedactor(snap);
  const locked = Boolean(snap.busy);
  const outcome = snap.outcome;
  const steps: Array<{ id: StepId; keyNum: string; title: string; desc: string }> = [
    { id: 'discover', keyNum: '1', title: t.step1Title, desc: t.step1Desc },
    { id: 'a2a', keyNum: '2', title: t.step2Title, desc: t.step2Desc },
    { id: 'sign', keyNum: '3', title: t.step3Title, desc: snap.mode === 'LIVE_NYM' ? t.step3Desc : t.step3Replay },
    { id: 'bypass', keyNum: '4', title: t.step4Title, desc: t.step4Desc },
    { id: 'kill', keyNum: '5', title: t.step5Title, desc: t.step5Desc },
  ];

  return (
    <section className={'panel rail' + (locked ? ' busy' : '')} id="rail" aria-label={t.workflow}>
      {steps.map((step) => {
        const info = snap.stepInfo[step.id];
        const running = Boolean(info?.running);
        const stateText = running
          ? t.stateRunning
          : info?.error
            ? t.stateStopped
            : info?.at && info.ms !== undefined
              ? `${t.done} ${clock(info.at)}, ${(info.ms / 1000).toFixed(1)} s`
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
                  disabled={locked}
                  onChange={(e) => onToggleTimeout(e.target.checked)}
                />
                {snap.mode === 'LIVE_NYM' ? t.rotateReceipt : t.simTimeout}
              </label>
            )}
            <div className="step-foot">
              <span className="step-state">{stateText}</span>
              <kbd>{step.keyNum}</kbd>
            </div>
          </div>
        );
      })}

      <div className={outcome ? 'result' : 'result awaiting'} id="outcome" aria-live="polite">
        {outcome ? (
          <>
            <span className={'badge ' + (outcome.verdict ?? 'UNVERIFIED')}>
              {outcome.verdict ?? t.local}
            </span>
            <b>{mask(t[outcome.title].replace(/\{(\w+)\}/g, (_, key: string) => String(outcome.values?.[key] ?? '')))}</b>
            <span className="mono">{mask(outcome.code)}</span>
            <button
              type="button"
              onClick={() => onOpenOutcome(outcome.tab, outcome.rowId)}
            >
              {t[outcome.link]}
            </button>
          </>
        ) : (
          <>
            <span className="badge UNVERIFIED">{t.stateReady}</span>
            <b>{t.awaitingFirstContact}</b>
            <span className="mono">
              {(snap.mode === 'LIVE_NYM' ? t.awaitingHint : t.runReplayDemo).replace('{id}', snap.agentId)}
            </span>
          </>
        )}
      </div>
    </section>
  );
}
