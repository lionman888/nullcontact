import { useCallback, useEffect, useMemo, useState, useSyncExternalStore } from 'react';
import { AuditReportView } from './components/AuditReportView.js';
import { CommandRail } from './components/CommandRail.js';
import { EgressWaterfall } from './components/EgressWaterfall.js';
import { ForensicInspector } from './components/ForensicInspector.js';
import { HostileServerHero } from './components/HostileServerHero.js';
import { Icon, IconSprite } from './components/Icons.js';
import { ProductOverview } from './components/ProductOverview.js';
import { QuickGuide } from './components/QuickGuide.js';
import { TopBar } from './components/TopBar.js';
import { NullContactController } from './engine/controller.js';
import { getMessages, type Lang } from './i18n/messages.js';
import type { AppMode, StepId } from './types.js';

function detectInitialMode(): AppMode {
  if (typeof window !== 'undefined') {
    const mode = new URLSearchParams(window.location.search).get('mode');
    if (mode === 'replay') return 'OFFLINE_REPLAY';
    if (mode === 'live') return 'LIVE_NYM';
  }
  return 'LIVE_NYM';
}

function detectInitialLang(): Lang {
  if (typeof window !== 'undefined') {
    const q = new URLSearchParams(window.location.search).get('lang');
    if (q === 'zh') return 'zh';
  }
  return 'en';
}

const STEP_KEYS: StepId[] = ['discover', 'a2a', 'sign', 'bypass', 'kill'];

export function App() {
  const controller = useMemo(() => new NullContactController(detectInitialMode()), []);
  const snap = useSyncExternalStore(controller.subscribe, controller.getSnapshot);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [toastMsg, setToastMsg] = useState<string | null>(null);
  const [lang, setLang] = useState<Lang>(detectInitialLang);
  const [guideOpen, setGuideOpen] = useState<boolean>(false);
  const [showOverview, setShowOverview] = useState<boolean>(true);
  const t = useMemo(() => getMessages(lang), [lang]);

  useEffect(() => {
    document.documentElement.lang = lang;
  }, [lang]);

  const runDemo = useCallback((mode: AppMode) => {
    if (controller.getSnapshot().busy) return;
    if (mode === 'LIVE_NYM' && !window.confirm(t.directConsent)) return;
    setShowOverview(false);
    controller.setView('console');
    void controller.runFullDemo(mode, mode === 'LIVE_NYM' ? { directBaseline: true } : undefined);
  }, [controller, t]);

  const reset = () => {
    void controller.reset().then(applied => {
      if (applied) setToastMsg(t.toastReset);
    });
  };

  const showToast = (msg: string) => {
    setToastMsg(msg);
  };

  useEffect(() => {
    if (!toastMsg) return;
    const timer = setTimeout(() => setToastMsg(null), 3500);
    return () => clearTimeout(timer);
  }, [toastMsg]);

  useEffect(() => {
    const timer = setInterval(() => setNowMs(Date.now()), 500);
    return () => clearInterval(timer);
  }, []);

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.ctrlKey || event.metaKey || event.altKey || event.shiftKey) return;
      const target = event.target as HTMLElement | null;
      if (target && (target.tagName === 'INPUT' || target.tagName === 'TEXTAREA')) return;

      const key = event.key.toLowerCase();
      if (key === 'g') {
        setGuideOpen((prev) => !prev);
        return;
      }
      if (key === 'v') {
        controller.setView(snap.view === 'console' ? 'report' : 'console');
        return;
      }
      if (key === 'r') {
        reset();
        return;
      }
      if (key === 'd' && !event.repeat && !snap.busy) {
        runDemo(snap.mode);
        return;
      }
      if (snap.view !== 'console') return;
      if (/^[1-5]$/.test(key) && !snap.busy) {
        const step = STEP_KEYS[Number(key) - 1];
        if (step) void controller.runStep(step);
        return;
      }
      if (key === 'j' || key === 'k') {
        const visible = snap.events
          .filter((e) => snap.filter === 'ALL' || e.verdict === snap.filter)
          .slice()
          .reverse();
        if (!visible.length) return;
        const idx = visible.findIndex((e) => e.id === snap.selectedId);
        const delta = key === 'j' ? 1 : -1;
        const nextIdx = idx < 0 ? 0 : Math.max(0, Math.min(visible.length - 1, idx + delta));
        const next = visible[nextIdx];
        if (next) controller.selectItem(next.id);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [controller, runDemo, snap.mode, snap.busy, snap.events, snap.filter, snap.selectedId, snap.view, t]);

  const liveReady = snap.mode === 'LIVE_NYM' && snap.tunnel.phase === 'READY';
  const keepaliveAge = liveReady && snap.tunnel.lastKeepaliveAt
    ? String(Math.max(0, Math.floor((nowMs - snap.tunnel.lastKeepaliveAt) / 1000))).padStart(2, '0')
    : null;

  return (
    <div className="app-shell">
      <IconSprite />
      <TopBar
        snap={snap}
        t={t}
        lang={lang}
        guideOpen={guideOpen}
        onView={(v) => controller.setView(v)}
        onMode={(m) => {
          void controller.setMode(m).then(applied => {
            if (applied) showToast(m === 'LIVE_NYM' ? t.toastLive : t.toastReplay);
          });
        }}
        onLang={(nextLang) => setLang(nextLang)}
        onToggleGuide={() => setGuideOpen((prev) => !prev)}
      />

      <main>
        {guideOpen && (
          <div className="guide-shell">
            <QuickGuide t={t} open={guideOpen} onClose={() => setGuideOpen(false)} />
          </div>
        )}
        {snap.view === 'console' && showOverview && (
          <div className="guide-shell">
            <ProductOverview
              t={t}
              busy={Boolean(snap.busy)}
              onRunLive={() => runDemo('LIVE_NYM')}
              onRunQuickPreview={() => runDemo('OFFLINE_REPLAY')}
              onDismiss={() => setShowOverview(false)}
            />
          </div>
        )}
        {snap.view === 'console' ? (
          <div className="console" id="view-console" role="tabpanel" aria-labelledby="tab-console">
            <HostileServerHero
              snap={snap}
              t={t}
              onSelectObs={(id) => controller.selectItem(id)}
              onRunDemo={() => runDemo(snap.mode)}
              onReset={reset}
            />
            <div className="bench">
              <div className="bench-left">
                <CommandRail
                  snap={snap}
                  t={t}
                  onRunStep={(s) => void controller.runStep(s)}
                  onToggleTimeout={(checked) => controller.setSimulateTimeout(checked)}
                  onOpenOutcome={(tab, rowId) => controller.openOutcomeTarget(tab, rowId)}
                />
                <EgressWaterfall
                  snap={snap}
                  t={t}
                  nowMs={nowMs}
                  onFilter={(f) => controller.setFilter(f)}
                  onSelect={(id) => controller.selectItem(id)}
                />
              </div>
              <ForensicInspector
                snap={snap}
                t={t}
                onTab={(tab) => controller.setInspectorTab(tab)}
                onPayloadTab={(p) => controller.setPayloadTab(p)}
              />
            </div>
          </div>
        ) : (
          <AuditReportView
            snap={snap}
            t={t}
            onRedact={(checked) => controller.setRedact(checked)}
            onToast={showToast}
          />
        )}
      </main>

      <footer className="statusbar">
        <span className={'sim' + (liveReady ? ' live-ready' : '')}>
          <Icon name={snap.mode === 'LIVE_NYM' ? 'shield' : 'info'} />
          {snap.mode === 'LIVE_NYM' ? t.footLive : t.footReplay}
        </span>
        {keepaliveAge && <span className="mono">{t.keepaliveAge.replace('{age}', keepaliveAge)}</span>}
        <div className="hints">
          <span><kbd>1</kbd>-<kbd>5</kbd> {t.hintStep}</span>
          <span><kbd>J</kbd><kbd>K</kbd> {t.hintRow}</span>
          <span><kbd>V</kbd> {t.hintView}</span>
          <span><kbd>G</kbd> {t.hintGuide}</span>
        </div>
      </footer>

      <div className={'toast' + (toastMsg ? ' show' : '')} role="status" aria-live="polite">
        <Icon name="check" />
        <span>{toastMsg ?? ''}</span>
      </div>
    </div>
  );
}
