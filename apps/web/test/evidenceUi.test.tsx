import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { EgressWaterfall } from '../src/components/EgressWaterfall.js';
import { HostileServerHero } from '../src/components/HostileServerHero.js';
import { ForensicInspector } from '../src/components/ForensicInspector.js';
import { NullContactController } from '../src/engine/controller.js';
import { getMessages } from '../src/i18n/messages.js';
import type { ConsoleSnapshot, UiFlowEvent } from '../src/types.js';

const t = getMessages('en');
const zh = getMessages('zh');
const replay = new NullContactController('OFFLINE_REPLAY').getSnapshot();
const live = new NullContactController().getSnapshot();
const noop = () => {};
const inspector = (snap: ConsoleSnapshot) =>
  renderToStaticMarkup(<ForensicInspector snap={snap} t={t} onTab={noop} onPayloadTab={noop} />);
const hero = (snap: ConsoleSnapshot) =>
  renderToStaticMarkup(<HostileServerHero snap={snap} t={t} onSelectObs={noop} onRunDemo={noop} onReset={noop} />);

describe('visible evidence', () => {
  it('keeps previous server observations distinct from the active exit after rotation', () => {
    const row = replay.observations.find(o => o.mode === 'NYM_PROTECTED')!;
    const snap = {
      ...live,
      observerStatus: 'OK' as const,
      observerCardRunId: 'scoped-id',
      tunnel: { ...replay.tunnel, sessionId: 3, exitIp: '192.0.2.19', exitCountry: 'CH' },
      observations: [{ ...row, runId: 'scoped-id', userAgent: 'recorded-agent' }],
    };
    const text = hero(snap);
    expect(text).toContain('192.0.2.19');
    expect(text).toContain('Active exit #3 CH');
    expect(text).toContain('Last server log #1 / ' + row.observedIp);
    expect(text).not.toContain(row.observedIp + ' CH');
    expect(text).toContain('UA recorded-agent');
    expect(text).toContain(t.safeBanner);
    expect(hero(live)).not.toContain(t.safeBanner);
    expect(hero({ ...snap, observations: [row] })).not.toContain(t.safeBanner);
    expect(hero(replay)).not.toContain(t.safeBanner);
    const hit = { ...row, id: 'hit', endpoint: '/pixel.png' as const, trackingPixelHit: true };
    expect(hero({ ...snap, observations: [snap.observations[0]!, hit] })).not.toContain(t.safeBanner);
    const logged = inspector({ ...snap, selectedId: 'scoped-id/' + row.id });
    expect(logged).toContain('HTTP status</dt><dd>--');
    expect(logged).toContain('Caller-claimed mode / NYM_PROTECTED');
    expect(logged).not.toContain('ROUTED');
    const unavailable = hero({ ...snap, observerStatus: 'UNAVAILABLE' });
    expect(unavailable).toContain(t.observerUnavailable);
    expect(unavailable).not.toContain(t.safeBanner);
    expect(hero({ ...snap, observations: [{ ...snap.observations[0]!, method: 'POST', endpoint: '/a2a' }] }))
      .not.toContain(t.safeBanner);
  });

  it('masks direct echo payloads and log entries by default, including nested text', () => {
    const ip = replay.directEchoIp!;
    const echo = replay.events.find(e => e.sessionId === 0 && e.path === '/echo')!;
    for (const selectedId of [echo.id, replay.observations[0]!.id]) {
      const snap = { ...replay, selectedId };
      expect(inspector(snap)).not.toContain(ip);
      expect(inspector(snap)).toContain('203.0.x.x');
      expect(inspector({ ...snap, redact: false })).toContain(ip);
    }
  });

  it.each([0, 318])('shows the actual denied-redirect latency with %i outbound body bytes', bytesOut => {
    const event: UiFlowEvent = {
      ...replay.events.at(-1)!, probe: 'redirect', method: 'REDIRECT', path: '/redirect-trap',
      bytesOut, statusCode: 302, latencyMs: 407, responseText: undefined, requestText: undefined,
    };
    const snap = { ...live, events: [event], selectedId: event.id };
    const text = renderToStaticMarkup(<EgressWaterfall snap={snap} t={t} nowMs={0} onFilter={noop} onSelect={noop} />);
    expect(text).toContain('redirect denied');
    expect(text).toContain('407 ms');
    expect(text).not.toContain('not sent');
    expect(inspector(snap)).toContain('407 ms');
    expect(inspector(snap)).not.toContain(t.noBytes);
  });

  it('does not label 304 or arbitrary 3xx responses as denied redirects', () => {
    for (const statusCode of [304, 306, 399]) {
      const event = { ...replay.events.at(-1)!, method: 'GET', statusCode, bytesOut: 10, latencyMs: 20 };
      const snap = { ...live, events: [event] };
      const text = renderToStaticMarkup(<EgressWaterfall snap={snap} t={t} nowMs={0} onFilter={noop} onSelect={noop} />);
      expect(text).not.toContain(t.redirectDenied);
      expect(text).not.toContain(t.notSent);
    }
  });

  it('labels the Direct control at every live demo entry point in both locales', () => {
    for (const messages of [t, zh]) {
      const direct = messages === t ? 'Direct' : '\u76f4\u8fde';
      for (const label of [messages.runFullDemo, messages.ovCtaLive, messages.awaitingHint, messages.directConsent]) {
        expect(label).toContain(direct);
      }
      expect(messages.directConsent).toContain('IP');
    }
    expect(hero(live)).toContain(t.runFullDemo);
    expect(hero(replay)).toContain(t.runReplayDemo);
  });

  it('shows the block only under the historical CLI hash and localizes inspector labels', () => {
    const snap: ConsoleSnapshot = {
      ...live, inspectorTab: 'tx',
      tx: { ...live.tx, txState: 'SIGNED_LOCAL', precomputedHash: '0xlocal' },
      verifiedHistoricalTx: { hash: '0xcli', blockNumber: 151825195, status: '0x1', sessionId: 2, verifiedAtMs: 1234 },
    };
    const [local, historical] = inspector(snap).split(t.repTxHistorical);
    expect(local).toContain('0xlocal');
    expect(local).not.toMatch(/151,825,195|CONFIRMED|BROADCASTING/);
    expect(historical).toContain('0xcli');
    expect(historical).toContain('151,825,195');
    const html = renderToStaticMarkup(<ForensicInspector snap={snap} t={zh} onTab={noop} onPayloadTab={noop} />);
    for (const label of [zh.insTabReq, zh.insTabCard, zh.insTabTx, zh.repTxHistorical]) expect(html).toContain(label);
  });
});
