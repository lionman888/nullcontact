import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { AuditReportView } from '../src/components/AuditReportView.js';
import { NullContactController } from '../src/engine/controller.js';
import { buildReportPayload, exportJsonProof, exportMarkdownReport } from '../src/engine/reportExport.js';
import { getMessages, type Lang } from '../src/i18n/messages.js';
import type { ConsoleSnapshot, UiFlowEvent } from '../src/types.js';

const at = '2027-01-02T00:00:00.000Z';
const command = 'npm run report -- --honeypot-url https://honeypot.lionmanlabs.top --registry 0x8004A818BFB912233c491871b3d84c89A494BD9e --agent-id 3535 --samples 20';

function render(snap: ConsoleSnapshot, lang: Lang = 'en') {
  return renderToStaticMarkup(createElement(AuditReportView, {
    snap, t: getMessages(lang), onRedact: () => {}, onToast: () => {},
  }));
}

describe('audit report evidence', () => {
  it('never claims an unexecuted route when the session is empty', () => {
    const snap = new NullContactController().getSnapshot();
    const r = buildReportPayload(snap, at);
    expect(r.observedFlows).toEqual([]);
    expect(r.routedFlows).toEqual([]);
    expect(r.routedCount).toBe(0);
    expect(r.benchmarks).toEqual([]);
    for (const text of [exportMarkdownReport(snap, at), render(snap)]) {
      expect(text).toContain('Observed in this session');
      expect(text).toContain('None observed yet');
      expect(text).toContain('Configured transport capabilities (not yet executed in this session)');
      expect(text).toContain('eth_sendRawTransaction');
      expect(text).not.toContain('ROUTED');
      expect(text).toContain('https://honeypot.lionmanlabs.top');
      expect(text).toContain('https://nymvpn-frontdoor.global.ssl.fastly.net');
      expect(text).toContain(command);
      expect(text).toContain('in-process Node TCP/TLS socket observation');
    }
  });

  it('keeps receipt evidence and block height exclusive to the historical CLI hash', () => {
    const initial = new NullContactController().getSnapshot();
    const snap: ConsoleSnapshot = {
      ...initial,
      tx: { ...initial.tx, txState: 'SIGNED_LOCAL', precomputedHash: '0xlocal', sessionId: 1 },
      verifiedHistoricalTx: { hash: '0xhistorical', blockNumber: 151825195, status: '0x1', verifiedAtMs: 123, sessionId: 2 },
      events: [{
        id: 'receipt', sessionId: 2, timestampMs: 123, method: 'eth_getTransactionReceipt',
        flowStage: 'MANAGE', protocol: 'JSON_RPC', host: new URL(initial.rpcUrl).host, path: '/',
        verdict: 'ROUTED', statusCode: 200, latencyMs: 100, bytesOut: 100, bytesIn: 250,
        reason: 'ok', exitIpObserved: null, evidenceSource: 'LOCALLY_OBSERVED',
      }],
    };
    const json = JSON.parse(exportJsonProof(snap, at));
    expect(json.managedTx).toMatchObject({ precomputedHash: '0xlocal', blockNumber: null });
    expect(json.verifiedHistoricalTx).toEqual(snap.verifiedHistoricalTx);
    const r = buildReportPayload(snap, at);
    expect(r.routedFlows.map(f => f.method)).toEqual(['eth_getTransactionReceipt']);
    const configured = r.configuredCapabilities.map(c => c.method);
    expect(configured).toContain('eth_sendRawTransaction');
    expect(configured).not.toContain('eth_getTransactionReceipt');
    const md = exportMarkdownReport(snap, at);
    expect(md).toContain('0xlocal | SIGNED_LOCAL | -- | 1');
    expect(md).toContain('0xhistorical | 0x1 | 151825195 | 2');
    expect(render(snap)).toMatch(/0xlocal<\/td><td>SIGNED_LOCAL<\/td><td>--<\/td>/);
  });

  it('reports failures even after a block, with the same six runtime and two static guards in both modes', () => {
    const replay = new NullContactController('OFFLINE_REPLAY').getSnapshot();
    const intercepted = replay.events.find(e => e.probe === 'pixel')!;
    const failure: UiFlowEvent = {
      ...intercepted, id: 'failed', probeFailed: true, verdict: 'UNVERIFIED',
    };
    for (const mode of ['LIVE_NYM', 'OFFLINE_REPLAY'] as const) {
      const snap = { ...replay, mode, events: [intercepted, failure] };
      const report = buildReportPayload(snap, at);
      expect(report.bypassProbes.filter(p => !p.lintStatic).map(p => p.id).sort()).toEqual(
        ['disallowed', 'downgrade', 'oversized', 'pixel', 'redirect', 'tunnelDown'],
      );
      expect(report.bypassProbesLintEnforced).toBe(2);
      expect(report.bypassProbesPassed).toBe(0);
      expect(report.bypassProbes.find(p => p.id === 'pixel')).toMatchObject({ result: 'FAILED', seenInThisSession: 2 });
      expect(exportMarkdownReport(snap, at)).toContain('/pixel.png fetch | FAILED');
      const row = render(snap).split('<tr>').find(line => line.includes('/pixel.png fetch'));
      expect(row).toContain('FAILED');
      expect(row).not.toMatch(/not[ _]run/i);
    }
  });

  it('does not count a deliberate direct hit against Nym, but a protected hit overrides a local block', () => {
    const snap = new NullContactController('OFFLINE_REPLAY').getSnapshot();
    const pixel = snap.observations.find(o => o.endpoint === '/pixel.png')!;
    const result = (s: ConsoleSnapshot) => buildReportPayload(s, at).bypassProbes.find(p => p.id === 'pixel')?.result;
    expect(result(snap)).toBe('BLOCKED');
    expect(result({ ...snap, observations: [{ ...pixel, mode: 'NYM_PROTECTED' }] })).toBe('BLOCKED');
    expect(result({ ...snap, observations: [{ ...pixel, sessionId: 1 }] })).toBe('FAILED');
  });

  it('redacts the direct address throughout exports and renders localized notices and tables', () => {
    const snap = new NullContactController('OFFLINE_REPLAY').getSnapshot();
    const ip = snap.directEchoIp!;
    const observed = snap.observations[0]!;
    const data = { ...snap, observations: [{ ...observed, note: 'Direct ' + ip }] };
    expect(exportJsonProof(data, at)).not.toContain(ip);
    expect(exportMarkdownReport(data, at)).not.toContain(ip);
    expect(exportJsonProof({ ...data, redact: false }, at)).toContain(ip);
    const zh = getMessages('zh');
    const html = render(snap, 'zh');
    for (const label of [zh.repInventory, zh.repReplayNotice, zh.repDestination, zh.repProbe, zh.repBench, zh.repCold, zh.repThreats]) {
      expect(html).toContain(label);
    }
  });
});
