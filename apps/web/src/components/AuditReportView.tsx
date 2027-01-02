import { useMemo, type ReactNode } from 'react';
import {
  threatDisclosures,
  buildReportPayload,
  exportJsonProof,
  exportMarkdownReport,
  type ProbeResultStatus,
} from '../engine/reportExport.js';
import type { Messages } from '../i18n/messages.js';
import type { ConsoleSnapshot } from '../types.js';
import { Icon } from './Icons.js';

interface AuditReportViewProps {
  snap: ConsoleSnapshot;
  t: Messages;
  onRedact: (checked: boolean) => void;
  onToast: (msg: string) => void;
}

const AXIS_MS = 15_000;

function probeBadgeClass(status: ProbeResultStatus): string {
  if (status === 'BLOCKED') return 'BLOCKED';
  if (status === 'FAILED') return 'CLEARNET';
  return 'UNVERIFIED';
}

function InventoryTable({ headings, children }: { headings: string[]; children: ReactNode }) {
  return (
    <div className="table scrolls">
      <table>
        <thead>
          <tr>{headings.map(text => <th key={text} scope="col">{text}</th>)}</tr>
        </thead>
        <tbody>{children}</tbody>
      </table>
    </div>
  );
}

export function AuditReportView({ snap, t, onRedact, onToast }: AuditReportViewProps) {
  const r = useMemo(() => buildReportPayload(snap, new Date().toISOString(), t), [snap, t]);
  const isLive = snap.mode === 'LIVE_NYM';
  const receipt = r.verifiedHistoricalTx;

  const downloadFile = (kind: 'md' | 'json') => {
    const nowIso = new Date().toISOString();
    const content = kind === 'md' ? exportMarkdownReport(snap, nowIso) : exportJsonProof(snap, nowIso);
    const suffix = isLive ? 'LIVE' : 'OFFLINE-REPLAY';
    const filename = kind === 'md'
      ? `nullcontact-routing-report-${suffix}.md`
      : `nullcontact-proof-${suffix}.json`;
    const blob = new Blob([content], { type: kind === 'md' ? 'text/markdown' : 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10_000);
    onToast(`${t.repExported} ${filename} (${new TextEncoder().encode(content).byteLength.toLocaleString('en-US')} B)`);
  };

  return (
    <div className="report" id="view-report" role="tabpanel" aria-labelledby="tab-report">
      <nav className="toc" aria-label={t.repSections}>
        <a href="#proof-a">{t.repTocA}</a>
        <a href="#proof-b">{t.repTocB}</a>
        <a href="#proof-c">{t.repTocC}</a>
        <a href="#proof-d">{t.repTocD}</a>
        <a href="#proof-e">{t.repTocE}</a>
      </nav>

      <div>
        <div className="rep-head">
          <div>
            <h2>{t.repTitle}</h2>
            <p>{t.repSub}</p>
          </div>
          <div className="rep-actions">
            <button type="button" className="btn primary" id="btn-md" onClick={() => downloadFile('md')}>
              <Icon name="down" /><span>{t.repExportMd}</span>
            </button>
            <button type="button" className="btn" id="btn-json" onClick={() => downloadFile('json')}>
              <Icon name="down" /><span>{t.repExportJson}</span>
            </button>
            <label className="toggle">
              <input
                type="checkbox"
                id="opt-redact"
                checked={snap.redact}
                onChange={(e) => onRedact(e.target.checked)}
              />
              {t.repRedact}
            </label>
          </div>
        </div>

        <p className={'notice' + (isLive ? ' live' : '')}>
          <b>{isLive ? t.modeLive : t.modeReplay}</b>{' '}
          {r.notice}
        </p>

        <dl className="kpis">
          <div><dt>{t.repKpiTotal}</dt><dd>{r.totalEvents.toLocaleString('en-US')}</dd><p>{t.repKpiTotalSub}</p></div>
          <div><dt>{t.repKpiRouted}</dt><dd>{r.routedCount.toLocaleString('en-US')}</dd><p>{t.repKpiRoutedSub}</p></div>
          <div>
            <dt>{t.repKpiBypass}</dt>
            <dd>{r.bypassProbesPassed}/{r.runtimeProbesTotal}</dd>
            <p>{r.bypassProbesPassed} {t.repBlockedCount}, {r.bypassProbesLintEnforced} {t.repLintCount}</p>
          </div>
          <div><dt>{t.repKpiClearnet}</dt><dd>{r.clearnetExceptionCount}</dd><p>{t.repKpiClearnetSub}</p></div>
        </dl>

        <p className="meta">
          <span>{t.repGenerated} {r.generatedAtIso}</span>
          <span>{t.repChain} {r.chainId}</span>
          <span>{t.repRegistry} {r.registryAddress}</span>
          <span>{t.repAgent} #{r.agentId}</span>
          {Object.entries(r.sdkVersions).map(([k, v]) => (
            <span key={k}>{k}@{v}</span>
          ))}
        </p>

        <section id="proof-a">
          <h3>(a) {t.repInventory}</h3>
          <p><b>{t.repObserved}</b></p>
          {r.observedFlows.length === 0 ? <p>{t.repNone}</p> : (
            <InventoryTable headings={[t.colVerdict, t.repDestination, t.colRequest, t.colStage, t.colSess]}>
              {r.observedFlows.map(f => (
                <tr key={f.id}>
                  <td><span className={'badge ' + f.verdict}>{f.verdict}</span></td>
                  <td className="mono">{f.destination}</td>
                  <td>{f.method}</td>
                  <td>{f.stage}</td>
                  <td>{f.sessionId}</td>
                </tr>
              ))}
            </InventoryTable>
          )}
          <p><b>{t.repConfigured}</b></p>
          {r.configuredCapabilities.length === 0 ? <p>--</p> : (
            <InventoryTable headings={[t.colRequest, t.repDestination, t.repPurpose]}>
              {r.configuredCapabilities.map(c => (
                <tr key={c.method + c.destination + (c.path ?? '')}>
                  <td className="mono">{c.method}</td>
                  <td className="mono">{c.destination}{c.path}</td>
                  <td>{c.purpose}</td>
                </tr>
              ))}
            </InventoryTable>
          )}
          <p><b>{t.repKpiClearnet}</b> {t.repCsp}</p>
          <InventoryTable headings={[t.repDestination, t.repPurpose, t.repWhy]}>
            {r.clearnetExceptions.map(ex => (
              <tr key={ex.destination}>
                <td className="mono">{ex.destination}</td>
                <td>{ex.purpose}</td>
                <td className="soft">{ex.justification}</td>
              </tr>
            ))}
          </InventoryTable>
          {(snap.tx.precomputedHash || receipt) && (
            <InventoryTable headings={[t.repTransactions, t.repTxHash, t.repStatus, t.repTxBlock, t.colSess]}>
              {snap.tx.precomputedHash && (
                <tr>
                  <td>{isLive ? t.repTxLocal : t.repTxReplay}</td>
                  <td className="mono">{snap.tx.precomputedHash}</td>
                  <td>{snap.tx.txState}</td>
                  <td>{snap.tx.blockNumber ?? '--'}</td>
                  <td>{snap.tx.sessionId}</td>
                </tr>
              )}
              {receipt && (
                <tr>
                  <td>{t.repTxHistorical}</td>
                  <td className="mono">{receipt.hash}</td>
                  <td>{receipt.status}</td>
                  <td>{receipt.blockNumber}</td>
                  <td>{receipt.sessionId}</td>
                </tr>
              )}
            </InventoryTable>
          )}
        </section>

        <section id="proof-b">
          <h3>(b) {t.repIpTitle}</h3>
          <p>{t.repIpDesc}</p>
          {isLive && (
            <div className="meta">
              <span>{t.directObserver} / {r.directObserverStatus}</span>
              <span>{t.protectedObserver} / {r.observerStatus}</span>
              <span>{t.tunnelDownBlocked} / {r.tunnelDownBlocked === null ? '--' : r.tunnelDownBlocked ? t.yes : t.no}</span>
              <span>{t.rotationVerified} / {r.rotationVerified === null ? '--' : r.rotationVerified ? t.yes : t.no}</span>
            </div>
          )}
          <div className="pair">
            <div className="panel">
              <div className="ins-badges"><b>{t.directBaseline}</b></div>
              <div className="big">{r.directEchoIp}</div>
              <p>{t.repIpDirect}</p>
            </div>
            <div className="panel">
              <div className="ins-badges"><b>{t.nymVia}</b></div>
              <div className="big">{r.nymEchoIp}</div>
              <p>{t.repIpNym}</p>
            </div>
          </div>
        </section>

        <section id="proof-c">
          <h3>(c) {t.repProbes}</h3>
          <p>{t.repProbeDesc}</p>
          <div className="table scrolls">
            <table>
              <thead>
                <tr>
                  <th scope="col">{t.repProbe}</th>
                  <th scope="col">{t.repStatus}</th>
                  <th scope="col" className="num">{t.repBytes}</th>
                  <th scope="col">{t.repRule}</th>
                  <th scope="col">{t.repControl}</th>
                  <th scope="col" className="num">{t.repSession}</th>
                </tr>
              </thead>
              <tbody>
                {r.bypassProbes.map((p) => (
                  <tr key={p.id}>
                    <td>{p.name}</td>
                    <td><span className={'badge ' + probeBadgeClass(p.result)}>{p.result}</span></td>
                    <td className="num mono">{p.bytesOut ?? '--'}</td>
                    <td className="mono">{p.rule}</td>
                    <td className="soft">{p.control}</td>
                    <td className="num mono">
                      {p.result === 'FAILED' ? 'FAILED' : p.lintStatic ? 'ESLint/CI' : p.seenInThisSession}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        <section id="proof-d">
          <h3>(d) {t.repBench}</h3>
          {r.benchmarks.length === 0 ? (
            <p className="notice">{t.repBenchLive}</p>
          ) : (
            <>
              <p><b>{t.repBenchReplay}</b></p>
              <div className="table scrolls">
                <table>
                  <thead>
                    <tr>
                      <th scope="col">{t.repWorkflow}</th>
                      <th scope="col">{t.repRuns}</th>
                      <th scope="col" className="num">{t.repDirect} p50</th>
                      <th scope="col" className="num">{t.repDirect} p95</th>
                      <th scope="col" className="num">Nym p50</th>
                      <th scope="col" className="num">Nym p95</th>
                      <th scope="col" className="num">{t.repRatio} p50</th>
                      <th scope="col" className="num">{t.repFailures}</th>
                      <th scope="col">{t.repRange}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {r.benchmarks.map((b) => (
                      <tr key={b.flowName + b.temperature}>
                        <td>{t[`rep${b.flowName}`]}</td>
                        <td>{t[`rep${b.temperature}`]}</td>
                        <td className="num mono">{b.directP50Ms.toLocaleString('en-US')}</td>
                        <td className="num mono">{b.directP95Ms.toLocaleString('en-US')}</td>
                        <td className="num mono">{b.nymP50Ms.toLocaleString('en-US')}</td>
                        <td className="num mono">{b.nymP95Ms.toLocaleString('en-US')}</td>
                        <td className="num mono">{b.overheadP50.toFixed(1)}x</td>
                        <td className="num mono">{b.nymFailures}/{b.samples} ({b.failureRatePct}%)</td>
                        <td>
                          <div className="range" role="img" aria-label={`${t.repDirect} ${b.directP50Ms}-${b.directP95Ms} ms, Nym ${b.nymP50Ms}-${b.nymP95Ms} ms`}>
                            <i className="d" style={{ left: `${(b.directP50Ms / AXIS_MS) * 100}%`, width: `${((b.directP95Ms - b.directP50Ms) / AXIS_MS) * 100}%` }} />
                            <i className="n" style={{ left: `${(b.nymP50Ms / AXIS_MS) * 100}%`, width: `${((b.nymP95Ms - b.nymP50Ms) / AXIS_MS) * 100}%` }} />
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <p className="foot">
                <span className="key"><i style={{ background: 'var(--ink-3)' }} />{t.repDirect}</span>
                <span className="key"><i style={{ background: 'var(--steel)' }} />Nym</span>
              </p>
            </>
          )}
          <p><code>{r.verifierCommand}</code></p>
        </section>

        <section id="proof-e">
          <h3>(e) {t.repThreats}</h3>
          <p>{t.repAttacker}</p>
          <ul className="limits">
            {threatDisclosures(t).map(([title, detail]) => (
              <li key={title}>
                <b>{title}</b>
                <span>{detail}</span>
              </li>
            ))}
          </ul>
        </section>
      </div>
    </div>
  );
}
