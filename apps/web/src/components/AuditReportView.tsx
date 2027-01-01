import { useMemo } from 'react';
import {
  THREAT_DISCLOSURES,
  buildReportPayload,
  exportJsonProof,
  exportMarkdownReport,
  type ProbeResultStatus,
} from '../engine/reportExport.js';
import type { ConsoleSnapshot } from '../types.js';
import { Icon } from './Icons.js';

interface AuditReportViewProps {
  snap: ConsoleSnapshot;
  onRedact: (checked: boolean) => void;
  onToast: (msg: string) => void;
}

const AXIS_MS = 15_000;

function probeBadgeClass(status: ProbeResultStatus): string {
  if (status === 'BLOCKED') return 'BLOCKED';
  if (status === 'FAILED') return 'CLEARNET';
  return 'UNVERIFIED';
}

export function AuditReportView({ snap, onRedact, onToast }: AuditReportViewProps) {
  const generatedAtIso = useMemo(() => new Date().toISOString(), [snap.events.length, snap.mode, snap.redact]);
  const r = useMemo(() => buildReportPayload(snap, generatedAtIso), [snap, generatedAtIso]);
  const isLive = snap.mode === 'LIVE_NYM';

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
    onToast(`Exported ${filename} (${new TextEncoder().encode(content).byteLength.toLocaleString('en-US')} B)`);
  };

  return (
    <div className="report" id="view-report" role="tabpanel" aria-labelledby="tab-report">
      <nav className="toc" aria-label="Report sections">
        <a href="#proof-a">Flow inventory</a>
        <a href="#proof-b">Source IP comparison</a>
        <a href="#proof-c">Bypass matrix</a>
        <a href="#proof-d">Latency benchmarks</a>
        <a href="#proof-e">Threat model</a>
      </nav>

      <div>
        <div className="rep-head">
          <div>
            <h2>NullContact Routing Report</h2>
            <p>Private First-Contact Discovery &amp; Interaction for BNB Chain ERC-8004 Agents over Nym Mixnet</p>
          </div>
          <div className="rep-actions">
            <button type="button" className="btn primary" id="btn-md" onClick={() => downloadFile('md')}>
              <Icon name="down" /><span>Export Markdown Report</span>
            </button>
            <button type="button" className="btn" id="btn-json" onClick={() => downloadFile('json')}>
              <Icon name="down" /><span>Export JSON Proof</span>
            </button>
            <label className="toggle">
              <input
                type="checkbox"
                id="opt-redact"
                checked={snap.redact}
                onChange={(e) => onRedact(e.target.checked)}
              />
              Redact operator IP everywhere
            </label>
          </div>
        </div>

        <p className={'notice' + (isLive ? ' live' : '')}>
          <b>{isLive ? 'Live Nym Mixnet:' : 'Offline Replay:'}</b>{' '}
          {r.notice}
        </p>

        <dl className="kpis">
          <div><dt>Total requests</dt><dd>{r.totalRequests.toLocaleString('en-US')}</dd><p>this console session</p></div>
          <div><dt>Mixnet routed</dt><dd>{r.routedCount.toLocaleString('en-US')}</dd><p>backed by session echo</p></div>
          <div>
            <dt>Bypass probes</dt>
            <dd>{r.bypassProbesPassed}/{r.bypassProbesTotal}</dd>
            <p>{r.bypassProbesPassed} runtime blocked, {r.bypassProbesLintEnforced} lint-enforced</p>
          </div>
          <div><dt>Clearnet exceptions</dt><dd>{r.clearnetExceptionCount}</dd><p>all documented below</p></div>
        </dl>

        <p className="meta">
          <span>Generated {r.generatedAtIso}</span>
          <span>Chain {r.chainId}</span>
          <span>Registry {r.registryAddress}</span>
          <span>Agent #{r.agentId}</span>
          {Object.entries(r.sdkVersions).map(([k, v]) => (
            <span key={k}>{k}@{v}</span>
          ))}
        </p>

        <section id="proof-a">
          <h3>(a) Outbound Flow Inventory</h3>
          <p>Every destination the app contacts. Three stay on clearnet, each for an explicit reason. Fonts are self-hosted (zero Google Fonts requests).</p>
          <div className="table scrolls">
            <table>
              <thead>
                <tr>
                  <th scope="col">Verdict</th>
                  <th scope="col">Destination</th>
                  <th scope="col">Purpose</th>
                  <th scope="col">Why it matters</th>
                </tr>
              </thead>
              <tbody>
                {r.clearnetExceptions.map((ex) => (
                  <tr key={ex.destination}>
                    <td><span className="badge CLEARNET">CLEARNET</span></td>
                    <td className="mono">{ex.destination}</td>
                    <td>{ex.purpose}</td>
                    <td className="soft">{ex.justification}</td>
                  </tr>
                ))}
                {r.routedFlows.map((f) => (
                  <tr key={f.stage + f.destination}>
                    <td><span className="badge ROUTED">ROUTED</span></td>
                    <td className="mono">{f.destination}</td>
                    <td>{f.purpose}</td>
                    <td className="soft">{f.justification}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        <section id="proof-b">
          <h3>(b) Dual Echo Source IP Comparison</h3>
          <p>Echo endpoints report the source address observed directly vs through Nym mix-fetch.</p>
          <div className="pair">
            <div className="panel">
              <div className="ins-badges"><b>Direct baseline</b><span className="badge CLEARNET">CLEARNET</span></div>
              <div className="big">{r.directEchoIp}</div>
              <p>Operator IP outside Nym</p>
            </div>
            <div className="panel">
              <div className="ins-badges"><b>Via Nym exit</b><span className="badge ROUTED">ROUTED</span></div>
              <div className="big">{r.nymEchoIp}</div>
              <p>Nym Network Requester exit IP</p>
            </div>
          </div>
        </section>

        <section id="proof-c">
          <h3>(c) Bypass &amp; Leak Prevention Matrix</h3>
          <p>Derived strictly from session events. Probes not yet triggered in this session display <b>NOT_RUN</b>; compile-time bans display <b>LINT_ENFORCED</b>.</p>
          <div className="table scrolls">
            <table>
              <thead>
                <tr>
                  <th scope="col">Probe</th>
                  <th scope="col">Status</th>
                  <th scope="col" className="num">Bytes leaked</th>
                  <th scope="col">Rule</th>
                  <th scope="col">Control</th>
                  <th scope="col" className="num">This session</th>
                </tr>
              </thead>
              <tbody>
                {r.bypassProbes.map((p) => (
                  <tr key={p.id}>
                    <td>{p.name}</td>
                    <td><span className={'badge ' + probeBadgeClass(p.result)}>{p.result}</span></td>
                    <td className="num mono">{p.bytesLeaked}</td>
                    <td className="mono">{p.rule}</td>
                    <td className="soft">{p.control}</td>
                    <td className="num mono">
                      {p.seenInThisSession > 0
                        ? `${p.seenInThisSession} blocked`
                        : p.result === 'LINT_ENFORCED'
                          ? 'ESLint/CI'
                          : 'not run'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        <section id="proof-d">
          <h3>(d) Paired Latency Benchmarks (Cold-vs-Cold &amp; Warm-vs-Warm)</h3>
          {r.benchmarks.length === 0 ? (
            <p className="notice">
              <b>Not measured in browser session.</b> Paired n=20 cold-vs-cold and warm-vs-warm latency benchmarks with external TCP/TLS SocketAudit are generated by the standalone Node verifier CLI: <code>npm run report</code> in <code>packages/verifier</code>.
            </p>
          ) : (
            <>
              <p><b>Simulated replay table (NOT live measurements).</b> Nym is slower than direct in every workflow. Cold runs are paired with cold and warm with warm (n=20 pairs per row).</p>
              <div className="table scrolls">
                <table>
                  <thead>
                    <tr>
                      <th scope="col">Workflow</th>
                      <th scope="col">Runs</th>
                      <th scope="col" className="num">Direct p50</th>
                      <th scope="col" className="num">Direct p95</th>
                      <th scope="col" className="num">Nym p50</th>
                      <th scope="col" className="num">Nym p95</th>
                      <th scope="col" className="num">Ratio p50</th>
                      <th scope="col" className="num">Nym failures</th>
                      <th scope="col">p50 to p95, 0 to 15 s</th>
                    </tr>
                  </thead>
                  <tbody>
                    {r.benchmarks.map((b) => (
                      <tr key={b.flowName + b.temperature}>
                        <td>{b.flowName}</td>
                        <td>{b.temperature}</td>
                        <td className="num mono">{b.directP50Ms.toLocaleString('en-US')}</td>
                        <td className="num mono">{b.directP95Ms.toLocaleString('en-US')}</td>
                        <td className="num mono">{b.nymP50Ms.toLocaleString('en-US')}</td>
                        <td className="num mono">{b.nymP95Ms.toLocaleString('en-US')}</td>
                        <td className="num mono">{b.overheadP50.toFixed(1)}x</td>
                        <td className="num mono">{b.nymFailures}/20 ({b.failureRatePct}%)</td>
                        <td>
                          <div className="range" role="img" aria-label={`Direct ${b.directP50Ms}-${b.directP95Ms} ms, Nym ${b.nymP50Ms}-${b.nymP95Ms} ms`}>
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
                <span className="key"><i style={{ background: 'var(--ink-3)' }} />Direct</span>
                <span className="key"><i style={{ background: 'var(--steel)' }} />Nym</span>
                Simulated values in ms. Run <code>npm run report</code> in <code>packages/verifier</code> for live CLI-measured SocketAudit proofs.
              </p>
            </>
          )}
        </section>

        <section id="proof-e">
          <h3>(e) Threat Model &amp; Browser Boundary Disclosures</h3>
          <p>Adversary: anyone who registers an ERC-8004 agent pointing its agentURI to their own server and logs every caller IP.</p>
          <ul className="limits">
            {THREAT_DISCLOSURES.map(([title, detail]) => (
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
