import type { Messages } from '../i18n/messages.js';
import { Icon } from './Icons.js';

interface ProductOverviewProps {
  t: Messages;
  busy: boolean;
  onRunLive: () => void;
  onRunQuickPreview: () => void;
  onDismiss: () => void;
}

export function ProductOverview({
  t,
  busy,
  onRunLive,
  onRunQuickPreview,
  onDismiss,
}: ProductOverviewProps) {
  return (
    <section className="panel overview" aria-label="Product overview">
      <div className="ov-copy">
        <div className="ov-eyebrow">{t.ovEyebrow}</div>
        <h2 className="ov-title">{t.ovTitle}</h2>
        <p className="ov-body">{t.ovBody}</p>
        <div className="ov-actions">
          <button
            type="button"
            className="btn primary"
            id="btn-ov-live"
            disabled={busy}
            onClick={onRunLive}
          >
            <Icon name="play" />
            <span>{t.ovCtaLive}</span>
          </button>
          <button
            type="button"
            className="btn"
            id="btn-ov-replay"
            disabled={busy}
            onClick={onRunQuickPreview}
          >
            <Icon name="shield" />
            <span>{t.ovCtaReplay}</span>
          </button>
          <button type="button" className="ov-dismiss" onClick={onDismiss}>
            {t.ovHide}
          </button>
        </div>
      </div>

      <div className="ov-diagram" aria-label="Direct vs Nym routing comparison">
        <div className="ov-lane bad">
          <div className="ov-lane-top">
            <span className="badge CLEARNET">EXPOSED</span>
            <span className="ov-lane-label">{t.ovBadLabel}</span>
          </div>
          <div className="ov-lane-flow mono">{t.ovBadPath}</div>
          <div className="ov-lane-res">{t.ovBadResult}</div>
        </div>
        <div className="ov-lane good">
          <div className="ov-lane-top">
            <span className="badge ROUTED">PROTECTED</span>
            <span className="ov-lane-label">{t.ovGoodLabel}</span>
          </div>
          <div className="ov-lane-flow mono">{t.ovGoodPath}</div>
          <div className="ov-lane-res">{t.ovGoodResult}</div>
        </div>
      </div>
    </section>
  );
}
