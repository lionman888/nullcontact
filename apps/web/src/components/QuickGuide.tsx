import type { Messages } from '../i18n/messages.js';

interface QuickGuideProps {
  t: Messages;
  open: boolean;
  onClose: () => void;
}

export function QuickGuide({ t, open, onClose }: QuickGuideProps) {
  if (!open) return null;

  return (
    <section className="panel guide-drawer" aria-label={t.guideBtn}>
      <div className="guide-head">
        <span className="guide-tag">{t.guideStripLabel}</span>
        <ol className="guide-steps">
          <li>{t.guideStep1}</li>
          <li>{t.guideStep2}</li>
          <li>{t.guideStep3}</li>
        </ol>
        <button type="button" className="btn guide-close" onClick={onClose}>
          {t.guideClose}
          <kbd>G</kbd>
        </button>
      </div>
      <div className="guide-cards">
        <article>
          <h3>{t.guideWhyTitle}</h3>
          <p>{t.guideWhyBody}</p>
        </article>
        <article>
          <h3>{t.guideModesTitle}</h3>
          <p>{t.guideModesBody}</p>
        </article>
        <article>
          <h3>{t.guideProofsTitle}</h3>
          <p>{t.guideProofsBody}</p>
        </article>
      </div>
    </section>
  );
}
