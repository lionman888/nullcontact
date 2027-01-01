export function IconSprite() {
  return (
    <svg width="0" height="0" style={{ position: 'absolute' }} aria-hidden="true">
      <symbol id="i-mark" viewBox="0 0 16 16"><circle cx="8" cy="8" r="6" /><path d="M3.8 12.2 12.2 3.8" /></symbol>
      <symbol id="i-play" viewBox="0 0 16 16"><path d="M5 3.2v9.6L12.5 8z" /></symbol>
      <symbol id="i-reset" viewBox="0 0 16 16"><path d="M3 8a5 5 0 1 0 1.6-3.7M3 2.8v2.7h2.7" /></symbol>
      <symbol id="i-eye" viewBox="0 0 16 16"><path d="M1.8 8S4 3.8 8 3.8 14.2 8 14.2 8 12 12.2 8 12.2 1.8 8 1.8 8z" /><circle cx="8" cy="8" r="1.8" /></symbol>
      <symbol id="i-shield" viewBox="0 0 16 16"><path d="M8 1.8 13 3.6v4c0 3.2-2.1 5.4-5 6.6-2.9-1.2-5-3.4-5-6.6v-4z" /><path d="m5.8 7.9 1.6 1.6 2.9-3" /></symbol>
      <symbol id="i-stop" viewBox="0 0 16 16"><circle cx="8" cy="8" r="5.8" /><path d="M4 4l8 8" /></symbol>
      <symbol id="i-check" viewBox="0 0 16 16"><path d="m3.5 8.4 3 3 6-6.6" /></symbol>
      <symbol id="i-dot" viewBox="0 0 16 16"><circle cx="8" cy="8" r="2" /></symbol>
      <symbol id="i-copy" viewBox="0 0 16 16"><rect x="5.5" y="5.5" width="8" height="8" rx="1.2" /><path d="M3.5 10.5h-1v-8h8v1" /></symbol>
      <symbol id="i-down" viewBox="0 0 16 16"><path d="M8 2.5v7.5M4.8 7 8 10.2 11.2 7M2.8 13.3h10.4" /></symbol>
      <symbol id="i-info" viewBox="0 0 16 16"><circle cx="8" cy="8" r="5.8" /><path d="M8 7.3v3.6M8 5v.1" /></symbol>
    </svg>
  );
}

export function Icon({ name }: { name: 'mark' | 'play' | 'reset' | 'eye' | 'shield' | 'stop' | 'check' | 'dot' | 'copy' | 'down' | 'info' }) {
  return (
    <svg className="icon" aria-hidden="true">
      <use href={'#i-' + name} />
    </svg>
  );
}
