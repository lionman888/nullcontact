import { redactIp } from '@nullcontact/shared';
import type { ConsoleSnapshot } from '../types.js';

// Also mask a known operator IP if it appears in nested text or another echo.
export function operatorRedactor(snap: ConsoleSnapshot) {
  const ips = new Set([
    snap.directEchoIp,
    ...snap.events.filter(e => e.verdict === 'CLEARNET').map(e => e.exitIpObserved),
    ...snap.observations.filter(o => o.sessionId === 0 || o.mode === 'DIRECT_BASELINE' || o.trackingPixelHit).map(o => o.observedIp),
  ]);
  const replacements = new Map<string, string>();
  if (snap.redact) {
    for (const ip of ips) {
      if (!ip || /^(?:\d{1,3}\.){2}x\.x$|^(?:[a-f\d]{1,4}:){3}x:x:x:x:x$/i.test(ip)) continue;
      replacements.set(ip, redactIp(ip));
    }
  }
  return (text: string) => {
    for (const [ip, masked] of replacements) text = text.replaceAll(ip, masked);
    return text;
  };
}
