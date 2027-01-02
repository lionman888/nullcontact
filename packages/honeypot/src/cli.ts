import { startHoneypotServer } from './server.js';

const trustedProxyHeader = process.env.TRUSTED_PROXY_HEADER;
if (trustedProxyHeader !== undefined && trustedProxyHeader !== 'none' &&
    trustedProxyHeader !== 'x-real-ip' && trustedProxyHeader !== 'cf-connecting-ip') {
  throw new TypeError('TRUSTED_PROXY_HEADER must be none, x-real-ip or cf-connecting-ip');
}
const allowPublicRawIps = process.env.ALLOW_PUBLIC_RAW_IPS === 'true';
const server = await startHoneypotServer({
  host: process.env.HOST ?? '127.0.0.1',
  port: Number(process.env.PORT ?? 8787),
  name: process.env.AGENT_NAME,
  resetToken: process.env.RESET_TOKEN,
  observerToken: process.env.OBSERVER_TOKEN,
  allowPublicRawIps,
  origin: process.env.PUBLIC_ORIGIN,
  trustProxyHeaders: process.env.TRUST_PROXY_HEADERS === 'true',
  trustedProxyHeader,
  onConnectionEvent: process.env.LOG_CONNECTION_LIFECYCLE === 'true'
    ? event => console.log(JSON.stringify(event)) : undefined,
});
console.log('Honeypot listening at ' + server.url);
if (allowPublicRawIps) console.warn('Public raw IP access is enabled. Use only with consenting participants.');

for (const signal of ['SIGINT', 'SIGTERM']) {
  process.once(signal, () => { void server.close(); });
}
