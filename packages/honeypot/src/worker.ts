import { createHoneypotApp, type HoneypotApp, type HoneypotOptions } from './app.js';

interface WorkerEnv {
  RESET_TOKEN?: string;
  OBSERVER_TOKEN?: string;
  ALLOW_PUBLIC_RAW_IPS?: string;
  AGENT_NAME?: string;
}

type WorkerRequest = Request & { cf?: { asn?: number; country?: string } };

// In-memory observations live only in this Worker isolate.
let current: { app: HoneypotApp; options: HoneypotOptions } | undefined;

export default {
  fetch(request: WorkerRequest, env: WorkerEnv = {}): Promise<Response> {
    const { RESET_TOKEN: resetToken, OBSERVER_TOKEN: observerToken, AGENT_NAME: name } = env;
    const allowPublicRawIps = env.ALLOW_PUBLIC_RAW_IPS === 'true';
    if (!current || current.options.resetToken !== resetToken || current.options.name !== name ||
        current.options.observerToken !== observerToken || current.options.allowPublicRawIps !== allowPublicRawIps) {
      const options = { resetToken, observerToken, allowPublicRawIps, name };
      current = { app: createHoneypotApp(options), options };
    }
    // Cloudflare supplies this header. An incoming X-Forwarded-For chain is untrusted.
    const ip = request.headers.get('CF-Connecting-IP')?.trim();
    return current.app.fetch(request, {
      ip, ipSource: ip ? 'cf-connecting-ip' : null, asn: request.cf?.asn, country: request.cf?.country,
    });
  },
};
