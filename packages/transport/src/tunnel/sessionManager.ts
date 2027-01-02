import {
  DEFAULT_KEEPALIVE_INTERVAL_SEC, DEFAULT_MAX_CONCURRENT, DEFAULT_PAYLOAD_BUDGET_BYTES,
  type TunnelStatus,
} from '@nullcontact/shared';
import type { NymBackend, NymBackendFactory, SetupMixTunnelOpts } from '../backend/nymBackend.js';
import { createIsolatedNymBackend } from '../backend/isolatedBackend.js';
import { secureTunnelOptions, StaleSessionError, TunnelNotReadyError } from '../policy/egressPolicy.js';

export interface SessionOptions {
  backendFactory?: NymBackendFactory;
  tunnelOptions?: SetupMixTunnelOpts;
  bootstrapTimeoutMs?: number;
  keepaliveProbe?: () => Promise<unknown>;
  maxKeepaliveFailures?: number;
}

interface Waiter {
  resume(): void;
  reject(error: Error): void;
}

function initialStatus(sessionId: number): TunnelStatus {
  return {
    phase: 'IDLE', sessionId, entryGateway: null, exitIp: null, exitCountry: null,
    bootstrapMs: null, lastKeepaliveAt: null, keepaliveIntervalSec: DEFAULT_KEEPALIVE_INTERVAL_SEC,
    payloadBudgetBytes: DEFAULT_PAYLOAD_BUDGET_BYTES, activeInFlight: 0,
    maxConcurrent: DEFAULT_MAX_CONCURRENT,
  };
}

export class TunnelSessionManager {
  private state = initialStatus(0);
  private backend?: NymBackend;
  private timer?: ReturnType<typeof setInterval>;
  private readonly statusListeners = new Set<(status: TunnelStatus) => void>();
  private readonly queue: Waiter[] = [];
  private readonly factory: NymBackendFactory;
  private readonly settings: SetupMixTunnelOpts;
  private readonly bootstrapTimeoutMs: number;
  private readonly probe?: () => Promise<unknown>;
  private readonly maxKeepaliveFailures: number;
  private failures = 0;
  private lifetime = new AbortController();
  private teardown = Promise.resolve();

  constructor(options: SessionOptions = {}) {
    this.factory = options.backendFactory ?? createIsolatedNymBackend;
    this.settings = secureTunnelOptions(options.tunnelOptions);
    this.bootstrapTimeoutMs = options.bootstrapTimeoutMs ?? 60_000;
    if (!Number.isSafeInteger(this.bootstrapTimeoutMs) || this.bootstrapTimeoutMs < 1 ||
        this.bootstrapTimeoutMs > 2_147_483_647) {
      throw new RangeError('bootstrapTimeoutMs must be a positive 32-bit timer interval');
    }
    this.probe = options.keepaliveProbe;
    this.maxKeepaliveFailures = options.maxKeepaliveFailures ?? 3;
    if (!Number.isSafeInteger(this.maxKeepaliveFailures) || this.maxKeepaliveFailures < 1) {
      throw new RangeError('maxKeepaliveFailures must be a positive integer');
    }
  }

  get status(): TunnelStatus { return { ...this.state }; }
  get sessionSignal(): AbortSignal { return this.lifetime.signal; }

  subscribeStatus(listener: (status: TunnelStatus) => void): () => void {
    this.statusListeners.add(listener);
    return () => { this.statusListeners.delete(listener); };
  }

  private publish(): void {
    for (const listener of this.statusListeners) {
      try {
        void Promise.resolve(listener(this.status)).catch(() => undefined);
      } catch { /* A failed observer cannot change session control flow. */ }
    }
  }

  bootstrap(): Promise<TunnelStatus> { return this.start('BOOTSTRAPPING'); }

  rotateSession(reason: string): Promise<TunnelStatus> {
    if (!reason.trim()) throw new TypeError('A session rotation requires a reason');
    return this.start('ROTATING');
  }

  private detach(reason: Error = new StaleSessionError(this.state.sessionId)): Promise<void> {
    clearInterval(this.timer);
    const previous = this.backend;
    this.backend = undefined;
    this.state.activeInFlight = 0;
    this.lifetime.abort(reason);
    this.queue.splice(0).forEach(job => job.reject(new StaleSessionError(this.state.sessionId)));
    if (previous) {
      this.teardown = this.teardown.then(async () => {
        let timer: ReturnType<typeof setTimeout> | undefined;
        try {
          await Promise.race([
            previous.disconnectMixTunnel(),
            new Promise<void>(resolve => { timer = setTimeout(resolve, 4000); }),
          ]);
        } catch {
          // A dead worker must not prevent a fresh session from starting.
        } finally {
          clearTimeout(timer);
        }
      });
    }
    if (this.state.phase === 'FAILED') this.publish();
    return this.teardown;
  }

  async killTunnel(): Promise<void> {
    this.state.phase = 'FAILED';
    await this.detach();
  }

  private async setup(session: TunnelStatus, cleanup: Promise<void>): Promise<void> {
    await cleanup;
    this.assertCurrent(session);
    if (session.phase !== 'BOOTSTRAPPING') {
      session.phase = 'BOOTSTRAPPING';
      this.publish();
      this.assertCurrent(session);
    }
    const backend = this.backend = this.factory();
    await backend.setupMixTunnel(secureTunnelOptions(this.settings));
    this.assertCurrent(session);
    const state = await backend.getTunnelState();
    if (state.state !== 'ready') throw new TunnelNotReadyError('Nym setup ended in ' + state.state);
  }

  private async start(phase: 'BOOTSTRAPPING' | 'ROTATING'): Promise<TunnelStatus> {
    const cleanup = this.detach();
    this.lifetime = new AbortController();
    this.failures = 0;
    const session = this.state = initialStatus(this.state.sessionId + 1);
    session.phase = phase;
    const started = performance.now();
    const signal = this.sessionSignal;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let cancel: () => void;
    const deadline = new Promise<never>((_, reject) => {
      cancel = () => reject(signal.reason);
      signal.addEventListener('abort', cancel, { once: true });
      timer = setTimeout(() => reject(new DOMException('Nym bootstrap timed out', 'TimeoutError')),
        this.bootstrapTimeoutMs);
    });
    try {
      this.publish();
      await Promise.race([this.setup(session, cleanup), deadline]);
      this.assertCurrent(session);
      session.phase = 'READY';
      session.bootstrapMs = Math.round(performance.now() - started);
      this.armKeepalive(session);
      this.publish();
      return this.status;
    } catch (error) {
      this.assertCurrent(session);
      session.phase = 'FAILED';
      // Teardown is serialized with the next start, even if disconnect hangs.
      void this.detach();
      throw error;
    } finally {
      clearTimeout(timer);
      signal.removeEventListener('abort', cancel!);
    }
  }

  private degrade(session: TunnelStatus, reason: string): void {
    if (this.state !== session || session.phase !== 'READY') return;
    session.phase = 'DEGRADED';
    clearInterval(this.timer);
    this.publish();
    queueMicrotask(() => {
      // Do not undo a concurrent kill or replace a newer session.
      if (this.state === session && session.phase === 'DEGRADED') {
        // Only isolated backends can replace their own worker. A verifier
        // window uses the SDK directly so its supervisor must start a new one.
        if (this.backend?.requiresFreshRealm) void this.killTunnel();
        else void this.rotateSession(reason).catch(() => { /* start() fails closed. */ });
      }
    });
  }

  // #7558: periodically exercise the actual tunnel. Liveness only. A periodic
  // request adds observable traffic and does not improve anonymity.
  private armKeepalive(session: TunnelStatus): void {
    let running = false;
    this.timer = setInterval(async () => {
      if (running || session !== this.state || session.phase !== 'READY') return;
      running = true;
      let timeout: ReturnType<typeof setTimeout> | undefined;
      try {
        // A standalone manager or a custom probe may have no transport
        // deadline. Leave time for the next tick even if it never settles.
        const probe = this.probe ? this.probe() :
          this.run(backend => backend.mixDNS('bsc-dataseed.bnbchain.org'), undefined, { probe: true });
        await Promise.race([
          probe,
          new Promise<never>((_, reject) => {
            timeout = setTimeout(() => reject(new Error('Keepalive timed out')), 25_000);
            timeout.unref?.();
          }),
        ]);
        if (session === this.state && session.phase === 'READY') {
          session.lastKeepaliveAt = Date.now();
          this.failures = 0;
          this.publish();
        }
      } catch {
        if (session === this.state && session.phase === 'READY' && ++this.failures >= this.maxKeepaliveFailures) {
          this.degrade(session, 'Consecutive keepalive failures');
        }
      } finally {
        clearTimeout(timeout);
        running = false;
      }
    }, session.keepaliveIntervalSec * 1000);
    this.timer.unref?.();
  }

  private assertCurrent(session: TunnelStatus): void {
    if (session !== this.state || session.phase === 'FAILED') throw new StaleSessionError(session.sessionId);
  }

  assertReady(id = this.state.sessionId): void {
    if (id !== this.state.sessionId) throw new StaleSessionError(id);
    if (this.state.phase !== 'READY' || !this.backend) {
      throw new TunnelNotReadyError('Tunnel is ' + this.state.phase);
    }
  }

  // Recheck the same SDK session before a second dispatch, without acquiring
  // another concurrency slot or extending the caller's deadline.
  async verifyReady(id: number, probe = false): Promise<void> {
    this.assertReady(id);
    const state = await this.backend!.getTunnelState().catch(() => null);
    this.assertReady(id);
    if (state?.state !== 'ready') {
      const unavailable = new TunnelNotReadyError('Nym state is ' + (state?.state ?? 'unavailable'));
      if (state || !probe) {
        this.state.phase = 'FAILED';
        await this.detach(unavailable);
      }
      throw unavailable;
    }
  }

  observeExit(sessionId: number, ip: string, country: string | null): void {
    this.assertReady(sessionId);
    this.state.exitIp = ip;
    this.state.exitCountry = country;
    this.publish();
  }

  private async acquire(session: TunnelStatus, signal?: AbortSignal): Promise<void> {
    signal?.throwIfAborted();
    if (session.activeInFlight < session.maxConcurrent) {
      session.activeInFlight++;
      this.publish();
      return;
    }
    await new Promise<void>((resolve, reject) => {
      const done = () => signal?.removeEventListener('abort', abort);
      const job: Waiter = {
        resume: () => { done(); resolve(); },
        reject: error => { done(); reject(error); },
      };
      const abort = () => {
        const index = this.queue.indexOf(job);
        if (index >= 0) this.queue.splice(index, 1);
        reject(signal?.reason);
      };
      signal?.addEventListener('abort', abort, { once: true });
      this.queue.push(job);
    });
  }

  // Attach the hard deadline only after acquiring a slot. A queue timeout
  // cannot retire a healthy tunnel. Probes have their own failure threshold.
  async run<T>(
    work: (backend: NymBackend) => Promise<T>, signal?: AbortSignal,
    { probe = false, deadline }: { probe?: boolean; deadline?: AbortSignal } = {},
  ): Promise<T> {
    this.assertReady();
    const session = this.state;
    const backend = this.backend!;
    if (!probe) await this.acquire(session, signal);
    const stalled = () => this.degrade(session, 'Backend request deadline exceeded');
    if (!probe) deadline?.addEventListener('abort', stalled, { once: true });
    try {
      this.assertCurrent(session);
      this.assertReady();
      signal?.throwIfAborted();
      await this.verifyReady(session.sessionId, probe);
      signal?.throwIfAborted();
      const result = await work(backend);
      this.assertCurrent(session);
      if (!probe) this.failures = 0;
      return result;
    } catch (error) {
      if (session === this.state && error instanceof TunnelNotReadyError) throw error;
      if (this.state !== session || this.backend !== backend) throw new StaleSessionError(session.sessionId);
      throw error;
    } finally {
      deadline?.removeEventListener('abort', stalled);
      if (!probe && session === this.state && backend === this.backend) {
        const next = this.queue.shift();
        if (next) next.resume();
        else {
          session.activeInFlight--;
          this.publish();
        }
      }
    }
  }
}
