import {
  BSC_TESTNET_CHAIN_ID, DEFAULT_BSC_TESTNET_RPC_URL, DEFAULT_RPC_TIMEOUT_MS, type ManagedTxRecord,
} from '@nullcontact/shared';
import {
  decodeEventLog, decodeFunctionData, encodeFunctionData, getAddress, isAddress, isHash,
  keccak256, parseTransaction, recoverTransactionAddress,
  type Hex, type RpcTransaction, type RpcTransactionReceipt, type TransactionSerialized,
} from 'viem';
import { generatePrivateKey, privateKeyToAccount, type PrivateKeyAccount } from 'viem/accounts';
import { asAgentId, ERC8004_IDENTITY_REGISTRY_ABI as abi, type AgentId } from '../erc8004/abi.js';
import {
  EgressPolicyError, PayloadBudgetExceededError, RedirectBlockedError, StaleSessionError,
} from '../policy/egressPolicy.js';
import {
  isPostDispatchError, isPreDispatchError, JsonRpcError, type FlowMeta, type NullContactTransport,
} from '../transport/nullContactTransport.js';

/** Treat signed bytes as sensitive. Anyone holding them can submit this transaction. */
export interface PendingTxSnapshot {
  record: ManagedTxRecord;
  nonce: number;
  data: Hex;
  raw: Hex;
}

export interface PendingTxStore {
  load(): PendingTxSnapshot | null;
  save(snapshot: PendingTxSnapshot): void;
  clear(): void;
}

export interface RecoveryOptions {
  /** Allow one submission of the original bytes after two null hash lookups on a fresh tunnel. */
  rebroadcastIfAbsent?: boolean;
}

export interface RecoverableTxOptions {
  transport: NullContactTransport;
  rpcUrl?: string;
  privateKey?: Hex;
  onState?: (record: ManagedTxRecord) => void;
  confirmationWindowMs?: number;
  pollIntervalMs?: number;
  pollTimeoutMs?: number;
  pendingStore?: PendingTxStore;
  maxGasLimit?: bigint;
  maxGasPriceWei?: bigint;
}

export interface TxOverrides {
  nonce?: number;
  gasPrice?: bigint;
  gas?: bigint;
}

export type ExecuteTransactionParams = TxOverrides & {
  contractAddress: string;
  newAgentUri: string;
} & (
  | { methodName: 'register' }
  | { methodName: 'setAgentURI' | 'setTokenURI'; agentId: AgentId }
);

function quantity(value: unknown): bigint {
  if (typeof value !== 'string' || !/^0x(?:0|[1-9a-fA-F][0-9a-fA-F]*)$/.test(value)) {
    throw new TypeError('Invalid RPC quantity.');
  }
  return BigInt(value);
}

function sameHex(a: unknown, b: unknown): boolean {
  return typeof a === 'string' && typeof b === 'string' && a.toLowerCase() === b.toLowerCase();
}

function expectedEvent(record: ManagedTxRecord, tx: RpcTransaction, receipt: RpcTransactionReceipt): boolean {
  const call = decodeFunctionData({ abi, data: tx.input });
  if (call.functionName !== record.methodName) return false;
  return receipt.logs.some((log) => {
    if (log.removed || !sameHex(log.address, record.contractAddress) ||
        !sameHex(log.transactionHash, tx.hash) || !sameHex(log.blockHash, receipt.blockHash)) return false;
    try {
      const event = decodeEventLog({ abi, topics: log.topics, data: log.data, strict: true });
      if (call.functionName === 'register') {
        return event.eventName === 'Registered' && sameHex(event.args.owner, record.fromAddress) &&
          event.args.agentURI === record.newAgentUri && call.args[0] === record.newAgentUri;
      }
      return (call.functionName === 'setAgentURI' || call.functionName === 'setTokenURI') &&
        event.eventName === 'URIUpdated' && sameHex(event.args.updatedBy, record.fromAddress) &&
        event.args.agentId === call.args[0] && event.args.newURI === record.newAgentUri &&
        call.args[1] === record.newAgentUri;
    } catch {
      // A registry may emit other events. Only a strictly decoded match counts.
      return false;
    }
  });
}

function unknown(record: ManagedTxRecord, reason: string): ManagedTxRecord {
  return { ...record, txState: 'UNKNOWN', blockNumber: null, recoveryNote: reason };
}

function assertRecoverable(record: ManagedTxRecord): void {
  if ((record.txState !== 'UNKNOWN' && record.txState !== 'BROADCASTING') ||
      !record.precomputedHash || !isHash(record.precomputedHash)) {
    throw new TypeError('Expected UNKNOWN or BROADCASTING with a valid hash.');
  }
}

function copySnapshot(snapshot: PendingTxSnapshot): PendingTxSnapshot {
  const { record, nonce, data, raw } = snapshot;
  return { record: { ...record }, nonce, data, raw };
}

function checkedSnapshot(input: PendingTxSnapshot): PendingTxSnapshot {
  const snapshot = copySnapshot(input);
  const { record, nonce, data, raw } = snapshot;
  assertRecoverable(record);
  const tx = parseTransaction(raw);
  const call = decodeFunctionData({ abi, data });
  const uri = call.functionName === 'register' && call.args.length === 1 ? call.args[0] :
    call.functionName === 'setAgentURI' || call.functionName === 'setTokenURI' ? call.args[1] : undefined;
  if (!sameHex(record.precomputedHash, keccak256(raw)) || !isAddress(record.fromAddress) ||
      tx.type !== 'legacy' || tx.chainId !== BSC_TESTNET_CHAIN_ID || tx.v === undefined ||
      tx.nonce !== nonce || (tx.value ?? 0n) !== 0n || !sameHex(tx.to, record.contractAddress) ||
      !sameHex(tx.data, data) || call.functionName !== record.methodName ||
      uri === undefined || uri !== record.newAgentUri) {
    throw new TypeError('Pending snapshot does not match the signed transaction.');
  }
  return snapshot;
}

function initialRejection(error: unknown): string | null {
  if (isPostDispatchError(error) || error instanceof RedirectBlockedError) return null;
  // Only known admission failures on the first submission can release this lock.
  // In particular, "already known" and rejection of a retry are inconclusive.
  if (error instanceof JsonRpcError &&
      /^(?:insufficient funds|nonce too low|(?:intrinsic )?gas(?: limit| price)? too low)\b/i.test(error.message.trim())) {
    return 'RPC rejected the transaction before mempool admission.';
  }
  if (error instanceof PayloadBudgetExceededError) return 'Upload budget exceeded before submission.';
  if (isPreDispatchError(error) || error instanceof EgressPolicyError || error instanceof StaleSessionError) {
    return 'Submission stopped before dispatch.';
  }
  return null;
}

/** A single signer has at most one unresolved submission. Recovery defaults to read-only. */
export class RecoverableTxMachine {
  readonly #account: PrivateKeyAccount;
  private readonly transport: NullContactTransport;
  private readonly rpcUrl: string;
  private readonly windowMs: number;
  private readonly pollMs: number;
  private readonly pollTimeoutMs: number;
  private readonly onState?: (record: ManagedTxRecord) => void;
  private readonly pendingStore?: PendingTxStore;
  private readonly maxGasLimit: bigint;
  private readonly maxGasPriceWei: bigint;
  private busy = false;
  // Older callers may have only a record. Never infer signed bytes or a nonce in that case.
  private pending?: PendingTxSnapshot | { record: ManagedTxRecord; nonce?: never; data?: never; raw?: never };

  constructor(options: RecoverableTxOptions) {
    this.transport = options.transport;
    this.rpcUrl = options.rpcUrl ?? DEFAULT_BSC_TESTNET_RPC_URL;
    this.windowMs = options.confirmationWindowMs ?? 60_000;
    this.pollMs = options.pollIntervalMs ?? 3_000;
    this.pollTimeoutMs = options.pollTimeoutMs ?? DEFAULT_RPC_TIMEOUT_MS;
    if (!Number.isSafeInteger(this.windowMs) || this.windowMs < 0 ||
        !Number.isSafeInteger(this.pollTimeoutMs) || this.pollTimeoutMs <= 0 || this.pollTimeoutMs > 2_147_483_647 ||
        !Number.isSafeInteger(this.pollMs) || this.pollMs <= 0 || this.pollMs > 2_147_483_647) {
      throw new RangeError('Invalid confirmation window, poll timeout or poll interval.');
    }
    this.onState = options.onState;
    this.maxGasLimit = options.maxGasLimit ?? 1_000_000n;
    this.maxGasPriceWei = options.maxGasPriceWei ?? 50_000_000_000n;
    if (typeof this.maxGasLimit !== 'bigint' || this.maxGasLimit <= 0n ||
        typeof this.maxGasPriceWei !== 'bigint' || this.maxGasPriceWei < 0n) {
      throw new RangeError('Invalid gas caps.');
    }
    this.#account = privateKeyToAccount(options.privateKey ?? generatePrivateKey());
    this.pendingStore = options.pendingStore;
    const saved = this.pendingStore?.load();
    if (saved) this.pending = checkedSnapshot(saved);
  }

  get address() { return this.#account.address; }

  exportPendingState(): PendingTxSnapshot | null {
    return this.pending?.raw ? copySnapshot(this.pending) : null;
  }

  restorePendingState(snapshot: PendingTxSnapshot): void {
    const restored = checkedSnapshot(snapshot);
    this.assertSameSubmission(restored.record);
    this.pendingStore?.save(copySnapshot(restored));
    this.pending = restored;
  }

  private assertSameSubmission(record: ManagedTxRecord): void {
    if (this.busy) throw new Error('Another submission is in progress.');
    const prior = this.pending?.record;
    if (prior && (!sameHex(prior.precomputedHash, record.precomputedHash) ||
        !sameHex(prior.fromAddress, record.fromAddress) || !sameHex(prior.contractAddress, record.contractAddress) ||
        prior.methodName !== record.methodName || prior.newAgentUri !== record.newAgentUri)) {
      throw new Error('Recovery record does not match the existing submission.');
    }
  }

  private emit(record: ManagedTxRecord): ManagedTxRecord {
    try {
      if (this.onState) void Promise.resolve(this.onState({ ...record })).catch(() => undefined);
    } catch { /* Isolate UI listener errors. */ }
    return record;
  }

  private rpc<T>(method: string, params: unknown[], deadline?: number): Promise<T> {
    const meta: FlowMeta = { flowStage: 'MANAGE' };
    if (deadline !== undefined) {
      const remaining = deadline - Date.now();
      if (remaining <= 0) throw new DOMException('Confirmation window elapsed', 'TimeoutError');
      meta.timeoutMs = Math.min(this.pollTimeoutMs, remaining);
    }
    return this.transport.guardedJsonRpc<T>(this.rpcUrl, { method, params }, meta);
  }

  async executeTransaction(params: ExecuteTransactionParams): Promise<ManagedTxRecord> {
    if (this.busy || this.pending) throw new Error('Resolve the existing submission before signing again.');
    this.busy = true;
    try {
      const { methodName, newAgentUri, contractAddress } = params;
      if (!isAddress(contractAddress)) throw new TypeError('Invalid registry address.');
      const to = getAddress(contractAddress);
      const sessionId = this.transport.status.sessionId;
      const data = params.methodName === 'register'
        ? encodeFunctionData({ abi, functionName: 'register', args: [newAgentUri] })
        : encodeFunctionData({ abi, functionName: params.methodName, args: [asAgentId(params.agentId), newAgentUri] });
      // Fetch pre-sign parameters sequentially so the first RPC warms the Nym TLS pool
      // instead of racing three simultaneous cold TLS handshakes on a fresh tunnel.
      const nonce = params.nonce ?? Number(quantity(await this.rpc('eth_getTransactionCount', [this.address, 'pending'])));
      const gasPrice = params.gasPrice ?? quantity(await this.rpc('eth_gasPrice', []));
      const gas = params.gas ?? quantity(await this.rpc('eth_estimateGas', [{ from: this.address, to, data }]));
      if (!Number.isSafeInteger(nonce) || nonce < 0 || gas <= 0n || gasPrice < 0n) {
        throw new RangeError('Invalid nonce or gas parameters.');
      }
      if (gas > this.maxGasLimit) throw new RangeError('Gas limit exceeds maxGasLimit.');
      if (gasPrice > this.maxGasPriceWei) throw new RangeError('Gas price exceeds maxGasPriceWei.');

      const raw = await this.#account.signTransaction({
        type: 'legacy', chainId: BSC_TESTNET_CHAIN_ID, to, data, nonce, gasPrice, gas, value: 0n,
      });
      const hash = keccak256(raw);
      const signed = this.emit({
        txState: 'SIGNED_LOCAL', precomputedHash: hash, sessionId, fromAddress: this.address,
        contractAddress: to, methodName, newAgentUri, blockNumber: null, broadcastLatencyMs: null, recoveryNote: null,
      });
      if (!this.current(signed)) {
        return this.emit({ ...signed, txState: 'FAILED', recoveryNote: 'Session changed before submission.' });
      }
      const record: ManagedTxRecord = { ...signed, txState: 'BROADCASTING' };
      try {
        this.stageBroadcast({ record, nonce, data, raw });
      } catch {
        return this.finish({ ...record, txState: 'FAILED', recoveryNote: 'Pending store unavailable before submission.' });
      }
      if (!this.current(record)) {
        return this.finish({ ...record, txState: 'FAILED', recoveryNote: 'Session changed before submission.' });
      }
      const start = Date.now();
      let reply: unknown;
      try {
        // An abort does not cancel a submitted transaction. Never retry automatically.
        reply = await this.rpc('eth_sendRawTransaction', [raw]);
      } catch (error) {
        record.broadcastLatencyMs = Date.now() - start;
        const rejection = initialRejection(error);
        if (rejection) return this.finish({ ...record, txState: 'FAILED', recoveryNote: rejection });
        return this.finish(unknown(record, 'Broadcast error or timeout -> UNKNOWN. Recover by hash.'));
      }
      record.broadcastLatencyMs = Date.now() - start;
      if (!sameHex(reply, hash)) return this.finish(unknown(record, 'RPC returned a different transaction hash.'));
      return this.finish(await this.observe(record));
    } finally {
      this.busy = false;
    }
  }

  async recoverAfterUnknown(input: ManagedTxRecord, options: RecoveryOptions = {}): Promise<ManagedTxRecord> {
    assertRecoverable(input);
    this.assertSameSubmission(input);
    const record = { ...(this.pending?.record ?? input) };
    const recovery = { rebroadcastIfAbsent: options.rebroadcastIfAbsent === true };
    this.busy = true;
    this.pending ??= { record: { ...record } };
    try {
      if (this.pending.raw && !sameHex(
        await recoverTransactionAddress({ serializedTransaction: this.pending.raw as TransactionSerialized }), record.fromAddress,
      )) throw new TypeError('Pending snapshot signer mismatch.');
      try {
        await this.transport.rotateSession('Recover an unresolved transaction by hash');
      } catch {
        return this.finish(unknown(record, 'Recovery tunnel unavailable. Transaction remains UNKNOWN.'));
      }
      record.sessionId = this.transport.status.sessionId;
      return this.finish(await this.observe(record, recovery));
    } finally {
      this.busy = false;
    }
  }

  private stageBroadcast(snapshot: PendingTxSnapshot): void {
    this.pending = copySnapshot(snapshot);
    this.pendingStore?.save(copySnapshot(snapshot));
    this.emit(snapshot.record);
  }

  private finish(record: ManagedTxRecord): ManagedTxRecord {
    if (record.txState === 'CONFIRMED' || record.txState === 'FAILED') {
      const persisted = this.pending?.raw;
      this.pending = undefined;
      try {
        if (persisted) this.pendingStore?.clear();
      } catch {
        record.recoveryNote += ' Could not clear the pending store.';
      }
    } else if (this.pending) {
      this.pending.record = { ...record };
      try {
        if (this.pending.raw) this.pendingStore?.save(copySnapshot(this.pending));
      } catch {
        // A previously saved BROADCASTING snapshot remains recoverable.
        record.recoveryNote += ' Could not update the pending store.';
      }
    }
    return this.emit(record);
  }

  private current(record: ManagedTxRecord): boolean {
    const { sessionId, phase } = this.transport.status;
    return sessionId === record.sessionId && phase === 'READY';
  }

  private async lookup(record: ManagedTxRecord, deadline: number) {
    const params = [record.precomputedHash];
    const receipt = await this.rpc<RpcTransactionReceipt | null>('eth_getTransactionReceipt', params, deadline);
    if (!this.current(record)) throw new StaleSessionError(record.sessionId);
    const tx = await this.rpc<RpcTransaction | null>('eth_getTransactionByHash', params, deadline);
    if (!this.current(record)) throw new StaleSessionError(record.sessionId);
    if (Date.now() >= deadline) throw new DOMException('Confirmation window elapsed', 'TimeoutError');
    return { receipt, tx, missing: receipt === null && tx === null };
  }

  private async observe(record: ManagedTxRecord, recovery?: RecoveryOptions): Promise<ManagedTxRecord> {
    const deadline = Date.now() + this.windowMs;
    const elapsed = () => unknown(record, 'Confirmation window elapsed without a verified receipt.');
    let replay = recovery?.rebroadcastIfAbsent ? this.exportPendingState() : null;
    let absent = 0;
    try {
      while (this.current(record)) {
        if (Date.now() >= deadline) return elapsed();
        const { receipt, tx, missing } = await this.lookup(record, deadline);
        if (!this.current(record)) break;
        if (receipt && tx && tx.blockHash) return this.verify(record, receipt, tx);
        if (!missing) replay = null;
        if (replay) {
          // The original submission may still execute. Never sign again or unlock on a retry error.
          this.stageBroadcast({ ...replay, record: { ...record, txState: 'BROADCASTING' } });
          if (!this.current(record)) break;
          const reply = await this.rpc('eth_sendRawTransaction', [replay.raw], deadline);
          if (!sameHex(reply, record.precomputedHash)) return unknown(record, 'Unverified rebroadcast response.');
          replay = null;
          continue;
        }
        absent = missing ? absent + 1 : 0;
        // Use the last poll interval for the finalized nonce and hash recheck.
        // A missing hash alone is inconclusive, even after rotation.
        const nonce = this.pending?.nonce;
        if (recovery && absent >= 2 && nonce !== undefined && deadline - Date.now() <= this.pollMs) {
          const finalized = quantity(await this.rpc('eth_getTransactionCount', [record.fromAddress, 'finalized'], deadline));
          if (this.current(record) && finalized > BigInt(nonce)) {
            // Our own transaction may have advanced the nonce after the previous poll.
            const last = await this.lookup(record, deadline);
            if (!this.current(record)) break;
            if (last.receipt && last.tx) return this.verify(record, last.receipt, last.tx);
            if (last.missing) {
              return { ...record, txState: 'FAILED', recoveryNote: 'Finalized nonce consumed without this hash' };
            }
          }
        }
        const remaining = deadline - Date.now();
        if (remaining <= 0) return elapsed();
        await new Promise((resolve) => setTimeout(resolve, Math.min(this.pollMs, remaining)));
      }
      return unknown(record, 'Session changed during confirmation.');
    } catch {
      if (Date.now() >= deadline) return elapsed();
      return unknown(record, 'Could not verify transaction evidence. Recover by hash.');
    }
  }

  private verify(record: ManagedTxRecord, receipt: RpcTransactionReceipt, tx: RpcTransaction): ManagedTxRecord {
    const hash = record.precomputedHash;
    const blockNumber = Number(quantity(receipt.blockNumber));
    if (!hash || !sameHex(receipt.transactionHash, hash) || !sameHex(tx.hash, hash) ||
        !sameHex(receipt.from, record.fromAddress) || !sameHex(tx.from, record.fromAddress) ||
        !sameHex(receipt.to, record.contractAddress) || !sameHex(tx.to, record.contractAddress) ||
        !isHash(receipt.blockHash) || !sameHex(tx.blockHash, receipt.blockHash) ||
        tx.blockNumber !== receipt.blockNumber || !Number.isSafeInteger(blockNumber) || blockNumber < 1 ||
        (tx.chainId !== undefined && quantity(tx.chainId) !== BigInt(BSC_TESTNET_CHAIN_ID)) ||
        (tx.nonce !== undefined && this.pending?.nonce !== undefined && quantity(tx.nonce) !== BigInt(this.pending.nonce)) ||
        (this.pending?.data && !sameHex(tx.input, this.pending.data))) {
      return unknown(record, 'Receipt and transaction evidence do not match the submission.');
    }
    if (receipt.status === '0x0') {
      return { ...record, blockNumber, txState: 'FAILED', recoveryNote: 'Mined transaction reverted.' };
    }
    if (receipt.status !== '0x1' || !expectedEvent(record, tx, receipt)) {
      return unknown(record, 'Successful status and expected IdentityRegistry event could not both be verified.');
    }
    const prefix = record.txState === 'UNKNOWN' ? 'UNKNOWN -> ' : '';
    return {
      ...record, blockNumber, txState: 'CONFIRMED',
      recoveryNote: `${prefix}Verified confirmed on Session #${record.sessionId}`,
    };
  }
}
