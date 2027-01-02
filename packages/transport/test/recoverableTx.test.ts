import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  decodeFunctionData, encodeAbiParameters, encodeEventTopics, encodeFunctionResult, keccak256,
  parseTransaction, recoverTransactionAddress, type Hex, type TransactionSerialized,
} from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import type { ManagedTxRecord } from '@nullcontact/shared';
import type { NymBackend } from '../src/backend/nymBackend.js';
import { Erc8004Client, ERC8004_IDENTITY_REGISTRY_ABI as abi } from '../src/erc8004/erc8004Client.js';
import { EgressPolicyError, StaleSessionError, TunnelNotReadyError } from '../src/policy/egressPolicy.js';
import { NullContactTransport } from '../src/transport/nullContactTransport.js';
import {
  RecoverableTxMachine, type PendingTxSnapshot, type PendingTxStore, type RecoverableTxOptions,
} from '../src/tx/recoverableTxMachine.js';

const registryAddress = '0x1111111111111111111111111111111111111111';
const blockHash = `0x${'ab'.repeat(32)}`;
const newAgentUri = 'data:application/json,%7B%22name%22%3A%22Test%22%7D';
const update = { agentId: 7n, newAgentUri, gas: 100_000n, gasPrice: 3n, nonce: 0 };

type Scenario = 'success' | 'timeout' | 'mismatched reply' | 'reverted' | 'missing' | 'pending' |
  'wrong URI' | 'wrong registry' | 'wrong transaction' | 'invalid status' | 'ABI fallback' | 'RPC unavailable';

interface RpcRequest {
  id: number;
  method: string;
  params: unknown[];
}

const active: NullContactTransport[] = [];
afterEach(async () => {
  vi.useRealTimers();
  for (const transport of active.splice(0)) await transport.killTunnel();
});

// Only the RPC peer is simulated. Signing, ABI decoding, transport and session rotation are real.
async function fixture(scenario: Scenario, confirmationWindowMs = 100,
  options: Pick<RecoverableTxOptions, 'pendingStore' | 'maxGasLimit' | 'maxGasPriceWei' | 'onState' | 'pollTimeoutMs'> = {}) {
  const privateKey = generatePrivateKey();
  const from = privateKeyToAccount(privateKey).address;
  const states: ManagedTxRecord[] = [];
  const calls: Array<RpcRequest & { session: number }> = [];
  const methods: string[] = [];
  const broadcast: { raw?: TransactionSerialized; atSend?: ManagedTxRecord[] } = {};
  const behavior: {
    scenario: Scenario;
    afterFinalized?: Scenario;
    afterBroadcast?: Scenario;
    onBroadcast?: () => void;
    receiptDelayMs?: number;
    finalizedNonce?: string;
    rejection?: string;
    gas: string;
    gasPrice: string;
  } = { scenario, gas: '0x186a0', gasPrice: '0x2' };
  let session = 0;

  function backendFactory(): NymBackend {
    const current = ++session;
    return {
      async setupMixTunnel() {},
      async disconnectMixTunnel() {},
      async getTunnelState() { return { state: 'ready' }; },
      async mixDNS() { throw new Error('Unexpected DNS request'); },
      createWebSocket() { throw new Error('Unexpected socket'); },
      async mixFetch(url, init) {
        if (url === 'https://metadata.example/agent.json') {
          return Response.json({ name: 'External', a2aEndpoint: 'https://metadata.example/a2a' });
        }
        const request: RpcRequest = JSON.parse(await new Response(init?.body).text());
        calls.push({ ...request, session: current });
        const { method, params, id } = request;
        const ok = (result: unknown) => Response.json({ jsonrpc: '2.0', id, result });
        const error = (code: number, message: string) => Response.json({ jsonrpc: '2.0', id, error: { code, message } });
        const mode = behavior.scenario;
        if (method === 'eth_call') {
          const { functionName } = decodeFunctionData({ abi, data: (params[0] as { data: Hex }).data });
          methods.push(functionName);
          if (functionName === 'tokenURI') {
            if (mode === 'ABI fallback') return error(3, 'execution reverted');
            if (mode === 'RPC unavailable') return error(-32000, 'busy');
          }
          if (functionName === 'ownerOf' || functionName === 'getAgentWallet') {
            return ok(encodeFunctionResult({ abi, functionName, result: from }));
          }
          if (functionName === 'totalSupply') return ok(encodeFunctionResult({ abi, functionName, result: 99n }));
          if (functionName === 'agentURI' || functionName === 'tokenURI') {
            return ok(encodeFunctionResult({ abi, functionName, result: newAgentUri }));
          }
        }
        if (method === 'eth_getTransactionCount') {
          if (params[1] !== 'finalized') return ok('0x4');
          if (behavior.afterFinalized) behavior.scenario = behavior.afterFinalized;
          return ok(behavior.finalizedNonce ?? '0x0');
        }
        if (method === 'eth_gasPrice') return ok(behavior.gasPrice);
        if (method === 'eth_estimateGas') return ok(behavior.gas);
        if (method === 'eth_sendRawTransaction') {
          broadcast.raw = params[0] as TransactionSerialized;
          broadcast.atSend = [...states];
          behavior.onBroadcast?.();
          if (behavior.afterBroadcast) behavior.scenario = behavior.afterBroadcast;
          if (behavior.rejection) return error(-32000, behavior.rejection);
          if (mode === 'timeout') throw new DOMException('Broadcast timed out', 'TimeoutError');
          return ok(mode === 'mismatched reply' ? blockHash : keccak256(broadcast.raw));
        }
        if (!broadcast.raw) throw new Error('No submission recorded.');
        if (method === 'eth_getTransactionReceipt' && behavior.receiptDelayMs) {
          await new Promise(resolve => setTimeout(resolve, behavior.receiptDelayMs));
        }
        if (mode === 'missing') return ok(null);
        const hash = keccak256(broadcast.raw);
        const input = parseTransaction(broadcast.raw).data!;
        const common = { blockHash, blockNumber: '0x2a', from, to: registryAddress };
        if (method === 'eth_getTransactionByHash') {
          return ok({ ...common, input, hash: mode === 'wrong transaction' ? blockHash : hash });
        }
        if (method === 'eth_getTransactionReceipt') {
          if (mode === 'pending') return ok(null);
          const { functionName } = decodeFunctionData({ abi, data: input });
          const topics = functionName === 'register'
            ? encodeEventTopics({ abi, eventName: 'Registered', args: { owner: from, agentId: 10n } })
            : encodeEventTopics({ abi, eventName: 'URIUpdated', args: { updatedBy: from, agentId: update.agentId } });
          const data = encodeAbiParameters([{ type: 'string' }], [mode === 'wrong URI' ? 'different' : newAgentUri]);
          return ok({
            ...common, transactionHash: hash,
            status: mode === 'reverted' ? '0x0' : mode === 'invalid status' ? '0x2' : '0x1',
            logs: [{ transactionHash: hash, blockHash, address: mode === 'wrong registry' ? from : registryAddress, topics, data }],
          });
        }
        throw new Error(`Unexpected method: ${method}`);
      },
    };
  }
  const rpcUrl = 'https://rpc.example';
  const transport = new NullContactTransport({ backendFactory, allowedHosts: ['rpc.example'] });
  active.push(transport);
  await transport.bootstrap();
  const client = new Erc8004Client({
    ...options, transport, rpcUrl, registryAddress, privateKey,
    onTx: (record) => { states.push(record); options.onState?.(record); },
    confirmationWindowMs, pollIntervalMs: 10,
  });
  return { client, from, states, calls, methods, broadcast, behavior, transport, rpcUrl, privateKey };
}

describe('RecoverableTxMachine', () => {
  it('issues no confirmation or recovery RPCs when the window is zero', async () => {
    const { client, calls } = await fixture('success', 0);
    const record = await client.updateAgentUri(update);
    expect(record.txState).toBe('UNKNOWN');
    expect((await client.recoverAfterUnknown(record, { rebroadcastIfAbsent: true })).txState).toBe('UNKNOWN');
    expect(calls.map(call => call.method)).toEqual(['eth_sendRawTransaction']);
  });

  it('caps every receipt and transaction poll by both its timeout and the remaining window', async () => {
    const { client, behavior, transport } = await fixture('missing', 20, { pollTimeoutMs: 15 });
    vi.useFakeTimers();
    const rpc = vi.spyOn(transport, 'guardedJsonRpc');
    behavior.receiptDelayMs = 8;
    const result = client.updateAgentUri(update);
    await vi.advanceTimersByTimeAsync(20);
    expect(await result).toMatchObject({ txState: 'UNKNOWN', recoveryNote: expect.stringContaining('window elapsed') });
    expect(rpc.mock.calls.slice(1).map(([, payload, meta]) => [payload.method, meta?.timeoutMs])).toEqual([
      ['eth_getTransactionReceipt', 15], ['eth_getTransactionByHash', 12], ['eth_getTransactionReceipt', 2],
    ]);
    await vi.advanceTimersByTimeAsync(10);
    expect(rpc).toHaveBeenCalledTimes(4);
  });

  it('publishes a locally signed chain 97 hash before the only broadcast and recovers on a fresh session', async () => {
    const { client, from, states, calls, broadcast } = await fixture('timeout');
    const record = await client.updateAgentUri(update);
    const raw = broadcast.raw!;
    expect(parseTransaction(raw)).toMatchObject({ chainId: 97, nonce: 0, gasPrice: 3n, to: registryAddress });
    expect(await recoverTransactionAddress({ serializedTransaction: raw })).toBe(from);
    expect(broadcast.atSend?.map(state => state.txState)).toEqual(['SIGNED_LOCAL', 'BROADCASTING']);
    expect(broadcast.atSend?.[0]?.precomputedHash).toBe(keccak256(raw));
    expect(record).toMatchObject({ txState: 'UNKNOWN', sessionId: 1, precomputedHash: keccak256(raw) });
    expect(calls.map(call => call.method)).toEqual(['eth_sendRawTransaction']);
    await expect(client.updateAgentUri(update)).rejects.toThrow('Resolve');
    const recovered = await client.recoverAfterUnknown(record);
    expect(recovered).toMatchObject({
      txState: 'CONFIRMED', sessionId: 2, blockNumber: 42, precomputedHash: keccak256(raw),
      recoveryNote: 'UNKNOWN -> Verified confirmed on Session #2',
    });
    expect(calls.slice(1)).toHaveLength(2);
    expect(calls.slice(1)).toEqual(expect.arrayContaining([
      expect.objectContaining({ method: 'eth_getTransactionReceipt', session: 2, params: [keccak256(raw)] }),
      expect.objectContaining({ method: 'eth_getTransactionByHash', session: 2, params: [keccak256(raw)] }),
    ]));
    expect(states.map(state => state.txState)).toEqual(['SIGNED_LOCAL', 'BROADCASTING', 'UNKNOWN', 'CONFIRMED']);
    expect(record.txState).toBe('UNKNOWN');
    await expect(client.recoverAfterUnknown(recovered)).rejects.toThrow('Expected UNKNOWN');
  });

  it('reads pending nonce, price and estimate through the tunnel and checks the Registered event', async () => {
    const { client, broadcast, calls, from } = await fixture('success');
    expect(await client.registerAgent({ newAgentUri })).toMatchObject({ txState: 'CONFIRMED', methodName: 'register' });
    expect(calls.slice(0, 3)).toEqual(expect.arrayContaining([
      expect.objectContaining({ method: 'eth_getTransactionCount', params: [from, 'pending'] }),
      expect.objectContaining({ method: 'eth_gasPrice' }),
      expect.objectContaining({ method: 'eth_estimateGas' }),
    ]));
    expect(parseTransaction(broadcast.raw!)).toMatchObject({ nonce: 4, gasPrice: 2n, gas: 100_000n });
  });

  it('ignores a mismatched acknowledgement and verifies only the locally computed hash', async () => {
    const { client, calls, broadcast } = await fixture('mismatched reply');
    const record = await client.updateAgentUri(update);
    const expectedHash = keccak256(broadcast.raw!);
    expect(record).toMatchObject({ txState: 'UNKNOWN', precomputedHash: expectedHash });
    expect((await client.recoverAfterUnknown(record)).txState).toBe('CONFIRMED');
    expect(calls.slice(1).map(call => call.params)).toEqual([[expectedHash], [expectedHash]]);
  });

  it.each(['wrong registry', 'wrong URI', 'wrong transaction', 'invalid status', 'missing', 'pending'] as const)(
    'keeps %s evidence UNKNOWN and does not resubmit', async (scenario) => {
      const { client, calls } = await fixture(scenario);
      const record = await client.updateAgentUri(update);
      expect(record.txState).toBe('UNKNOWN');
      expect((await client.recoverAfterUnknown(record)).txState).toBe('UNKNOWN');
      expect(calls.filter(call => call.method === 'eth_sendRawTransaction')).toHaveLength(1);
    },
  );

  it('treats a verified revert as FAILED and supports an explicit setTokenURI', async () => {
    const { client, broadcast } = await fixture('reverted');
    const result = await client.updateAgentUri({ ...update, methodName: 'setTokenURI' });
    expect(result).toMatchObject({ txState: 'FAILED', blockNumber: 42 });
    const data = parseTransaction(broadcast.raw!).data!;
    expect(decodeFunctionData({ abi, data }).functionName).toBe('setTokenURI');
  });

  it('reports a local payload refusal before submission without locking the signer', async () => {
    const { client, calls } = await fixture('success');
    const result = await client.updateAgentUri({ ...update, newAgentUri: 'x'.repeat(5000) });
    expect(result).toMatchObject({ txState: 'FAILED', recoveryNote: 'Upload budget exceeded before submission.' });
    expect(calls).toHaveLength(0);
    expect((await client.updateAgentUri(update)).txState).toBe('CONFIRMED');
  });

  it('requires repeated misses and a consumed finalized nonce before classifying a missing hash as FAILED', async () => {
    const { client, behavior, calls } = await fixture('timeout', 20);
    const record = await client.updateAgentUri(update);
    behavior.scenario = 'missing';
    behavior.finalizedNonce = '0x1';
    vi.useFakeTimers();
    const recovery = client.recoverAfterUnknown(record);
    await vi.advanceTimersByTimeAsync(25);
    expect((await recovery).txState).toBe('FAILED');
    expect(calls.at(-3)?.params[1]).toBe('finalized');
    expect(calls.slice(-2).map(call => call.method)).toEqual(['eth_getTransactionReceipt', 'eth_getTransactionByHash']);
    expect(calls.filter(call => call.method === 'eth_sendRawTransaction')).toHaveLength(1);
  });

  it('keeps the submission unresolved if the final hash recheck exceeds the same deadline', async () => {
    const { client, behavior, transport } = await fixture('timeout', 20);
    const record = await client.updateAgentUri(update);
    behavior.scenario = 'missing';
    behavior.finalizedNonce = '0x1';
    behavior.receiptDelayMs = 4;
    vi.useFakeTimers();
    const rpc = vi.spyOn(transport, 'guardedJsonRpc');
    const recovery = client.recoverAfterUnknown(record);
    await vi.advanceTimersByTimeAsync(20);
    expect((await recovery).txState).toBe('UNKNOWN');
    expect(rpc.mock.calls.slice(-2).map(([, payload, meta]) => [payload.method, meta?.timeoutMs])).toEqual([
      ['eth_getTransactionCount', 2], ['eth_getTransactionReceipt', 2],
    ]);
    await expect(client.updateAgentUri(update)).rejects.toThrow('Resolve');
  });

  it.each([
    ['success', 'CONFIRMED'],
    ['reverted', 'FAILED'],
    ['pending', 'UNKNOWN'],
  ] as const)('rechecks the hash after a finalized nonce advance with %s evidence', async (afterFinalized, expected) => {
    const { client, calls, behavior } = await fixture('timeout', 20);
    const record = await client.registerAgent(update);
    behavior.scenario = 'missing';
    behavior.finalizedNonce = '0x1';
    behavior.afterFinalized = afterFinalized;
    vi.useFakeTimers();
    const recovery = client.recoverAfterUnknown(record);
    await vi.advanceTimersByTimeAsync(21);
    const result = await recovery;
    expect(result).toMatchObject({ txState: expected, blockNumber: expected === 'UNKNOWN' ? null : 42 });
    const pair = ['eth_getTransactionReceipt', 'eth_getTransactionByHash'];
    expect(calls.slice(1).map(call => call.method)).toEqual([...pair, ...pair, 'eth_getTransactionCount', ...pair]);
    expect(calls.slice(1).every(call => call.session === 2)).toBe(true);
    if (expected === 'UNKNOWN') await expect(client.registerAgent(update)).rejects.toThrow('Resolve');
  });

  it.each([
    new EgressPolicyError('Not allowed'), new StaleSessionError(1), new TunnelNotReadyError('Tunnel down'),
  ])('unlocks after a proven pre-dispatch refusal ($name)', async error => {
    const { client, calls, transport } = await fixture('success');
    vi.spyOn(transport, 'guardedJsonRpc').mockRejectedValueOnce(error);
    expect((await client.registerAgent(update)).txState).toBe('FAILED');
    expect(client.tx.exportPendingState()).toBeNull();
    expect(calls).toHaveLength(0);
    expect((await client.registerAgent(update)).txState).toBe('CONFIRMED');
  });

  it.each(['insufficient funds for gas * price + value', 'nonce too low', 'intrinsic gas too low'])(
    'unlocks on an explicit initial RPC rejection (%s)', async rejection => {
      const { client, behavior } = await fixture('success');
      behavior.rejection = rejection;
      expect((await client.registerAgent(update)).txState).toBe('FAILED');
      behavior.rejection = undefined;
      expect((await client.registerAgent(update)).txState).toBe('CONFIRMED');
    },
  );

  it('retains the lock on already-known replies and a stale error after dispatch', async () => {
    for (const scenario of ['already known', 'stale']) {
      const { client, behavior, calls } = await fixture('success');
      if (scenario === 'stale') behavior.onBroadcast = () => { throw new StaleSessionError(1); };
      else behavior.rejection = scenario;
      expect((await client.registerAgent(update)).txState).toBe('UNKNOWN');
      await expect(client.registerAgent(update)).rejects.toThrow('Resolve');
      expect(calls).toHaveLength(1);
    }
  });

  it('rebroadcasts identical signed bytes once only after both lookups miss on a fresh session', async () => {
    const { client, calls, behavior, broadcast } = await fixture('timeout');
    const record = await client.registerAgent(update);
    const raw = broadcast.raw!;
    const snapshot = client.tx.exportPendingState()!;
    expect(snapshot).toMatchObject({ record, raw, nonce: 0, data: parseTransaction(raw).data });
    snapshot.raw = '0x01';
    snapshot.record.fromAddress = registryAddress;
    behavior.scenario = 'missing';
    behavior.afterBroadcast = 'success';
    const result = await client.recoverAfterUnknown(record, { rebroadcastIfAbsent: true });
    expect(result).toMatchObject({ txState: 'CONFIRMED', sessionId: 2, precomputedHash: keccak256(raw) });
    expect(calls.map(call => call.method)).toEqual([
      'eth_sendRawTransaction', 'eth_getTransactionReceipt', 'eth_getTransactionByHash',
      'eth_sendRawTransaction', 'eth_getTransactionReceipt', 'eth_getTransactionByHash',
    ]);
    expect(calls.slice(1).every(call => call.session === 2)).toBe(true);
    expect(calls[3]?.params).toEqual([raw]);
    expect(client.tx.exportPendingState()).toBeNull();
  });

  it('skips an opted-in retry for a visible transaction and never unlocks on a rejected retry', async () => {
    const { client, calls, behavior } = await fixture('timeout');
    const record = await client.registerAgent(update);
    const options = { rebroadcastIfAbsent: true };
    behavior.scenario = 'pending';
    expect((await client.tx.recoverAfterUnknown(record, options)).txState).toBe('UNKNOWN');
    expect(calls.filter(call => call.method === 'eth_sendRawTransaction')).toHaveLength(1);
    behavior.scenario = 'missing';
    behavior.rejection = 'nonce too low';
    expect((await client.tx.recoverAfterUnknown(record, options)).txState).toBe('UNKNOWN');
    expect(calls.filter(call => call.method === 'eth_sendRawTransaction')).toHaveLength(2);
    await expect(client.registerAgent(update)).rejects.toThrow('Resolve');
  });

  it('keeps record-only recovery read-only even if a retry is requested', async () => {
    const { client, calls, behavior, transport, rpcUrl } = await fixture('timeout');
    const record = await client.registerAgent(update);
    const reloaded = new RecoverableTxMachine({ transport, rpcUrl, confirmationWindowMs: 100 });
    behavior.scenario = 'missing';
    expect((await reloaded.recoverAfterUnknown(record, { rebroadcastIfAbsent: true })).txState).toBe('UNKNOWN');
    expect(reloaded.exportPendingState()).toBeNull();
    behavior.scenario = 'success';
    expect((await reloaded.recoverAfterUnknown(record)).txState).toBe('CONFIRMED');
    expect(calls.filter(call => call.method === 'eth_sendRawTransaction')).toHaveLength(1);
  });

  it('saves before dispatch and recovers a serialized BROADCASTING snapshot after reload', async () => {
    let saved: PendingTxSnapshot | null = null;
    let atDispatch: PendingTxSnapshot | null = null;
    const pendingStore: PendingTxStore = {
      load: () => saved,
      save: snapshot => { saved = JSON.parse(JSON.stringify(snapshot)); },
      clear: vi.fn(() => { saved = null; }),
    };
    const { client, behavior, transport, rpcUrl, privateKey, calls, broadcast } = await fixture('timeout', 0, { pendingStore });
    behavior.onBroadcast = () => { atDispatch = saved; };
    const record = await client.registerAgent(update);
    expect(atDispatch).toMatchObject({ record: { txState: 'BROADCASTING' }, raw: broadcast.raw });
    expect(pendingStore.load()?.record).toEqual(record);
    expect(pendingStore.clear).not.toHaveBeenCalled();
    const options = { transport, rpcUrl, privateKey, confirmationWindowMs: 100, pendingStore };
    expect(new RecoverableTxMachine(options).exportPendingState()).toEqual(saved);
    // Restore only what a process killed during dispatch could have exported.
    saved = null;
    const reloaded = new RecoverableTxMachine(options);
    const snapshot = atDispatch!;
    reloaded.restorePendingState(snapshot);
    await expect(reloaded.executeTransaction({
      ...update, methodName: 'register', contractAddress: registryAddress,
    })).rejects.toThrow('Resolve');
    behavior.scenario = 'success';
    expect((await reloaded.recoverAfterUnknown(snapshot.record)).txState).toBe('CONFIRMED');
    expect(calls.filter(call => call.method === 'eth_sendRawTransaction')).toHaveLength(1);
    expect(pendingStore.clear).toHaveBeenCalledOnce();
    expect(pendingStore.load()).toBeNull();
    expect(reloaded.exportPendingState()).toBeNull();
  });

  it('fails closed before dispatch on journal failure and rejects tampered snapshots', async () => {
    const pendingStore = { load: () => null, save: vi.fn(() => {}), clear: vi.fn() };
    pendingStore.save.mockImplementationOnce(() => { throw new Error('No space'); });
    const { client, calls } = await fixture('timeout', 0, { pendingStore });
    expect((await client.registerAgent(update)).txState).toBe('FAILED');
    expect(calls).toHaveLength(0);
    expect((await client.registerAgent(update)).txState).toBe('UNKNOWN');
    const snapshot = client.tx.exportPendingState()!;
    expect(() => client.tx.restorePendingState({ ...snapshot, nonce: 10 })).toThrow('snapshot');
    await expect(client.recoverAfterUnknown({ ...snapshot.record, fromAddress: registryAddress })).rejects.toThrow('match');
    expect(client.tx.exportPendingState()).toEqual(snapshot);
  });

  it('isolates a throwing listener during signing, submission and confirmation', async () => {
    const onState = vi.fn(() => { throw new Error('UI offline'); });
    const { client } = await fixture('success', 100, { onState });
    expect((await client.registerAgent(update)).txState).toBe('CONFIRMED');
    expect(onState).toHaveBeenCalledTimes(3);
    expect(client.tx.exportPendingState()).toBeNull();
  });

  it('caps hostile gas estimates and gas prices before signing, including caller overrides', async () => {
    const { client, behavior, states, calls } = await fixture('success');
    behavior.gas = '0xf4241';
    await expect(client.registerAgent({ newAgentUri })).rejects.toThrow('maxGasLimit');
    behavior.gas = '0xf4240';
    behavior.gasPrice = '0x' + (50_000_000_001n).toString(16);
    await expect(client.registerAgent({ newAgentUri })).rejects.toThrow('maxGasPriceWei');
    expect(states).toHaveLength(0);
    expect(calls.some(call => call.method === 'eth_sendRawTransaction')).toBe(false);
    const capped = await fixture('success', 100, { maxGasLimit: update.gas, maxGasPriceWei: update.gasPrice });
    await expect(capped.client.registerAgent({ ...update, gas: update.gas + 1n })).rejects.toThrow('maxGasLimit');
    await expect(capped.client.registerAgent({ ...update, gasPrice: 4n })).rejects.toThrow('maxGasPriceWei');
    expect((await capped.client.registerAgent(update)).txState).toBe('CONFIRMED');
  });
});

describe('ERC-8004 registry reads', () => {
  it('uses an explicit grant for a single inspection without authorizing later A2A traffic', async () => {
    const { client, transport } = await fixture('success');
    const discovery = { ...await client.discoverAgent(7n), tokenUri: 'https://metadata.example/agent.json' };
    const grant = transport.policy.grantInspectionHost('metadata.example', 'Selected registration');
    const card = await client.inspectAgent(discovery, grant);
    expect(card).toMatchObject({ name: 'External', a2aEndpoint: null });
    await expect(client.inspectAgent(discovery, grant)).rejects.toThrow('allowlist');
    await expect(client.interactA2a(card, { method: 'ping' })).rejects.toThrow('No permitted A2A');
  });

  it('uses the agentURI ABI fallback only after a revert and decodes optional reads', async () => {
    const { client, methods, from } = await fixture('ABI fallback');
    const discovery = await client.discoverAgent('9007199254740993');
    expect(discovery).toEqual({
      agentId: '9007199254740993', registryAddress, chainId: 97, ownerAddress: from, tokenUri: newAgentUri,
    });
    expect((await client.inspectAgent(discovery)).name).toBe('Test');
    expect(methods).toContain('agentURI');
    expect(await client.getAgentWallet(7n)).toBe(from);
    expect(await client.totalSupply()).toBe(99n);
    await expect(client.discoverAgent(Number.MAX_SAFE_INTEGER + 1)).rejects.toThrow('integer agent ID');
  });

  it('propagates ordinary RPC errors without an ABI fallback', async () => {
    const { client, methods } = await fixture('RPC unavailable');
    await expect(client.discoverAgent(7n)).rejects.toThrow();
    expect(methods).not.toContain('agentURI');
  });
});
