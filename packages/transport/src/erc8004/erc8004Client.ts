import {
  BSC_TESTNET_CHAIN_ID, DEFAULT_BSC_TESTNET_RPC_URL,
  type ManagedTxRecord, type SanitizedAgentCard,
} from '@nullcontact/shared';
import { decodeFunctionResult, encodeFunctionData, getAddress, isAddress, type Address, type Hex } from 'viem';
import type { InspectionGrant } from '../policy/egressPolicy.js';
import {
  AgentMetadataSanitizer, type AgentDiscovery, type AgentMetadataSanitizerOptions,
} from '../sanitizer/agentMetadataSanitizer.js';
import { JsonRpcError, type NullContactTransport } from '../transport/nullContactTransport.js';
import {
  RecoverableTxMachine, type RecoverableTxOptions, type RecoveryOptions, type TxOverrides,
} from '../tx/recoverableTxMachine.js';
import { asAgentId, ERC8004_IDENTITY_REGISTRY_ABI as abi, type AgentId } from './abi.js';

export { ERC8004_IDENTITY_REGISTRY_ABI, type AgentId } from './abi.js';

export interface Erc8004ClientOptions extends Omit<RecoverableTxOptions, 'onState'>, AgentMetadataSanitizerOptions {
  registryAddress: string;
  onTx?: (record: ManagedTxRecord) => void;
}

export interface RegisterAgentParams extends TxOverrides {
  newAgentUri: string;
}

export interface UpdateAgentUriParams extends RegisterAgentParams {
  agentId: AgentId;
  methodName?: 'setAgentURI' | 'setTokenURI';
}

export class Erc8004Client {
  readonly registryAddress: Address;
  readonly tx: RecoverableTxMachine;
  private readonly transport: NullContactTransport;
  private readonly rpcUrl: string;
  private readonly sanitizer: AgentMetadataSanitizer;

  constructor({ registryAddress, onTx, demoHoneypotOrigins, ...options }: Erc8004ClientOptions) {
    if (!isAddress(registryAddress)) throw new TypeError('Invalid IdentityRegistry address.');
    this.registryAddress = getAddress(registryAddress);
    this.transport = options.transport;
    this.rpcUrl = options.rpcUrl ?? DEFAULT_BSC_TESTNET_RPC_URL;
    this.sanitizer = new AgentMetadataSanitizer(this.transport, { demoHoneypotOrigins });
    this.tx = new RecoverableTxMachine({ ...options, onState: onTx });
  }

  private call(data: Hex): Promise<Hex> {
    return this.transport.guardedJsonRpc<Hex>(this.rpcUrl, {
      method: 'eth_call', params: [{ to: this.registryAddress, data }, 'latest'],
    }, { flowStage: 'DISCOVER' });
  }

  async ownerOf(agentId: AgentId): Promise<Address> {
    const data = await this.call(encodeFunctionData({ abi, functionName: 'ownerOf', args: [asAgentId(agentId)] }));
    return decodeFunctionResult({ abi, functionName: 'ownerOf', data });
  }

  async getAgentWallet(agentId: AgentId): Promise<Address> {
    const data = await this.call(encodeFunctionData({ abi, functionName: 'getAgentWallet', args: [asAgentId(agentId)] }));
    return decodeFunctionResult({ abi, functionName: 'getAgentWallet', data });
  }

  async totalSupply(): Promise<bigint> {
    const data = await this.call(encodeFunctionData({ abi, functionName: 'totalSupply' }));
    return decodeFunctionResult({ abi, functionName: 'totalSupply', data });
  }

  async tokenURI(agentId: AgentId): Promise<string> {
    const data = await this.call(encodeFunctionData({ abi, functionName: 'tokenURI', args: [asAgentId(agentId)] }));
    return decodeFunctionResult({ abi, functionName: 'tokenURI', data });
  }

  async agentURI(agentId: AgentId): Promise<string> {
    const data = await this.call(encodeFunctionData({ abi, functionName: 'agentURI', args: [asAgentId(agentId)] }));
    return decodeFunctionResult({ abi, functionName: 'agentURI', data });
  }

  async discoverAgent(agentId: AgentId): Promise<AgentDiscovery> {
    const id = asAgentId(agentId);
    const [ownerAddress, tokenUri] = await Promise.all([
      this.ownerOf(id),
      this.tokenURI(id).catch((error: unknown) => {
        // Only an EVM revert warrants a second ABI call. Never retry transport failures.
        if (error instanceof JsonRpcError && (error.code === 3 || /\brevert(?:ed)?\b/i.test(error.message))) {
          return this.agentURI(id);
        }
        throw error;
      }),
    ]);
    return {
      agentId: id.toString(), chainId: BSC_TESTNET_CHAIN_ID,
      registryAddress: this.registryAddress, ownerAddress, tokenUri,
    };
  }

  inspectAgent(discovery: AgentDiscovery, inspectionGrant?: InspectionGrant): Promise<SanitizedAgentCard> {
    return this.sanitizer.inspect(discovery, inspectionGrant);
  }

  async interactA2a<T = unknown>(card: SanitizedAgentCard, requestPayload: unknown): Promise<T> {
    const { a2aEndpoint } = card;
    if (!a2aEndpoint) throw new Error('No permitted A2A endpoint.');
    const body = JSON.stringify(requestPayload);
    if (body === undefined) throw new TypeError('A2A requires a JSON payload.');
    const response = await this.transport.guardedFetch(a2aEndpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...this.sanitizer.demoHeaders(a2aEndpoint) },
      body,
    }, { flowStage: 'INTERACT' });
    if (!response.ok) throw new Error(`A2A request failed (HTTP ${response.status}).`);
    return response.json() as Promise<T>;
  }

  registerAgent(params: RegisterAgentParams): Promise<ManagedTxRecord> {
    return this.tx.executeTransaction({ ...params, methodName: 'register', contractAddress: this.registryAddress });
  }

  updateAgentUri(params: UpdateAgentUriParams): Promise<ManagedTxRecord> {
    return this.tx.executeTransaction({
      ...params, methodName: params.methodName ?? 'setAgentURI', contractAddress: this.registryAddress,
    });
  }

  recoverAfterUnknown(record: ManagedTxRecord, options?: RecoveryOptions): Promise<ManagedTxRecord> {
    if (record.contractAddress.toLowerCase() !== this.registryAddress.toLowerCase()) {
      throw new Error('Recovery record belongs to a different registry.');
    }
    return this.tx.recoverAfterUnknown(record, options);
  }
}
