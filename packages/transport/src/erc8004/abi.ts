import { parseAbi } from 'viem';

export const ERC8004_IDENTITY_REGISTRY_ABI = parseAbi([
  'function name() view returns (string)',
  'function symbol() view returns (string)',
  'function getVersion() pure returns (string)',
  'function ownerOf(uint256 agentId) view returns (address)',
  'function tokenURI(uint256 agentId) view returns (string)',
  'function agentURI(uint256 agentId) view returns (string)',
  'function getAgentWallet(uint256 agentId) view returns (address)',
  'function getMetadata(uint256 agentId, string metadataKey) view returns (bytes)',
  'function setMetadata(uint256 agentId, string metadataKey, bytes metadataValue)',
  'function isAuthorizedOrOwner(address spender, uint256 agentId) view returns (bool)',
  'function totalSupply() view returns (uint256)',
  'function register() returns (uint256 agentId)',
  'function register(string agentURI) returns (uint256 agentId)',
  'function register(string agentURI, (string metadataKey, bytes metadataValue)[] metadata) returns (uint256 agentId)',
  'function setAgentURI(uint256 agentId, string newURI)',
  'function setTokenURI(uint256 agentId, string newURI)',
  'event Registered(uint256 indexed agentId, string agentURI, address indexed owner)',
  'event URIUpdated(uint256 indexed agentId, string newURI, address indexed updatedBy)',
  'event MetadataSet(uint256 indexed agentId, string indexed indexedMetadataKey, string metadataKey, bytes metadataValue)',
  'event Transfer(address indexed from, address indexed to, uint256 indexed tokenId)',
]);

export type AgentId = string | number | bigint;

export function asAgentId(id: AgentId): bigint {
  if ((typeof id === 'number' && !Number.isSafeInteger(id)) ||
      (typeof id === 'string' && !/^(?:[0-9]+|0x[0-9a-fA-F]+)$/.test(id))) {
    throw new TypeError('Expected an integer agent ID. Use a string or bigint for large IDs.');
  }
  const value = BigInt(id);
  if (value < 0n || value >= 2n ** 256n) throw new RangeError('Agent ID outside uint256.');
  return value;
}
