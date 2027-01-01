// Inspect only the public directory JSON the SDK already consumes. No
// secondary HTTP client, request rewriting, or host suffix heuristics.
export const gatewayPath = '/api/v2/unstable/nym-nodes/skimmed/entry-gateways';
export const directoryOrigin = 'https://validator.nymtech.net';

export function readGatewayDirectory(url: string, bytes: ArrayBuffer): Set<string> {
  const pairs = new Set<string>();
  if (!URL.canParse(url)) return pairs;
  const source = new URL(url);
  if (source.origin !== directoryOrigin || source.pathname !== gatewayPath ||
      source.searchParams.has('output') || bytes.byteLength > 4_000_000) return pairs;
  try {
    const data = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes))?.nodes?.data;
    if (!Array.isArray(data)) return pairs;
    for (const node of data) {
      const entry = node?.entry;
      if (node?.supported_roles?.entry !== true || typeof entry?.hostname !== 'string' ||
          !Number.isInteger(entry.wss_port) || entry.wss_port < 1 || entry.wss_port > 65535) continue;
      pairs.add(entry.hostname.toLowerCase().replace(/\.$/, '') + ':' + entry.wss_port);
    }
  } catch {
    // Missing or changed topology data never authorizes an unknown target.
  }
  return pairs;
}

export function observeGatewayDirectory(onPage: (pairs: Set<string>) => void): () => void {
  const read = Response.prototype.arrayBuffer;
  Response.prototype.arrayBuffer = async function () {
    const bytes = await read.call(this);
    if (this.ok && !this.redirected && this.url.startsWith(directoryOrigin + gatewayPath) &&
        this.headers.get('content-type')?.startsWith('application/json')) {
      onPage(readGatewayDirectory(this.url, bytes));
    }
    return bytes;
  };
  return () => { Response.prototype.arrayBuffer = read; };
}
