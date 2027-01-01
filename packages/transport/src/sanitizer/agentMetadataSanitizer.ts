import type { SanitizedAgentCard } from '@nullcontact/shared';
import { EgressPolicyError, RedirectBlockedError, type InspectionGrant } from '../policy/egressPolicy.js';
import type { NullContactTransport } from '../transport/nullContactTransport.js';

export type AgentDiscovery = Pick<SanitizedAgentCard,
  'agentId' | 'registryAddress' | 'chainId' | 'ownerAddress' | 'tokenUri'>;
export interface AgentMetadataSanitizerOptions {
  /** Only these exact origins receive the demo routing label. Does not grant egress. */
  demoHoneypotOrigins?: string[];
}
type Metadata = Record<string, unknown>;
type Asset = SanitizedAgentCard['neutralizedAssets'][number];

const assetKeys = new Set([
  'image', 'avatar', 'icon', 'logo', 'banner', 'thumbnail', 'external_url', 'animation_url',
  'image_url', 'imageurl', 'logouri', 'logo_uri', 'icon_url', 'iconurl',
]);
const maxNeutralizedEvents = 32;
const pixel = /(?:^|[./_-])(?:pixel\d*|track(?:er|ing)?|beacon)(?:[./?&#_-]|$)|[?&](?:utm_\w+|track\w*|pixel|uid|uuid|cid|visitor|ref|fingerprint|session|token|user_id|gclid|fbclid|click_id)=/i;
const extension = /\.(?:png|gif|jpe?g|svg|webp)(?:[?#]|$)/i;
const limit = 256 * 1024;

function isObject(value: unknown): value is Metadata {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function inlineJson(uri: string): string {
  const match = /^data:application\/json(?:;charset=utf-8)?(;base64)?,/i.exec(uri);
  if (!match) throw new EgressPolicyError('Only JSON data URIs are supported');
  if (uri.length > limit * 3 + match[0].length) throw new RangeError('Inline metadata too large');
  const content = decodeURIComponent(uri.slice(match[0].length));
  if (!match[1]) return content;
  const bytes = Uint8Array.from(atob(content), char => char.charCodeAt(0));
  return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
}

function endpointCandidates(card: Metadata): string[] {
  const candidates: unknown[] = [card.a2aEndpoint, card.endpoint];
  for (const list of [card.services, card.endpoints]) {
    if (!Array.isArray(list)) continue;
    for (const entry of list) {
      if (!isObject(entry)) continue;
      if ([entry.name, entry.type].some(value => typeof value === 'string' && /^a2a$/i.test(value))) {
        candidates.push(entry.endpoint, entry.url);
      }
    }
  }
  return candidates.filter((value): value is string => typeof value === 'string');
}

function scanAssets(card: Metadata, blocked: (asset: Asset) => void): void {
  function visit(value: unknown, field: string, asset: boolean, depth: number): void {
    if (depth > 64) throw new RangeError('Metadata nesting limit exceeded');
    if (Array.isArray(value)) {
      value.forEach((child, index) => visit(child, field + '[' + index + ']', asset, depth + 1));
    } else if (isObject(value)) {
      for (const [key, child] of Object.entries(value)) {
        visit(child, field ? field + '.' + key : key, asset || assetKeys.has(key.toLowerCase()), depth + 1);
      }
    } else if (typeof value === 'string') {
      const urls = new Set<string>();
      const text = value.trim();
      // Inspect strings only. Never create a DOM element or invoke an HTML loader.
      for (const tag of text.matchAll(/<img\b[^<>]*>/gi)) {
        const attributes = /\b(src|srcset)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi;
        for (const match of tag[0].matchAll(attributes)) {
          const source = match[2] ?? match[3] ?? match[4] ?? '';
          if (match[1]?.toLowerCase() === 'srcset') {
            for (const option of source.split(',')) {
              const target = option.trim().split(/\s+/, 1)[0];
              if (target) urls.add(target);
            }
          } else if (source) urls.add(source);
        }
      }
      for (const match of text.matchAll(/(?:https?:)?\/\/[^\s"'<>]+/gi)) {
        if (asset || extension.test(match[0]) || pixel.test(match[0])) urls.add(match[0]);
      }
      if (!urls.size && text && !/\s/.test(text) && (asset || extension.test(text) || pixel.test(text))) {
        urls.add(text);
      }
      for (const url of urls) {
        blocked({
          field, url, action: 'BLOCKED_AUTO_FETCH',
          risk: pixel.test(url) ? 'IP_TRACKING_PIXEL' : 'EXTERNAL_ORIGIN',
        });
      }
    }
  }
  visit(card, '', false, 0);
}

// Display values are still text. The raw evidence must never be rendered as HTML.
function plainText(value: unknown): string {
  return typeof value === 'string' ? value.replace(/<[^<>]*>/g, '').replace(/[<>]/g, '') : '';
}

export class AgentMetadataSanitizer {
  private denied = 0;
  private readonly demoOrigins = new Set<string>();

  constructor(private readonly transport: NullContactTransport, options: AgentMetadataSanitizerOptions = {}) {
    for (const value of options.demoHoneypotOrigins ?? []) {
      const url = new URL(value);
      if (!['https:', 'http:'].includes(url.protocol) || url.username || url.password ||
          url.pathname !== '/' || url.search || url.hash) {
        throw new TypeError('Expected an HTTP(S) demo honeypot origin.');
      }
      this.demoOrigins.add(url.origin);
    }
  }

  demoHeaders(target: string): Record<string, string> {
    if (this.demoOrigins.size && URL.canParse(target) && this.demoOrigins.has(new URL(target).origin)) {
      return { 'X-NullContact-Mode': 'NYM_PROTECTED' };
    }
    return {};
  }

  get redirectsBlocked(): number { return this.denied; }

  async inspect(discovery: AgentDiscovery, inspectionGrant?: InspectionGrant): Promise<SanitizedAgentCard> {
    const { tokenUri } = discovery;
    let rawJson: string;
    if (/^data:/i.test(tokenUri)) {
      rawJson = inlineJson(tokenUri);
    } else {
      try {
        const response = await this.transport.guardedFetch(tokenUri, {
          headers: { Accept: 'application/json', ...this.demoHeaders(tokenUri) },
        }, { flowStage: 'INSPECT', inspectionGrant });
        if (!response.ok) throw new Error('Metadata HTTP status ' + response.status);
        rawJson = new TextDecoder('utf-8', { fatal: true }).decode(await response.arrayBuffer());
      } catch (error) {
        if (error instanceof RedirectBlockedError) this.denied++;
        throw error;
      }
    }
    if (new TextEncoder().encode(rawJson).length > limit) throw new RangeError('Metadata too large');
    const card: unknown = JSON.parse(rawJson);
    if (!isObject(card)) throw new TypeError('Metadata must be a JSON object');

    const neutralizedAssets: Asset[] = [];
    scanAssets(card, asset => {
      neutralizedAssets.push(asset);
      if (neutralizedAssets.length <= maxNeutralizedEvents) this.transport.interceptAsset(asset.url, asset.risk);
    });
    let a2aEndpoint: string | null = null;
    for (const url of endpointCandidates(card)) {
      try {
        if (extension.test(url) || pixel.test(url)) continue;
        a2aEndpoint = this.transport.policy.assertDestination(url).href;
        break;
      } catch (error) {
        if (!(error instanceof EgressPolicyError)) throw error;
      }
    }
    return {
      ...discovery, name: plainText(card.name), description: plainText(card.description),
      a2aEndpoint, neutralizedAssets, redirectsBlocked: 0, rawJson,
    };
  }
}
