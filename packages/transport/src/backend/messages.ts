import type { SetupMixTunnelOpts } from './nymBackend.js';

export type SocketPayload = string | Uint8Array | ArrayBuffer;
export type Command =
  | { op: 'setup'; options: SetupMixTunnelOpts }
  | { op: 'disconnect' | 'state' }
  | { op: 'dns'; hostname: string }
  | { op: 'fetch'; url: string; init: RequestInit }
  | { op: 'open'; socket: number; url: string; protocols: string[] }
  | { op: 'send'; socket: number; data: SocketPayload }
  | { op: 'close'; socket: number; code?: number; reason?: string };

export type Reply =
  | { id: number; value: unknown }
  | { id: number; failure: string }
  | { socket: number; event: 'message' | 'close' | 'error'; data?: SocketPayload };

export type WireResponse = { body: ArrayBuffer | null; init: ResponseInit };
export type Job = { id: number; command: Command };
export const inNode = typeof process !== 'undefined' && !!process.versions?.node;
