// The archives store masked addresses and several versions of the evidence
// schema. Validate those records independently of live gate and report code.
import assert from 'node:assert/strict';
import { isIpAddress } from './socketAudit.js';

export type Row = Record<string, unknown>;

export function row(value: unknown): Row {
  assert(value && typeof value === 'object' && !Array.isArray(value), 'Expected proof record');
  return value as Row;
}

export function array(value: unknown): unknown[] {
  assert(Array.isArray(value), 'Expected proof array');
  return value;
}

export function rows(value: unknown) {
  return array(value).map(row);
}

export function string(value: unknown) {
  assert(typeof value === 'string' && value.length, 'Expected nonempty string');
  return value;
}

export function count(value: unknown) {
  assert(typeof value === 'number' && Number.isSafeInteger(value) && value >= 0, 'Expected nonnegative count');
  return value;
}

export function duration(value: unknown) {
  assert(typeof value === 'number' && Number.isFinite(value) && value >= 0, 'Invalid duration');
  return value;
}

export function time(value: unknown) {
  return count(Date.parse(string(value)));
}

export function fields(data: unknown, expected: Row, label: string) {
  const source = row(data);
  for (const [key, value] of Object.entries(expected)) {
    assert.deepEqual(source[key], value, label + '.' + key);
  }
}

export function percentiles(values: number[]) {
  assert(values.length, 'No successful timings');
  const sorted = values.slice().sort((a, b) => a - b);
  const rank = (pct: number) => sorted[Math.ceil(sorted.length * pct / 100) - 1]!;
  return { p50: rank(50), p95: rank(95) };
}

export function checkRedaction(value: unknown): void {
  if (value !== null && typeof value === 'object') {
    for (const [key, item] of Object.entries(value)) {
      checkRedaction(key);
      checkRedaction(item);
    }
  } else if (typeof value === 'string') {
    // Check decoded strings, including URL authorities, bracketed IPv6,
    // addresses inside diagnostics, and IPv4-mapped IPv6.
    const tokens = value.match(/[\da-f:.]+/gi) ?? [];
    for (const token of tokens) {
      const candidate = token.replace(/^:(?!:)|(?<!:):$|^\.|\.$/g, '');
      assert(!isIpAddress(candidate) && !/(?:\d{1,3}\.){3}\d{1,3}/.test(token),
        'Unredacted IP address in proof');
    }
  }
}
