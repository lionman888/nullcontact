import { readdirSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { computePercentile, isAsciiOnly, redactIp } from '../src/index.js';

describe('shared utilities', () => {
  it('masks public prefixes and fails closed on unrecognized input', () => {
    expect(redactIp('203.0.113.42')).toBe('203.0.x.x');
    expect(redactIp('::ffff:192.0.2.22')).toBe('192.0.x.x');
    expect(redactIp('2001:db8:4::ff')).toBe('2001:db8:4:x:x:x:x:x');
    expect(redactIp('::1')).toBe('0:0:0:x:x:x:x:x');
    for (const value of ['999.0.0.1', 'not an IP', '::bad::', '']) {
      expect(redactIp(value)).toBe('[redacted]');
    }
  });

  it('uses nearest rank, never sorts inputs in place and rejects missing data', () => {
    const values = Array.from({ length: 20 }, (_, i) => 20 - i);
    expect([0, 50, 95, 100].map(p => computePercentile(values, p))).toEqual([1, 10, 19, 20]);
    expect(values[0]).toBe(20);
    expect(() => computePercentile([], 50)).toThrow(RangeError);
    expect(() => computePercentile([NaN], 50)).toThrow(RangeError);
    expect(() => computePercentile([1], 101)).toThrow(RangeError);
  });

  it('keeps all first-party code, test, configuration and documentation files ASCII', () => {
    expect(isAsciiOnly('ASCII\t\n')).toBe(true);
    expect(isAsciiOnly('\u00e9')).toBe(false);
    expect(isAsciiOnly('\u{1f680}')).toBe(false);
    const root = fileURLToPath(new URL('../../../', import.meta.url));
    const firstParty = new Set(['.github', 'apps', 'assets', 'infra', 'packages', 'reports']);
    const generated = new Set(['node_modules', 'dist', 'coverage']);
    function scan(path: string): string[] {
      const failed: string[] = [];
      for (const entry of readdirSync(path, { withFileTypes: true })) {
        if (entry.isSymbolicLink()) continue;
        const file = join(path, entry.name);
        if (entry.isDirectory()) {
          if (path === root && !firstParty.has(entry.name)) continue;
          if (generated.has(entry.name) || file === join(root, 'reports', 'runs')) continue;
          failed.push(...scan(file));
        } else if (/\.(?:[mc]?[jt]sx?|toml|json|md|ya?ml|html|css|gitignore|conf|sh|svg)$/.test(entry.name)) {
          if (!isAsciiOnly(readFileSync(file, 'utf8'))) failed.push(file.slice(root.length));
        }
      }
      return failed;
    }
    expect(scan(root)).toEqual([]);
  });
});
