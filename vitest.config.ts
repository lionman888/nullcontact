import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    environment: 'node',
    include: ['packages/**/test/**/*.test.ts', 'apps/web/test/**/*.test.{ts,tsx}'],
    testTimeout: 20_000,
  },
});
