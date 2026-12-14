import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';

export default defineConfig({
  resolve: {
    alias: {
      '@vio/shared-types': fileURLToPath(
        new URL('./libs/shared-types/src/index.ts', import.meta.url),
      ),
    },
  },
  test: {
    include: ['apps/finding-processing/test/**/*.spec.ts'],
    maxWorkers: 1,
  },
});
