import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';

export default defineConfig({
  resolve: {
    alias: {
      '@vio/repository-utils': fileURLToPath(
        new URL('./libs/repository-utils/src/index.ts', import.meta.url),
      ),
      '@vio/shared-types': fileURLToPath(
        new URL('./libs/shared-types/src/index.ts', import.meta.url),
      ),
    },
  },
  test: {
    include: [
      'apps/finding-processing/test/**/*.spec.ts',
      'workers/repository-checkout/**/*.spec.ts',
    ],
    maxWorkers: 1,
  },
});
