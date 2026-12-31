import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';

export default defineConfig({
  resolve: {
    alias: {
      '@vio/finding-normalizer': fileURLToPath(
        new URL('./libs/finding-normalizer/src/index.ts', import.meta.url),
      ),
      '@vio/risk-engine': fileURLToPath(
        new URL('./libs/risk-engine/src/index.ts', import.meta.url),
      ),
      '@vio/queue': fileURLToPath(new URL('./libs/queue/src/index.ts', import.meta.url)),
      '@vio/scanner-sdk': fileURLToPath(
        new URL('./libs/scanner-sdk/src/index.ts', import.meta.url),
      ),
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
      'workers/sast/**/*.spec.ts',
    ],
    maxWorkers: 1,
  },
});
