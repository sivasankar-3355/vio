import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';

export default defineConfig({
  resolve: {
    alias: {
      '@vio/queue': fileURLToPath(new URL('./libs/queue/src/index.ts', import.meta.url)),
      '@vio/shared-types': fileURLToPath(
        new URL('./libs/shared-types/src/index.ts', import.meta.url),
      ),
      '@vio/repository-utils': fileURLToPath(
        new URL('./libs/repository-utils/src/index.ts', import.meta.url),
      ),
    },
  },
  test: {
    include: ['apps/{tool-gateway,worker-dispatcher,orchestrator}/test/**/*.spec.ts'],
    maxWorkers: 1,
  },
});
