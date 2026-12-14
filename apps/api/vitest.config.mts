import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';

export default defineConfig({
  root: fileURLToPath(new URL('.', import.meta.url)),
  resolve: {
    // Resolve public workspace entry points without an Nx build.
    alias: {
      '@vio/shared-types': fileURLToPath(
        new URL('../../libs/shared-types/src/index.ts', import.meta.url),
      ),
      '@vio/repository-utils': fileURLToPath(
        new URL('../../libs/repository-utils/src/index.ts', import.meta.url),
      ),
      '@vio/database': fileURLToPath(new URL('../../libs/database/src/index.ts', import.meta.url)),
    },
  },
  test: {
    maxWorkers: 2,
    coverage: {
      include: ['src/**/*.ts'],
      reportsDirectory: '../../coverage/api',
      reporter: ['text', 'html', 'lcov'],
    },
  },
});
