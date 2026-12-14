import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';

export default defineConfig({
  root: fileURLToPath(new URL('.', import.meta.url)),
  resolve: {
    // Vitest resolves the workspace's public @vio/database entry point without an Nx build.
    alias: {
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
