import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';
import offlineConfig from './vitest.metadata.config.mts';

export default defineConfig({
  ...offlineConfig,
  resolve: {
    alias: {
      ...offlineConfig.resolve?.alias,
      '@vio/database': fileURLToPath(new URL('./libs/database/src/index.ts', import.meta.url)),
      '@vio/queue': fileURLToPath(new URL('./libs/queue/src/index.ts', import.meta.url)),
      '@vio/repository-utils': fileURLToPath(
        new URL('./libs/repository-utils/src/index.ts', import.meta.url),
      ),
    },
  },
  test: {
    ...offlineConfig.test,
    include: [
      'infrastructure/docker/mongodb/metadata.integration.ts',
      'infrastructure/docker/mongodb/database.integration.mjs',
    ],
  },
});
