import { defineConfig } from 'vitest/config';
import offlineConfig from './vitest.metadata.config.mts';

export default defineConfig({
  ...offlineConfig,
  test: {
    ...offlineConfig.test,
    include: [
      'infrastructure/docker/mongodb/metadata.integration.ts',
      'infrastructure/docker/mongodb/database.integration.mjs',
    ],
  },
});
