import { defineConfig } from 'vitest/config';
import unitConfig from './vitest.executions.config.mts';

export default defineConfig({
  ...unitConfig,
  test: {
    ...unitConfig.test,
    include: ['infrastructure/docker/mongodb/executions.integration.ts'],
  },
});
