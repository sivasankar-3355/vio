import { defineConfig, mergeConfig } from 'vitest/config';
import unitConfig from './vitest.config.mts';

export default mergeConfig(
  unitConfig,
  defineConfig({
    test: { include: ['test/**/*.integration.ts'] },
  }),
);
