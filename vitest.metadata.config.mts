import { defineConfig } from 'vitest/config';
import offlineConfig from './vitest.findings.config.mts';

export default defineConfig({
  ...offlineConfig,
  test: {
    ...offlineConfig.test,
    include: ['apps/{audit-service,memory-service}/test/**/*.spec.ts'],
  },
});
