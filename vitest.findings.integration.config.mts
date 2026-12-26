import { defineConfig } from 'vitest/config';
import unitConfig from './vitest.findings.config.mts';

export default defineConfig({
  ...unitConfig,
  test: {
    ...unitConfig.test,
    include: ['infrastructure/docker/mongodb/{findings,snapshot}.integration.ts'],
  },
});
