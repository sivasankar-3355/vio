import { once } from 'node:events';
import { DatabaseConnectionError } from '@vio/database';
import dotenv from 'dotenv';
import { ConfigError, parseEnvironment } from './config/env';
import { createLogger } from './config/logger';
import { startGateway } from './server';

async function main(): Promise<void> {
  const envFile = dotenv.config({ path: 'apps/api/.env', quiet: true });
  if (envFile.error && (!('code' in envFile.error) || envFile.error.code !== 'ENOENT')) {
    createLogger('info').fatal('Unable to read API environment file');
    process.exitCode = 1;
    return;
  }

  let config;
  try {
    config = parseEnvironment(process.env);
  } catch (error: unknown) {
    const invalidVariables = error instanceof ConfigError ? error.invalidVariables : [];
    createLogger('info').fatal({ invalidVariables }, 'Invalid API configuration');
    process.exitCode = 1;
    return;
  }

  const logger = createLogger(config.LOG_LEVEL);
  const controller = new AbortController();
  const stop = () => controller.abort();
  process.on('SIGINT', stop);
  process.on('SIGTERM', stop);

  try {
    const gateway = await startGateway(config, logger, controller.signal);
    logger.info({ host: config.HOST, port: config.PORT }, 'API Gateway listening');
    if (!controller.signal.aborted) await once(controller.signal, 'abort');
    await gateway.shutdown();
  } catch (error: unknown) {
    if (controller.signal.aborted && error === controller.signal.reason) return;
    const code = error instanceof DatabaseConnectionError ? error.code : 'API_LIFECYCLE_FAILED';
    logger.fatal({ code }, 'API Gateway lifecycle failed');
    process.exitCode = 1;
  } finally {
    process.off('SIGINT', stop);
    process.off('SIGTERM', stop);
  }
}

main().catch(() => {
  createLogger('info').fatal('Unexpected API Gateway failure');
  process.exitCode = 1;
});
