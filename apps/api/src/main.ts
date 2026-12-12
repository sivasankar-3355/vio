import { createServer } from 'node:http';
import dotenv from 'dotenv';
import { createApp } from './app';
import { ConfigError, parseEnvironment } from './config/env';
import { createLogger } from './config/logger';

const shutdownTimeoutMs = 10_000;

function start(): void {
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
  let ready = false;
  let shuttingDown = false;
  const server = createServer(createApp({ config, logger, isReady: () => ready }));

  function shutdown(signal: 'SIGINT' | 'SIGTERM'): void {
    if (shuttingDown) return;
    shuttingDown = true;
    ready = false;
    logger.info({ signal }, 'API Gateway shutting down');

    const deadline = setTimeout(() => {
      logger.warn('HTTP shutdown deadline exceeded');
      process.exitCode = 1;
      server.closeAllConnections();
    }, shutdownTimeoutMs);
    deadline.unref();

    server.close((error) => {
      clearTimeout(deadline);
      if (error) {
        logger.error('Unable to close HTTP server gracefully');
        process.exitCode = 1;
      }
    });
  }

  server.once('error', (error: NodeJS.ErrnoException) => {
    const code =
      error.code === 'EADDRINUSE' || error.code === 'EACCES' ? error.code : 'LISTEN_FAILED';
    logger.fatal({ code }, 'Unable to start HTTP server');
    process.exitCode = 1;
  });

  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));

  server.listen(config.PORT, config.HOST, () => {
    if (shuttingDown) return;
    ready = true;
    logger.info({ host: config.HOST, port: config.PORT }, 'API Gateway listening');
  });
}

start();
