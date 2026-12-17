import { once } from 'node:events';
import dotenv from 'dotenv';
import pino from 'pino';
import { parseEnvironment } from './config';
import { startIssuer } from './server';

async function main() {
  const env = dotenv.config({ path: 'apps/workload-identity-issuer/.env', quiet: true });
  if (env.error && (!('code' in env.error) || env.error.code !== 'ENOENT')) {
    throw new Error('Issuer environment unavailable');
  }
  const config = parseEnvironment(process.env);
  const logger = pino({
    name: 'vio-workload-identity-issuer',
    level: config.LOG_LEVEL,
    redact: [
      'req.headers',
      'req.body',
      'assignmentCredential',
      'credentialHash',
      '*.assignmentCredential',
      '*.credentialHash',
    ],
  });
  const controller = new AbortController();
  const stop = () => controller.abort();
  process.on('SIGINT', stop);
  process.on('SIGTERM', stop);

  try {
    const issuer = await startIssuer(config, logger, controller.signal);
    logger.info('Issuer health and verification keys available on loopback');
    if (!controller.signal.aborted) await once(controller.signal, 'abort');
    await issuer.shutdown();
  } catch (error: unknown) {
    if (!controller.signal.aborted || error !== controller.signal.reason) {
      logger.fatal('Issuer lifecycle failed');
      process.exitCode = 1;
    }
  } finally {
    process.off('SIGINT', stop);
    process.off('SIGTERM', stop);
  }
}

main().catch(() => {
  pino({ name: 'vio-workload-identity-issuer' }).fatal('Issuer configuration unavailable');
  process.exitCode = 1;
});
