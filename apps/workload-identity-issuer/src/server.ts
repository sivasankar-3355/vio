import { once } from 'node:events';
import { createServer } from 'node:http';
import type { Logger } from 'pino';
import { createApp } from './app';
import type { IssuerConfig } from './config';
import { createIssuerFoundation } from './foundation';

export async function startIssuer(config: IssuerConfig, logger: Logger, signal: AbortSignal) {
  signal.throwIfAborted();
  const { jwks } = await createIssuerFoundation(config);
  signal.throwIfAborted();

  let draining = false;
  let stopping: Promise<void> | undefined;
  const server = createServer(
    {
      maxHeaderSize: 16 * 1024,
      headersTimeout: 5000,
      requestTimeout: 5000,
      connectionsCheckingInterval: 1000,
    },
    createApp(jwks, logger, () => !draining),
  );
  server.setTimeout(5000);
  const listening = once(server, 'listening');
  server.listen(config.PORT, config.HOST);
  await listening;

  return {
    server,
    shutdown() {
      if (stopping) return stopping;
      draining = true;
      const deadline = setTimeout(() => server.closeAllConnections(), 5000);
      deadline.unref();
      stopping = new Promise<void>((resolve, reject) => {
        server.close((error) => (error ? reject(error) : resolve()));
      }).finally(() => clearTimeout(deadline));
      return stopping;
    },
  };
}
