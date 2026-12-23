import { once } from 'node:events';
import { createServer, type Server } from 'node:http';
import type { Logger } from 'pino';
import { createApp } from './app';
import { createGatewayBootstrapReviewApp } from './bootstrap/review-app';
import type { IssuerConfig } from './config';
import { createIssuerFoundation } from './foundation';

const options = {
  maxHeaderSize: 16 * 1024,
  headersTimeout: 5000,
  requestTimeout: 5000,
  connectionsCheckingInterval: 1000,
};

async function listen(server: Server, host: string, port: number) {
  server.setTimeout(10_000);
  const listening = once(server, 'listening');
  server.listen(port, host);
  await listening;
}

function close(server: Server) {
  return new Promise<void>((resolve, reject) => {
    server.close((error) => (error ? reject(error) : resolve()));
  });
}

export async function startIssuer(config: IssuerConfig, logger: Logger, signal: AbortSignal) {
  signal.throwIfAborted();
  const { jwks } = await createIssuerFoundation(config);
  signal.throwIfAborted();

  let draining = false;
  let stopping: Promise<void> | undefined;
  const server = createServer(
    options,
    createApp(jwks, logger, () => !draining),
  );
  const listeners = [server];
  try {
    if (config.VIO_BOOTSTRAP_REVIEW_POD_IP) {
      const review = createServer(options, createGatewayBootstrapReviewApp(logger));
      await listen(review, config.VIO_BOOTSTRAP_REVIEW_POD_IP, 3004);
      listeners.push(review);
    }
    await listen(server, config.HOST, config.PORT);
  } catch (error) {
    await Promise.allSettled(listeners.filter((listener) => listener.listening).map(close));
    throw error;
  }

  return {
    server,
    shutdown() {
      if (stopping) return stopping;
      draining = true;
      const deadline = setTimeout(() => {
        listeners.forEach((listener) => listener.closeAllConnections());
      }, 5000);
      deadline.unref();
      stopping = Promise.all(listeners.map(close))
        .then(() => undefined)
        .finally(() => clearTimeout(deadline));
      return stopping;
    },
  };
}
