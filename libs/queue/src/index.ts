import type { ConnectionOptions as TlsOptions } from 'node:tls';
import { Queue } from 'bullmq';

const executionIdPattern = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;

type ExecutionMessage = { readonly executionId: string };
export type PublishExecution = (executionId: string) => Promise<void>;

type Connection = {
  readonly host: string;
  readonly port: number;
  readonly username: string;
  readonly password: string;
  readonly tls?: Pick<TlsOptions, 'ca' | 'servername'>;
};

/** Only trusted service composition configures Redis. This producer exposes no queue administration. */
export function createExecutionQueue(connection: Connection) {
  const queue = new Queue<ExecutionMessage, void, 'execute', ExecutionMessage, void, 'execute'>(
    'execution',
    {
      prefix: 'vio',
      connection: {
        host: connection.host,
        port: connection.port,
        username: connection.username,
        password: connection.password,
        tls: connection.tls && { ...connection.tls, rejectUnauthorized: true },
        connectTimeout: 2000,
        commandTimeout: 2000,
        enableOfflineQueue: false,
        maxRetriesPerRequest: 0,
        retryStrategy: (attempt) => (attempt <= 3 ? attempt * 200 : null),
      },
      skipMetasUpdate: true,
    },
  );
  // Connection failures are surfaced to the caller as a safe publish failure.
  queue.on('error', () => {
    // Raw Redis errors can contain connection data. Publication reports a generic failure.
  });

  const publish: PublishExecution = async (executionId) => {
    if (
      typeof executionId !== 'string' ||
      executionId.length !== 36 ||
      !executionIdPattern.test(executionId)
    )
      throw new Error('Invalid execution reference');
    try {
      await queue.add(
        'execute',
        { executionId },
        {
          jobId: executionId,
          attempts: 3,
          backoff: { type: 'exponential', delay: 1000 },
          removeOnComplete: { age: 600, count: 1000 },
          removeOnFail: { age: 600, count: 1000 },
        },
      );
    } catch {
      throw new Error('Execution queue unavailable');
    }
  };
  return { publish, close: () => queue.close() };
}
