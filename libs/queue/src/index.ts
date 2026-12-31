import type { ConnectionOptions as TlsOptions } from 'node:tls';
import { Queue, Worker } from 'bullmq';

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

type ResultMessage = { readonly artifactId: string };

function queueConnection(config: Connection) {
  return {
    host: config.host,
    port: config.port,
    username: config.username,
    password: config.password,
    tls: config.tls && { ...config.tls, rejectUnauthorized: true },
    connectTimeout: 2000,
    commandTimeout: 2000,
    enableOfflineQueue: false,
    maxRetriesPerRequest: 0,
    retryStrategy: (attempt: number) => (attempt <= 3 ? attempt * 200 : null),
  };
}

/** Only trusted service composition configures Redis. This producer exposes no queue administration. */
export function createExecutionQueue(connection: Connection) {
  const queue = new Queue<ExecutionMessage, void, 'execute', ExecutionMessage, void, 'execute'>(
    'execution',
    {
      prefix: 'vio',
      connection: queueConnection(connection),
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

/** Finding Processing only. The result notification carries no report body or credential. */
export function createResultQueue(connection: Connection) {
  const queue = new Queue<ResultMessage, void, 'process', ResultMessage, void, 'process'>(
    'results',
    {
      prefix: 'vio',
      connection: queueConnection(connection),
      skipMetasUpdate: true,
    },
  );
  queue.on('error', () => undefined);
  return {
    async publish(artifactId: string) {
      if (
        typeof artifactId !== 'string' ||
        artifactId.length !== 36 ||
        !executionIdPattern.test(artifactId)
      )
        throw new Error('Invalid result artifact reference');
      try {
        await queue.add(
          'process',
          { artifactId },
          {
            jobId: artifactId,
            attempts: 3,
            backoff: { type: 'exponential', delay: 1000 },
            removeOnComplete: { age: 600, count: 1000 },
            // Retain a bounded failed-job history. Recovery replaces failed references explicitly.
            removeOnFail: { age: 600, count: 1000 },
          },
        );
      } catch {
        throw new Error('Result queue unavailable');
      }
    },
    close: () => queue.close(),
  };
}

/** Explicit disposable consumer. No worker is created by default application startup. */
export function createResultConsumer(
  connection: Connection,
  process: (input: unknown) => Promise<void>,
) {
  const worker = new Worker<unknown, void, string>(
    'results',
    async (job) => {
      const { data } = job;
      if (
        job.name !== 'process' ||
        typeof data !== 'object' ||
        data === null ||
        !('artifactId' in data) ||
        typeof data.artifactId !== 'string' ||
        !executionIdPattern.test(data.artifactId) ||
        data.artifactId !== job.id ||
        Object.keys(data).length !== 1
      )
        throw new Error('Invalid result artifact reference');
      try {
        await process(data);
      } catch {
        throw new Error('Result processing unavailable');
      }
    },
    {
      prefix: 'vio',
      connection: { ...queueConnection(connection), maxRetriesPerRequest: null },
      autorun: false,
      concurrency: 1,
      drainDelay: 2,
      maxStalledCount: 1,
    },
  );
  worker.on('error', () => undefined);
  return { run: () => worker.run(), close: () => worker.close() };
}
