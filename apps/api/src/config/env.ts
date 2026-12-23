import { DatabaseConfigError, parseDatabaseConfig, type DatabaseConfig } from '@vio/database';
import { z } from 'zod';
import { assignmentLifetime } from '../scans/assignment-policy';

function positiveInteger(max: number) {
  return z
    .string()
    .regex(/^[0-9]+$/)
    .transform(Number)
    .pipe(z.number().int().min(1).max(max));
}

function isHttpOrigin(value: string): boolean {
  const url = URL.parse(value);
  return (
    url !== null && (url.protocol === 'http:' || url.protocol === 'https:') && url.origin === value
  );
}

const privatePodIp = z
  .ipv4()
  .refine((value) => value !== '0.0.0.0' && !value.startsWith('127.'))
  .optional();

const environmentSchema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  HOST: z.enum(['127.0.0.1', '::1']).default('127.0.0.1'),
  PORT: positiveInteger(65_535).prefault('3000'),
  VIO_ASSIGNMENT_POD_IP: privatePodIp,
  VIO_OPERATION_SCOPE_POD_IP: privatePodIp,
  LOG_LEVEL: z.enum(['fatal', 'error', 'warn', 'info', 'debug', 'trace', 'silent']).default('info'),
  CORS_ALLOWED_ORIGINS: z
    .string()
    .transform((value) => value.split(',').map((origin) => origin.trim()))
    .pipe(z.array(z.string().refine(isHttpOrigin)))
    .prefault('http://localhost:4200'),
  REQUEST_BODY_LIMIT: z
    .string()
    .regex(/^[1-9][0-9]{0,8}(b|kb|mb)$/)
    .default('100kb'),
  // The memory store uses a Node timer. Larger intervals overflow its maximum delay.
  RATE_LIMIT_WINDOW_MS: positiveInteger(2_147_483_647).prefault('60000'),
  SCAN_ASSIGNMENT_TTL_SECONDS: positiveInteger(3600).pipe(assignmentLifetime).prefault('1800'),
  RATE_LIMIT_MAX_REQUESTS: positiveInteger(Number.MAX_SAFE_INTEGER).prefault('120'),
});

export type ApiConfig = z.output<typeof environmentSchema> & { database: DatabaseConfig };

export class ConfigError extends Error {
  constructor(readonly invalidVariables: string[]) {
    super('Invalid API configuration');
  }
}

export function parseEnvironment(environment: NodeJS.ProcessEnv): ApiConfig {
  const result = environmentSchema.safeParse(environment);
  if (!result.success) {
    throw new ConfigError([...new Set(result.error.issues.map((issue) => String(issue.path[0])))]);
  }
  try {
    return { ...result.data, database: parseDatabaseConfig(environment) };
  } catch (error: unknown) {
    if (error instanceof DatabaseConfigError) throw new ConfigError(error.invalidVariables);
    throw error;
  }
}
