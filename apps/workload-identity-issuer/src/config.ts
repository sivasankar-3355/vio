import { OPERATION_TOKEN_ALGORITHM, OPERATION_TOKEN_MAX_TTL_SECONDS } from '@vio/shared-types';
import { z } from 'zod';

const filePath = z
  .string()
  .min(1)
  .max(1024)
  .regex(/^[^\0\r\n]+$/);
const lifetime = z.number().int().min(1).max(OPERATION_TOKEN_MAX_TTL_SECONDS);
export const operationTokenLifetime = lifetime;

const environment = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  VIO_BOOTSTRAP_REVIEW_POD_IP: z
    .ipv4()
    .refine((value) => value !== '0.0.0.0' && !value.startsWith('127.'))
    .optional(),
  HOST: z.literal('127.0.0.1').default('127.0.0.1'),
  PORT: z
    .string()
    .regex(/^[1-9][0-9]{0,4}$/)
    .transform(Number)
    .pipe(z.number().max(65535))
    .prefault('3001'),
  LOG_LEVEL: z.enum(['fatal', 'error', 'warn', 'info', 'debug', 'trace', 'silent']).default('info'),
  JWT_ALGORITHM: z.literal(OPERATION_TOKEN_ALGORITHM).default(OPERATION_TOKEN_ALGORITHM),
  JWT_TTL_SECONDS: z
    .string()
    .regex(/^[1-9][0-9]{0,2}$/)
    .transform(Number)
    .pipe(lifetime)
    .prefault('60'),
  JWT_SIGNING_KEY_FILE: filePath,
  JWT_VERIFICATION_KEY_FILES: z
    .string()
    .max(4100)
    .transform((input) => (input === '' ? [] : input.split(',')))
    .pipe(z.array(filePath).max(4))
    .prefault(''),
});

export type IssuerConfig = z.output<typeof environment>;

export function parseEnvironment(input: NodeJS.ProcessEnv): IssuerConfig {
  const result = environment.safeParse(input);
  if (!result.success) throw new Error('Invalid issuer configuration');
  return result.data;
}
