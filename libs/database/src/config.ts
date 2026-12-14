import mongoose from 'mongoose';
import { z } from 'zod';

function integer(min: number, max: number, defaultValue: number) {
  return z
    .string()
    .regex(/^[0-9]+$/)
    .transform(Number)
    .pipe(z.number().int().min(min).max(max))
    .prefault(String(defaultValue));
}

function isMongoUri(uri: string): boolean {
  if (!/^mongodb(?:\+srv)?:\/\//.test(uri) || /\s/.test(uri)) return false;

  try {
    // Use the driver's parser for MongoDB URI syntax, including seed lists. No I/O.
    const { credentials } = new mongoose.mongo.MongoClient(uri).options;
    return Boolean(credentials?.username && credentials.password);
  } catch {
    return false;
  }
}

const databaseSchema = z
  .object({
    MONGODB_URI: z.string().refine(isMongoUri),
    MONGODB_MAX_POOL_SIZE: integer(1, 50, 5),
    MONGODB_MIN_POOL_SIZE: integer(0, 50, 0),
    MONGODB_SERVER_SELECTION_TIMEOUT_MS: integer(100, 30_000, 5000),
    MONGODB_CONNECT_TIMEOUT_MS: integer(100, 30_000, 5000),
    MONGODB_SOCKET_TIMEOUT_MS: integer(100, 60_000, 10_000),
  })
  .refine((config) => config.MONGODB_MIN_POOL_SIZE <= config.MONGODB_MAX_POOL_SIZE, {
    path: ['MONGODB_MIN_POOL_SIZE'],
  });

export type DatabaseConfig = z.output<typeof databaseSchema>;

export class DatabaseConfigError extends Error {
  constructor(readonly invalidVariables: string[]) {
    super('Invalid MongoDB configuration');
  }
}

export function parseDatabaseConfig(
  environment: Record<string, string | undefined>,
): DatabaseConfig {
  const result = databaseSchema.safeParse(environment);
  if (!result.success) {
    throw new DatabaseConfigError([
      ...new Set(result.error.issues.map((issue) => String(issue.path[0]))),
    ]);
  }
  return result.data;
}
