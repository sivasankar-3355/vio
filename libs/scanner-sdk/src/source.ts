import { z } from 'zod';

const id = z.uuidv4().refine((value) => value === value.toLowerCase());
const hex = z
  .string()
  .length(40)
  .refine((value) => !/[^0-9a-f]/.test(value));
export const scannerExecution = z.strictObject({
  scanId: id,
  executionId: id,
  attempt: z.int().min(1).max(9),
  artifactId: id,
  commitSha: hex,
});

export const scannerPath = z
  .string()
  .min(1)
  .max(100)
  .refine((value) => !/[^A-Za-z0-9._/-]/.test(value))
  .refine((value) =>
    value
      .split('/')
      .every(
        (segment) =>
          segment !== '' && segment !== '.' && segment !== '..' && segment.toLowerCase() !== '.git',
      ),
  );
