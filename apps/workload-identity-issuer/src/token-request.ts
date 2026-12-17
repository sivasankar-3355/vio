import {
  ASSIGNMENT_CREDENTIAL_PATTERN,
  OPERATION_TOKEN_AUDIENCE,
  SCAN_ACTION_IDS,
  type OperationTokenRequest,
} from '@vio/shared-types';
import { z } from 'zod';

// Match the API Gateway's public scan identifier contract.
export const scanIdentifier = z.uuidv4().refine((value) => value === value.toLowerCase());
export const operationTokenRequest = z.strictObject({
  scanId: scanIdentifier,
  assignmentCredential: z.string().length(43).regex(ASSIGNMENT_CREDENTIAL_PATTERN),
  audience: z.literal(OPERATION_TOKEN_AUDIENCE),
  action: z.enum(SCAN_ACTION_IDS),
}) satisfies z.ZodType<OperationTokenRequest>;
