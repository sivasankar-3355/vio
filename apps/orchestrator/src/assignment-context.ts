import {
  ASSIGNMENT_CREDENTIAL_PATTERN,
  OPERATION_TOKEN_AUDIENCE,
  SCAN_ACTION_IDS,
  type OperationTokenRequest,
  type ScanAssignmentHandoff,
} from '@vio/shared-types';
import { z } from 'zod';

export const handoffSchema = z.strictObject({
  scanId: z.uuidv4().refine((id) => id === id.toLowerCase()),
  assignmentCredential: z.string().length(43).regex(ASSIGNMENT_CREDENTIAL_PATTERN),
  assignmentExpiresAt: z.iso.datetime({ precision: 3 }),
}) satisfies z.ZodType<ScanAssignmentHandoff>;

const operationProposal = z.strictObject({ action: z.enum(SCAN_ACTION_IDS) });

/** Build only from an authenticated Gateway handoff. Keep this function in deterministic code. */
export function createAssignmentContext(input: unknown) {
  const handoff = handoffSchema.safeParse(input);
  if (!handoff.success || Date.parse(handoff.data.assignmentExpiresAt) <= Date.now()) {
    throw new Error('Scan assignment unavailable');
  }
  const { scanId, assignmentCredential, assignmentExpiresAt } = handoff.data;

  return (proposal: unknown): OperationTokenRequest => {
    const operation = operationProposal.safeParse(proposal);
    if (!operation.success || Date.parse(assignmentExpiresAt) <= Date.now()) {
      throw new Error('Operation request unavailable');
    }
    return {
      scanId,
      assignmentCredential,
      audience: OPERATION_TOKEN_AUDIENCE,
      action: operation.data.action,
    };
  };
}
