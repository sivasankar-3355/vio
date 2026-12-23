import type { Connection } from 'mongoose';
import { dispatchGrant, executionId } from '../dispatch-contracts';

/** Uses the Dispatcher's existing find-only grant permission. */
export function createDispatchGrantReader(connection: Connection) {
  return async (id: string) => {
    const checked = executionId.parse(id);
    const row = await connection
      .getClient()
      .db(connection.name)
      .collection<{ _id: string }>('execution_authorizations')
      .findOne(
        { _id: checked },
        {
          projection: {
            _id: 1,
            scanId: 1,
            action: 1,
            workerType: 1,
            repository: 1,
            snapshot: 1,
            requestingWorkload: 1,
            authorizedAt: 1,
            expiresAt: 1,
            'approval.assignmentId': 1,
          },
          maxTimeMS: 3000,
          readConcern: { level: 'majority' },
        },
      );
    if (!row) return null;
    const { _id, ...fields } = row;
    return dispatchGrant.safeParse({ executionId: _id, ...fields }).data ?? null;
  };
}
