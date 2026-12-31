import { isDeepStrictEqual } from 'node:util';
import {
  previousArtifactValidator,
  previousScannerArtifactValidator,
  previousAuditEventValidator,
  previousExecutionAuthorizationValidator,
  previousScanValidator,
  previousExecutionStateValidator,
  validators,
} from './database-validators.mjs';

const index = (name, key, options = {}) => ({ name, key, ...options });
const partial = (field) => ({ partialFilterExpression: { [field]: { $exists: true } } });
const indexes = {
  scans: [
    { name: 'scan_history_order', key: { createdAt: -1, _id: -1 } },
    { name: 'scan_history_status_order', key: { status: 1, createdAt: -1, _id: -1 } },
  ],
  execution_authorizations: [
    index('scan_idempotency_unique', { scanId: 1, idempotencyKey: 1 }, { unique: true }),
  ],
  execution_states: [],
  findings: [
    index('scan_fingerprint_unique', { scanId: 1, fingerprint: 1 }, { unique: true }),
    index('finding_execution', { executionId: 1 }),
    index('finding_history_order', { createdAt: -1, _id: -1 }),
    index('finding_scan_history_order', { scanId: 1, createdAt: -1, _id: -1 }),
  ],
  remediation_recommendations: [
    index('recommendation_finding_scan', { findingId: 1, scanId: 1, _id: 1 }),
  ],
  artifacts: [
    index('artifact_scan', { scanId: 1, _id: 1 }),
    index('artifact_scan_execution', { scanId: 1, executionId: 1, _id: 1 }),
    index(
      'artifact_gridfs_file_unique',
      { 'validated.storage.fileId': 1 },
      {
        unique: true,
        ...partial('validated.storage.fileId'),
      },
    ),
  ],
  audit_events: [
    index('audit_scan_recording', { scanId: 1, recordedAt: -1 }, partial('scanId')),
    index('audit_execution_recording', { executionId: 1, recordedAt: -1 }, partial('executionId')),
    index('audit_trace', { 'correlation.traceId': 1 }, partial('correlation.traceId')),
    index('audit_request', { 'correlation.requestId': 1 }, partial('correlation.requestId')),
  ],
  memory_metadata: [
    index('memory_scan_status', { scanId: 1, status: 1, _id: 1 }),
    index(
      'memory_point_unique',
      { 'semanticStorage.pointId': 1 },
      {
        unique: true,
        ...partial('semanticStorage.pointId'),
      },
    ),
  ],
};

const persist = ['find', 'insert', 'update'];
export const roles = {
  vio_api_scans: {
    scans: persist,
    findings: ['find'],
    remediation_recommendations: ['find'],
  },
  vio_tool_gateway_execution: { execution_authorizations: ['find', 'insert'] },
  vio_worker_dispatcher_execution: {
    execution_authorizations: ['find'],
    execution_states: persist,
  },
  vio_finding_processing: {
    findings: persist,
    remediation_recommendations: persist,
    artifacts: persist,
  },
  vio_audit_writer: { audit_events: ['insert'] },
  vio_memory_metadata: { memory_metadata: persist },
};

const strictValidation = { validationLevel: 'strict', validationAction: 'error' };
const operationLimit = { maxTimeMS: 30_000 };

export class ProvisioningConflict extends Error {}

function normalizedPrivileges(privileges) {
  return privileges
    .map(({ resource, actions }) => ({ resource, actions: [...actions].sort() }))
    .sort((a, b) => a.resource.collection.localeCompare(b.resource.collection));
}

function checkIndex(collection, expected, actual) {
  const definition = { ...actual };
  delete definition.v;
  if (
    !isDeepStrictEqual(definition, expected) ||
    !isDeepStrictEqual(Object.entries(actual.key), Object.entries(expected.key))
  ) {
    throw new ProvisioningConflict(
      `Index definition conflict on ${collection}.${expected.name}; review migration.`,
    );
  }
}

// Run while writers are stopped. MongoDB does not retroactively validate existing records.
// Preflight all known resources before applying changes. DDL is repeatable, not transactional.
export async function provisionDatabase(db, apiAccount) {
  const plan = [];
  for (const [name, validator] of Object.entries(validators)) {
    const collection = db.collection(name);
    const [existing] = await db.listCollections({ name }, operationLimit).toArray();
    if (!existing) {
      plan.push(() =>
        db.createCollection(name, { ...strictValidation, validator, ...operationLimit }),
      );
      if (indexes[name].length)
        plan.push(() => collection.createIndexes(indexes[name], operationLimit));
      continue;
    }
    const options = existing.options ?? {};
    if (
      existing.type !== 'collection' ||
      options.capped ||
      options.expireAfterSeconds !== undefined ||
      (options.collation?.locale && options.collation.locale !== 'simple')
    ) {
      throw new ProvisioningConflict(
        `Collection definition conflict on ${name}; review migration.`,
      );
    }
    const hasValidator = Object.keys(options.validator ?? {}).length > 0;
    const upgradeValidator =
      (name === 'audit_events' &&
        isDeepStrictEqual(options.validator, previousAuditEventValidator)) ||
      (name === 'execution_states' &&
        isDeepStrictEqual(options.validator, previousExecutionStateValidator)) ||
      (name === 'artifacts' &&
        (isDeepStrictEqual(options.validator, previousArtifactValidator) ||
          isDeepStrictEqual(options.validator, previousScannerArtifactValidator))) ||
      (name === 'scans' && isDeepStrictEqual(options.validator, previousScanValidator)) ||
      (name === 'execution_authorizations' &&
        isDeepStrictEqual(options.validator, previousExecutionAuthorizationValidator));
    if (
      hasValidator &&
      ((!upgradeValidator && !isDeepStrictEqual(options.validator, validator)) ||
        (options.validationLevel ?? 'strict') !== 'strict' ||
        (options.validationAction ?? 'error') !== 'error')
    ) {
      throw new ProvisioningConflict(`Validator definition conflict on ${name}; review migration.`);
    }
    const incompatible = await collection.findOne(
      { $nor: [validator] },
      {
        projection: { _id: 1 },
        ...operationLimit,
      },
    );
    if (incompatible) {
      throw new ProvisioningConflict(
        `Incompatible existing document in ${name}; review records with an administrative account before migration.`,
      );
    }
    const found = await collection.indexes(operationLimit);
    const primary = found.find(({ name }) => name === '_id_');
    if (!primary || !isDeepStrictEqual(primary.key, { _id: 1 })) {
      throw new ProvisioningConflict(`Missing primary index on ${name}; review migration.`);
    }
    if (
      found.some(
        (entry) =>
          entry.name !== '_id_' && !indexes[name].some((index) => index.name === entry.name),
      )
    ) {
      throw new ProvisioningConflict(`Unexpected index on ${name}; review migration.`);
    }
    const missing = [];
    for (const expected of indexes[name]) {
      const actual = found.find(({ name }) => name === expected.name);
      if (actual) checkIndex(name, expected, actual);
      else missing.push(expected);
    }
    if (missing.length) plan.push(() => collection.createIndexes(missing, operationLimit));
    if (!hasValidator || upgradeValidator)
      plan.push(() =>
        db.command({ collMod: name, validator, ...strictValidation, ...operationLimit }),
      );
  }

  for (const [role, grants] of Object.entries(roles)) {
    const privileges = Object.entries(grants).map(([collection, actions]) => ({
      resource: { db: db.databaseName, collection },
      actions,
    }));
    const {
      roles: [existing],
    } = await db.command({ rolesInfo: role, showPrivileges: true });
    if (!existing) plan.push(() => db.command({ createRole: role, privileges, roles: [] }));
    else if (
      existing.roles.length ||
      !isDeepStrictEqual(
        normalizedPrivileges(existing.privileges),
        normalizedPrivileges(privileges),
      )
    ) {
      // Upgrade only the exact pre-findings API role. Other drift needs operator review.
      const original = privileges.filter(({ resource }) => resource.collection === 'scans');
      if (
        role !== 'vio_api_scans' ||
        existing.roles.length ||
        !isDeepStrictEqual(
          normalizedPrivileges(existing.privileges),
          normalizedPrivileges(original),
        )
      ) {
        throw new ProvisioningConflict(`Role definition conflict on ${role}; review migration.`);
      }
      const additions = privileges.filter(({ resource }) => resource.collection !== 'scans');
      plan.push(() => db.command({ grantPrivilegesToRole: role, privileges: additions }));
    }
  }

  if (apiAccount) {
    const target = [{ role: 'vio_api_scans', db: db.databaseName }];
    const {
      users: [current],
    } = await db.command({ usersInfo: apiAccount.username });
    if (!current && !apiAccount.password) {
      throw new ProvisioningConflict('Missing API account. Supply its dedicated local settings.');
    }
    if (!current) {
      plan.push(() =>
        db.command({ createUser: apiAccount.username, pwd: apiAccount.password, roles: target }),
      );
    } else if (current.roles.length === 0) {
      plan.push(() => db.command({ grantRolesToUser: apiAccount.username, roles: target }));
    } else if (!isDeepStrictEqual(current.roles, target)) {
      throw new ProvisioningConflict('API account has unexpected roles; review its grants.');
    }
  }

  for (const apply of plan) await apply();
}
