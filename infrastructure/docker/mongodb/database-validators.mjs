// Persisted BSON shapes. Application contracts additionally check trusted associations,
// policy, content safety and previous-state transitions.
const text = (maxLength, pattern) => ({
  bsonType: 'string',
  minLength: 1,
  maxLength,
  ...(pattern && { pattern }),
});
const values = (...items) => ({ enum: items });
const date = { bsonType: 'date' };
const uuid = text(36, '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\\z');
const hex = (n) => text(n, `^[0-9a-f]{${n}}\\z`);
const integer = (minimum, maximum = Number.MAX_SAFE_INTEGER) => ({
  bsonType: ['int', 'long', 'double'],
  minimum,
  maximum,
  multipleOf: 1,
});
const number = (maximum) => ({ bsonType: ['int', 'long', 'double'], minimum: 0, maximum });
const array = (items, maxItems) => ({ bsonType: 'array', items, maxItems });
function object(requiredFields, optionalFields = {}) {
  return {
    bsonType: 'object',
    ...(Object.keys(requiredFields).length && { required: Object.keys(requiredFields) }),
    additionalProperties: false,
    properties: { ...requiredFields, ...optionalFields },
  };
}
const document = (required, optional) => object({ _id: uuid, ...required }, optional);
const timestamps = { createdAt: date, updatedAt: date };
const scanId = uuid;
const executionId = uuid;
const association = { scanId, executionId };
const scanners = ['sast', 'sca', 'secrets', 'api-security', 'container', 'iac', 'ai-security'];
const actions = ['repository-checkout', ...scanners];
const repository = object({
  canonicalUrl: text(200, '^https://github\\.com/[A-Za-z0-9-]+/[A-Za-z0-9_.-]+\\z'),
  owner: text(39, '^[A-Za-z0-9-]+\\z'),
  repository: text(100, '^[A-Za-z0-9_.-]+\\z'),
});
const snapshot = object({ commitSha: hex(40), artifactId: text(256, '^[!-~]+\\z') });
const checksum = object({ algorithm: values('sha256'), digest: hex(64) });
const severity = ['critical', 'high', 'medium', 'low', 'informational'];
const confidence = values('high', 'medium', 'low', 'unknown');
const position = integer(1, 2147483647);
const filePath = text(1024, '^(?!/)(?!.*(?:^|/)\\.{1,2}(?:/|$))[^\\x00-\\x1f\\x7f\\\\:%]+\\z');
const file = object(
  { path: filePath },
  { startLine: position, endLine: position, startColumn: position, endColumn: position },
);
const sourceFile = { ...file, required: ['path', 'startLine'] };
const locations = [
  object({ kind: values('source'), file: sourceFile }),
  object(
    {
      kind: values('dependency'),
      ecosystem: text(64),
      packageName: text(256),
      installedVersion: text(128),
      manifest: file,
    },
    { fixedVersion: text(128) },
  ),
  object(
    { kind: values('secret'), secretType: text(128), file: sourceFile },
    { scannerFingerprint: hex(64) },
  ),
  object({
    kind: values('api'),
    endpoint: text(512),
    method: values('GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'TRACE', 'CONNECT'),
    file,
  }),
  object(
    { kind: values('container'), file },
    {
      image: text(512),
      imageDigest: text(71, '^sha256:[0-9a-f]{64}\\z'),
      package: object({ name: text(256), version: text(128) }),
    },
  ),
  object({
    kind: values('iac'),
    file,
    resourceType: text(128),
    resourceId: text(256),
    policyId: text(256),
  }),
  object({ kind: values('ai'), file, componentId: text(256), ruleId: text(256) }),
];
const classification = {
  ...object(
    {},
    {
      cve: array(text(80, '^CVE-[0-9]{4}-[0-9]{4,}\\z'), 16),
      cwe: array(text(80, '^CWE-[1-9][0-9]*\\z'), 16),
      ghsa: array(text(80, '^GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}\\z'), 16),
      osv: array(text(80), 16),
      owasp: array(text(80), 16),
      cvss: object({
        version: values('2.0', '3.0', '3.1', '4.0'),
        score: number(10),
        vector: text(512),
      }),
    },
  ),
  minProperties: 1,
};

const storage = object({ bucket: values('artifacts'), fileId: hex(24) });
const snapshotData = object({
  type: values('repository-snapshot'),
  storage,
  checksum,
  commitSha: hex(40),
  contentType: values('application/gzip'),
  archiveFormat: values('tar.gz'),
  size: object({ storedBytes: integer(0) }, { expandedBytes: integer(0), fileCount: integer(0) }),
});
const reportData = object({
  type: values('scanner-report'),
  storage,
  checksum,
  contentType: values('application/json'),
  size: object({ storedBytes: integer(0) }),
});
const auditTypes = {
  'scan.lifecycle': 'scan-lifecycle',
  'workload.authentication': 'workload-authentication',
  'token.issuance': 'workload-token-issuance',
  'api.authorization': 'authorization',
  'operation.authorization': 'authorization',
  'agent.invocation': 'agent-to-agent',
  'worker.lifecycle': 'worker-execution',
  'artifact.access': 'artifact',
  'artifact.validation': 'artifact',
  'scanner.result-validation': 'scanner-result',
  'memory.access': 'memory',
  'memory.mutation': 'memory',
  'policy.failure': 'security-policy',
};
const workloadId = text(256, '^[A-Za-z0-9][A-Za-z0-9._:/-]*\\z');
const source = (type, optional) =>
  object({ type: values(type), workloadId }, { derivedFrom: uuid, ...optional });
const exists = (field, present = true) => ({ [field]: { $exists: present } });
const compare = (operator, left, right) => ({ $expr: { [operator]: [left, right] } });
const rule = (shape, clauses = []) => ({
  $and: [{ $jsonSchema: shape }, ...clauses],
});
const currentTimestamps = compare('$gte', '$updatedAt', '$createdAt');

const scanAssignment = object(
  {
    assignmentId: uuid,
    workloadId: values('orchestrator'),
    credentialHash: hex(64),
    status: values('ACTIVE', 'REVOKED', 'EXPIRED'),
    assignedAt: date,
    expiresAt: date,
  },
  { revokedAt: date },
);

function scanValidator(withAssignment) {
  return rule(
    document(
      {
        repository,
        allowedActions: {
          ...array(values(...actions), actions.length),
          minItems: actions.length,
          uniqueItems: true,
        },
        status: values(
          'ACCEPTED',
          'INITIALIZING',
          'RUNNING',
          'CANCELLING',
          'CANCELLED',
          'COMPLETED',
          'PARTIALLY_COMPLETED',
          'FAILED',
        ),
        ...timestamps,
      },
      {
        startedAt: date,
        completedAt: date,
        snapshot,
        ...(withAssignment && { assignment: scanAssignment }),
      },
    ),
    [
      compare('$eq', '$allowedActions', actions),
      ...(withAssignment
        ? [
            {
              $or: [
                exists('assignment', false),
                {
                  $and: [
                    compare('$gt', '$assignment.expiresAt', '$assignment.assignedAt'),
                    {
                      $or: [
                        {
                          status: { $in: ['INITIALIZING', 'RUNNING'] },
                          'assignment.status': 'ACTIVE',
                          ...exists('assignment.revokedAt', false),
                        },
                        {
                          'assignment.status': 'EXPIRED',
                          ...exists('assignment.revokedAt', false),
                        },
                        {
                          'assignment.status': 'REVOKED',
                          ...exists('assignment.revokedAt'),
                          ...compare('$gte', '$assignment.revokedAt', '$assignment.assignedAt'),
                        },
                      ],
                    },
                  ],
                },
              ],
            },
          ]
        : []),
    ],
  );
}

function executionAuthorizationValidator(withApproval) {
  return rule(
    document(
      {
        scanId,
        action: values(...actions),
        workerType: values(...actions),
        repository,
        requestingWorkload: text(256, '^[!-~]+\\z'),
        authorizedAt: date,
        expiresAt: date,
        idempotencyKey: text(128, '^[A-Za-z0-9][A-Za-z0-9._:-]*\\z'),
      },
      {
        snapshot,
        ...(withApproval && {
          approval: object({ assignmentId: uuid, requestHash: hex(64), decisionRequestId: uuid }),
        }),
      },
    ),
    [
      compare('$eq', '$action', '$workerType'),
      compare('$gt', '$expiresAt', '$authorizedAt'),
      {
        $or: [
          { action: 'repository-checkout', ...exists('snapshot', false) },
          { action: { $in: scanners }, ...exists('snapshot') },
        ],
      },
    ],
  );
}

export const previousExecutionAuthorizationValidator = executionAuthorizationValidator(false);
export const previousScanValidator = scanValidator(false);
function executionStateValidator(boundWorker) {
  return rule(
    document(
      {
        status: values(
          'QUEUED',
          'DISPATCHING',
          'RUNNING',
          'COMPLETED',
          'FAILED',
          'TIMED_OUT',
          'CANCELLED',
        ),
        attemptCount: integer(0),
        updatedAt: date,
      },
      {
        claimedAt: date,
        ...(boundWorker ? { deadlineAt: date } : {}),
        job: object(
          { namespace: text(63), name: text(253), uid: text(128) },
          boundWorker ? { podUid: uuid } : {},
        ),
        startedAt: date,
        completedAt: date,
        failureCode: values('DISPATCH_FAILED', 'WORKER_FAILED', 'DEADLINE_EXCEEDED'),
      },
    ),
  );
}

export const previousExecutionStateValidator = executionStateValidator(false);
export const validators = {
  scans: scanValidator(true),
  execution_authorizations: executionAuthorizationValidator(true),
  execution_states: executionStateValidator(true),
  findings: rule(
    document(
      {
        ...association,
        snapshot,
        category: values(...scanners),
        title: text(200),
        description: text(4096),
        severity: values(...severity, null),
        provenance: object(
          { scannerId: values(...scanners) },
          {
            scannerVersion: text(128),
            ruleId: text(256),
            rulesetVersion: text(128),
            vulnerabilityDatabaseVersion: text(128),
            detectedAt: date,
          },
        ),
        location: { oneOf: locations },
        evidence: array(
          {
            oneOf: [
              object({ kind: values('source-snippet', 'configuration'), text: text(2048) }),
              object({ kind: values('vulnerability'), classification }),
              object({ kind: values('artifact'), artifactId: text(256) }),
              object({ kind: values('redacted-secret'), text: values('[REDACTED]') }),
            ],
          },
          8,
        ),
        fingerprint: hex(64),
        ...timestamps,
      },
      {
        originalSeverity: text(128),
        confidence,
        classification,
        risk: object(
          { priority: values(...severity), evaluationVersion: text(128), evaluatedAt: date },
          {
            score: number(100),
            factors: object(
              {},
              {
                cvssScore: number(10),
                confidence,
                exploitability: values('confirmed', 'unverified'),
                exposure: values('confirmed', 'unverified'),
                assetImportance: values('high', 'medium', 'low'),
              },
            ),
          },
        ),
      },
    ),
    [
      currentTimestamps,
      compare('$eq', '$category', '$provenance.scannerId'),
      {
        $or: scanners.map((category, index) => ({
          category,
          'location.kind': locations[index].properties.kind.enum[0],
        })),
      },
      {
        $or: [
          {
            category: 'secrets',
            'evidence.0.kind': 'redacted-secret',
            ...exists('evidence.1', false),
          },
          { category: { $ne: 'secrets' }, 'evidence.kind': { $ne: 'redacted-secret' } },
        ],
      },
    ],
  ),
  remediation_recommendations: rule(
    document(
      {
        scanId,
        findingId: uuid,
        summary: text(240),
        recommendation: text(8192),
        source: values('remediation-agent'),
        ...timestamps,
      },
      {
        location: file,
        codeExample: object({ text: text(4096) }, { language: text(40) }),
        model: object({ provider: text(64), name: text(128) }, { version: text(128) }),
      },
    ),
    [currentTimestamps],
  ),
  artifacts: rule(
    document(
      {
        ...association,
        type: values('repository-snapshot', 'scanner-report'),
        workerType: values(...actions),
        status: values('UPLOADING', 'VALIDATING', 'AVAILABLE', 'REJECTED', 'EXPIRED', 'DELETED'),
        ...timestamps,
      },
      {
        validated: { oneOf: [snapshotData, reportData] },
        validatedAt: date,
        expiresAt: date,
        deletedAt: date,
        failureCode: values(
          'UPLOAD_INTERRUPTED',
          'INTEGRITY_MISMATCH',
          'INVALID_CONTENT',
          'SIZE_LIMIT_EXCEEDED',
        ),
      },
    ),
    [
      currentTimestamps,
      {
        $or: [
          { type: 'repository-snapshot', workerType: 'repository-checkout' },
          { type: 'scanner-report', workerType: { $in: scanners } },
        ],
      },
      {
        $or: [
          {
            status: { $in: ['UPLOADING', 'VALIDATING'] },
            ...exists('validated', false),
            ...exists('validatedAt', false),
            ...exists('failureCode', false),
          },
          {
            status: { $in: ['REJECTED', 'DELETED'] },
            ...exists('validated', false),
            ...exists('validatedAt', false),
            ...exists('failureCode'),
          },
          {
            status: { $in: ['AVAILABLE', 'EXPIRED', 'DELETED'] },
            ...exists('validatedAt'),
            ...exists('failureCode', false),
            ...exists('validated'),
            ...compare('$eq', '$type', '$validated.type'),
          },
        ],
      },
      {
        $or: [
          { status: 'DELETED', ...exists('deletedAt') },
          { status: { $ne: 'DELETED' }, ...exists('deletedAt', false) },
        ],
      },
    ],
  ),
  audit_events: rule(
    document(
      {
        type: values(...Object.keys(auditTypes)),
        category: values(...new Set(Object.values(auditTypes))),
        schemaVersion: values(1),
        producer: object({
          component: values(
            'api',
            'tool-gateway',
            'workload-identity-issuer',
            'worker-dispatcher',
            'finding-processing',
            'memory-service',
            'audit-service',
            'orchestrator',
            'repository-intelligence',
            'remediation',
          ),
          workloadId,
        }),
        action: values(
          ...actions,
          'transition-scan',
          'authenticate-workload',
          'issue-token',
          'call-api',
          'invoke-agent',
          'transition-execution',
          'read-artifact',
          'validate-artifact',
          'validate-result',
          'read-memory',
          'mutate-memory',
          'evaluate-policy',
        ),
        occurredAt: date,
        recordedAt: date,
      },
      {
        ...association,
        actor: {
          oneOf: [
            object({ verification: values('verified'), workloadId }),
            object({ verification: values('unverified') }),
          ],
        },
        correlation: {
          ...object(
            {},
            { eventId: uuid, requestId: uuid, traceId: text(32, '^(?!0{32}\\z)[0-9a-f]{32}\\z') },
          ),
          minProperties: 1,
        },
        resource: {
          oneOf: Object.entries({
            scan: 'scanId',
            execution: 'executionId',
            artifact: 'artifactId',
            memory: 'memoryId',
          }).map(([kind, field]) => object({ kind: values(kind), [field]: uuid })),
        },
        decision: values('ALLOW', 'DENY'),
        reasonCode: values(
          'AUTHENTICATION_FAILED',
          'INVALID_INPUT',
          'NOT_AUTHORIZED',
          'OUT_OF_SCOPE',
          'POLICY_UNAVAILABLE',
          'INTEGRITY_FAILURE',
          'INVALID_STATE',
        ),
      },
    ),
    [
      { $or: Object.entries(auditTypes).map(([type, category]) => ({ type, category })) },
      { $or: [exists('executionId', false), exists('scanId')] },
      { $or: [{ decision: { $ne: 'DENY' } }, exists('reasonCode')] },
    ],
  ),
  memory_metadata: rule(
    document(
      {
        scanId,
        provenance: {
          oneOf: [
            source('repository-intelligence', {
              snapshot: object({ commitSha: hex(40), artifactId: uuid }),
            }),
            source('scanner-observation', { executionId }),
            source('normalized-finding', { findingId: uuid }),
            source('agent-summary'),
          ],
        },
        trust: values('UNTRUSTED'),
        status: values('ACTIVE', 'QUARANTINED', 'EXPIRED', 'DELETED'),
        ...timestamps,
      },
      {
        contentHash: checksum,
        expiresAt: date,
        quarantineReason: values('INTEGRITY_FAILURE', 'UNSAFE_CONTENT', 'INVALID_PROVENANCE'),
        deletedAt: date,
        semanticStorage: object({ provider: values('qdrant'), pointId: uuid }),
      },
    ),
    [
      currentTimestamps,
      { $or: [{ status: { $ne: 'ACTIVE' } }, exists('quarantineReason', false)] },
      { $or: [{ status: { $ne: 'QUARANTINED' } }, exists('quarantineReason')] },
      { $or: [{ status: { $ne: 'EXPIRED' } }, exists('expiresAt')] },
      {
        $or: [
          { status: 'DELETED', ...exists('deletedAt') },
          { status: { $ne: 'DELETED' }, ...exists('deletedAt', false) },
        ],
      },
    ],
  ),
};

export const previousAuditEventValidator = structuredClone(validators.audit_events);
delete previousAuditEventValidator.$and.find((condition) => condition.$jsonSchema).$jsonSchema
  .properties.correlation.properties.eventId;

export const previousArtifactValidator = structuredClone(validators.artifacts);
const artifactFields = validators.artifacts.$and.find((condition) => condition.$jsonSchema)
  .$jsonSchema.properties;
artifactFields.stagedFileId = hex(24);
artifactFields.receipt = object({
  assignmentId: uuid,
  attempt: integer(1, 9),
  jobUid: text(36, '^[0-9a-fA-F-]{36}$'),
  podUid: text(36, '^[0-9a-fA-F-]{36}$'),
  snapshot: object({ artifactId: uuid, commitSha: hex(40) }),
  expiresAt: text(24, '^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}\\.\\d{3}Z$'),
  acceptedAt: date,
});
artifactFields.summary = object({
  outcome: values('processed', 'partial', 'unsupported', 'failed'),
  scannedFiles: integer(0, 2000),
  omittedFiles: integer(0, 2000),
  findingCount: integer(0, 250),
});
validators.artifacts.$and.push(
  {
    $or: [
      exists('stagedFileId', false),
      {
        type: 'scanner-report',
        workerType: 'sast',
        $or: [
          exists('validated', false),
          compare('$eq', '$stagedFileId', '$validated.storage.fileId'),
        ],
      },
    ],
  },
  {
    $or: [
      exists('receipt', false),
      {
        type: 'scanner-report',
        workerType: 'sast',
        ...exists('validatedAt'),
        ...compare('$eq', '$receipt.acceptedAt', '$validatedAt'),
      },
    ],
  },
  { $or: [exists('summary', false), exists('receipt')] },
);

// Preserve the exact Module 11 validator for repeatable, administrator-only upgrades.
export const previousScannerArtifactValidator = structuredClone(validators.artifacts);
artifactFields.summary.properties.scannerOutcome = values(
  'scanned',
  'partial',
  'unsupported',
  'tool-error',
  'deadline',
  'size-limit',
  'database-unavailable',
  'database-stale',
);
for (const condition of validators.artifacts.$and) {
  for (const alternative of condition.$or ?? []) {
    if (alternative.type === 'scanner-report' && alternative.workerType === 'sast') {
      alternative.workerType = { $in: ['sast', 'sca'] };
    }
  }
}
