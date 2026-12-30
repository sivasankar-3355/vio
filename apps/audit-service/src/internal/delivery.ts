import type { AuditResourceReference } from '@vio/shared-types';
import { randomUUID } from 'node:crypto';
import { readFile } from 'node:fs/promises';

type Event = {
  readonly type: string;
  readonly action: string;
  readonly occurredAt: Date;
  readonly correlation?: { readonly requestId?: string; readonly eventId?: string };
  readonly scanId?: string;
  readonly executionId?: string;
  readonly resource?: AuditResourceReference;
  readonly decision?: string;
  readonly reasonCode?: string;
};

function safeResource(resource: AuditResourceReference | undefined) {
  switch (resource?.kind) {
    case 'scan':
      return { kind: resource.kind, scanId: resource.scanId };
    case 'execution':
      return { kind: resource.kind, executionId: resource.executionId };
    case 'artifact':
      return { kind: resource.kind, artifactId: resource.artifactId };
    case 'memory':
      return { kind: resource.kind, memoryId: resource.memoryId };
    default:
      return undefined;
  }
}

export async function deliverSecurityEvent(
  event: Event,
  transport = fetch,
  readCredential = () => readFile('/var/run/vio/bootstrap/vio-audit-service.token', 'utf8'),
): Promise<void> {
  const body = JSON.stringify({
    type: event.type,
    action: event.action,
    occurredAt: event.occurredAt.toISOString(),
    correlation: {
      requestId: event.correlation?.requestId ?? randomUUID(),
      eventId: event.correlation?.eventId ?? randomUUID(),
    },
    scanId: event.scanId,
    executionId: event.executionId,
    resource: safeResource(event.resource),
    decision: event.decision,
    reasonCode: event.reasonCode,
  });
  for (let attempt = 0; attempt < 2; attempt++) {
    let response: Response;
    try {
      const credential = (await readCredential()).trim();
      if (credential.length > 8192 || !/^[\w-]+\.[\w-]+\.[\w-]+$/.test(credential))
        throw new Error('Invalid audit credential');
      response = await transport(
        'http://vio-audit-ingest.vio-platform.svc.cluster.local:3006/internal/v1/audit/events',
        {
          method: 'POST',
          redirect: 'error',
          signal: AbortSignal.timeout(3500),
          headers: { authorization: `Bearer ${credential}`, 'content-type': 'application/json' },
          body,
        },
      );
      await response.body?.cancel();
    } catch {
      continue;
    }
    if (response.status === 204) return;
    if (response.status < 500) break;
  }
  throw new Error('Authenticated audit delivery unavailable');
}
