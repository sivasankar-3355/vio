import { randomUUID } from 'node:crypto';
import { buildScanScope } from './scan-policy';
import type { ScanRecord, ScanRepository } from './scan-repository';

export function createScanService(repository: Pick<ScanRepository, 'insert'>) {
  return {
    async create(input: unknown): Promise<ScanRecord> {
      const scope = buildScanScope(input);
      return repository.insert(randomUUID(), scope);
    },
  };
}
