import { runAuthorizedScanner } from '../protected-snapshot';
import { scanSnapshot } from './scan';

export function runAuthorizedSast(
  input: unknown,
  readProjectedToken: () => Promise<string>,
  scratch: string,
  transport: typeof fetch = fetch,
) {
  return runAuthorizedScanner(input, readProjectedToken, scratch, scanSnapshot, transport);
}
