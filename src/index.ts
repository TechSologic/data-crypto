import { createKeyring } from './keyring.js';
import { openService } from './service.js';
import type { DataCrypto, DataOptions, KeySource, Result } from './types.js';
export type * from './types.js';

/** Create a single-scope data service from an authorized key. */
export function createDataCrypto(options: DataOptions, source: KeySource): Promise<Result<DataCrypto>> {
  return openService(options, () => createKeyring(source));
}
export { CacheAuthenticator } from './cache.js';
