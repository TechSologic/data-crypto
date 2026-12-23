import type { RawAesKeyringWebCrypto } from '@aws-crypto/raw-aes-keyring-browser';
import { openService } from './service.js';
import type { DataCrypto, DataOptions, Result } from './types.js';

/** Bind an existing keyring to the caller's authorization lifetime. */
export function bindKeyring(options: DataOptions, keyring: RawAesKeyringWebCrypto): Promise<Result<DataCrypto>> {
  return openService(options, () => keyring);
}
