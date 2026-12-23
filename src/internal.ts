import { fromBase64, toBase64 } from '@smithy/util-base64';
import type { Failure, Result } from './types.js';

export class FailureCode extends Error {
  constructor(readonly reason: Failure) { super(reason); }
}

export function fail(reason: Failure): never { throw new FailureCode(reason); }

export function check(value: unknown, reason: Failure = 'invalid-data'): asserts value {
  if (!value) fail(reason);
}

export async function run<T>(signal: AbortSignal | undefined, work: () => Promise<T>): Promise<Result<T>> {
  try {
    check(!signal?.aborted, 'closed');
    const value = await work();
    if (signal?.aborted) {
      if (value instanceof Uint8Array) value.fill(0);
      fail('closed');
    }
    return { ok: true, value };
  } catch (e) {
    return { ok: false, reason: signal?.aborted ? 'closed' : e instanceof FailureCode ? e.reason : 'invalid-data' };
  }
}

export const utf8 = (value: string) => new TextEncoder().encode(value);
export const encode = toBase64;
export function decode(value: string, length?: number) {
  check(typeof value === 'string' && value.length > 0);
  const bytes = fromBase64(value);
  try {
    if (length !== undefined) check(bytes.length === length && encode(bytes) === value);
    return Uint8Array.from(bytes);
  } finally { bytes.fill(0); }
}
// Unicode mode matches isolated surrogates without rejecting valid pairs.
export function checkText(value: unknown): asserts value is string {
  check(typeof value === 'string' && !/[\uD800-\uDFFF]/u.test(value));
}

export function identifier(id: string) {
  checkText(id);
  check(id.length > 0 && id.length <= 512);
  return id;
}
