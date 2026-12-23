import type { Codec } from './codec.js';
import type { Metadata, MetadataRef } from './types.js';
import { check, identifier } from './internal.js';

const reserved = ['kek', 'kekv', 'cloudIntegrity'] as const;

export function metadataContext(codec: Codec, ref: MetadataRef) {
  const { id, type } = ref;
  check(type === 'Cloud' || type === 'Local' || type === 'Records');
  return { type: 'archiveMetadata', archiveID: identifier(id),
    spaceID: String(codec.options.spaceId), archiveType: type };
}

/** Copy host fields before any asynchronous operation. */
export function snapshot(input: Metadata): Record<string, unknown> {
  check(input && typeof input === 'object' && !Array.isArray(input));
  check(Object.getPrototypeOf(input) === Object.prototype || Object.getPrototypeOf(input) === null);
  for (const key of reserved) check(!Object.hasOwn(input, key));
  const copy = JSON.parse(JSON.stringify(input));
  check(copy && typeof copy === 'object' && !Array.isArray(copy));
  for (const key of reserved) check(!Object.hasOwn(copy, key));
  return copy;
}

export async function readMetadata(codec: Codec, ref: MetadataRef, sealed: string, allowUnmarked: boolean) {
  const { metadata } = await codec.openMetadata(sealed, metadataContext(codec, ref), allowUnmarked);
  for (const key of reserved) delete metadata[key];
  return metadata as Metadata;
}

export async function updateMetadata(codec: Codec, ref: MetadataRef, sealed: string, fields: Metadata,
  allowUnmarked: boolean) {
  const context = metadataContext(codec, ref);
  const changes = snapshot(fields);
  const { metadata } = await codec.openMetadata(sealed, context, allowUnmarked);
  return codec.seal(JSON.stringify({ ...metadata, ...changes }), context);
}
