export type Failure = 'closed' | 'invalid-data' | 'context-mismatch' | 'unavailable' | 'invalid-state';
export type Result<T> = { readonly ok: true; readonly value: T } | { readonly ok: false; readonly reason: Failure };
export type Context = Readonly<Record<string, string>>;
export type Metadata = Readonly<Record<string, unknown>>;
export interface MetadataRef {
  readonly id: string;
  readonly type: 'Cloud' | 'Local' | 'Records';
}

interface OperationRef {
  readonly id: string;
  readonly pinRevision?: string;
  /** Cancel this operation and its file handle without closing the keyring. */
  readonly signal?: AbortSignal;
}
export interface FileRef extends OperationRef {
  readonly type: 'Cloud' | 'Local';
  readonly size: number;
}
export interface FactorRequest {
  readonly id: string;
  readonly spaceId: number;
  readonly type: FileRef['type'] | 'Records';
  readonly nonce: string;
  readonly pinRevision?: string;
}
export interface DataOptions {
  /** Stable storage domain and authorized scope, selected by the host. */
  readonly domain: string;
  readonly spaceId: number;
  readonly signal?: AbortSignal;
  readonly factor?: (request: FactorRequest, signal: AbortSignal) => Promise<string>;
  /** Match readers that consume one leading U+FEFF in strings and record bodies. */
  readonly consumeTextBOM?: boolean;
  /** Set once per host. Readers follow the authenticated file metadata. */
  readonly bindFileParts?: boolean;
}
export interface KeySource {
  readonly name: string;
  /** Byte arrays remain caller-owned. A handle must be non-extractable AES-256-GCM. */
  readonly key: Uint8Array | CryptoKey;
}
export interface NewRecordRef extends OperationRef {
  readonly encryptedMetadata?: never;
}
export interface RecordRef extends OperationRef {
  readonly encryptedMetadata: string;
}
export interface RecordRevision {
  readonly ciphertext: string;
  /** Persist alongside the revision if changed. */
  readonly encryptedMetadata: string;
}
export interface Manifest {
  readonly encryptedMetadata: string;
  readonly partSizes: readonly number[];
}
export interface FileWriter {
  readonly partSize: number;
  /** Ordered, one outstanding call. The returned index starts at zero. */
  encryptNext(plaintext: Uint8Array): Promise<Result<{ readonly index: number; readonly ciphertext: Uint8Array }>>;
  finish(): Promise<Result<Manifest>>;
  close(): void;
}
export interface FileReader {
  /** Provide one complete part at its original zero-based index. Input is left intact. */
  decryptPart(index: number, ciphertext: Uint8Array): Promise<Result<Uint8Array>>;
  close(): void;
}
export interface DataCrypto {
  readonly closed: AbortSignal;
  encryptString(text: string, context?: Context): Promise<Result<string>>;
  decryptString(encoded: string, context?: Context, options?: ReadOptions): Promise<Result<string>>;
  encryptBinary(id: string, bytes: Uint8Array): Promise<Result<Uint8Array>>;
  decryptBinary(id: string, bytes: Uint8Array): Promise<Result<Uint8Array>>;
  /** Return application fields without the storage seed or part binding. */
  readMetadata(ref: MetadataRef, encryptedMetadata: string, options?: ReadOptions): Promise<Result<Metadata>>;
  /** Merge top-level application fields and return new sealed metadata. */
  updateMetadata(ref: MetadataRef, encryptedMetadata: string, fields: Metadata, options?: ReadOptions): Promise<Result<string>>;
  /** Make the first revision of a newly reserved record. */
  createRecord(ref: NewRecordRef, text: string, metadata?: Metadata): Promise<Result<RecordRevision>>;
  encryptRecord(ref: RecordRef, text: string, options?: ReadOptions): Promise<Result<RecordRevision>>;
  decryptRecord(ref: RecordRef, ciphertext: string, options?: ReadOptions): Promise<Result<string>>;
  beginFile(ref: FileRef, metadata?: Metadata): Promise<Result<FileWriter>>;
  openFile(ref: FileRef, encryptedMetadata: string, options?: ReadOptions): Promise<Result<FileReader>>;
  close(): void;
}
export interface ReadOptions {
  /** Allow domain-only validation for text or metadata without a version marker. */
  readonly allowUnmarked?: boolean;
}
