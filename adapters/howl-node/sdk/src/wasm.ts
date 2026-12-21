/**
 * The part of `@hisoka-io/howl-client-wasm` this package calls, as a structural type, so a
 * wallet passes in whichever build of the wasm it loads.
 */

/** A built batch: the request body, and the state that opens its answer, which stays in the wasm. */
export interface HowlBatchHandle {
  readonly body: Uint8Array;
  /** The row each slot reads. */
  readonly targets: Uint32Array;
  /** Slot of each requested row, in request order. */
  readonly realSlots: Uint32Array;
  free(): void;
}

/** One secret, drawn when the client is built, and the one key built under it. */
export interface HowlClientHandle {
  sessionBody(): Uint8Array;
  installSession(answer: Uint8Array): void;
  buildBatch(positions: Uint32Array, leafCount: number): HowlBatchHandle;
  buildBatchAt(targets: Uint32Array, realSlots: Uint32Array, leafCount: number): HowlBatchHandle;
  /** 256 bytes per requested row, in request order. */
  openNotes(batch: HowlBatchHandle, answer: Uint8Array): Uint8Array;
  free(): void;
}

export interface HowlWasm {
  readonly HowlClient: new (paramsAnswer: Uint8Array) => HowlClientHandle;
}

/** The `-web` build, which is loaded with its bytes before use. */
export interface HowlWebWasm extends HowlWasm {
  default(input: { module_or_path: BufferSource | WebAssembly.Module }): Promise<unknown>;
}
