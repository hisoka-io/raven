/** Why the node could not serve a history. */
export type HowlErrorKind =
  /** No answer in time, or no connection. */
  | "Network"
  /** The node asked to be left alone for longer than the caller waits (429, 503). */
  | "Busy"
  /** The node has not reached the block asked for. */
  | "Behind"
  /** The node refused the request. */
  | "Refused"
  /** An answer that does not decode, or whose parts disagree with each other. */
  | "Protocol"
  /** `close()` ended the read. */
  | "Closed";

export class HowlError extends Error {
  readonly kind: HowlErrorKind;
  /** The HTTP status, when the node answered one. */
  readonly status: number | undefined;

  constructor(kind: HowlErrorKind, message: string, options: { status?: number; cause?: unknown } = {}) {
    super(message, options.cause === undefined ? undefined : { cause: options.cause });
    this.name = "HowlError";
    this.kind = kind;
    this.status = options.status;
  }
}

/** Runs a wasm call, raising what it throws as a `Protocol` error. */
export function protocol<T>(what: string, call: () => T): T {
  try {
    return call();
  } catch (e) {
    throw new HowlError("Protocol", `${what}: ${e instanceof Error ? e.message : String(e)}`, { cause: e });
  }
}
