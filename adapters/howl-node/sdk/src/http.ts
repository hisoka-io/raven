import { HowlError } from "./errors.js";

/** One request and its answer, as `onExchange` reports it: body bytes, never the bodies. */
export interface Exchange {
  /** The path, without its query. */
  readonly route: string;
  readonly bytesUp: number;
  /** 0 when the answer did not arrive whole. */
  readonly bytesDown: number;
  readonly ms: number;
  /** `null` when no status arrived. */
  readonly status: number | null;
}

export interface Answer {
  readonly status: number;
  readonly body: Uint8Array;
  readonly retryAfter: string | null;
}

export interface HttpOptions {
  readonly url: string;
  readonly fetch: typeof fetch;
  readonly onExchange: ((exchange: Exchange) => void) | undefined;
}

/** Waits `ms`, or rejects with its reason as soon as `stop` aborts. */
export function pause(ms: number, stop: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (stop.aborted) return reject(stop.reason);
    const onStop = (): void => {
      clearTimeout(timer);
      reject(stop.reason);
    };
    const timer = setTimeout(() => {
      stop.removeEventListener("abort", onStop);
      resolve();
    }, ms);
    stop.addEventListener("abort", onStop, { once: true });
  });
}

/** `run` under a signal that aborts with `stop`, or with `why()` once `ms` have passed. */
export async function within<T>(
  ms: number,
  why: () => HowlError,
  stop: AbortSignal,
  run: (signal: AbortSignal) => Promise<T>,
): Promise<T> {
  const late = new AbortController();
  const timer = setTimeout(() => late.abort(why()), ms);
  try {
    return await run(AbortSignal.any([stop, late.signal]));
  } finally {
    clearTimeout(timer);
  }
}

/**
 * One exchange, over within `ms` whether or not `fetch` heeds its signal. Of the errors it throws,
 * only a lost connection's has a `cause`.
 */
export async function exchange(
  http: HttpOptions,
  path: string,
  body: Uint8Array | undefined,
  ms: number,
  stop: AbortSignal,
): Promise<Answer> {
  if (stop.aborted) throw stop.reason;
  const started = performance.now();
  const controller = new AbortController();
  let status: number | null = null;
  let bytesDown = 0;
  let halt!: (why: unknown) => void;
  const halted = new Promise<never>((_, reject) => {
    halt = (why) => {
      reject(why);
      controller.abort(why);
    };
  });
  const onStop = (): void => halt(stop.reason);
  stop.addEventListener("abort", onStop, { once: true });
  const timer = setTimeout(() => halt(new HowlError("Network", "the node gave no answer in time")), ms);
  try {
    const doFetch = http.fetch;
    const request = doFetch(http.url + path, {
      signal: controller.signal,
      // The request is for this node; where else it would go is not the node's to say.
      redirect: "error",
      ...(body === undefined
        ? {}
        : { method: "POST", body: new Uint8Array(body), headers: { "content-type": "application/octet-stream" } }),
    });
    const response = await Promise.race([request, halted]);
    status = response.status;
    const bytes = new Uint8Array(await Promise.race([response.arrayBuffer(), halted]));
    bytesDown = bytes.length;
    return { status, body: bytes, retryAfter: response.headers.get("retry-after") };
  } catch (e) {
    throw e instanceof HowlError ? e : new HowlError("Network", "the node could not be reached", { cause: e });
  } finally {
    clearTimeout(timer);
    stop.removeEventListener("abort", onStop);
    try {
      http.onExchange?.({
        route: path.split("?", 1)[0]!,
        bytesUp: body?.length ?? 0,
        bytesDown,
        ms: performance.now() - started,
        status,
      });
    } catch {
      // A fault in the caller's display is no reason to give up on the node.
    }
  }
}
