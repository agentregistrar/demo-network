/**
 * Outbound HTTP helpers with SSRF protection, manual redirect handling, a
 * bounded response body, and a hard timeout.
 */
import { assertSafeUrl, UnsafeUrlError } from "./ssrf.ts";

export type SafeHttpErrorCode =
  | "invalid_url"
  | "blocked_host"
  | "redirect_blocked"
  | "timeout"
  | "body_too_large"
  | "network_error";

/** Stable error type for every failure raised by {@link safeFetch}. */
export class SafeHttpError extends Error {
  readonly code: SafeHttpErrorCode;
  readonly status?: number;

  constructor(
    code: SafeHttpErrorCode,
    message: string,
    options?: { cause?: unknown; status?: number },
  ) {
    super(
      message,
      options?.cause === undefined ? undefined : { cause: options.cause },
    );
    this.name = "SafeHttpError";
    this.code = code;
    if (options?.status !== undefined) this.status = options.status;
  }
}

export const DEFAULT_SAFE_FETCH_TIMEOUT_MS = 5_000;
export const DEFAULT_SAFE_FETCH_MAX_BODY_BYTES = 65_536;

export interface SafeFetchOptions {
  method?: string;
  headers?: Record<string, string>;
  body?: string;
  /** Hard deadline for the request and the body read. Default 5000 ms. */
  timeoutMs?: number;
  /** Maximum decoded body size. Default 65536 bytes. */
  maxBodyBytes?: number;
  allowLoopback?: boolean;
  signal?: AbortSignal;
}

export interface SafeHttpResponse {
  ok: boolean;
  status: number;
  headers: Record<string, string>;
  bodyText: string;
  url: string;
}

export type SafePostOptions = Omit<SafeFetchOptions, "method" | "body">;

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

async function readBodyText(
  response: Response,
  maxBodyBytes: number,
): Promise<string> {
  const body = response.body;
  if (body === null) return "";

  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value === undefined) continue;

      total += value.byteLength;
      if (total > maxBodyBytes) {
        await reader.cancel().catch(() => undefined);
        throw new SafeHttpError(
          "body_too_large",
          `Response body exceeds the ${maxBodyBytes} byte limit`,
          { status: response.status },
        );
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }

  return new TextDecoder().decode(merged);
}

/**
 * Performs one outbound request with the demo network safety policy.
 *
 * Redirects are never followed (`redirect: "manual"`); a 3xx response is
 * reported as `redirect_blocked`. A non-2xx response is returned normally so
 * callers can inspect `status`, `ok`, and the body.
 */
export async function safeFetch(
  url: string,
  opts: SafeFetchOptions = {},
): Promise<SafeHttpResponse> {
  const timeoutMs = opts.timeoutMs ?? DEFAULT_SAFE_FETCH_TIMEOUT_MS;
  const maxBodyBytes =
    opts.maxBodyBytes ?? DEFAULT_SAFE_FETCH_MAX_BODY_BYTES;

  let target: URL;
  try {
    target = assertSafeUrl(url, { allowLoopback: opts.allowLoopback });
  } catch (error) {
    if (error instanceof UnsafeUrlError) {
      throw new SafeHttpError(error.code, error.message, { cause: error });
    }
    throw new SafeHttpError(
      "invalid_url",
      `Invalid URL: ${errorMessage(error)}`,
      { cause: error },
    );
  }

  const controller = new AbortController();
  let timedOut = false;
  const timeoutId = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeoutMs);

  const externalSignal = opts.signal;
  const onExternalAbort = (): void => controller.abort();
  if (externalSignal !== undefined) {
    if (externalSignal.aborted) {
      controller.abort();
    } else {
      externalSignal.addEventListener("abort", onExternalAbort, {
        once: true,
      });
    }
  }

  try {
    let response: Response;
    try {
      response = await fetch(target, {
        method: opts.method ?? "GET",
        headers: opts.headers,
        body: opts.body,
        redirect: "manual",
        signal: controller.signal,
      });
    } catch (error) {
      if (timedOut) {
        throw new SafeHttpError(
          "timeout",
          `Request to ${target.origin} timed out after ${timeoutMs} ms`,
          { cause: error },
        );
      }
      throw new SafeHttpError(
        "network_error",
        `Network request to ${target.origin} failed: ${errorMessage(error)}`,
        { cause: error },
      );
    }

    if (response.status >= 300 && response.status < 400) {
      throw new SafeHttpError(
        "redirect_blocked",
        `Redirects are not followed (status ${response.status})`,
        { status: response.status },
      );
    }

    const declaredLength = Number(response.headers.get("content-length"));
    if (Number.isFinite(declaredLength) && declaredLength > maxBodyBytes) {
      throw new SafeHttpError(
        "body_too_large",
        `Response body exceeds the ${maxBodyBytes} byte limit`,
        { status: response.status },
      );
    }

    let bodyText: string;
    try {
      bodyText = await readBodyText(response, maxBodyBytes);
    } catch (error) {
      if (error instanceof SafeHttpError) throw error;
      if (timedOut) {
        throw new SafeHttpError(
          "timeout",
          `Request to ${target.origin} timed out after ${timeoutMs} ms`,
          { cause: error, status: response.status },
        );
      }
      throw new SafeHttpError(
        "network_error",
        `Reading the response body failed: ${errorMessage(error)}`,
        { cause: error, status: response.status },
      );
    }

    return {
      ok: response.ok,
      status: response.status,
      headers: Object.fromEntries(response.headers.entries()),
      bodyText,
      url: target.href,
    };
  } finally {
    clearTimeout(timeoutId);
    externalSignal?.removeEventListener("abort", onExternalAbort);
  }
}

/**
 * Posts a JSON body through {@link safeFetch} and returns the parsed response
 * metadata. The request is never retried and redirects are never followed.
 */
export async function safePost(
  url: string,
  jsonBody: unknown,
  opts: SafePostOptions = {},
): Promise<SafeHttpResponse> {
  return safeFetch(url, {
    ...opts,
    method: "POST",
    headers: {
      accept: "application/json",
      "content-type": "application/json",
      ...opts.headers,
    },
    body: JSON.stringify(jsonBody),
  });
}
