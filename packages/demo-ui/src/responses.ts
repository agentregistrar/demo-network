/**
 * Response helpers for demo hosts.
 *
 * Every HTML page gets a strict CSP, no-store caching, no MIME sniffing, and a
 * no-referrer policy. JSON helpers use the same no-store policy.
 */

import type { Context, Env } from "hono";
import type { ContentfulStatusCode } from "hono/utils/http-status";
import { robotsDirective } from "./robots.ts";

/** Base CSP for HTML pages that use inline CSS only. */
export const HTML_CSP_BASE =
  "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'";

/** Extra directives required by pages with inline scripts and same-origin fetch. */
export const HTML_CSP_INLINE_SCRIPT =
  "script-src 'unsafe-inline'; connect-src 'self'";

/** Builds the CSP string for a page, optionally allowing inline scripts. */
export function htmlContentSecurityPolicy(allowInlineScript = false): string {
  return allowInlineScript
    ? `${HTML_CSP_BASE}; ${HTML_CSP_INLINE_SCRIPT}`
    : HTML_CSP_BASE;
}

export interface HtmlPageOptions {
  indexable: boolean;
  /** Adds `script-src 'unsafe-inline'; connect-src 'self'` to the CSP. */
  allowInlineScript?: boolean;
}

/**
 * Sends a rendered Hono JSX page as `text/html; charset=utf-8` with the demo
 * network's standard security headers. A missing doctype is added for callers
 * that render a bare `<html>` element.
 */
export async function htmlPage<E extends Env>(
  c: Context<E>,
  jsx: string | Promise<string>,
  options: HtmlPageOptions,
): Promise<Response> {
  const markup = await jsx;
  const document = /^<!doctype html/i.test(markup)
    ? markup
    : `<!DOCTYPE html>${markup}`;

  return c.body(document, 200, {
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": htmlContentSecurityPolicy(
      options.allowInlineScript === true,
    ),
    "X-Robots-Tag": robotsDirective(options.indexable),
  });
}

/**
 * Sends a JSON response that must not be cached or MIME-sniffed. Used for
 * health checks, protocol endpoints, and error responses.
 */
export function jsonNoStore<E extends Env, T>(
  c: Context<E>,
  body: T,
  status: ContentfulStatusCode = 200,
): Response {
  return c.body(JSON.stringify(body), status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
  });
}

/**
 * Stable API error shape:
 *
 * ```json
 * { "error": { "code": "invalid_request", "message": "...", "...": "extra" } }
 * ```
 *
 * `extra` is merged into the `error` object for fields such as `field` or
 * `details`.
 */
export interface ApiErrorPayload {
  code: string;
  message: string;
  [key: string]: unknown;
}

export interface ApiErrorBody {
  error: ApiErrorPayload;
}

/** Sends the stable demo-network error object with no-store headers. */
export function apiError<E extends Env>(
  c: Context<E>,
  code: string,
  message: string,
  status: ContentfulStatusCode,
  extra: Record<string, unknown> = {},
): Response {
  const error: ApiErrorPayload = { code, message, ...extra };
  return jsonNoStore(c, { error } satisfies ApiErrorBody, status);
}
