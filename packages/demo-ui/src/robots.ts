/**
 * Indexing policy shared by every demo host.
 *
 * The Hub is the only indexed host; every other host tells crawlers to follow
 * links but not index the page.
 */

import type { MiddlewareHandler } from "hono";

/** The two values used for `X-Robots-Tag` and the layout's robots meta tag. */
export type RobotsDirective = "index, follow" | "noindex, follow";

/** Maps an indexing flag to the exact directive used across the network. */
export function robotsDirective(indexable: boolean): RobotsDirective {
  return indexable ? "index, follow" : "noindex, follow";
}

export interface RobotsOptions {
  indexable: boolean;
}

/**
 * Hono middleware that sets `X-Robots-Tag` after the route has run, so the
 * header applies to every response on the host, including error pages.
 */
export function robotsMiddleware(options: RobotsOptions): MiddlewareHandler {
  const directive = robotsDirective(options.indexable);
  return async (c, next) => {
    await next();
    c.header("X-Robots-Tag", directive);
  };
}

export interface RobotsTxtOptions {
  indexable: boolean;
  /** Added as a `Sitemap:` line only when the host is indexable. */
  sitemapUrl?: string;
}

/**
 * Builds the `robots.txt` response.
 *
 * Indexable hosts get `User-agent: *\nAllow: /\n`; non-indexable hosts get
 * `User-agent: *\nDisallow: /\n`. An optional sitemap line is appended for
 * indexable hosts only.
 */
export function robotsTxtResponse(options: RobotsTxtOptions): Response {
  const lines = options.indexable
    ? ["User-agent: *", "Allow: /"]
    : ["User-agent: *", "Disallow: /"];

  const sitemap = options.sitemapUrl?.trim();
  if (options.indexable && sitemap !== undefined && sitemap !== "") {
    lines.push(`Sitemap: ${sitemap}`);
  }

  return new Response(`${lines.join("\n")}\n`, {
    headers: {
      "Content-Type": "text/plain; charset=utf-8",
    },
  });
}
