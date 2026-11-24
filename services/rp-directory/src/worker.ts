/**
 * Cloudflare Workers entrypoint for the stateless Demo RP Directory.
 *
 * This module and everything it imports must stay free of Node built-ins so it
 * also deploys with `wrangler`. Node filesystem access lives only in `node.ts`.
 */
import { createRpDirectoryApp } from "./app.ts";
import {
  loadRpDirectoryConfig,
  type RpDirectoryEnv,
} from "./config.ts";

export interface Env extends RpDirectoryEnv {}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const app = createRpDirectoryApp(loadRpDirectoryConfig(env));
    return app.fetch(request);
  },
};
