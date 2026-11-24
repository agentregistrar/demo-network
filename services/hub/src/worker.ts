/**
 * Cloudflare Workers entrypoint for the stateless Demo Hub.
 *
 * This module and everything it imports must stay free of Node built-ins so it
 * deploys with `wrangler`. Node filesystem access lives only in `node.ts`.
 */
import { createHubApp } from "./app.ts";
import { loadHubConfig, type HubEnv } from "./config.ts";

export interface Env extends HubEnv {}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const app = createHubApp(loadHubConfig(env));
    return app.fetch(request);
  },
};
