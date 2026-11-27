/**
 * Interactive Demo Hub Hono application.
 *
 * The Hub is the only indexed host in the demo network. It serves the indexed
 * landing page and Workbench placeholder, a bounded seven-host status report,
 * and the real-HTTP five-scenario runner. It is stateless and has no database.
 */
import { Hono, type Context } from "hono";

import {
  apiError,
  htmlPage,
  jsonNoStore,
  robotsMiddleware,
  robotsTxtResponse,
} from "@demo-network/demo-ui";

import {
  HubConfigError,
  loadHubConfig,
  type HubConfig,
  type HubEnv,
} from "./config.ts";
import {
  RunScenarioBodySchema,
  SCENARIO_IDS,
  runScenario,
} from "./scenarios.ts";
import { getNetworkStatus } from "./status.ts";
import { registerWorkbenchRoutes } from "./workbench.ts";
import { renderHomePage } from "./views/home.tsx";
import { renderWorkbenchPage } from "./views/workbench.tsx";

const HEALTH_PATH = "/health";
const STATUS_PATH = "/api/status";
const RUN_SCENARIO_PATH = "/api/scenarios/run";

function applyNoIndex(c: Context, response: Response): Response {
  if (c.req.path !== "/" && c.req.path !== "/workbench") {
    response.headers.set("X-Robots-Tag", "noindex, follow");
  }
  return response;
}

/** Creates the Hono application for one resolved Hub configuration. */
export function createHubApp(config: HubConfig): Hono {
  const app = new Hono();

  app.use("/api/*", robotsMiddleware({ indexable: false }));

  app.get("/robots.txt", () => {
    const response = robotsTxtResponse({ indexable: true });
    response.headers.set("Cache-Control", "no-store");
    return response;
  });

  app.get(HEALTH_PATH, (c) => {
    c.header("X-Robots-Tag", "noindex, follow");
    return jsonNoStore(c, {
      ok: true,
      role: "hub",
      targets: {
        alpha: config.alpha,
        beta: config.beta,
        reference: config.reference,
        federated: config.federated,
        unverified: config.unverified,
        authmd: config.authmd,
        rp_directory: config.rpDirectory,
      },
    });
  });

  app.get("/", (c) =>
    htmlPage(c, renderHomePage(config), {
      indexable: true,
      allowInlineScript: true,
    }),
  );

  app.get("/workbench", (c) =>
    htmlPage(c, renderWorkbenchPage(config), {
      indexable: true,
      allowInlineScript: true,
    }),
  );

  app.get(STATUS_PATH, async (c) => {
    return jsonNoStore(c, await getNetworkStatus(config));
  });

  app.post(RUN_SCENARIO_PATH, async (c) => {
    let payload: unknown;
    try {
      payload = await c.req.json();
    } catch {
      return apiError(
        c,
        "invalid_request",
        "The request body must be JSON.",
        400,
      );
    }

    const parsed = RunScenarioBodySchema.safeParse(payload);
    if (!parsed.success) {
      return apiError(
        c,
        "invalid_request",
        "`scenario` must be one of the documented scenario ids.",
        400,
        {
          scenarios: [...SCENARIO_IDS],
          issues: parsed.error.issues.slice(0, 8).map((issue) => ({
            path: issue.path.join("."),
            message: issue.message,
          })),
        },
      );
    }

    const result = await runScenario(config, parsed.data.scenario);
    return jsonNoStore(c, result);
  });

  registerWorkbenchRoutes(app, config);

  app.notFound((c) => {
    return applyNoIndex(
      c,
      apiError(c, "not_found", "No route matches this request.", 404),
    );
  });

  app.onError((error, c) => {
    let response: Response;
    if (error instanceof HubConfigError) {
      response = apiError(c, "invalid_configuration", error.message, 500);
    } else {
      console.error(
        "[hub] unhandled_error",
        error instanceof Error ? error.message : String(error),
      );
      response = apiError(
        c,
        "internal_error",
        "An unexpected error occurred.",
        500,
      );
    }
    return applyNoIndex(c, response);
  });

  return app;
}

/** Convenience loader used by both entrypoints. */
export function createHubAppFromEnv(env: HubEnv): Hono {
  return createHubApp(loadHubConfig(env));
}
