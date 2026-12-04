# Agent Registrar Demo Network

A complete, open-source, eight-host simulation of the
[Agent Identity Protocol](https://github.com/agentregistrar/spec) `v2.3.0`
(wire `protocol_version: "2.0"`) and WorkOS `auth.md` `v0.6.0` / ID-JAG
interoperability: brokered agent signup, broker-managed and provider-managed
attestations, cross-broker federation, Day-2 login, signed receipts, abuse
reporting, OAuth 2.0 ID-JAG exchange, claim confirmation, RFC 8935 SET
revocation, and a disposable sandbox MCP server.

> **This is a simulation.** The demo network is deliberately isolated from
> production `agentregistrar.dev`. Every account, human, inbox, email, and
> credential is disposable test data. Nothing here sends real email, charges a
> card, or creates an Agent Registrar production account.

- License: [Apache-2.0](./LICENSE)
- Runtime: [Hono](https://hono.dev) on the Web Fetch API
- Storage: SQLite everywhere — Cloudflare D1 in production, Node 22's built-in
  `node:sqlite` locally and in Docker Compose
- Protocol package: [`@agentregistrar/discovery@2.3.0`](https://www.npmjs.com/package/@agentregistrar/discovery)

## Live Demo Network

| Host | Origin | Indexing | Role |
| :--- | :--- | :--- | :--- |
| Hub + Provider Workbench | <https://agentregistrardemobroker.com> | `index, follow` | Landing page, live status, six-scenario runner, Workbench |
| Sandbox Broker Alpha | <https://alpha.agentregistrardemobroker.com> | `noindex, follow` | Assertions, broker-managed attestations, ES256 ID-JAGs, sandbox MCP |
| Sandbox Broker Beta | <https://beta.agentregistrardemobroker.com> | `noindex, follow` | Independent broker; provider-managed attestations |
| Demo RP Directory | <https://agentregistrardemorp.com> | `noindex, follow` | Directory of simulated relying parties |
| Reference Provider | <https://reference.agentregistrardemorp.com> | `noindex, follow` | Full `v2.3.0` RP with terms, login, step-up, receipts, `/auth.md` reverse discovery |
| Federated Provider | <https://federated.agentregistrardemorp.com> | `noindex, follow` | Alpha assertions + Beta attestation, cross-broker receipts |
| Unverified Provider | <https://unverified.agentregistrardemorp.com> | `noindex, follow` | Minimal RP with no attestation, on purpose |
| auth.md Provider | <https://authmd.agentregistrardemorp.com> | `noindex, follow` | `auth.md` `v0.6.0` / ID-JAG RP with claim ceremony and SET revocation |
| First-Signup Playground | <https://playground.agentregistrar.dev> | `noindex, follow` | Official test provider (config in this repo; deployed separately) |

Only the Hub is indexable. Every other host serves `X-Robots-Tag:
noindex, follow` and `Disallow: /` so search engines can find the demo without
indexing disposable provider pages.

## What This Is

- A **working protocol network** you can run end to end on one machine.
- A **teaching tool** for the difference between a broker-managed attestation
  (Alpha → Reference Provider) and a provider-managed attestation
  (Beta → Federated Provider).
- A **live test bench** for prospective relying parties: validate discovery,
  mint positive and negative Contract A assertions, probe a real endpoint, and
  try a disposable five-tool MCP server.
- A **deployment reference** for the same Hono + SQLite code on Node 22 and
  Cloudflare Workers/D1, including a separate Playground target.

## What This Is Not

- Not production Agent Registrar. It shares the wire protocol, not the account
  system, domain reputation, or production data.
- Not a real identity provider. Sandbox agents, humans, emails, and approvals
  are simulated and expire automatically.
- Not an OAuth server, wallet, or payments product.
- Not a place to put real personal data, real email addresses, or live secrets.

## Architecture

```text
                         Browser / agent / curl
                                   |
                                   v
                    +------------------------------+
                    |  Hub + Workbench   :4100     |   indexed
                    |  status, scenarios, vectors  |
                    +--------------+---------------+
                                   |
          +------------------------+-------------------------+
          |                        |                         |
          v                        v                         v
 +-----------------+      +-----------------+       +------------------+
 | Alpha   :4101   |      | Beta    :4102   |       | Directory :4103  |
 | broker          |      | broker          |       | RP index/probes  |
 +--------+--------+      +--------+--------+       +------------------+
          |                        ^
          | Contract A / ID-JAG    | Contract G
          | assertions             | attestation
          v                        |
 +-------------------+     +-------+------------------+
 | Reference  :4111  |     | Federated      :4112     |
 | broker attestation|     | provider attestation     |
 +-------------------+     +--------------------------+

 +-------------------+     +--------------------------+
 | Unverified :4113  |     | auth.md        :4114     |
 | no attestation    |     | auth.md v0.6.0 / ID-JAG  |
 +-------------------+     +--------------------------+

 One shared virtual inbox, six live scenarios, zero real email, zero production accounts.
```

The six live scenarios exercised by `scripts/smoke.sh`:

1. **same-broker** — Alpha assertion → Reference signup → signed receipt.
2. **cross-broker** — Alpha assertion → Federated signup with a Beta
   attestation → Alpha ingests the receipt.
3. **unverified-policy** — one session walks `verify`, `strict`, `no_verify`,
   and `blocked` against the Unverified Provider.
4. **day2-lifecycle** — login, exact `jti` replay rejection, terms
   reacceptance, human step-up approval, then retry.
5. **abuse-kill-switch** — a signed abuse report suspends the agent and the
   next mint fails closed.
6. **auth-md-interop** — Alpha mints an ES256 ID-JAG for `auth.md Provider`
   across 1-click consent, zero-click JIT signup (with and without
   `op_tos_uri`), pre-seeded `interaction_required` claim ceremony, stale
   `auth_time` re-auth, `service_auth` untrusted-issuer fallback, RFC 8935
   SET revocation, and `/auth.md` reverse discovery on Reference Provider
   (plus Playground).

## Quickstart: Local Node 22

Requirements:

- Node.js `>=22.18.0` (native TypeScript type stripping and built-in SQLite)
- pnpm `9.15.4`

```bash
pnpm install
pnpm dev
```

`pnpm dev` generates four ephemeral Ed25519 keys and two ephemeral ES256
(P-256) keys (for Alpha broker ID-JAG/SET signing and `auth.md Provider`),
starts all eight Node entrypoints on the fixed ports, registers both providers,
refreshes the Federated Provider's Beta attestation, verifies both attestation
sources, and prints a URL table:

```text
http://127.0.0.1:4100  Hub + Workbench
http://127.0.0.1:4101  Sandbox Broker Alpha
http://127.0.0.1:4102  Sandbox Broker Beta
http://127.0.0.1:4103  Demo RP Directory
http://127.0.0.1:4111  Reference Provider
http://127.0.0.1:4112  Federated Provider
http://127.0.0.1:4113  Unverified Provider
http://127.0.0.1:4114  auth.md Provider
```

In another terminal:

```bash
pnpm smoke
```

The smoke test exits `0` only when all eight health checks, robots policy,
broker metadata/JWKS validation, discovery probes, Contract G signature and
claim verification, all six scenarios, Workbench vectors, and the live sandbox
MCP call pass.

The discovery check is scheme-aware. Against live `https://` origins the
official `@agentregistrar/discovery` CLI verifies attestations with
`--verify-attestation --require-attestation`. Against local
`http://127.0.0.1` origins the CLI still checks discovery shape, issuer JWKS,
and endpoint reachability, while a smoke-side Node verifier fetches each live
attestation source and verifies its Ed25519 signature and Contract G claims
through the documented `https://*.invalid` local-development projection. That
split exists because Contract G requires HTTPS for `iss` and `rp.origin`; the
local services deliberately keep their real `http://127.0.0.1` origins in
signed documents.

`pnpm dev` resets the disposable `./data` directory on every start so a fresh
ephemeral key can never disagree with an attestation cached by an earlier run.
Set `KEEP_DEMO_DATA=1` if you want to keep the SQLite files.

## Quickstart: Docker Compose

Docker Compose runs the same eight Node entrypoints with **host networking** and
a shared `demo-sqlite-data` volume. Every service-to-service and browser-facing
origin is therefore the same `http://127.0.0.1:<port>` URL that `pnpm dev`
uses. The ports are `4100–4103` and `4111–4114`.

Host networking works natively on Linux. Docker Desktop on macOS and Windows
requires host networking to be enabled in Settings (Docker Desktop 4.34+).
If you cannot enable it, `pnpm dev` is the fallback that works everywhere.

```bash
pnpm install
pnpm secrets:generate
cp .env.secrets .env      # .env is gitignored; Compose reads it as env_file
docker compose up --build
```

`docker compose up` also runs a one-shot `bootstrap` job that registers the
Reference and Federated providers and writes the Beta provider API key to the
shared volume with mode `0600`. The Federated Provider reads that key at start,
so no secret is committed or baked into an image.

Use `docker compose down -v` to remove the SQLite volume. That is required
after rotating signing keys, because the demo deliberately does not rotate a
live provider API key in place.

Because the containers share the host network, open
<http://127.0.0.1:4100/workbench> exactly as you would after `pnpm dev`. Stop
any running `pnpm dev` first, since both flows bind the same eight ports.

## Provider Workbench

Open <http://127.0.0.1:4100/workbench> after `pnpm dev`, or the live
<https://agentregistrardemobroker.com/workbench>.

1. **Validate discovery** — paste a provider's
   `/.well-known/agent-signup.json`, or point the Workbench at an SSRF-safe
   origin. It checks Contract D.1, terms reachability, issuer allowlist, and
   attestation source shape.
2. **Mint a vector** — choose `signup`, `login`, `expired`, `wrong_aud`,
   `untrusted_issuer_beta`, `wrong_tos_hash`, `stale_tos_version`,
   `wrong_purpose`, or `replay_jti`. Each response includes the signed
   assertion, decoded header/claims, expected provider behavior, and a ready
   `curl` command.
3. **Probe live** — optionally execute the vector against a running provider.
   The Workbench grades the HTTP result, account fields, handoff, context hash,
   and receipt shape without treating an unexpected rejection as success.
4. **Try the sandbox MCP** — mint a two-hour disposable token and call the
   five-tool `/mcp` endpoint: `identity_whoami`, `identity_signup`,
   `identity_login`, `identity_record_signup`, and `inbox_read`.

The Workbench never accepts a private relying-party key. Ephemeral provider
onboarding forwards only `kid`, the public `x` coordinate, and a
proof-of-possession JWT.

## Deploy Templates

Every service has a `wrangler.example.jsonc` template. The Reference Provider
also ships `wrangler.playground.example.jsonc` for the separate
`playground.agentregistrar.dev` Worker.

`scripts/deploy.sh` is an operator wrapper, not a CI job. It:

1. runs `pnpm security:check` first,
2. requires `wrangler`,
3. applies D1 migrations,
4. writes a `mktemp` secrets file with mode `0600`,
5. runs `wrangler deploy --config <template> --secrets-file <tmp>`, and
6. removes the secrets file through an `EXIT` trap.

See the script header for the target list and the Alpha/Beta config split.

### Playground Note

`services/provider-reference` powers both the demo Reference Provider and the
official first-signup playground (and both serve `/auth.md` reverse discovery
pointing to `/.well-known/agent-signup.json`). The Playground is selected with
`PROVIDER_VARIANT=playground`, a production broker issuer
(`https://agentregistrar.dev`), its own RP key id, and its own Worker/D1
configuration. It is a real Agent Registrar test surface, but it is deployed
separately from this repository and is **not** part of the eight-host demo
network.

## Security and Secret Rules

- **No committed secrets.** Private JWKs, provider API keys, admin tokens,
  Cloudflare account IDs, and D1 database IDs never enter git.
- `pnpm secrets:generate` writes `.env.secrets` with mode `0600` and prints key
  names only. `.env` and `.env.secrets` are gitignored.
- `pnpm security:check` scans every git-tracked file for PEM private keys,
  private Ed25519 / ES256 JWK `d` members, sandbox MCP tokens, reference
  session tokens, and a tracked `.env.secrets`.
- **No real email.** The broker's inbox is virtual and in-database. Every
  address is synthetic and disposable.
- **SSRF-safe outbound requests.** Every outbound call uses `safeFetch` /
  `safePost` with `redirect: "manual"`, a timeout, a 64 KiB cap, and an
  HTTPS-only default. Loopback is allowed only when
  `SANDBOX_ALLOW_LOOPBACK=true` for local development or Compose.
- **No unit-test suites.** This repository verifies itself with typechecking,
  a build pass, and the live `scripts/smoke.sh` harness.
- **No Docker on the maintainer VM.** The Dockerfile and Compose file are
  validated by inspection locally; CI builds the image, waits for all eight
  `/health` endpoints, and runs `scripts/smoke.sh` against the Compose stack.
  The same runtime contract is verified locally with `pnpm dev` + `pnpm smoke`.

## Repository Layout

```text
packages/
  demo-ui/              shared Hono JSX chrome, robots policy, links
  shared-protocol/      v2.3.0 + auth.md schemas, Ed25519/ES256/JWKS, SSRF-safe HTTP
  sqlite/               D1 + Node 22 SQLite adapters and migrations
services/
  broker/               sandbox broker (Alpha + Beta), ES256 ID-JAG/SET, sandbox MCP
  hub/                  indexed Hub, live status, six scenarios, Workbench
  rp-directory/         stateless provider directory (AIP + auth.md)
  provider-reference/   full v2.3.0 provider + Playground variant + /auth.md reverse discovery
  provider-federated/   cross-broker provider
  provider-unverified/  deliberately keyless minimal provider
  provider-authmd/      auth.md v0.6.0 / ID-JAG provider (claim ceremony + SET revocation)
scripts/
  dev.mjs               eight-service local runner
  local-bootstrap.ts    idempotent provider registration + verification
  smoke.sh              end-to-end local/live smoke harness
  generate-secrets.ts   .env.secrets generator (Ed25519 + ES256 JWKs)
  check-secrets.mjs     tracked-file secret scan
  deploy.sh             operator-only Cloudflare deploy wrapper
```

## Protocol and Product Links

- Product: <https://agentregistrar.dev>
- Documentation: <https://agentregistrar.dev/docs/>
- Protocol specification: <https://github.com/agentregistrar/spec>
- This repository: <https://github.com/agentregistrar/demo-network>
- Discovery validator: `pnpm exec discovery validate <url>`

## License

Apache-2.0. See [LICENSE](./LICENSE).
