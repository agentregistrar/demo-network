# Demo Network

An open-source, self-contained demo network for the
[Agent Identity Protocol](https://github.com/agentregistrar/spec) `v2.3.0`
(wire `protocol_version: "2.0"`).

This repository is a work in progress. It will host seven small services that
show brokered agent signup end to end: a hub and workbench, two sandbox
brokers, an RP directory, a reference provider, a federated provider, and an
unverified provider. Every service runs on the Web Fetch API with Hono and
stores data in SQLite (Cloudflare D1 in production, Node 22 built-in SQLite
locally).

## Status

Task 01 scaffold only. The workspace contains shared libraries, not services.

## Packages

| Package | Purpose |
| :--- | :--- |
| `@demo-network/sqlite` | Minimal async SQLite interface with D1 and Node 22 adapters, plus idempotent migrations. |
| `@demo-network/shared-protocol` | Protocol v2.3.0 schemas, Contract A assertions, Ed25519/JWKS helpers, SSRF-safe HTTP, and origin utilities. |

`@demo-network/sqlite` never imports Node's SQLite built-in from its main
entry. The Node adapter is available only from the
`@demo-network/sqlite/node` subpath so Cloudflare Workers bundles stay free of
Node built-ins.

## Requirements

- Node.js `>=22.18.0` (native TypeScript type stripping and built-in SQLite)
- pnpm `9.15.4`

## Development

```bash
pnpm install
pnpm typecheck
pnpm build
```

Packages export TypeScript source directly. Node 22 strips the types at load
time; no separate compile step is required for local use.

## Security

- No real email is sent or stored. Demo inboxes are virtual and in-database.
- No secrets are committed. `.env.example` lists variable names only.
- Every outbound request goes through the SSRF-safe helpers in
  `@demo-network/shared-protocol`: HTTPS by default, no redirects, a 5 second
  timeout, and a 64 KiB response cap.

## License

Apache-2.0. See [`LICENSE`](./LICENSE).
