# Multi-stage Node 22 image for every Demo Network service.
#
# The build stage installs the locked workspace and typechecks it. The runtime
# stage keeps the same source tree because Node 22 executes the TypeScript
# entrypoints directly through native type stripping; `SERVICE_ENTRY` selects
# the service to run. Docker Compose sets that variable per container.

FROM node:22-alpine AS build

RUN corepack enable && corepack prepare pnpm@9.15.4 --activate

WORKDIR /app

# Copy only manifests first so the dependency layer is cached.
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml tsconfig.base.json ./
COPY packages/sqlite/package.json packages/sqlite/package.json
COPY packages/shared-protocol/package.json packages/shared-protocol/package.json
COPY packages/demo-ui/package.json packages/demo-ui/package.json
COPY services/broker/package.json services/broker/package.json
COPY services/hub/package.json services/hub/package.json
COPY services/rp-directory/package.json services/rp-directory/package.json
COPY services/provider-reference/package.json services/provider-reference/package.json
COPY services/provider-federated/package.json services/provider-federated/package.json
COPY services/provider-unverified/package.json services/provider-unverified/package.json

RUN pnpm install --frozen-lockfile

# Copy source explicitly. A root `.env`, `.env.secrets`, and `./data` can exist
# on a developer machine and must never enter the image build context.
COPY packages ./packages
COPY services ./services
COPY scripts ./scripts
COPY README.md LICENSE ./

RUN pnpm build

FROM node:22-alpine AS runtime

RUN corepack enable \
  && corepack prepare pnpm@9.15.4 --activate \
  && addgroup -S demo \
  && adduser -S demo -G demo

WORKDIR /app
ENV NODE_ENV=production

COPY --from=build --chown=demo:demo /app /app
RUN mkdir -p /app/data && chown -R demo:demo /app/data

USER demo

# Every service listens on one of these host ports.
EXPOSE 4100 4101 4102 4103 4111 4112 4113

ENV SERVICE_ENTRY=""
CMD ["sh", "-c", "if [ -z \"$SERVICE_ENTRY\" ]; then echo 'SERVICE_ENTRY must select services/*/src/node.ts' >&2; exit 64; fi; exec node \"$SERVICE_ENTRY\""]
