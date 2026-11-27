#!/usr/bin/env bash
#
# Deploy one Demo Network target to Cloudflare Workers.
#
# This script is intentionally never run by CI or by `pnpm dev`. It is an
# operator wrapper around real `wrangler` commands.
#
# Targets:
#   hub | alpha | beta | rp-directory | reference | federated | unverified |
#   authmd | playground | all
#
# Before deploying:
#   1. `pnpm security:check`
#   2. `pnpm install`
#   3. `pnpm secrets:generate` and merge/provide the values in `.env.secrets`
#   4. Copy each service's `wrangler.example.jsonc` to the deploy config named
#      below, fill in the real D1 database id, and never commit that file.
#
# Alpha and Beta share `services/broker`; point ALPHA_CONFIG and BETA_CONFIG at
# two separately prepared configs (each with its own name, issuer, key id, and
# D1 database):
#   ALPHA_CONFIG=services/broker/wrangler.alpha.deploy.jsonc
#   BETA_CONFIG=services/broker/wrangler.beta.deploy.jsonc
#
# Secrets are written to a mode-0600 mktemp file and removed by an EXIT trap.
# Values are never printed.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

TARGET="${1:-}"
VALID_TARGETS=(
  hub
  alpha
  beta
  rp-directory
  reference
  federated
  unverified
  authmd
  playground
  all
)

usage() {
  echo "Usage: scripts/deploy.sh <${VALID_TARGETS[*]}>"
  echo "       scripts/deploy.sh all"
  echo ""
  echo "Never run this script from CI. It requires an authenticated wrangler session."
}

if [ -z "$TARGET" ]; then
  usage
  exit 2
fi

valid=0
for candidate in "${VALID_TARGETS[@]}"; do
  if [ "$TARGET" = "$candidate" ]; then
    valid=1
  fi
done
if [ "$valid" -ne 1 ]; then
  echo "FAIL unknown deploy target: $TARGET" >&2
  usage >&2
  exit 2
fi

echo "Running the tracked-file secret scan before any deploy..."
pnpm security:check

if ! command -v wrangler >/dev/null 2>&1; then
  echo "FAIL wrangler is not installed or not on PATH." >&2
  echo "     Install it with: pnpm add -g wrangler" >&2
  exit 1
fi

SECRETS_SOURCE="$ROOT/.env.secrets"
SECRETS_FILE="$(mktemp "${TMPDIR:-/tmp}/demo-network-secrets.XXXXXX")"
chmod 0600 "$SECRETS_FILE"
trap 'rm -f "$SECRETS_FILE"' EXIT

read_secret() {
  local name="$1"
  if [ ! -f "$SECRETS_SOURCE" ]; then
    echo "FAIL $SECRETS_SOURCE is missing; run pnpm secrets:generate first." >&2
    exit 1
  fi
  node -e '
    const fs = require("node:fs");
    const path = process.argv[1];
    const name = process.argv[2];
    const line = fs
      .readFileSync(path, "utf8")
      .split(/\r?\n/)
      .find((entry) => entry.startsWith(`${name}=`));
    if (line === undefined) {
      console.error(`FAIL ${name} is missing from ${path}`);
      process.exit(1);
    }
    process.stdout.write(line.slice(name.length + 1));
  ' "$SECRETS_SOURCE" "$name"
}

add_secret() {
  local name="$1"
  local value="$2"
  if [ -z "$value" ]; then
    echo "FAIL refusing to write an empty secret: $name" >&2
    exit 1
  fi
  printf '%s=%s\n' "$name" "$value" >>"$SECRETS_FILE"
}

require_env() {
  local name="$1"
  if [ -z "${!name:-}" ]; then
    echo "FAIL $name is required for this target." >&2
    exit 1
  fi
}

config_for() {
  case "$1" in
    hub) echo "${HUB_CONFIG:-services/hub/wrangler.deploy.jsonc}" ;;
    alpha) echo "${ALPHA_CONFIG:-services/broker/wrangler.alpha.deploy.jsonc}" ;;
    beta) echo "${BETA_CONFIG:-services/broker/wrangler.beta.deploy.jsonc}" ;;
    rp-directory) echo "${RP_DIRECTORY_CONFIG:-services/rp-directory/wrangler.deploy.jsonc}" ;;
    reference) echo "${REFERENCE_CONFIG:-services/provider-reference/wrangler.deploy.jsonc}" ;;
    federated) echo "${FEDERATED_CONFIG:-services/provider-federated/wrangler.deploy.jsonc}" ;;
    unverified) echo "${UNVERIFIED_CONFIG:-services/provider-unverified/wrangler.deploy.jsonc}" ;;
    authmd) echo "${AUTHMD_CONFIG:-services/provider-authmd/wrangler.deploy.jsonc}" ;;
    playground) echo "${PLAYGROUND_CONFIG:-services/provider-reference/wrangler.playground.deploy.jsonc}" ;;
    *) echo "FAIL no config for $1" >&2; exit 1 ;;
  esac
}

database_for_config() {
  local config="$1"
  local override="$2"
  if [ -n "$override" ]; then
    echo "$override"
    return
  fi
  grep -o '"database_name"[[:space:]]*:[[:space:]]*"[^"]*"' "$config" \
    | head -n 1 \
    | sed -E 's/.*:[[:space:]]*"([^"]*)"/\1/'
}

apply_migrations() {
  local target="$1"
  local config="$2"
  local override="$3"
  local db
  db="$(database_for_config "$config" "$override")"
  if [ -z "$db" ]; then
    echo "FAIL could not determine the D1 database for $target." >&2
    exit 1
  fi
  echo "Applying D1 migrations for $target ($db)..."
  CI=true wrangler d1 migrations apply "$db" --remote --config "$config" </dev/null
}

prepare_secrets() {
  local target="$1"
  : >"$SECRETS_FILE"

  case "$target" in
    hub)
      add_secret DEMO_ADMIN_TOKEN "$(read_secret DEMO_ADMIN_TOKEN)"
      ;;
    alpha)
      add_secret BROKER_PRIVATE_JWK "$(read_secret BROKER_ALPHA_PRIVATE_JWK)"
      add_secret BROKER_ES256_PRIVATE_JWK "$(read_secret BROKER_ALPHA_ES256_PRIVATE_JWK)"
      add_secret BROKER_ADMIN_TOKEN "$(read_secret DEMO_ADMIN_TOKEN)"
      ;;
    beta)
      add_secret BROKER_PRIVATE_JWK "$(read_secret BROKER_BETA_PRIVATE_JWK)"
      add_secret BROKER_ADMIN_TOKEN "$(read_secret DEMO_ADMIN_TOKEN)"
      ;;
    reference)
      add_secret RP_PRIVATE_JWK "$(read_secret REFERENCE_RP_PRIVATE_JWK)"
      add_secret DEMO_ADMIN_TOKEN "$(read_secret DEMO_ADMIN_TOKEN)"
      if [ -n "${ORIGIN_VERIFY_TOKEN:-}" ]; then
        add_secret ORIGIN_VERIFY_TOKEN "$ORIGIN_VERIFY_TOKEN"
      fi
      ;;
    federated)
      add_secret RP_PRIVATE_JWK "$(read_secret FEDERATED_RP_PRIVATE_JWK)"
      add_secret DEMO_ADMIN_TOKEN "$(read_secret DEMO_ADMIN_TOKEN)"
      require_env BETA_PROVIDER_API_KEY
      add_secret BETA_PROVIDER_API_KEY "$BETA_PROVIDER_API_KEY"
      if [ -n "${ORIGIN_VERIFY_TOKEN:-}" ]; then
        add_secret ORIGIN_VERIFY_TOKEN "$ORIGIN_VERIFY_TOKEN"
      fi
      ;;
    playground)
      add_secret RP_PRIVATE_JWK "$(read_secret PLAYGROUND_RP_PRIVATE_JWK)"
      add_secret DEMO_ADMIN_TOKEN "$(read_secret DEMO_ADMIN_TOKEN)"
      if [ -n "${ORIGIN_VERIFY_TOKEN:-}" ]; then
        add_secret ORIGIN_VERIFY_TOKEN "$ORIGIN_VERIFY_TOKEN"
      fi
      ;;
    authmd)
      add_secret AUTHMD_PRIVATE_JWK "$(read_secret AUTHMD_PRIVATE_JWK)"
      add_secret DEMO_ADMIN_TOKEN "$(read_secret DEMO_ADMIN_TOKEN)"
      ;;
    rp-directory | unverified)
      # Stateless or deliberately keyless: no Worker secrets.
      ;;
    *)
      echo "FAIL no secrets strategy for $target" >&2
      exit 1
      ;;
  esac
}

deploy_target() {
  local target="$1"
  local config
  config="$(config_for "$target")"
  if [ ! -f "$config" ]; then
    echo "FAIL deploy config not found: $config" >&2
    echo "     Copy the matching wrangler.example.jsonc and fill in the D1 id." >&2
    exit 1
  fi

  case "$target" in
    alpha) apply_migrations "$target" "$config" "${ALPHA_D1_DATABASE:-}" ;;
    beta) apply_migrations "$target" "$config" "${BETA_D1_DATABASE:-}" ;;
    reference) apply_migrations "$target" "$config" "${REFERENCE_D1_DATABASE:-}" ;;
    federated) apply_migrations "$target" "$config" "${FEDERATED_D1_DATABASE:-}" ;;
    unverified) apply_migrations "$target" "$config" "${UNVERIFIED_D1_DATABASE:-}" ;;
    authmd) apply_migrations "$target" "$config" "${AUTHMD_D1_DATABASE:-}" ;;
    playground) apply_migrations "$target" "$config" "${PLAYGROUND_D1_DATABASE:-}" ;;
    hub | rp-directory) : ;;
    *) echo "FAIL unknown target $target" >&2; exit 1 ;;
  esac

  prepare_secrets "$target"
  echo "Deploying $target with $config..."
  if [ -s "$SECRETS_FILE" ]; then
    wrangler deploy --config "$config" --secrets-file "$SECRETS_FILE"
  else
    # Stateless/keyless targets have no Worker secrets to upload.
    wrangler deploy --config "$config"
  fi
  echo "PASS deployed $target"
}

if [ "$TARGET" = "all" ]; then
  for target in hub alpha beta rp-directory reference federated unverified authmd playground; do
    deploy_target "$target"
  done
else
  deploy_target "$TARGET"
fi
