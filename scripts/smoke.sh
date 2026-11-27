#!/usr/bin/env bash
#
# End-to-end smoke test for the eight-host Demo Network.
#
# Defaults target the local `pnpm dev` network. Every origin can be overridden
# with the same environment variable names used by `.env.example`:
#
#   HUB_URL BROKER_ALPHA_URL BROKER_BETA_URL RP_DIRECTORY_URL
#   PROVIDER_REFERENCE_URL PROVIDER_FEDERATED_URL PROVIDER_UNVERIFIED_URL
#   PROVIDER_AUTHMD_URL
#
# Scheme-aware discovery/attestation:
#   - https:// targets use the official `@agentregistrar/discovery` CLI with
#     --probe-jwks, --probe-endpoints, --verify-attestation, and
#     --require-attestation for the two attested providers. The published
#     Contract G parser requires HTTPS for `iss` and `rp.origin`, so the CLI is
#     the authoritative live check.
#   - http://127.0.0.1 targets use the same CLI without attestation
#     verification, then a Node verifier inside services/broker fetches each
#     live Contract G source document, verifies the Ed25519 signature against
#     the issuer JWKS, and validates claims through the documented
#     https://*.invalid local-development projection.
#
# The script prints PASS/FAIL per check and exits 0 only when every check
# passes. It uses curl + Node only (no jq assumption).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
mkdir -p "${TMPDIR:-/tmp/opencode}"
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp/opencode}/demo-smoke.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT

HUB_URL="${HUB_URL:-http://127.0.0.1:4100}"
BROKER_ALPHA_URL="${BROKER_ALPHA_URL:-http://127.0.0.1:4101}"
BROKER_BETA_URL="${BROKER_BETA_URL:-http://127.0.0.1:4102}"
RP_DIRECTORY_URL="${RP_DIRECTORY_URL:-http://127.0.0.1:4103}"
PROVIDER_REFERENCE_URL="${PROVIDER_REFERENCE_URL:-http://127.0.0.1:4111}"
PROVIDER_FEDERATED_URL="${PROVIDER_FEDERATED_URL:-http://127.0.0.1:4112}"
PROVIDER_UNVERIFIED_URL="${PROVIDER_UNVERIFIED_URL:-http://127.0.0.1:4113}"
PROVIDER_AUTHMD_URL="${PROVIDER_AUTHMD_URL:-http://127.0.0.1:4114}"

export HUB_URL BROKER_ALPHA_URL BROKER_BETA_URL RP_DIRECTORY_URL
export PROVIDER_REFERENCE_URL PROVIDER_FEDERATED_URL PROVIDER_UNVERIFIED_URL PROVIDER_AUTHMD_URL

PASS_COUNT=0
FAIL_COUNT=0

pass() {
  PASS_COUNT=$((PASS_COUNT + 1))
  printf 'PASS %s\n' "$1"
}

fail() {
  FAIL_COUNT=$((FAIL_COUNT + 1))
  printf 'FAIL %s: %s\n' "$1" "$2"
}

curl_status() {
  local output_file="$1"
  shift
  curl -sS --max-time 30 -o "$output_file" -w '%{http_code}' "$@" 2>"$TMP_DIR/curl.err" || true
}

get_header() {
  local headers_file="$1"
  local name="$2"
  grep -i "^${name}:" "$headers_file" | tail -n 1 | sed -E 's/^[^:]+:[[:space:]]*//' | tr -d '\r'
}

json_ok_true() {
  node -e '
    const fs = require("node:fs");
    try {
      const body = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
      if (body === null || body.ok !== true) process.exit(1);
    } catch {
      process.exit(1);
    }
  ' "$1"
}

echo "Demo Network smoke test"
echo "  hub         $HUB_URL"
echo "  alpha       $BROKER_ALPHA_URL"
echo "  beta        $BROKER_BETA_URL"
echo "  directory   $RP_DIRECTORY_URL"
echo "  reference   $PROVIDER_REFERENCE_URL"
echo "  federated   $PROVIDER_FEDERATED_URL"
echo "  unverified  $PROVIDER_UNVERIFIED_URL"
echo "  authmd      $PROVIDER_AUTHMD_URL"
echo ""

# ---------------------------------------------------------------------------
# 1. Health
# ---------------------------------------------------------------------------
echo "-- health --"
SERVICE_LABELS=(
  "hub"
  "broker-alpha"
  "broker-beta"
  "rp-directory"
  "provider-reference"
  "provider-federated"
  "provider-unverified"
  "provider-authmd"
)
SERVICE_URLS=(
  "$HUB_URL"
  "$BROKER_ALPHA_URL"
  "$BROKER_BETA_URL"
  "$RP_DIRECTORY_URL"
  "$PROVIDER_REFERENCE_URL"
  "$PROVIDER_FEDERATED_URL"
  "$PROVIDER_UNVERIFIED_URL"
  "$PROVIDER_AUTHMD_URL"
)
for index in "${!SERVICE_LABELS[@]}"; do
  label="${SERVICE_LABELS[$index]}"
  origin="${SERVICE_URLS[$index]}"
  body_file="$TMP_DIR/health-$index.json"
  status="$(curl_status "$body_file" "$origin/health")"
  if [ "$status" = "200" ] && json_ok_true "$body_file"; then
    pass "health $label (ok:true)"
  else
    detail="HTTP ${status:-000}"
    if [ -s "$body_file" ]; then
      detail="$detail $(head -c 300 "$body_file")"
    elif [ -s "$TMP_DIR/curl.err" ]; then
      detail="$detail $(head -c 300 "$TMP_DIR/curl.err")"
    fi
    fail "health $label" "$detail"
  fi
done

# ---------------------------------------------------------------------------
# 2. Robots policy
# ---------------------------------------------------------------------------
echo ""
echo "-- robots --"
hub_headers="$TMP_DIR/hub.headers"
hub_body="$TMP_DIR/hub.body"
status="$(curl_status "$hub_body" -D "$hub_headers" "$HUB_URL/")"
hub_tag="$(get_header "$hub_headers" "x-robots-tag")"
if [ "$status" = "200" ] && [ "$hub_tag" = "index, follow" ]; then
  pass "hub / X-Robots-Tag is index, follow"
else
  fail "hub / X-Robots-Tag" "HTTP ${status:-000}, got '${hub_tag:-missing}'"
fi

robots_status="$(curl_status "$TMP_DIR/hub.robots.txt" "$HUB_URL/robots.txt")"
if [ "$robots_status" = "200" ] && grep -qx 'Allow: /' "$TMP_DIR/hub.robots.txt"; then
  pass "hub /robots.txt allows crawling"
else
  fail "hub /robots.txt" "HTTP ${robots_status:-000} or missing 'Allow: /'"
fi

for index in 1 2 3 4 5 6 7; do
  label="${SERVICE_LABELS[$index]}"
  origin="${SERVICE_URLS[$index]}"
  headers="$TMP_DIR/robots-$index.headers"
  body="$TMP_DIR/robots-$index.body"
  status="$(curl_status "$body" -D "$headers" "$origin/")"
  tag="$(get_header "$headers" "x-robots-tag")"
  if [ "$status" = "200" ] && [ "$tag" = "noindex, follow" ]; then
    pass "$label / X-Robots-Tag is noindex, follow"
  else
    fail "$label / X-Robots-Tag" "HTTP ${status:-000}, got '${tag:-missing}'"
  fi

  robots_status="$(curl_status "$TMP_DIR/robots-$index.txt" "$origin/robots.txt")"
  if [ "$robots_status" = "200" ] && grep -qx 'Disallow: /' "$TMP_DIR/robots-$index.txt"; then
    pass "$label /robots.txt disallows crawling"
  else
    fail "$label /robots.txt" "HTTP ${robots_status:-000} or missing 'Disallow: /'"
  fi
done

# ---------------------------------------------------------------------------
# 3. Broker Contract I metadata + JWKS
# ---------------------------------------------------------------------------
echo ""
echo "-- broker metadata --"
check_broker_metadata() {
  local label="$1"
  local origin="$2"
  local require_es256="0"
  if [ "$origin" = "$BROKER_ALPHA_URL" ]; then
    require_es256="1"
  fi
  local error_file="$TMP_DIR/metadata-$label.err"
  if (
    cd "$ROOT/services/broker" &&
      BROKER_ORIGIN="$origin" REQUIRE_ES256="$require_es256" node --input-type=module - <<'NODE' 2>"$error_file"
import { BrokerMetadataSchema } from "@agentregistrar/discovery";

const origin = process.env.BROKER_ORIGIN;
const fail = (message) => {
  console.error(message);
  process.exit(1);
};
const fetchJson = async (url) => {
  const response = await fetch(url, {
    headers: { accept: "application/json" },
    signal: AbortSignal.timeout(10_000),
  });
  if (!response.ok) fail(`${url} returned HTTP ${response.status}`);
  return response.json();
};

const document = await fetchJson(`${origin}/.well-known/agent-broker.json`);
const projected = { ...document };
if (typeof projected.issuer === "string") projected.issuer = "https://broker.invalid";
for (const field of [
  "jwks_uri",
  "attestation_status_uri",
  "abuse_endpoint",
  "signup_receipt_endpoint",
]) {
  if (typeof projected[field] === "string") {
    projected[field] = projected[field].replace(origin, "https://broker.invalid");
  }
}
const parsed = BrokerMetadataSchema.safeParse(projected);
if (!parsed.success) {
  fail(parsed.error.issues.map((issue) => `${issue.path.join(".")}: ${issue.message}`).join("; "));
}
if (
  typeof document.signup_receipt_endpoint !== "string" ||
  !document.signup_receipt_endpoint.startsWith(`${origin}/api/broker/signup-receipt`)
) {
  fail("signup_receipt_endpoint is missing or not on the broker origin");
}

const jwks = await fetchJson(`${origin}/.well-known/jwks.json`);
if (!Array.isArray(jwks.keys) || jwks.keys.length === 0) {
  fail("JWKS has no keys");
}
let hasEd25519 = false;
let hasEs256 = false;
for (const key of jwks.keys) {
  if (typeof key.kid !== "string") {
    fail("JWKS contains a key without kid");
  }
  if (typeof key.d === "string") fail("JWKS leaked a private key");
  if (
    key.kty === "OKP" &&
    key.crv === "Ed25519" &&
    key.alg === "EdDSA" &&
    typeof key.x === "string"
  ) {
    hasEd25519 = true;
  } else if (
    key.kty === "EC" &&
    key.crv === "P-256" &&
    key.alg === "ES256" &&
    typeof key.x === "string" &&
    typeof key.y === "string"
  ) {
    hasEs256 = true;
  } else {
    fail(`JWKS contains a malformed key (${key.kid})`);
  }
}
if (!hasEd25519) fail("JWKS has no Ed25519 key");
if (process.env.REQUIRE_ES256 === "1" && !hasEs256) {
  fail("Broker Alpha JWKS has no ES256 key");
}
NODE
  ); then
    pass "broker metadata + JWKS $label"
  else
    detail="$(tail -n 5 "$error_file" 2>/dev/null | tr '\n' ' ')"
    fail "broker metadata + JWKS $label" "${detail:-validation failed}"
  fi
}
check_broker_metadata "alpha" "$BROKER_ALPHA_URL"
check_broker_metadata "beta" "$BROKER_BETA_URL"

# ---------------------------------------------------------------------------
# 4. Discovery and attestation
# ---------------------------------------------------------------------------
echo ""
echo "-- discovery / attestation --"
is_https() {
  case "$1" in
    https://*) return 0 ;;
    *) return 1 ;;
  esac
}

validate_discovery() {
  local label="$1"
  local origin="$2"
  local trusted="$3"
  local mode="$4"
  local log_file="$TMP_DIR/discovery-$label.log"
  local discovery_url="$origin/.well-known/agent-signup.json"
  local -a args=(validate "$discovery_url" --probe-jwks --probe-endpoints)

  if is_https "$origin"; then
    if [ "$mode" = "unverified" ]; then
      args+=(--verify-attestation)
    else
      args+=(--verify-attestation --require-attestation --trusted-rp-broker "$trusted")
    fi
  else
    if [ -n "$trusted" ]; then
      args+=(--trusted-rp-broker "$trusted")
    fi
  fi

  if (cd "$ROOT/services/broker" && pnpm exec discovery "${args[@]}") >"$log_file" 2>&1; then
    pass "discovery $label (probe-jwks + probe-endpoints)"
  else
    fail "discovery $label" "$(tail -n 12 "$log_file" | tr '\n' ' ')"
  fi
}

validate_discovery "reference" "$PROVIDER_REFERENCE_URL" "$BROKER_ALPHA_URL" "attested"
validate_discovery "federated" "$PROVIDER_FEDERATED_URL" "$BROKER_BETA_URL" "attested"
validate_discovery "unverified" "$PROVIDER_UNVERIFIED_URL" "" "unverified"

verify_attestation_source() {
  local label="$1"
  local origin="$2"
  local issuer="$3"
  local audience="$4"
  local mode="$5"
  local error_file="$TMP_DIR/attestation-$label.err"
  if (
    cd "$ROOT/services/broker" &&
      PROVIDER_ORIGIN="$origin" \
      EXPECTED_ISSUER="$issuer" \
      EXPECTED_AUDIENCE="$audience" \
      EXPECTED_MODE="$mode" \
      node --input-type=module - <<'NODE' 2>"$error_file"
import {
  AttestationSourceDocumentSchema,
  RpAttestationClaimsSchema,
} from "@agentregistrar/discovery";
import {
  compactVerify,
  decodeProtectedHeader,
  importJWK,
} from "jose";

const origin = process.env.PROVIDER_ORIGIN;
const expectedIssuer = process.env.EXPECTED_ISSUER;
const expectedAudience = process.env.EXPECTED_AUDIENCE;
const expectedMode = process.env.EXPECTED_MODE;
const fail = (message) => {
  console.error(message);
  process.exit(1);
};
const fetchJson = async (url) => {
  const response = await fetch(url, {
    headers: { accept: "application/json" },
    signal: AbortSignal.timeout(10_000),
  });
  if (!response.ok) fail(`${url} returned HTTP ${response.status}`);
  return response.json();
};
const isLoopback = (value) => {
  try {
    const url = new URL(value);
    return (
      url.protocol === "http:" &&
      (url.hostname === "127.0.0.1" || url.hostname === "localhost")
    );
  } catch {
    return false;
  }
};

const discovery = await fetchJson(`${origin}/.well-known/agent-signup.json`);
const attestation = discovery.attestation;
if (attestation === null || typeof attestation !== "object") {
  fail("discovery publishes no attestation");
}
if (attestation.mode !== expectedMode) {
  fail(`attestation.mode is ${attestation.mode}, expected ${expectedMode}`);
}
if (discovery.audience !== expectedAudience) {
  fail(`discovery audience is ${discovery.audience}, expected ${expectedAudience}`);
}

const source = await fetchJson(attestation.uri);
const parsedSource = AttestationSourceDocumentSchema.safeParse(source);
if (!parsedSource.success) {
  fail("attestation source is not a Contract G source document");
}
const token = parsedSource.data.attestation;
const header = decodeProtectedHeader(token);
if (header.alg !== "EdDSA") fail(`header.alg is ${header.alg}, expected EdDSA`);
if (header.typ !== "agent-rp-attestation+jwt") {
  fail(`header.typ is ${header.typ}, expected agent-rp-attestation+jwt`);
}
if (typeof header.kid !== "string") fail("attestation header has no kid");

const jwks = await fetchJson(`${expectedIssuer}/.well-known/jwks.json`);
const keys = Array.isArray(jwks.keys) ? jwks.keys : [];
const jwk = keys.find((key) => key.kid === header.kid);
if (jwk === undefined) fail(`issuer JWKS has no key ${header.kid}`);
if (typeof jwk.d === "string") fail("issuer JWKS leaked a private key");
const publicKey = await importJWK(
  { kty: "OKP", crv: "Ed25519", x: jwk.x, alg: "EdDSA" },
  "EdDSA",
);
let payloadBytes;
try {
  payloadBytes = (await compactVerify(token, publicKey)).payload;
} catch {
  fail("attestation Ed25519 signature is invalid");
}
const claims = JSON.parse(new TextDecoder().decode(payloadBytes));

if (claims.iss !== expectedIssuer) {
  fail(`iss is ${claims.iss}, expected ${expectedIssuer}`);
}
if (claims.rp?.origin !== origin) {
  fail(`rp.origin is ${claims.rp?.origin}, expected ${origin}`);
}
if (claims.rp?.audience !== expectedAudience) {
  fail(`rp.audience is ${claims.rp?.audience}, expected ${expectedAudience}`);
}
if (claims.aud !== "agent-identity-protocol") {
  fail(`aud is ${claims.aud}, expected agent-identity-protocol`);
}
if (typeof claims.jti !== "string" || !/^rpa_[0-9a-hjkmnp-tv-z]{26}$/.test(claims.jti)) {
  fail("jti is not an rpa_ attestation id");
}
if (claims.exp - claims.iat !== 86_400) {
  fail(`exp - iat is ${claims.exp - claims.iat}, expected 86400`);
}
const now = Math.floor(Date.now() / 1000);
if (now < claims.iat - 60) fail("attestation iat is in the future");
if (now > claims.exp) fail("attestation is expired");
if (expectedMode === "broker" && new URL(attestation.uri).origin !== claims.iss) {
  fail("broker-mode attestation.uri is not on the issuing broker origin");
}

const projected = JSON.parse(JSON.stringify(claims));
if (isLoopback(projected.iss)) projected.iss = "https://broker.invalid";
if (isLoopback(projected.rp?.origin)) projected.rp.origin = "https://provider.invalid";
const parsedClaims = RpAttestationClaimsSchema.safeParse(projected);
if (!parsedClaims.success) {
  fail(
    parsedClaims.error.issues
      .map((issue) => `${issue.path.join(".")}: ${issue.message}`)
      .join("; "),
  );
}
NODE
  ); then
    pass "attestation $label (source + Ed25519 signature + claims)"
  else
    detail="$(tail -n 8 "$error_file" 2>/dev/null | tr '\n' ' ')"
    fail "attestation $label" "${detail:-verification failed}"
  fi
}

verify_attestation_source \
  "reference" \
  "$PROVIDER_REFERENCE_URL" \
  "$BROKER_ALPHA_URL" \
  "demo-reference" \
  "broker"
verify_attestation_source \
  "federated" \
  "$PROVIDER_FEDERATED_URL" \
  "$BROKER_BETA_URL" \
  "demo-federated" \
  "provider"

if (
  cd "$ROOT/services/broker" &&
    PROVIDER_ORIGIN="$PROVIDER_UNVERIFIED_URL" node --input-type=module - <<'NODE'
const response = await fetch(
  `${process.env.PROVIDER_ORIGIN}/.well-known/agent-signup.json`,
  { headers: { accept: "application/json" }, signal: AbortSignal.timeout(10_000) },
);
if (!response.ok) {
  console.error(`HTTP ${response.status}`);
  process.exit(1);
}
const document = await response.json();
if (document.attestation !== undefined) {
  console.error("unverified provider unexpectedly publishes an attestation");
  process.exit(1);
}
NODE
); then
  pass "attestation unverified (no attestation published, as designed)"
else
  fail "attestation unverified" "expected an absent attestation source"
fi

ref_authmd_headers="$TMP_DIR/ref-authmd.headers"
ref_authmd_body="$TMP_DIR/ref-authmd.md"
status="$(curl_status "$ref_authmd_body" -D "$ref_authmd_headers" -H 'Accept: text/markdown' "$PROVIDER_REFERENCE_URL/auth.md")"
ref_authmd_ct="$(get_header "$ref_authmd_headers" "content-type")"
if [ "$status" = "200" ] && echo "$ref_authmd_ct" | grep -qi 'text/markdown' && grep -q '/.well-known/agent-signup.json' "$ref_authmd_body"; then
  pass "reference /auth.md reverse discovery (200 text/markdown)"
else
  fail "reference /auth.md reverse discovery" "HTTP ${status:-000}, content-type '${ref_authmd_ct:-missing}'"
fi

# ---------------------------------------------------------------------------
# 5. Six live Hub scenarios
# ---------------------------------------------------------------------------
echo ""
echo "-- hub scenarios --"
SCENARIOS=(
  "same-broker"
  "cross-broker"
  "unverified-policy"
  "day2-lifecycle"
  "abuse-kill-switch"
  "auth-md-interop"
)
for scenario in "${SCENARIOS[@]}"; do
  body_file="$TMP_DIR/scenario-$scenario.json"
  status="$(
    curl -sS --max-time 180 -o "$body_file" -w '%{http_code}' \
      -H 'Content-Type: application/json' \
      -d "{\"scenario\":\"$scenario\"}" \
      "$HUB_URL/api/scenarios/run" 2>"$TMP_DIR/curl.err" || true
  )"
  if [ "$status" = "200" ]; then
    if detail="$(
      node -e '
        const fs = require("node:fs");
        const body = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
        if (body.ok !== true) {
          console.error(body.summary || "ok is not true");
          process.exit(1);
        }
        if (!Array.isArray(body.steps) || body.steps.length === 0) {
          console.error("steps is empty");
          process.exit(1);
        }
      ' "$body_file" 2>&1
    )"; then
      pass "scenario $scenario (ok:true, non-empty steps)"
    else
      fail "scenario $scenario" "$detail"
    fi
  else
    detail="HTTP ${status:-000}"
    if [ -s "$body_file" ]; then
      detail="$detail $(head -c 400 "$body_file")"
    fi
    fail "scenario $scenario" "$detail"
  fi
done

# ---------------------------------------------------------------------------
# 6. Provider Workbench
# ---------------------------------------------------------------------------
echo ""
echo "-- workbench --"
for pair in \
  "reference:$PROVIDER_REFERENCE_URL" \
  "federated:$PROVIDER_FEDERATED_URL" \
  "unverified:$PROVIDER_UNVERIFIED_URL"; do
  label="${pair%%:*}"
  origin="${pair#*:}"
  body_file="$TMP_DIR/validate-$label.json"
  status="$(
    curl -sS --max-time 45 -o "$body_file" -w '%{http_code}' \
      -H 'Content-Type: application/json' \
      -d "{\"url\":\"$origin\"}" \
      "$HUB_URL/api/workbench/validate-discovery" 2>"$TMP_DIR/curl.err" || true
  )"
  if [ "$status" = "200" ]; then
    if detail="$(
      node -e '
        const fs = require("node:fs");
        const body = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
        if (body.valid !== true) {
          console.error(
            (body.errors || []).map((error) => error.message).join("; ") ||
              "valid is not true",
          );
          process.exit(1);
        }
      ' "$body_file" 2>&1
    )"; then
      pass "workbench validate-discovery $label"
    else
      fail "workbench validate-discovery $label" "$detail"
    fi
  else
    fail "workbench validate-discovery $label" "HTTP ${status:-000} $(head -c 400 "$body_file" 2>/dev/null || true)"
  fi
done

for vector in signup expired untrusted_issuer_beta; do
  body_file="$TMP_DIR/vector-$vector.json"
  status="$(
    curl -sS --max-time 60 -o "$body_file" -w '%{http_code}' \
      -H 'Content-Type: application/json' \
      -d "{\"audience\":\"demo-reference\",\"target_url\":\"$PROVIDER_REFERENCE_URL\",\"vector\":\"$vector\"}" \
      "$HUB_URL/api/workbench/mint-vector" 2>"$TMP_DIR/curl.err" || true
  )"
  if [ "$status" = "200" ]; then
    if detail="$(
      node -e '
        const fs = require("node:fs");
        const body = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
        const expected = process.argv[2];
        if (body.vector !== expected) {
          console.error(`vector is ${body.vector}, expected ${expected}`);
          process.exit(1);
        }
        if (typeof body.assertion !== "string" || body.assertion.split(".").length !== 3) {
          console.error("assertion is not a compact JWS");
          process.exit(1);
        }
        if (expected === "untrusted_issuer_beta" && body.minted_by !== "beta") {
          console.error(`minted_by is ${body.minted_by}, expected beta`);
          process.exit(1);
        }
      ' "$body_file" "$vector" 2>&1
    )"; then
      pass "workbench mint-vector $vector"
    else
      fail "workbench mint-vector $vector" "$detail"
    fi
  else
    fail "workbench mint-vector $vector" "HTTP ${status:-000} $(head -c 400 "$body_file" 2>/dev/null || true)"
  fi
done

mcp_token_file="$TMP_DIR/mcp-token.json"
status="$(
  curl -sS --max-time 30 -o "$mcp_token_file" -w '%{http_code}' \
    -H 'Content-Type: application/json' \
    -d '{}' \
    "$HUB_URL/api/workbench/mcp-token" 2>"$TMP_DIR/curl.err" || true
)"
MCP_TOKEN=""
MCP_URL=""
if [ "$status" = "200" ]; then
  if detail="$(
    node -e '
      const fs = require("node:fs");
      const body = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
      if (typeof body.token !== "string" || body.token === "") {
        console.error("token is missing");
        process.exit(1);
      }
      if (typeof body.mcp_url !== "string" || body.mcp_url === "") {
        console.error("mcp_url is missing");
        process.exit(1);
      }
    ' "$mcp_token_file" 2>&1
  )"; then
    MCP_TOKEN="$(node -e 'const b=JSON.parse(require("node:fs").readFileSync(process.argv[1],"utf8"));process.stdout.write(b.token)' "$mcp_token_file")"
    MCP_URL="$(node -e 'const b=JSON.parse(require("node:fs").readFileSync(process.argv[1],"utf8"));process.stdout.write(b.mcp_url)' "$mcp_token_file")"
    pass "workbench mcp-token"
  else
    fail "workbench mcp-token" "$detail"
  fi
else
  fail "workbench mcp-token" "HTTP ${status:-000} $(head -c 400 "$mcp_token_file" 2>/dev/null || true)"
fi

mcp_parse() {
  local file="$1"
  local expression="$2"
  node -e '
    const fs = require("node:fs");
    const text = fs.readFileSync(process.argv[1], "utf8");
    let body;
    try {
      body = JSON.parse(text);
    } catch {
      const dataLines = text
        .split(/\r?\n/)
        .filter((line) => line.startsWith("data:"))
        .map((line) => line.slice(5).trim())
        .filter((line) => line !== "");
      if (dataLines.length === 0) {
        console.error("response is neither JSON nor SSE data");
        process.exit(1);
      }
      body = JSON.parse(dataLines[dataLines.length - 1]);
    }
    if (body.error !== undefined) {
      console.error(JSON.stringify(body.error).slice(0, 400));
      process.exit(1);
    }
    const fn = new Function("body", process.argv[2]);
    fn(body);
  ' "$file" "$expression"
}

mcp_post() {
  local output_file="$1"
  local payload="$2"
  curl -sS --max-time 30 -o "$output_file" -w '%{http_code}' \
    -H "Authorization: Bearer $MCP_TOKEN" \
    -H 'Content-Type: application/json' \
    -H 'Accept: application/json, text/event-stream' \
    -H 'MCP-Protocol-Version: 2025-06-18' \
    --data "$payload" \
    "$MCP_URL" 2>"$TMP_DIR/curl.err" || true
}

if [ -n "$MCP_TOKEN" ] && [ -n "$MCP_URL" ]; then
  initialize_file="$TMP_DIR/mcp-initialize.json"
  status="$(mcp_post "$initialize_file" '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"demo-smoke","version":"0.1.0"}}}')"
  if [ "$status" = "200" ] && mcp_parse "$initialize_file" 'if (!body.result || typeof body.result.protocolVersion !== "string") { throw new Error("missing initialize result"); }' 2>"$TMP_DIR/mcp.err"; then
    pass "sandbox MCP initialize"
  else
    fail "sandbox MCP initialize" "HTTP ${status:-000} $(tail -n 3 "$TMP_DIR/mcp.err" 2>/dev/null | tr '\n' ' ')"
  fi

  tools_file="$TMP_DIR/mcp-tools.json"
  status="$(mcp_post "$tools_file" '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}')"
  if [ "$status" = "200" ] && mcp_parse "$tools_file" '
    const tools = body.result && body.result.tools;
    if (!Array.isArray(tools)) { throw new Error("tools/list has no tools array"); }
    for (const name of ["identity_whoami","identity_signup","identity_login","identity_record_signup","inbox_read"]) {
      if (!tools.some((tool) => tool.name === name)) { throw new Error(`missing tool ${name}`); }
    }
  ' 2>"$TMP_DIR/mcp.err"; then
    pass "sandbox MCP tools/list exposes all five identity tools"
  else
    fail "sandbox MCP tools/list" "HTTP ${status:-000} $(tail -n 3 "$TMP_DIR/mcp.err" 2>/dev/null | tr '\n' ' ')"
  fi

  whoami_file="$TMP_DIR/mcp-whoami.json"
  status="$(mcp_post "$whoami_file" '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"identity_whoami","arguments":{}}}')"
  if [ "$status" = "200" ] && mcp_parse "$whoami_file" '
    const content = body.result && body.result.content;
    if (!Array.isArray(content) || !content[0] || typeof content[0].text !== "string") {
      throw new Error("tools/call returned no text content");
    }
    const identity = JSON.parse(content[0].text);
    if (identity.broker_issuer !== process.env.BROKER_ALPHA_URL) {
      throw new Error("identity_whoami broker_issuer does not match Alpha");
    }
  ' 2>"$TMP_DIR/mcp.err"; then
    pass "sandbox MCP identity_whoami (live JSON-RPC call)"
  else
    fail "sandbox MCP identity_whoami" "HTTP ${status:-000} $(tail -n 3 "$TMP_DIR/mcp.err" 2>/dev/null | tr '\n' ' ')"
  fi

  authmd_signup_file="$TMP_DIR/mcp-authmd-signup.json"
  status="$(mcp_post "$authmd_signup_file" "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"identity_signup\",\"arguments\":{\"service_url\":\"$PROVIDER_AUTHMD_URL\"}}}")"
  if [ "$status" = "200" ] && mcp_parse "$authmd_signup_file" '
    if (!body.result || body.result.isError !== true) {
      throw new Error("expected isError:true for unapproved auth.md service");
    }
    const content = body.result.content;
    if (!Array.isArray(content) || !content[0] || typeof content[0].text !== "string") {
      throw new Error("tools/call returned no text content");
    }
    const payload = JSON.parse(content[0].text);
    if (!payload.error || payload.error.code !== "auth_md_approval_required") {
      throw new Error(`expected auth_md_approval_required, got ${payload.error && payload.error.code}`);
    }
    if (typeof payload.error.approval_url !== "string" || payload.error.approval_url === "") {
      throw new Error("missing approval_url in auth_md_approval_required error");
    }
  ' 2>"$TMP_DIR/mcp.err"; then
    pass "sandbox MCP identity_signup (auth_md_approval_required with approval_url)"
  else
    fail "sandbox MCP identity_signup (auth.md)" "HTTP ${status:-000} $(tail -n 3 "$TMP_DIR/mcp.err" 2>/dev/null | tr '\n' ' ')"
  fi
else
  fail "sandbox MCP calls" "no MCP token or URL from the Workbench"
fi

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------
echo ""
echo "Smoke summary: $PASS_COUNT passed, $FAIL_COUNT failed."
if [ "$FAIL_COUNT" -ne 0 ]; then
  exit 1
fi
exit 0
