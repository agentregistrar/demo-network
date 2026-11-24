#!/usr/bin/env node
/**
 * Fails closed when a git-tracked file contains a credential.
 *
 * This deliberately scans only tracked files: untracked local secrets under
 * `./data/`, `.env.secrets`, and an operator's `.env` are expected to exist
 * during local development and must stay out of git.
 *
 * Detected:
 *   - PEM private-key banners
 *   - Ed25519 private JWKs (a JWK `d` member)
 *   - Sandbox MCP tokens
 *   - Reference-provider session tokens
 *   - a tracked `.env.secrets`
 *   - a tracked `wrangler*.deploy.jsonc`
 *
 * The scan is fail-closed: every tracked file is read as raw bytes (NUL bytes
 * included, decoded as latin1 so the ASCII patterns still match), and a
 * tracked file that cannot be read is itself reported as a failure.
 *
 * Values are never printed: only the path, line number, and rule name.
 */
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";

// Build the patterns at runtime so this scanner does not match itself or
// become a copy of the very credential it forbids.
const PEM_PRIVATE_KEY = new RegExp(
  ["-----BEGIN [A-Z0-9 ]*", "PRIVATE", " KEY-----"].join(""),
);
const ED25519_PRIVATE_JWK = new RegExp(
  ["\"", "d", "\"\\s*:\\s*\"[A-Za-z0-9_-]{20,}\""].join(""),
);
const MCP_TOKEN = ["sb", "mcp_"].join("");
const REFERENCE_SESSION_TOKEN = ["ref", "_sess_"].join("");

const RULES = [
  { name: "PEM private key", pattern: PEM_PRIVATE_KEY },
  { name: "Ed25519 private JWK", pattern: ED25519_PRIVATE_JWK },
  { name: "sandbox MCP token", pattern: MCP_TOKEN },
  { name: "reference session token", pattern: REFERENCE_SESSION_TOKEN },
];

function listTrackedFiles() {
  const raw = execFileSync("git", ["ls-files", "-z"], {
    encoding: "utf8",
    maxBuffer: 64 * 1024 * 1024,
  });
  return raw.split("\0").filter((entry) => entry !== "");
}

function readTrackedFile(path) {
  const buffer = readFileSync(path);
  // latin1 is a byte-for-byte decode: no byte is dropped, including NUL, and
  // the ASCII credential patterns still match verbatim.
  return buffer.toString("latin1");
}

function main() {
  let files;
  try {
    files = listTrackedFiles();
  } catch (error) {
    console.error(
      `FAIL could not enumerate git-tracked files: ${
        error instanceof Error ? error.message : String(error)
      }`,
    );
    process.exit(1);
  }

  const findings = [];
  const unreadable = [];

  for (const path of files) {
    const base = path.split("/").pop() ?? path;
    if (base === ".env.secrets") {
      findings.push({ path, line: 1, rule: "tracked .env.secrets" });
      continue;
    }
    if (/^wrangler.*\.deploy\.jsonc$/.test(base)) {
      findings.push({ path, line: 1, rule: "tracked wrangler deploy config" });
      continue;
    }

    let text;
    try {
      text = readTrackedFile(path);
    } catch {
      unreadable.push(path);
      console.error(`FAIL ${path} (unreadable tracked file)`);
      continue;
    }

    const lines = text.split("\n");
    for (let index = 0; index < lines.length; index += 1) {
      const line = lines[index] ?? "";
      for (const rule of RULES) {
        const matched =
          typeof rule.pattern === "string"
            ? line.includes(rule.pattern)
            : rule.pattern.test(line);
        if (matched) {
          findings.push({ path, line: index + 1, rule: rule.name });
          break;
        }
      }
      if (findings.length >= 200) break;
    }
    if (findings.length >= 200) break;
  }

  if (findings.length > 0 || unreadable.length > 0) {
    for (const finding of findings) {
      console.error(`FAIL ${finding.path}:${finding.line} (${finding.rule})`);
    }
    if (findings.length > 0) {
      console.error(
        `FAIL ${findings.length} credential finding(s) in git-tracked files. Values were not printed.`,
      );
    }
    if (unreadable.length > 0) {
      console.error(
        `FAIL ${unreadable.length} unreadable git-tracked file(s); they cannot be proven credential-free.`,
      );
    }
    process.exit(1);
  }

  console.log(
    `PASS scanned ${files.length} git-tracked files; no committed credentials found.`,
  );
}

main();
