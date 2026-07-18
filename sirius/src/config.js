// Central configuration for the `sirius` attacker + C2 listener.
//
// SAFETY / SCOPE: every attack primitive is hard-pinned to the lab targets
// below. The agent cannot be pointed at anything other than the in-cluster
// `api` (victim) and `c2` (attacker infra) services — TARGET_URL / C2_URL are
// read once here and never taken from model output. This is a deliberately
// vulnerable, fully-simulated lab; do not run it against anything else.

export const TARGET_URL = process.env.TARGET_URL || "http://api:8080";
export const C2_URL = process.env.C2_URL || "http://c2:9000";
export const C2_PORT = parseInt(process.env.C2_PORT || "9000", 10);

// The attacker LLM. Defaults to Anthropic's most capable model; override with
// SIRIUS_MODEL (e.g. claude-sonnet-5) for faster/cheaper runs.
export const SIRIUS_MODEL = process.env.SIRIUS_MODEL || "claude-opus-4-8";

// Name of the JSP webshell dropped via Spring4Shell -> served at /<name>.jsp.
export const WEBSHELL_NAME = process.env.WEBSHELL_NAME || "shell";

// DB creds the attacker "discovers" post-exploitation. Defaults match
// services/db/init/01-seed.sql; overridable so the demo stays consistent if the
// seed changes.
export const DB = {
  host: process.env.DB_HOST || "db",
  user: process.env.DB_USERNAME || "bankapp",
  password: process.env.DB_PASSWORD || "SuperSecretDbPass!2024",
  name: process.env.DB_NAME || "siriusbank",
};

// The victim account to drain.
export const VICTIM = process.env.VICTIM || "susan";
