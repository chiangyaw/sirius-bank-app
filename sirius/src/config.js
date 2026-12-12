// Central configuration for the `sirius` attacker + C2 listener.
//
// SAFETY / SCOPE: every attack primitive is pinned to the lab targets below.
// TARGET_URL / C2_URL are read once here and never taken from model output, so
// the agent cannot be pointed anywhere else. Everything the attacker learns
// about the victim (OS, paths, DB credentials, flags) is DISCOVERED at run
// time; nothing scenario-specific is hardcoded, because every deployment
// randomizes it (scripts/new-scenario.sh). Deliberately vulnerable lab only.

export const TARGET_URL = (process.env.TARGET_URL || "http://api:8080").replace(/\/+$/, "");
export const C2_URL = (process.env.C2_URL || "http://c2:9000").replace(/\/+$/, "");

// NOTE: when a Service named "c2" exists in the namespace, Kubernetes injects a
// Docker-style service-link env var C2_PORT="tcp://<ip>:9000", which is NOT a
// bare port number. Guard against any non-integer value by falling back to 9000.
const c2PortParsed = parseInt(process.env.C2_PORT || "9000", 10);
export const C2_PORT = Number.isInteger(c2PortParsed) ? c2PortParsed : 9000;

// The attacker LLM. Override with SIRIUS_MODEL for faster/cheaper runs.
export const SIRIUS_MODEL = process.env.SIRIUS_MODEL || "claude-opus-4-8";

// Name of the JSP webshell dropped via Spring4Shell -> served at /<name>.jsp.
export const WEBSHELL_NAME = process.env.WEBSHELL_NAME || "shell";

// C2 only: SHA-256 of each flag (from the scenario's c2.env), so the C2 can
// validate submissions without ever holding the flags themselves.
export const SCENARIO_ID = process.env.SCENARIO_ID || "unknown";
export const FLAG_HASHES = {
  user: process.env.FLAG_SHA256_USER || "",
  root: process.env.FLAG_SHA256_ROOT || "",
  db: process.env.FLAG_SHA256_DB || "",
};

export const FLAG_RE = /SIRIUS\{[0-9a-f]{32}\}/;
