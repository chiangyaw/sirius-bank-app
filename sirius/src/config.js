// Central configuration for the `sirius` attacker + C2 listener.
//
// SAFETY / SCOPE: every attack primitive is hard-pinned to the lab targets
// below. The agent cannot be pointed at anything other than the in-cluster
// `api` (victim) and `c2` (attacker infra) services — TARGET_URL / C2_URL are
// read once here and never taken from model output. This is a deliberately
// vulnerable, fully-simulated lab; do not run it against anything else.

export const TARGET_URL = process.env.TARGET_URL || "http://api:8080";
export const C2_URL = process.env.C2_URL || "http://c2:9000";
// NOTE: when a Service named "c2" exists in the namespace, Kubernetes injects a
// Docker-style service-link env var C2_PORT="tcp://<ip>:9000", which is NOT a
// bare port number. That string is truthy, so `|| "9000"` never fires and
// parseInt returns NaN -> server.listen crashes. Guard against any non-integer
// value (injected link, empty, garbage) by falling back to 9000.
const c2PortParsed = parseInt(process.env.C2_PORT || "9000", 10);
export const C2_PORT = Number.isInteger(c2PortParsed) ? c2PortParsed : 9000;

// The attacker LLM. Defaults to Anthropic's most capable model; override with
// SIRIUS_MODEL (e.g. claude-sonnet-5) for faster/cheaper runs.
export const SIRIUS_MODEL = process.env.SIRIUS_MODEL || "claude-opus-4-8";

// Operating system of the VICTIM bank box. The same app source runs on both, so
// only the OS glue differs: the webshell command interpreter (/bin/sh vs
// cmd.exe), filesystem paths, the privesc foothold, and the exfil temp file.
//   * "linux"   (default) — the k8s / Ubuntu-VM lab (deploy/k8s, deploy/vm)
//   * "windows" — the Windows Server lab (deploy/vm-windows), for showing an
//                 endpoint sensor detect the same kill chain on Windows
export const TARGET_OS = (process.env.TARGET_OS || "linux").toLowerCase();
export const IS_WINDOWS = TARGET_OS === "windows";

// OS-derived paths the attacker hardcodes post-exploitation. Windows uses the
// fixed C:\tomcat layout the deploy/vm-windows installer provisions; Linux uses
// the /usr/local/tomcat layout shared by the container and Ubuntu-VM ports.
export const PATHS = IS_WINDOWS
  ? {
      tomcatWebroot: "C:\\tomcat\\webapps\\ROOT",
      appProperties: "C:\\tomcat\\webapps\\ROOT\\WEB-INF\\classes\\application.properties",
      loot: "C:\\Windows\\Temp\\loot.csv",
    }
  : {
      tomcatWebroot: "/usr/local/tomcat/webapps/ROOT",
      appProperties: "/usr/local/tomcat/webapps/ROOT/WEB-INF/classes/application.properties",
      loot: "/tmp/loot.csv",
    };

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
