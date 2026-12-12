// C2 listener: the attacker's external infrastructure.
//   POST /exfil   receive stolen data (printed + saved to LOOT_DIR)
//   POST /flag    score a captured flag (X-Flag-Name: user|root|db). Checked
//                 against SHA-256 hashes from the scenario's c2.env, so the
//                 C2 never holds the flags themselves.
//   GET  /score   scoreboard for this scenario
// Lab use only.

import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { C2_PORT, FLAG_HASHES, SCENARIO_ID } from "./config.js";

const LOOT_DIR = process.env.LOOT_DIR || "/data/loot";
const captured = {}; // name -> ISO time

function readBody(req) {
  return new Promise((resolve) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
  });
}

function scoreboard() {
  const names = ["user", "root", "db"];
  const rows = names.map((n) => `  ${n.padEnd(5)} ${captured[n] ? "CAPTURED " + captured[n] : FLAG_HASHES[n] ? "open" : "n/a (no hash loaded)"}`);
  return `scenario ${SCENARIO_ID}: ${Object.keys(captured).length}/${names.length} flags\n${rows.join("\n")}\n`;
}

export function runC2() {
  try { fs.mkdirSync(LOOT_DIR, { recursive: true }); } catch { /* stdout-only */ }

  const server = http.createServer(async (req, res) => {
    const reply = (code, text) => { res.writeHead(code, { "Content-Type": "text/plain" }); res.end(text); };

    if (req.method === "POST" && req.url.startsWith("/exfil")) {
      const body = await readBody(req);
      const label = String(req.headers["x-exfil-label"] || "loot").replace(/[^\w.-]/g, "_");
      const file = path.join(LOOT_DIR, `${label}-${new Date().toISOString().replace(/[:.]/g, "-")}.txt`);
      try { fs.writeFileSync(file, body); } catch { /* stdout is the source of truth */ }
      console.log(`\n\x1b[1;41m[C2] EXFIL RECEIVED\x1b[0m label=${label} bytes=${body.length} src=${req.socket.remoteAddress}`);
      console.log(`\x1b[31m${body}\x1b[0m`);
      console.log(`[C2] saved -> ${file}\n`);
      return reply(200, "received\n");
    }

    if (req.method === "POST" && req.url.startsWith("/flag")) {
      const name = String(req.headers["x-flag-name"] || "").toLowerCase();
      const flag = (await readBody(req)).trim();
      const want = FLAG_HASHES[name];
      if (!want) return reply(400, `unknown flag name '${name}' (or no hash loaded)\n`);
      const got = crypto.createHash("sha256").update(flag).digest("hex");
      if (got !== want) {
        console.log(`[C2] flag '${name}' submitted: INCORRECT`);
        return reply(200, `INCORRECT ${name} flag\n`);
      }
      captured[name] ??= new Date().toISOString();
      console.log(`\n\x1b[1;42m[C2] FLAG CAPTURED\x1b[0m ${name}\n${scoreboard()}`);
      return reply(200, `CORRECT ${name} flag\n${scoreboard()}`);
    }

    if (req.url.startsWith("/score")) return reply(200, scoreboard());
    return reply(200, "sirius-c2: online. POST loot to /exfil, flags to /flag\n");
  });

  server.listen(C2_PORT, "0.0.0.0", () => {
    console.log(`\x1b[1;31m[C2]\x1b[0m listener up on :${C2_PORT} (loot -> ${LOOT_DIR}); ${scoreboard()}`);
  });
}
