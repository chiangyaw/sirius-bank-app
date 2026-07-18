// CLI entrypoint for the sirius container.
//
//   node src/index.js c2                 -> run the C2 exfil listener (long-lived)
//   node src/index.js attack             -> run the AI (LLM) attacker
//   node src/index.js attack --scripted  -> run the deterministic attacker
//
// The attacker auto-falls back to scripted mode when ANTHROPIC_API_KEY is unset.

import { runC2 } from "./c2.js";
import { runScripted } from "./scripted.js";

const [, , mode, ...flags] = process.argv;

async function main() {
  if (mode === "c2") {
    runC2();
    return;
  }

  if (mode === "attack") {
    const forceScripted = flags.includes("--scripted");
    const haveKey = !!process.env.ANTHROPIC_API_KEY;

    if (forceScripted || !haveKey) {
      if (!haveKey && !forceScripted) {
        console.log("\x1b[33m[sirius]\x1b[0m ANTHROPIC_API_KEY not set — using deterministic scripted attacker.\n");
      }
      await runScripted();
      return;
    }

    // Genuine LLM agent; fall back to scripted on any runtime failure so the
    // live demo always completes.
    const { runAgent } = await import("./agent.js");
    try {
      await runAgent();
    } catch (e) {
      console.error(`\x1b[33m[sirius]\x1b[0m LLM agent failed (${e.message}); falling back to scripted attacker.\n`);
      await runScripted();
    }
    return;
  }

  console.error("usage: node src/index.js <c2|attack> [--scripted]");
  process.exitCode = 2;
}

main();
