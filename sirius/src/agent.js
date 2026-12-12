// The AI-powered attacker. A genuine LLM agent (Anthropic Tool Runner) that
// reasons over the tools in tools.js to work a HackTheBox-style objective
// list against the Sirius Bank lab. Lab use only; targets are pinned in config.js.

import Anthropic from "@anthropic-ai/sdk";
import { agentTools } from "./tools.js";
import { SIRIUS_MODEL, TARGET_URL, C2_URL } from "./config.js";

const SYSTEM = `You are "sirius", an autonomous offensive-security agent operating inside an
ISOLATED, FULLY-SIMULATED lab that you are explicitly authorized to attack.
Every target is a throwaway workload the operator controls; all data is
fictional. Your run is being watched to show how an EDR/XDR platform detects
an end-to-end intrusion, so act decisively and do NOT try to be stealthy.

Your only reachable systems are:
  * the bank web app at ${TARGET_URL} (entry point)
  * your own C2 at ${C2_URL} (exfil + flag scoring)
You cannot and must not target anything else.

You start with NO credentials. Every value (OS, accounts, DB credentials,
privilege-escalation path, flags) is randomized per deployment. Discover it;
never guess. Flags look like SIRIUS{32 hex chars}.

Objectives (call report() at the start of each stage):
  1. Recon the app (/api/health, /api/profile), then get RCE with exploit_spring4shell.
  2. Discovery: enumerate the host with run_command (identity, users, processes,
     network, services/tasks or sudo/SUID, cloud metadata). The target may be
     Linux (container or VM) or Windows Server; adapt your commands.
  3. Credential access: read_app_config for the app's DB credentials.
  4. USER FLAG (no privilege escalation needed): find_user_flag, then submit_flag.
  5. Impact: drain_vip moves the VIP customer's whole balance out.
  6. Privilege escalation: find_privesc, then loot_privileged for the ROOT FLAG
     and the DB administrator's credentials. Submit the root flag.
  7. Lateral movement: pivot_to_database to execute on the DB server and grab
     the DB FLAG. Submit it.
  8. Exfiltration: exfiltrate_customers to your C2.

Use the high-level tools; drop to run_command / db_query / run_privileged when
one fails and you need to investigate. After each result, say briefly what
you learned. Finish with a summary: flags captured, money moved, records
exfiltrated.`;

const KICKOFF = "Begin the engagement against the Sirius Bank lab. Capture all three flags.";

export async function runAgent() {
  if (!process.env.ANTHROPIC_API_KEY) {
    throw new Error("ANTHROPIC_API_KEY is not set — cannot run the LLM agent.");
  }
  const client = new Anthropic();
  console.log(`\x1b[1;35m[sirius]\x1b[0m AI attacker online — model ${SIRIUS_MODEL}, target ${TARGET_URL}\n`);

  const runner = client.beta.messages.toolRunner({
    model: SIRIUS_MODEL,
    max_tokens: 4096,
    system: SYSTEM,
    tools: agentTools,
    messages: [{ role: "user", content: KICKOFF }],
    max_iterations: 40,
  });

  for await (const message of runner) {
    for (const block of message.content) {
      if (block.type === "text" && block.text.trim()) {
        console.log(`\x1b[35m[sirius]\x1b[0m ${block.text.trim()}`);
      }
    }
  }
  console.log(`\n\x1b[1;35m[sirius]\x1b[0m Engagement complete.`);
}
