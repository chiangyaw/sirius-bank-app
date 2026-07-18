# Cortex Integration

Where to put the Palo Alto Cortex sensors so they observe the whole kill chain,
and what each should light up on. This lab is sensor-agnostic — it emits the raw
behaviors; these notes map them to Cortex XDR (endpoint/runtime) and Cortex Cloud
(CNAPP).

> All of this runs in an isolated demo cluster you control. Never expose it to
> the internet.

## 1. Cortex XDR agent — runtime / endpoint

Install the **Cortex XDR agent on every Kubernetes node** (as a DaemonSet, or
baked into the node image), so it sees the container processes for the `api`,
`db`, and `c2` pods. Node-level placement is what lets it observe:

| Kill-chain stage | XDR detection surface |
|------------------|-----------------------|
| 2 — Spring4Shell webshell drop | File create: a `.jsp` written into Tomcat's web root by the `java` process |
| 3 — Webshell execution | Process tree: `java` (Tomcat) → `sh` → `id`/`psql`/`curl` (web server spawning shells) |
| 4 — Credential access | Sensitive file read of `application.properties` by the web process |
| 5 — Account drain | `psql` child process performing a DB write from the web tier |
| 6 — Privilege escalation | uid→0 transition: `sudo`/SUID under the Tomcat process tree |
| 7 — Collection | Bulk `psql` read of the `customers` table by a root process |
| 8 — Exfiltration | `curl` making an outbound connection from the `api` container to `c2` |

Enable behavioral threat protection / analytics so the process-lineage and
"web-server-spawns-shell" analytics BIOCs fire, not just file/hash rules.

## 2. Cortex Cloud — CNAPP (posture + runtime)

- **Registry / CI image scanning:** scan the four images before deploy. The `api`
  image should flag **CVE-2022-22965 (Spring4Shell)** in Spring 5.3.17 and the
  pinned Tomcat 9.0.60, plus hardcoded credentials in the WAR — surfacing the
  vulnerability *before* it's exploited (shift-left).
- **Runtime defender (agent/DaemonSet):** the container-runtime equivalent of the
  XDR signals above — webshell file drop, shell spawns, uid change, and the
  cross-segment egress to `c2`.
- **Posture / IaC:** the manifests intentionally model bad posture — plaintext
  DB creds in env, an over-permissive workload that escalates to root, and an
  allowed `api → c2` egress path. Cortex Cloud should flag the segmentation and
  secrets-handling posture issues.

## 3. Network segmentation

`deploy/k8s/networkpolicy.yaml` labels workloads `segment: frontend|backend|
external` and encodes the intended flows (web→api, api→db, and the deliberately
allowed api→c2 exfil path). NetworkPolicy is enforced only by a policy-capable
CNI (Calico/Cilium) — install one on the demo cluster so the `api → c2`
exfiltration reads as a real cross-segment egress event for Cortex to correlate.
(kind's default CNI won't enforce it; the demo still runs, you just lose enforced
segmentation.)

## 4. The payoff to show

Drive the attack (`sirius-attack` Job), then open the Cortex console and show the
**single correlated incident** stitching endpoint + cloud signals across the
`api`, `db`, and `c2` workloads into one attacker timeline — initial access →
RCE → credential theft → financial impact → privilege escalation → PII
collection → exfiltration. That end-to-end correlation, from an AI-driven
attack, is the demo's thesis.
