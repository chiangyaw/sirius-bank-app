# Sensor Integration (any EDR / XDR / CNAPP)

Where to place your security sensors so they see the whole kill chain, and what
each one should alert on. The lab is **vendor-neutral**: it produces the raw
behaviors, and any endpoint, runtime or cloud-posture product can be measured
against them. Examples: CrowdStrike Falcon, Microsoft Defender for Endpoint,
SentinelOne, Palo Alto Cortex, Trend Vision One, Elastic, Wazuh, Falco.

> All of this runs in an isolated sandbox you control. Never expose it to the internet.

## 1. Endpoint / runtime sensor (EDR)

| Build | Where the sensor goes |
|-------|-----------------------|
| Kubernetes | node sensor or DaemonSet on **every node**, so it sees `api`, `db` and `c2` container processes |
| Docker / Swarm | host sensor on every Docker host / swarm node |
| Linux VM | sensor on the app VM **and** the db VM (and the web VM if split) |
| Windows Server | sensor on the app server **and** the db server |

What a well-tuned sensor should flag:

| Stage | Detection surface |
|-------|-------------------|
| Webshell drop | Tomcat (`java`/`java.exe`) creates a `.jsp` in its web root |
| Webshell execution | web server spawns `sh` / `cmd.exe` / `powershell.exe` (often `-EncodedCommand`) |
| Discovery | burst of enumeration commands from a service account |
| Credential access | config / credential files read by a shell under the web server |
| Data manipulation | `psql` from the web tier updating balances |
| Privilege escalation | Linux: `sudo find -exec`, SUID shell, uid→0. Windows: `sc.exe config … binPath=` on a service, writes to a SYSTEM task's script, a SYSTEM process descended from the web account's actions |
| Lateral movement | **database server process spawns a shell** (`postgres` → `sh`, `postgres.exe` → `cmd.exe`) |
| Exfiltration | outbound HTTP POST of bulk data from the app server to an external host |

Turn on behavioral / IOA-style protection, not only file and hash rules. Most stages
use legitimate binaries and are only visible through process lineage.

**Detect vs prevent:** run once in detect-only mode to see the full chain, then again
with prevention enabled to show where the sensor stops it.

## 2. Image / IaC scanning (CNAPP, shift-left)

- **Images:** scan the four images. The `api` image should flag **CVE-2022-22965**
  (Spring 5.3.17) and the outdated Tomcat 9.0.60 *before* deploy.
- **Posture:** the manifests model bad posture on purpose:
  - a root entrypoint that drops privileges
  - the allowed `api → c2` egress
  - a writable web root
  - the DB reachable from the web tier

## 3. Network segmentation

- **Kubernetes:** [`deploy/k8s/networkpolicy.yaml`](../deploy/k8s/networkpolicy.yaml)
  labels workloads `segment: frontend|backend|external` and allows web→api, api→db,
  and the deliberate api→c2 exfil path. These are enforced only with a policy-capable
  CNI (Calico/Cilium).
- **Docker / Swarm:** three networks model the same segments.
- **VMs:** put tiers in separate subnets and allow only web→app:8080, app→db:5432,
  and app→C2.

## 4. The payoff

Run the attack, then open the console and find **one correlated incident** that
covers:

initial access → RCE → credential theft → financial impact → privilege escalation →
**lateral movement to the database server** → exfiltration.

On multi-tier builds the incident should stitch together two hosts or pods. Compare
the alerts against the scenario's `answers.md` and the C2 scoreboard to score the
sensor: which stages were detected, and which were blocked.
