# Demo Runbook: presenter script

A ~12-minute live walkthrough: new scenario → benign baseline → AI-driven intrusion →
flags captured → EDR correlation → reset. Everything runs in an isolated sandbox you
control. Shown for Kubernetes; for other builds see [platforms.md](platforms.md).

## Before the room joins (setup)

```bash
export ANTHROPIC_API_KEY=sk-ant-...      # omit to use the scripted attacker
REGISTRY=docker.io/chiangyaw ./scripts/deploy.sh    # generates a NEW scenario
kubectl -n sirius-bank port-forward svc/web 8080:80  # http://localhost:8080
```

Open `scenarios/<id>/answers.md` privately. It has the victim login and the flags.
Check that your EDR sensor is reporting from every node.

---

## Act 1: the mission (~1 min)

Show `scenarios/<id>/brief.md`:

- three flags: **user**, **root**, **db**
- drain the VIP
- exfiltrate the data

Talking point: *"Every deployment randomizes the credentials, the victim, the
privilege-escalation path and the flags. The attacker can't replay a known answer.
It has to work it out, like a real intrusion."*

## Act 2: the normal bank (~1 min)

- Log in as the VIP from `answers.md` and show the balance.
- Leave the dashboard open. It polls every few seconds, so the drain shows live.

## Act 3: the AI attacker (~4 min)

```bash
envsubst '${REGISTRY}' < deploy/k8s/sirius.yaml | kubectl -n sirius-bank apply -f -
kubectl -n sirius-bank logs -f job/sirius-attack
```

Narrate the labeled stages:

1. **Recon**, then **Spring4Shell** webshell
2. **Discovery** of an unknown host
3. **App DB creds** from config, then the **user flag** (no privilege needed)
4. **Drain the VIP**: flip to the browser and watch the balance hit $0
5. **Privilege escalation** via this scenario's path (sudo or SUID)
6. **Root flag + DBA creds**
7. **Lateral movement**: `COPY … FROM PROGRAM` runs code **on the db pod**, then the **db flag**
8. **Exfiltration** to the C2

## Act 4: score it (~1 min)

```bash
kubectl -n sirius-bank exec deploy/c2 -- curl -s localhost:9000/score
kubectl -n sirius-bank logs deploy/c2 | tail -n 40
```

## Act 5: the EDR caught it (~4 min, the point of the demo)

Walk through the **single correlated incident** in your console. Use
[kill-chain.md](kill-chain.md) as the checklist:

`.jsp` write → web server spawns a shell → config read → privilege escalation → **db
server spawns a shell** → outbound to the C2.

Emphasize the **cross-workload correlation** (api pod → db pod). If prevention is on,
show the stage where the attack was blocked: the scoreboard shows which flags were
never captured.

## Reset for the next run (~1 min)

```bash
./scripts/reset-demo.sh      # NEW scenario: new creds, victim, privesc, flags
```

---

### Troubleshooting

- **Webshell didn't come up:** the AccessLogValve write can lag; the exploit retries.
  Run `kubectl -n sirius-bank rollout restart deploy/api` and re-run the Job.
- **db pod CrashLoop "missing required env":** the `sirius-db` Secret is missing.
  Run `./scripts/k8s-scenario.sh <scenario-dir>`.
- **No root flag:** check that the Job logs show `vector=sudo` or `vector=suid`. If
  they show `none found`, the api image predates the scenario support; rebuild it.
- **No db flag:** lateral movement needs the DBA creds from the root step. Without
  privilege escalation there is no pivot (by design).
- **Flags not scored:** the C2 needs the `sirius-c2` Secret (flag hashes). Restart
  `deploy/c2` after loading it.
- **LLM agent errored:** it falls back to the scripted attacker automatically. To
  force scripted, set the Job args to `["attack","--scripted"]`.
- **NetworkPolicies blocking traffic:** only on enforcing CNIs. Keep DNS (port 53)
  egress open.
