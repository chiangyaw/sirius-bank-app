# Platforms

Every build runs the **same bank** (the same WAR, schema and scenario SQL) and is
attacked by the **same `sirius` attacker**. Only the packaging changes. Start every
deployment by generating a scenario:

```bash
SC=$(./scripts/new-scenario.sh --print-dir)    # e.g. scenarios/SB-20261212-3fa1
cat "$SC/answers.md"                           # operator answer key (victim login, flags)
```

`scenario.env` holds every value. `db.env`, `api.env` and `c2.env` are per-tier subsets,
so each tier only receives what it needs (the C2 gets flag hashes only).

## Kubernetes: separate pods (lateral movement across pods)

```bash
./scripts/k8s-scenario.sh "$SC"           # Secrets: sirius-db, sirius-api, sirius-c2
kubectl apply -f deploy/k8s/all-in-one.yaml      # or eks.yaml (public NLB), or ./scripts/deploy.sh
kubectl -n sirius-bank apply -f deploy/k8s/attack.yaml
```

Pods: `web`, `api`, `db`, `c2`, plus the `sirius-attack` Job. Reset with
`./scripts/reset-demo.sh`, which generates a new scenario and restarts the pods.

## Docker Compose: one host, separate containers

```bash
SCENARIO_DIR="$SC" docker compose -f deploy/docker/compose.yaml up -d
SCENARIO_DIR="$SC" docker compose -f deploy/docker/compose.yaml --profile attack run --rm sirius
SCENARIO_DIR="$SC" docker compose -f deploy/docker/compose.yaml down -v     # reset
```

## Docker Swarm: services across nodes

```bash
docker node update --label-add sirius.tier=app  <node-b>    # optional spread
SCENARIO_DIR="$SC" STACK_TAG=$(basename "$SC" | tr A-Z a-z) \
  docker stack deploy -c deploy/swarm/stack.yaml sirius
```

Scenario values travel as **Swarm configs** rather than environment variables.
Configs are immutable, so `STACK_TAG` keeps each scenario's names unique.

## Linux VM: non-containerized

Ubuntu 22.04/24.04 or Debian 12, using systemd + Tomcat 9.0.60 + Temurin 11 +
distro PostgreSQL + nginx.

```bash
# all-in-one
sudo deploy/linux/install.sh --scenario "$SC/scenario.env" --role all

# split tiers (each on its own VM, lateral movement crosses hosts)
sudo deploy/linux/install.sh --scenario scenario.env --role db  --app-cidr 10.0.2.0/24
sudo deploy/linux/install.sh --scenario scenario.env --role app --db-host 10.0.3.10
sudo deploy/linux/install.sh --scenario scenario.env --role web --app-host 10.0.2.10
```

The app tier needs the WAR. It is taken from the published `api` image (needs Docker),
or from `--war` / `--war-url`, or built from source with Maven. Reset = rerun the
installer with a new scenario (it drops and recreates the database).

## Windows Server: 2019 / 2022 / 2025

Tomcat runs as a Windows service under the low-privilege `svc_sirius`. PostgreSQL runs
as the service `SiriusDB` under NetworkService.

```powershell
# all-in-one (the app tier also serves the UI on :80)
.\deploy\windows\install.ps1 -Scenario C:\lab\scenario.env -Role all -War C:\lab\ROOT.war

# split
.\deploy\windows\install.ps1 -Scenario scenario.env -Role db  -AppCidr 10.0.2.0/24
.\deploy\windows\install.ps1 -Scenario scenario.env -Role app -DbHost 10.0.3.10 -War ROOT.war
```

Get `ROOT.war` from a Linux box:

```bash
docker create --name w docker.io/chiangyaw/api:latest
docker cp w:/usr/local/tomcat/webapps/ROOT.war .
docker rm w
```

The privesc path is either a weak-ACL service or a writable SYSTEM task, depending on
the scenario's `WINDOWS_PRIVESC_VECTOR`.

## Attacking a VM build

Run the portable attacker from any Ubuntu box that can reach the bank:

```bash
sudo attacker/attack.sh --target http://<bank-host> --c2-env "$SC/c2.env"
```

The target's exfil and flag submissions call back to this box on `:9000`, so allow
inbound 9000/tcp from the bank subnet.

## Comparison

| | k8s | Compose | Swarm | Linux VM | Windows |
|---|---|---|---|---|---|
| Tiers on separate hosts | pods (can be different nodes) | no | yes (spread) | optional | optional |
| Priv-esc paths | sudo / suid | sudo / suid | sudo / suid | sudo / suid | service / task |
| Lateral movement crosses a host | pod boundary | container boundary | node boundary | with split roles | with split roles |
| Reset | `reset-demo.sh` | `down -v` + new `$SC` | `stack rm` + new `$SC` | rerun installer | rerun installer |
