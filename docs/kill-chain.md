# Kill Chain: MITRE ATT&CK mapping and sensor signals

This is the sequence the `sirius` attacker executes (the LLM and `--scripted` modes
follow the same chain). For each stage it lists the artifact left behind and what an
EDR/XDR sensor should observe on Linux and on Windows. The attack is deliberately
**loud, not evasive**: the point is for the sensor to catch every stage and correlate
them into one incident.

Actors:
- 👤 **VIP customer**: the victim, picked at random per scenario
- 🤖 **`sirius`**: the attacker, in the external segment
- 🛡️ **your EDR / XDR**

| # | Stage | MITRE | What `sirius` does | Linux signal | Windows signal |
|---|-------|-------|--------------------|--------------|----------------|
| 0 | Baseline | none | VIP logs in via the web UI | normal web → api → db traffic | same |
| 1 | Recon | T1595 | `GET /api/health`, `/api/profile` | inbound HTTP from an unusual source | same |
| 2 | Initial access | **T1190** | Spring4Shell (CVE-2022-22965): `class.module.classLoader…pipeline.first.*` params reconfigure Tomcat's AccessLogValve to write `shell.jsp` into `webapps/ROOT/` | `java` writes a `.jsp` into the web root | `java.exe` writes a `.jsp` into the web root |
| 3 | Execution | **T1059.004 / .001 / .003** | webshell runs commands; a clean second webshell `shell-x.jsp` is planted | `java` → `sh` | `java.exe` → `cmd.exe` / `powershell.exe -EncodedCommand` |
| 4 | Discovery | T1082, T1033, T1057, T1016, T1007, T1552.005 | users, processes, network, sudo/SUID or services/tasks, cloud IMDS | enumeration burst under `tomcat` | `whoami /all`, `systeminfo`, service/task enumeration under `svc_sirius` |
| 5 | Credential access | **T1552.001** | read `<catalina.base>/conf/sirius-bank.properties` (app DB creds) | config read by a shell child of Tomcat | same |
| 6 | **User flag** | T1213 | `SELECT … FROM secure_messages` as the app role | `psql` spawned by the web tier | `psql.exe` spawned by the web tier |
| 7 | Impact | **T1565.001** | `UPDATE customers SET balance=0` for the VIP | DB write from the web tier; the UI shows $0 live | same |
| 8 | Privilege escalation | **T1548.003** (sudo) / **T1548.001** (SUID) / **T1543.003** (service) / **T1053.005** (task) | the scenario's one planted path | `sudo find -exec` or SUID `backup -p`: uid→0 | `sc.exe config SiriusBackup binPath=` + start, or edit of a SYSTEM task script: SYSTEM process with a web-service-account ancestry |
| 9 | **Root flag** + DBA creds | T1552.001 | read `root.txt` + `.pgpass` / `pgpass.conf` | root reads `/root/*` | SYSTEM reads `C:\ProgramData\SiriusBank\secure\*` |
| 10 | Lateral movement | **T1210, T1059** | DB superuser runs `COPY … FROM PROGRAM` on the **database server** | `postgres` → `sh` on the db host or pod | `postgres.exe` → `cmd.exe` on the db host |
| 11 | **DB flag** | T1005 | read `db-flag.txt` on the db host | file read by the `postgres` user | file read by NetworkService |
| 12 | Collection + exfiltration | **T1005, T1041** | dump `customers`, POST to `C2_URL/exfil` | `curl` outbound from the app server | `powershell` `Invoke-RestMethod` outbound |

## Why the exploit actually works (not simulated)

- **Vulnerable stack by design:** Spring MVC **5.3.17** WAR on **standalone Tomcat
  9.0.60 / JDK 11**. That meets every precondition for CVE-2022-22965: WAR deployment,
  non-embedded Tomcat, JDK 9+, Spring < 5.3.18. All builds use the same stack, on
  Linux and Windows.
- **Bindable POJO surface:** `ProfileController#updateProfile(CustomerForm)` binds
  request params onto a bean.
- **Writable web root:** the Tomcat service account owns `webapps/ROOT/`.
- **Least-privilege DB role + root-only DBA creds:** this is what makes lateral
  movement a real second hop rather than a shortcut.
- **One randomized privesc path per scenario** (see `answers.md`):

  | Vector | OS | Mechanism |
  |--------|----|-----------|
  | `sudo` | Linux | `tomcat ALL=(root) NOPASSWD: /usr/bin/find` (GTFOBins `find -exec`) |
  | `suid` | Linux | `/usr/local/bin/backup` is a SUID-root copy of bash (`backup -p`) |
  | `service` | Windows | `SiriusBackup` runs as LocalSystem; Authenticated Users have `SERVICE_CHANGE_CONFIG` + `START` |
  | `task` | Windows | SYSTEM task `SiriusMaintenance` runs `maintenance.ps1` every minute; Users can modify it |

## The correlated incident

Each event is suspicious on its own; together they are unmistakable. A good platform
should link them into **one** incident:

`.jsp` write → web server spawns a shell → config read → web-tier DB access → privilege
escalation → protected file read → **DB server spawns a shell** → outbound transfer to
the C2.

On multi-tier builds the incident spans **two hosts or pods** (app and db) plus the
external C2. Showing that cross-host stitching is the main value of the lab.
