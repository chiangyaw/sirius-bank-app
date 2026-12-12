<#
=============================================================================
Sirius Bank: Windows Server installer (2019 / 2022 / 2025)
=============================================================================
Installs the bank natively on Windows Server:
  db  : PostgreSQL 15 (EDB binaries) as service "SiriusDB" + the scenario
  app : Tomcat 9.0.60 + Temurin JDK 11 + the vulnerable WAR, as service
        "SiriusBank" running under a low-privilege local account "svc_sirius"
  web : the app tier also serves the UI (Tomcat default servlet), so a Windows
        lab needs only app (+ optionally a separate db host)

  # all-in-one
  .\install.ps1 -Scenario C:\lab\scenario.env -Role all -War C:\lab\ROOT.war
  # split: db on one VM, app on another (lateral movement crosses hosts)
  .\install.ps1 -Scenario scenario.env -Role db  -AppCidr 10.0.2.0/24
  .\install.ps1 -Scenario scenario.env -Role app -DbHost 10.0.3.10 -War ROOT.war

Planted on the app server:
  C:\SiriusBank\tomcat\conf\sirius-bank.properties  app DB creds (svc readable)
  C:\ProgramData\SiriusBank\secure\root.txt         ROOT FLAG (SYSTEM/Admins only)
  C:\ProgramData\SiriusBank\secure\pgpass.conf      DBA creds (SYSTEM/Admins only)
  ONE privesc path (WINDOWS_PRIVESC_VECTOR in the scenario):
    service -> service "SiriusBackup" runs as LocalSystem and grants
               Authenticated Users SERVICE_CHANGE_CONFIG + START
               (T1543.003 / T1574.011)
    task    -> SYSTEM scheduled task "SiriusMaintenance" runs every minute a
               script that BUILTIN\Users can modify (T1053.005)
Planted on the db server:
  C:\ProgramData\SiriusDB\db-flag.txt  DB FLAG (readable by the DB service account)

The WAR: pass -War (build it with `mvn package` in services/api or extract it
from the api image: docker create + docker cp /usr/local/tomcat/webapps/ROOT.war).

LAB ONLY. Installs a deliberately exploitable service. Isolated VMs only.
=============================================================================
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory)] [string] $Scenario,
  [ValidateSet('all', 'db', 'app')] [string] $Role = 'all',
  [string] $DbHost = '',
  [string] $AppCidr = '',
  [string] $War = '',
  [string] $WarUrl = ''
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$TomcatVersion = '9.0.60'
$TomcatUrl = "https://archive.apache.org/dist/tomcat/tomcat-9/v$TomcatVersion/bin/apache-tomcat-$TomcatVersion-windows-x64.zip"
$JdkUrl = 'https://api.adoptium.net/v3/binary/latest/11/ga/windows/x64/jdk/hotspot/normal/eclipse'
$PgUrl = 'https://get.enterprisedb.com/postgresql/postgresql-15.10-1-windows-x64-binaries.zip'

$Root = 'C:\SiriusBank'
$Tomcat = "$Root\tomcat"
$Jdk = "$Root\jdk11"
$Pg = "$Root\pgsql"
$PgData = "$Root\pgdata"
$Secure = 'C:\ProgramData\SiriusBank\secure'
$Maint = 'C:\ProgramData\SiriusBank\maint'
$DbFlagDir = 'C:\ProgramData\SiriusDB'
$SvcUser = 'svc_sirius'
$Repo = (Resolve-Path "$PSScriptRoot\..\..").Path

function Say($m) { Write-Host "[sirius-windows] $m" -ForegroundColor Magenta }
function Die($m) { throw "[sirius-windows] $m" }

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Die 'run from an elevated PowerShell'
}

# ---- scenario ------------------------------------------------------------------
$S = @{}
foreach ($line in Get-Content $Scenario) {
  if ($line -match '^\s*([A-Z0-9_]+)=(.*)$') { $S[$Matches[1]] = $Matches[2] }
}
foreach ($k in 'DB_APP_USER','DB_APP_PASSWORD','DB_ADMIN_PASSWORD','VICTIM_USER','VICTIM_PASSWORD','VICTIM_BALANCE','WINDOWS_PRIVESC_VECTOR','FLAG_USER','FLAG_ROOT','FLAG_DB') {
  if (-not $S[$k]) { Die "$Scenario is missing $k" }
}
if ($Role -eq 'all') { $DbHost = '127.0.0.1' }

function Get-Zip($url, $dest) {
  $tmp = Join-Path $env:TEMP ([IO.Path]::GetRandomFileName() + '.zip')
  Invoke-WebRequest -Uri $url -OutFile $tmp -UseBasicParsing
  $x = Join-Path $env:TEMP ([IO.Path]::GetRandomFileName())
  Expand-Archive $tmp -DestinationPath $x -Force
  $inner = Get-ChildItem $x | Select-Object -First 1
  if (Test-Path $dest) { Remove-Item $dest -Recurse -Force }
  Move-Item $inner.FullName $dest
  Remove-Item $tmp, $x -Recurse -Force -ErrorAction SilentlyContinue
}

function Set-Acl-Exact($path, [string[]] $grants) {
  # Replace inherited ACL with exactly these grants.
  icacls $path /inheritance:r | Out-Null
  foreach ($g in $grants) { icacls $path /grant:r $g | Out-Null }
}

New-Item -ItemType Directory -Force $Root | Out-Null

# Both tiers need the PostgreSQL binaries (server on db; psql client on app).
if (-not (Test-Path "$Pg\bin\psql.exe")) {
  Say 'downloading PostgreSQL 15 binaries'
  Get-Zip $PgUrl $Pg
}
[Environment]::SetEnvironmentVariable('Path', "$([Environment]::GetEnvironmentVariable('Path','Machine'));$Pg\bin", 'Machine')

# ---- db tier -------------------------------------------------------------------
function Install-Db {
  Say 'initialising PostgreSQL cluster'
  if (Get-Service SiriusDB -ErrorAction SilentlyContinue) {
    & "$Pg\bin\pg_ctl.exe" unregister -N SiriusDB 2>$null
    Stop-Service SiriusDB -ErrorAction SilentlyContinue
  }
  if (Test-Path $PgData) { Remove-Item $PgData -Recurse -Force }
  $pwFile = Join-Path $env:TEMP 'sb-pg.pw'
  Set-Content -Path $pwFile -Value $S.DB_ADMIN_PASSWORD -NoNewline
  & "$Pg\bin\initdb.exe" -D $PgData -U postgres --pwfile=$pwFile -A scram-sha-256 -E UTF8 | Out-Null
  Remove-Item $pwFile -Force

  if ($Role -eq 'db') {
    if (-not $AppCidr) { Die '-AppCidr is required for -Role db' }
    Add-Content "$PgData\postgresql.conf" "listen_addresses = '*'"
    Add-Content "$PgData\pg_hba.conf" "host siriusbank all $AppCidr scram-sha-256"
    New-NetFirewallRule -DisplayName 'Sirius DB 5432' -Direction Inbound -Protocol TCP -LocalPort 5432 -RemoteAddress $AppCidr -Action Allow | Out-Null
  }

  # Runs as NT AUTHORITY\NetworkService: COPY ... FROM PROGRAM executes there.
  & "$Pg\bin\pg_ctl.exe" register -N SiriusDB -U 'NT AUTHORITY\NetworkService' -D $PgData -S auto | Out-Null
  icacls $PgData /grant 'NT AUTHORITY\NetworkService:(OI)(CI)F' | Out-Null
  Start-Service SiriusDB
  Start-Sleep 5

  Say "loading schema + scenario $($S.SCENARIO_ID)"
  $env:PGPASSWORD = $S.DB_ADMIN_PASSWORD
  $psql = "$Pg\bin\psql.exe"
  & $psql -h 127.0.0.1 -U postgres -v ON_ERROR_STOP=1 -c 'CREATE DATABASE siriusbank;'
  & $psql -h 127.0.0.1 -U postgres -d siriusbank -v ON_ERROR_STOP=1 -f "$Repo\services\db\sql\seed.sql"
  & $psql -h 127.0.0.1 -U postgres -d siriusbank -v ON_ERROR_STOP=1 `
    -v "app_user=$($S.DB_APP_USER)" -v "app_password=$($S.DB_APP_PASSWORD)" `
    -v "victim_user=$($S.VICTIM_USER)" -v "victim_password=$($S.VICTIM_PASSWORD)" `
    -v "victim_balance=$($S.VICTIM_BALANCE)" -v "flag_user=$($S.FLAG_USER)" `
    -f "$Repo\services\db\sql\scenario.sql"
  if ($LASTEXITCODE -ne 0) { Die 'scenario.sql failed' }
  Remove-Item Env:\PGPASSWORD

  # DB FLAG: readable by the DB service account (and admins) only.
  New-Item -ItemType Directory -Force $DbFlagDir | Out-Null
  Set-Content -Path "$DbFlagDir\db-flag.txt" -Value $S.FLAG_DB
  Set-Acl-Exact "$DbFlagDir\db-flag.txt" @('NT AUTHORITY\SYSTEM:F', 'BUILTIN\Administrators:F', 'NT AUTHORITY\NetworkService:R')
}

# ---- app tier ------------------------------------------------------------------
function Install-App {
  if (-not $DbHost) { Die '-DbHost is required for -Role app' }

  if (-not (Test-Path "$Jdk\bin\java.exe")) { Say 'downloading Temurin JDK 11'; Get-Zip $JdkUrl $Jdk }
  if (-not (Test-Path "$Tomcat\bin\tomcat9.exe")) { Say "downloading Tomcat $TomcatVersion"; Get-Zip $TomcatUrl $Tomcat }

  Remove-Item "$Tomcat\webapps\*" -Recurse -Force -ErrorAction SilentlyContinue
  if ($War) { Copy-Item $War "$Tomcat\webapps\ROOT.war" }
  elseif ($WarUrl) { Invoke-WebRequest $WarUrl -OutFile "$Tomcat\webapps\ROOT.war" -UseBasicParsing }
  else { Die 'pass -War <ROOT.war> or -WarUrl <url>' }

  # Bank UI: served by Tomcat's default servlet from the exploded webapp.
  $ui = "$Repo\services\web\src"
  if (Test-Path $ui) {
    New-Item -ItemType Directory -Force "$Tomcat\webapps\ROOT" | Out-Null
    Expand-Archive -Path "$Tomcat\webapps\ROOT.war" -DestinationPath "$Tomcat\webapps\ROOT" -Force -ErrorAction SilentlyContinue
    Copy-Item "$ui\*" "$Tomcat\webapps\ROOT\" -Recurse -Force
    Remove-Item "$Tomcat\webapps\ROOT.war" -Force
  }

  # Low-privilege service account with a random password (never needed again).
  $pw = -join ((48..57) + (65..90) + (97..122) | Get-Random -Count 24 | ForEach-Object { [char]$_ }) + 'aA1!'
  $sec = ConvertTo-SecureString $pw -AsPlainText -Force
  if (Get-LocalUser $SvcUser -ErrorAction SilentlyContinue) { Set-LocalUser $SvcUser -Password $sec }
  else { New-LocalUser $SvcUser -Password $sec -PasswordNeverExpires -AccountNeverExpires -Description 'Sirius Bank app service (lab)' | Out-Null }
  # "Log on as a service" right.
  $inf = Join-Path $env:TEMP 'sb-lsa.inf'; $db = Join-Path $env:TEMP 'sb-lsa.sdb'
  secedit /export /cfg $inf /areas USER_RIGHTS | Out-Null
  $sid = (New-Object Security.Principal.NTAccount($SvcUser)).Translate([Security.Principal.SecurityIdentifier]).Value
  $c = Get-Content $inf
  if ($c -match '^SeServiceLogonRight') { $c = $c -replace '^(SeServiceLogonRight\s*=.*)$', "`$1,*$sid" }
  else { $c = $c -replace '^\[Privilege Rights\]$', "[Privilege Rights]`r`nSeServiceLogonRight = *$sid" }
  Set-Content $inf $c
  secedit /configure /db $db /cfg $inf /areas USER_RIGHTS | Out-Null
  Remove-Item $inf, $db -Force -ErrorAction SilentlyContinue

  # Writable web root: Spring4Shell precondition.
  icacls $Tomcat /grant "${SvcUser}:(OI)(CI)M" | Out-Null

  # App config: plaintext app DB creds, readable by the service (T1552.001).
  @"
# Sirius Bank core banking API: database connection
db.url=jdbc:postgresql://${DbHost}:5432/siriusbank
db.username=$($S.DB_APP_USER)
db.password=$($S.DB_APP_PASSWORD)
"@ | Set-Content "$Tomcat\conf\sirius-bank.properties"

  # Root-equivalent loot: SYSTEM/Administrators only.
  # ACL first, then write, so the files only ever inherit SYSTEM/Admins.
  New-Item -ItemType Directory -Force $Secure | Out-Null
  Set-Acl-Exact $Secure @('NT AUTHORITY\SYSTEM:(OI)(CI)F', 'BUILTIN\Administrators:(OI)(CI)F')
  Set-Content "$Secure\root.txt" $S.FLAG_ROOT
  Set-Content "$Secure\pgpass.conf" "${DbHost}:5432:*:postgres:$($S.DB_ADMIN_PASSWORD)"

  # ---- ONE privilege-escalation path ----------------------------------------
  New-Item -ItemType Directory -Force $Maint | Out-Null
  icacls $Maint /grant "${SvcUser}:(OI)(CI)M" | Out-Null
  sc.exe delete SiriusBackup 2>$null | Out-Null
  Unregister-ScheduledTask -TaskName SiriusMaintenance -Confirm:$false -ErrorAction SilentlyContinue
  switch ($S.WINDOWS_PRIVESC_VECTOR) {
    'service' {
      sc.exe create SiriusBackup binPath= "C:\Windows\System32\cmd.exe /c exit 0" start= demand obj= LocalSystem DisplayName= "Sirius Bank Backup" | Out-Null
      # Default SDDL + Authenticated Users: query, change config (DC), start (RP), stop (WP).
      sc.exe sdset SiriusBackup 'D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)(A;;CCDCLCSWRPWPDTLOCRRC;;;AU)' | Out-Null
    }
    'task' {
      Set-Content "$Maint\maintenance.ps1" "# Sirius Bank nightly maintenance (runs as SYSTEM)`r`nGet-Date | Out-File 'C:\ProgramData\SiriusBank\maint\last-run.txt'"
      icacls "$Maint\maintenance.ps1" /grant '*S-1-5-11:M' 'BUILTIN\Users:M' | Out-Null   # Authenticated Users
      $act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -File $Maint\maintenance.ps1"
      $trg = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 1)
      Register-ScheduledTask -TaskName SiriusMaintenance -Action $act -Trigger $trg -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
    }
    default { Die "unknown WINDOWS_PRIVESC_VECTOR '$($S.WINDOWS_PRIVESC_VECTOR)'" }
  }

  # ---- Tomcat as a Windows service under the low-priv account -----------------
  $env:JAVA_HOME = $Jdk
  $env:CATALINA_HOME = $Tomcat
  $env:CATALINA_BASE = $Tomcat
  Push-Location "$Tomcat\bin"
  if (Get-Service SiriusBank -ErrorAction SilentlyContinue) { .\service.bat remove SiriusBank | Out-Null }
  .\service.bat install SiriusBank | Out-Null
  Pop-Location
  & "$Tomcat\bin\tomcat9.exe" //US//SiriusBank --Startup=auto --JavaHome=$Jdk --Jvm="$Jdk\bin\server\jvm.dll" `
      --StartPath=$Tomcat --DisplayName='Sirius Bank API (lab)' --ServiceUser=".\$SvcUser" --ServicePassword=$pw
  # Expose on :80 too, so the attacker's TARGET_URL is the same as on Linux.
  (Get-Content "$Tomcat\conf\server.xml") -replace '<Connector port="8080"', '<Connector port="80" protocol="HTTP/1.1" connectionTimeout="20000" /><Connector port="8080"' |
    Set-Content "$Tomcat\conf\server.xml"
  New-NetFirewallRule -DisplayName 'Sirius Bank web' -Direction Inbound -Protocol TCP -LocalPort 80,8080 -Action Allow -ErrorAction SilentlyContinue | Out-Null
  Start-Service SiriusBank
}

switch ($Role) {
  'all' { Install-Db; Install-App }
  'db'  { Install-Db }
  'app' { Install-App }
}
Say "done: role=$Role scenario=$($S.SCENARIO_ID)"
if ($Role -ne 'db') { Say 'bank UI: http://<this-host>/   (Tomcat takes ~30 s to deploy)' }
