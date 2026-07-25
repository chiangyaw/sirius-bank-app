#Requires -RunAsAdministrator
<#
=============================================================================
 Sirius Bank - BANK VM bootstrap for WINDOWS SERVER (non-containerized).
=============================================================================
 Stands up the whole bank (web + api + db) natively on ONE Windows Server
 2019/2022 box, no Docker/Kubernetes. Windows analog of deploy/vm/bank/install.sh
 - reproduces the exact deliberately-vulnerable stack so an endpoint/XDR agent
 (e.g. Cortex XDR) can detect the SAME kill chain on Windows:

   * PostgreSQL 15          customer PII + balances (crown jewels)
   * Tomcat 9.0.60 / JDK 11 standalone service, ROOT.war -> Spring4Shell exploitable,
                            RUN AS the low-privilege 'svc_tomcat' account
   * nginx (Windows)        static UI + reverse proxy (/api and *.jsp -> Tomcat)
   * privesc foothold       misconfigured LocalSystem service 'SiriusBackup' whose
                            DACL lets svc_tomcat reconfigure + start it -> SYSTEM

 Run from the REPO ROOT on the bank box, in an elevated PowerShell:
   powershell -ExecutionPolicy Bypass -File deploy\vm-windows\bank\install.ps1

 Idempotent: safe to re-run. DEMO ONLY - intentionally vulnerable, fake data,
 weak creds by design. Never expose to the internet.
=============================================================================
#>
# NOTE: Windows Server ships Windows PowerShell 5.1 (no `? :` ternary, no `??`).
# Env-overridable defaults therefore use `$(if(...){...}else{...})`, which 5.1
# supports. TomcatVersion must stay < 9.0.62 for Spring4Shell to work.
[CmdletBinding()]
param(
  [string]$TomcatVersion   = $(if ($env:TOMCAT_VERSION)   { $env:TOMCAT_VERSION }   else { "9.0.60" }),
  [string]$CatalinaHome    = $(if ($env:CATALINA_HOME)    { $env:CATALINA_HOME }    else { "C:\tomcat" }),  # sirius hardcodes this path
  [string]$JdkVersion      = $(if ($env:JDK_VERSION)      { $env:JDK_VERSION }      else { "11" }),
  [string]$MavenVersion    = $(if ($env:MAVEN_VERSION)    { $env:MAVEN_VERSION }    else { "3.9.9" }),
  [string]$PgVersion       = $(if ($env:PG_VERSION)       { $env:PG_VERSION }       else { "15" }),
  [string]$PgInstallerVer  = $(if ($env:PG_INSTALLER_VER) { $env:PG_INSTALLER_VER } else { "15.8-1" }),      # EDB installer build
  [string]$NginxVersion    = $(if ($env:NGINX_VERSION)    { $env:NGINX_VERSION }    else { "1.26.2" }),
  [string]$NssmVersion     = $(if ($env:NSSM_VERSION)     { $env:NSSM_VERSION }     else { "2.24" }),
  [string]$DbName          = $(if ($env:DB_NAME)          { $env:DB_NAME }          else { "siriusbank" }),
  [string]$DbUser          = $(if ($env:DB_USER)          { $env:DB_USER }          else { "bankapp" }),
  [string]$DbPassword      = $(if ($env:DB_PASSWORD)      { $env:DB_PASSWORD }      else { "SuperSecretDbPass!2024" }),
  [string]$PgSuperPass     = $(if ($env:PG_SUPERPASS)     { $env:PG_SUPERPASS }     else { "Postgr3sAdmin!2024" }),
  # Password for the low-priv Windows service account that runs Tomcat. Weak by
  # design (demo); the point is that compromising this account is NOT the win -
  # escalating from it to SYSTEM via the SiriusBackup foothold is.
  [string]$SvcTomcatPass   = $(if ($env:SVC_TOMCAT_PASS)  { $env:SVC_TOMCAT_PASS }  else { "TomcatSvc!2024" })
)

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

# ---- resolve repo root (script lives in deploy\vm-windows\bank) --------------
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot  = (Resolve-Path (Join-Path $ScriptDir "..\..\..")).Path

$JdkHome    = "C:\jdk"
$MavenHome  = "C:\maven"
$NginxHome  = "C:\nginx"
$PgHome     = "C:\Program Files\PostgreSQL\$PgVersion"
$PgBin      = Join-Path $PgHome "bin"
$SvcTomcat  = "svc_tomcat"
$DlDir      = Join-Path $env:TEMP "sirius-dl"
New-Item -ItemType Directory -Force -Path $DlDir | Out-Null

function Say  ($m) { Write-Host "[bank-install] $m" -ForegroundColor Magenta }
function Warn ($m) { Write-Host "[bank-install] WARN: $m" -ForegroundColor Yellow }

# Download a URL to a local file (skip if already present & non-empty).
function Get-File ($Url, $OutFile) {
  if ((Test-Path $OutFile) -and ((Get-Item $OutFile).Length -gt 0)) {
    Say "  cached: $(Split-Path -Leaf $OutFile)"; return
  }
  Say "  downloading $Url"
  Invoke-WebRequest -Uri $Url -OutFile $OutFile -UseBasicParsing
}

# Prepend a dir to the MACHINE PATH once (so services launched afterwards inherit
# it). Also updates the current process PATH so the rest of this script can use it.
function Add-MachinePath ($Dir) {
  $cur = [Environment]::GetEnvironmentVariable("Path", "Machine")
  if ($cur -notlike "*$Dir*") {
    [Environment]::SetEnvironmentVariable("Path", "$Dir;$cur", "Machine")
    Say "  added to machine PATH: $Dir"
  }
  if ($env:Path -notlike "*$Dir*") { $env:Path = "$Dir;$env:Path" }
}

# Grant "Log on as a service" (SeServiceLogonRight) to an account via secedit.
function Grant-LogonAsService ($Account) {
  # $Account is a bare local username; resolve its SID via the machine account DB.
  $sid = (New-Object System.Security.Principal.NTAccount($env:COMPUTERNAME, $Account)).Translate(
           [System.Security.Principal.SecurityIdentifier]).Value
  $inf = Join-Path $DlDir "secpol.inf"
  $db  = Join-Path $DlDir "secpol.sdb"
  secedit /export /cfg $inf /areas USER_RIGHTS | Out-Null
  $content = Get-Content $inf
  $line = $content | Where-Object { $_ -match "^SeServiceLogonRight" }
  if ($line -and ($line -notlike "*$sid*")) {
    $content = $content -replace "^SeServiceLogonRight.*", "$line,*$sid"
  } elseif (-not $line) {
    $content = $content -replace "\[Privilege Rights\]", "[Privilege Rights]`r`nSeServiceLogonRight = *$sid"
  } else { return }  # already granted
  # secedit .inf files are UTF-16; Set-Content defaults to ANSI on PS 5.1, which
  # secedit would reject - write Unicode explicitly.
  $content | Set-Content $inf -Encoding Unicode
  secedit /configure /db $db /cfg $inf /areas USER_RIGHTS | Out-Null
  Say "  granted 'Log on as a service' to $Account"
}

Say "repo root: $RepoRoot"

# =============================================================================
# 1. JDK 11 + Maven (self-contained: direct zips, no package manager). JAVA_HOME
#    must be the JDK (not a JRE) - Tomcat compiles the dropped JSP webshell, which
#    needs javac. Build ROOT.war (pulls Spring 5.3.17 -> Spring4Shell-vulnerable).
# =============================================================================
if (-not (Test-Path (Join-Path $JdkHome "bin\javac.exe"))) {
  Say "installing Temurin JDK $JdkVersion -> $JdkHome"
  $jdkZip = Join-Path $DlDir "jdk.zip"
  Get-File "https://api.adoptium.net/v3/binary/latest/$JdkVersion/ga/windows/x64/jdk/hotspot/normal/eclipse?project=jdk" $jdkZip
  $tmp = Join-Path $DlDir "jdk-x"; Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
  Expand-Archive -Path $jdkZip -DestinationPath $tmp -Force
  $inner = (Get-ChildItem $tmp -Directory | Select-Object -First 1).FullName
  Remove-Item -Recurse -Force $JdkHome -ErrorAction SilentlyContinue
  Move-Item $inner $JdkHome
} else { Say "JDK already present at $JdkHome" }
$env:JAVA_HOME = $JdkHome
$env:Path = "$JdkHome\bin;$env:Path"

if (-not (Test-Path (Join-Path $MavenHome "bin\mvn.cmd"))) {
  Say "installing Maven $MavenVersion -> $MavenHome"
  $mvnZip = Join-Path $DlDir "maven.zip"
  Get-File "https://archive.apache.org/dist/maven/maven-3/$MavenVersion/binaries/apache-maven-$MavenVersion-bin.zip" $mvnZip
  $tmp = Join-Path $DlDir "mvn-x"; Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
  Expand-Archive -Path $mvnZip -DestinationPath $tmp -Force
  Remove-Item -Recurse -Force $MavenHome -ErrorAction SilentlyContinue
  Move-Item (Join-Path $tmp "apache-maven-$MavenVersion") $MavenHome
} else { Say "Maven already present at $MavenHome" }
$env:Path = "$MavenHome\bin;$env:Path"

Say "building ROOT.war (mvn clean package) - this pulls Spring 5.3.17"
Push-Location (Join-Path $RepoRoot "services\api")
& "$MavenHome\bin\mvn.cmd" -q -B clean package
Pop-Location
$WarPath = Join-Path $RepoRoot "services\api\target\ROOT.war"
if (-not (Test-Path $WarPath)) { throw "ROOT.war was not produced at $WarPath" }

# =============================================================================
# 2. PostgreSQL 15 (EDB silent install). Put psql/Postgres bin on the MACHINE
#    PATH *now*, before Tomcat/SiriusBackup are created, so those services inherit
#    it and the attacker's bare `psql` (drain + dump) resolves under svc_tomcat
#    and SYSTEM alike.
# =============================================================================
if (-not (Get-Service -Name "postgresql*" -ErrorAction SilentlyContinue)) {
  Say "installing PostgreSQL $PgVersion (EDB unattended)"
  $pgExe = Join-Path $DlDir "postgresql.exe"
  Get-File "https://get.enterprisedb.com/postgresql/postgresql-$PgInstallerVer-windows-x64.exe" $pgExe
  Start-Process -FilePath $pgExe -Wait -ArgumentList @(
    "--mode","unattended","--unattendedmodeui","none",
    "--superpassword",$PgSuperPass,
    "--servicename","postgresql-x64-$PgVersion",
    "--serverport","5432",
    "--prefix","`"$PgHome`"","--datadir","`"$PgHome\data`""
  )
} else { Say "PostgreSQL service already present" }
Add-MachinePath $PgBin

Say "provisioning database '$DbName' and role '$DbUser'"
$env:PGPASSWORD = $PgSuperPass
$psql = Join-Path $PgBin "psql.exe"
# Role (idempotent). Done with a PS-side existence check + single-line psql calls
# rather than a plpgsql DO block in a here-string - Windows PowerShell 5.1 is
# fussy about multi-line here-strings (esp. with LF line endings).
$roleExists = (& $psql -U postgres -h 127.0.0.1 -tAX -c "SELECT 1 FROM pg_roles WHERE rolname='$DbUser'")
if ("$roleExists".Trim() -eq "1") {
  & $psql -U postgres -h 127.0.0.1 -v ON_ERROR_STOP=1 -c "ALTER ROLE $DbUser WITH LOGIN PASSWORD '$DbPassword'"
} else {
  & $psql -U postgres -h 127.0.0.1 -v ON_ERROR_STOP=1 -c "CREATE ROLE $DbUser LOGIN PASSWORD '$DbPassword'"
}
# Database (idempotent).
$exists = (& $psql -U postgres -h 127.0.0.1 -tAX -c "SELECT 1 FROM pg_database WHERE datname='$DbName'")
if ("$exists".Trim() -ne "1") { & $psql -U postgres -h 127.0.0.1 -v ON_ERROR_STOP=1 -c "CREATE DATABASE $DbName OWNER $DbUser" }

# Seed guard: only load if the customers table isn't there yet (avoid dupes).
$hasTable = (& $psql -U postgres -h 127.0.0.1 -tAX -d $DbName -c "SELECT to_regclass('public.customers')")
if ($hasTable -notmatch "customers") {
  Say "loading seed data (services/db/init/01-seed.sql)"
  $env:PGPASSWORD = $DbPassword
  & $psql -h 127.0.0.1 -U $DbUser -d $DbName -v ON_ERROR_STOP=1 -f (Join-Path $RepoRoot "services\db\init\01-seed.sql")
} else { Say "customers table already present - skipping seed load" }
$env:PGPASSWORD = ""

# =============================================================================
# 3. Low-privilege service account for Tomcat. The webshell RCE lands as THIS
#    user, so its jump to SYSTEM (via the SiriusBackup foothold) is a real,
#    observable transition for the endpoint sensor - the Windows analog of the
#    Linux 'tomcat' user + `gosu tomcat`.
# =============================================================================
if (-not (Get-LocalUser -Name $SvcTomcat -ErrorAction SilentlyContinue)) {
  Say "creating low-privilege '$SvcTomcat' account"
  $sec = ConvertTo-SecureString $SvcTomcatPass -AsPlainText -Force
  New-LocalUser -Name $SvcTomcat -Password $sec -PasswordNeverExpires `
    -Description "Sirius Bank Tomcat service (DEMO, low-priv)" | Out-Null
  Add-LocalGroupMember -Group "Users" -Member $SvcTomcat -ErrorAction SilentlyContinue
} else { Say "'$SvcTomcat' account already present" }
Grant-LogonAsService $SvcTomcat

# =============================================================================
# 4. Tomcat 9.0.60 (standalone Windows service) + deploy ROOT.war.
# =============================================================================
if (-not (Test-Path (Join-Path $CatalinaHome "bin\tomcat9.exe"))) {
  Say "downloading Tomcat $TomcatVersion (archive.apache.org)"
  $tcZip = Join-Path $DlDir "tomcat.zip"
  Get-File "https://archive.apache.org/dist/tomcat/tomcat-9/v$TomcatVersion/bin/apache-tomcat-$TomcatVersion-windows-x64.zip" $tcZip
  $tmp = Join-Path $DlDir "tc-x"; Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
  Expand-Archive -Path $tcZip -DestinationPath $tmp -Force
  Move-Item (Join-Path $tmp "apache-tomcat-$TomcatVersion") $CatalinaHome
} else { Say "Tomcat already present at $CatalinaHome" }

Say "deploying ROOT.war and dropping Tomcat's bundled webapps"
$webapps = Join-Path $CatalinaHome "webapps"
Get-ChildItem $webapps -Force -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force
Copy-Item $WarPath (Join-Path $webapps "ROOT.war") -Force

# Grant svc_tomcat Modify on the whole tree - the AccessLogValve (Spring4Shell's
# write primitive) must be able to create shell.jsp under webapps\ROOT, and the
# service account owns the Tomcat work/temp/logs dirs.
Say "granting $SvcTomcat write access to $CatalinaHome"
icacls $CatalinaHome /grant "${SvcTomcat}:(OI)(CI)M" /T /Q | Out-Null

# The JDK was extracted to a temp dir then Move-Item'd to C:\jdk, and a move
# PRESERVES the source ACL (it does NOT re-inherit C:\'s "Users: read & execute").
# So the svc_tomcat service account can't read jvm.dll and the Tomcat service
# fails to start ("Failed to load JVM DLL ... Access is denied"). Grant it R/X.
Say "granting $SvcTomcat read/execute on the JDK ($JdkHome)"
icacls $JdkHome /grant "${SvcTomcat}:(OI)(CI)RX" /T /Q | Out-Null

# Install + configure the Windows service (prunsrv / tomcat9.exe). In service
# mode prunsrv IGNORES setenv.bat/catalina.bat, so the DB-target JVM overrides
# (the setenv.sh analog: point the WAR at LOCAL Postgres without a rebuild) are
# APPENDED to the service's JvmOptions here. --JavaHome must be the JDK (javac).
if (-not (Get-Service -Name "Tomcat9" -ErrorAction SilentlyContinue)) {
  Say "installing Tomcat9 Windows service (run as .\$SvcTomcat)"
  $env:JAVA_HOME = $JdkHome; $env:CATALINA_HOME = $CatalinaHome
  & (Join-Path $CatalinaHome "bin\service.bat") install Tomcat9 | Out-Null
  $tomcat9 = Join-Path $CatalinaHome "bin\tomcat9.exe"
  & $tomcat9 "//US//Tomcat9" `
    "--JavaHome=$JdkHome" "--Startup=auto" `
    "--ServiceUser=.\$SvcTomcat" "--ServicePassword=$SvcTomcatPass" | Out-Null
  # Append the DB-target overrides (WAR's application.properties resolves ${db.*}
  # from JVM system properties first - same trick as the Linux setenv.sh).
  & $tomcat9 "//US//Tomcat9" `
    "++JvmOptions=-Ddb.url=jdbc:postgresql://127.0.0.1:5432/$DbName" | Out-Null
  & $tomcat9 "//US//Tomcat9" "++JvmOptions=-Ddb.username=$DbUser" | Out-Null
  & $tomcat9 "//US//Tomcat9" "++JvmOptions=-Ddb.password=$DbPassword" | Out-Null
} else { Say "Tomcat9 service already present" }

Say "starting Tomcat9 (unpacks ROOT.war -> webapps\ROOT\)"
# Start if stopped, restart if already running (safe under ErrorAction=Stop -
# Restart-Service on a stopped service would error trying to stop it first).
if ((Get-Service Tomcat9).Status -eq "Running") { Restart-Service Tomcat9 } else { Start-Service Tomcat9 }

# =============================================================================
# 5. Privilege-escalation foothold - the misconfigured 'SiriusBackup' service.
#    Analog of the Linux SUID/sudo footholds: a LocalSystem service whose DACL is
#    deliberately weakened so the low-priv svc_tomcat can reconfigure its binPath
#    (SERVICE_CHANGE_CONFIG) and start it (SERVICE_START) -> code runs as SYSTEM.
#    The attacker (profiles/windows.js, tools.js exfiltrateWindows) targets this.
# =============================================================================
Say "planting intentional privesc foothold: SiriusBackup service (DEMO ONLY)"
if (-not (Get-Service -Name "SiriusBackup" -ErrorAction SilentlyContinue)) {
  & sc.exe create SiriusBackup binPath= "cmd /c exit" obj= LocalSystem start= demand `
      DisplayName= "Sirius Backup Service" | Out-Null
}
$svcSid = (Get-LocalUser -Name $SvcTomcat).SID.Value
# D: owner ACEs for SYSTEM/Admins/Users/Service, PLUS our weak ACE granting
# svc_tomcat CC DC LC SW RP WP DT LO CR RC - DC=change-config, RP=start.
$sddl = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)" +
        "(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)" +
        "(A;;CCDCLCSWRPWPDTLOCRRC;;;$svcSid)" +
        "S:(AU;FA;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)"
& sc.exe sdset SiriusBackup $sddl | Out-Null
Say "  SiriusBackup DACL weakened for $SvcTomcat (SID $svcSid)"

# =============================================================================
# 6. nginx (Windows) - static UI + reverse proxy, run as a service via nssm.
# =============================================================================
if (-not (Test-Path (Join-Path $NginxHome "nginx.exe"))) {
  Say "installing nginx $NginxVersion -> $NginxHome"
  $ngZip = Join-Path $DlDir "nginx.zip"
  Get-File "https://nginx.org/download/nginx-$NginxVersion.zip" $ngZip
  $tmp = Join-Path $DlDir "ng-x"; Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
  Expand-Archive -Path $ngZip -DestinationPath $tmp -Force
  Move-Item (Join-Path $tmp "nginx-$NginxVersion") $NginxHome
} else { Say "nginx already present at $NginxHome" }

Say "publishing the bank UI and nginx config"
$uiRoot = Join-Path $NginxHome "html\sirius"
New-Item -ItemType Directory -Force -Path $uiRoot | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $NginxHome "logs") | Out-Null   # nginx -t needs these
New-Item -ItemType Directory -Force -Path (Join-Path $NginxHome "temp") | Out-Null
Copy-Item (Join-Path $RepoRoot "services\web\src\*") $uiRoot -Recurse -Force
Copy-Item (Join-Path $ScriptDir "nginx-sirius.conf") (Join-Path $NginxHome "conf\nginx.conf") -Force
# nginx -t writes its (success) "syntax is ok" banner to STDERR and exits 0.
# Under $ErrorActionPreference='Stop', piping that stderr (2>&1) turns the first
# line into a TERMINATING error even though the test passed — so relax EAP here
# and gate on the real exit code instead.
$eapPrev = $ErrorActionPreference
$ErrorActionPreference = "Continue"
& (Join-Path $NginxHome "nginx.exe") -t -p $NginxHome 2>&1 | ForEach-Object { Say "  nginx: $_" }
$ngRc = $LASTEXITCODE
$ErrorActionPreference = $eapPrev
if ($ngRc -ne 0) { throw "nginx config test failed (exit $ngRc)" }

# nssm: a single portable binary - the reliable way to run nginx as a service.
$nssmExe = Join-Path $NginxHome "nssm.exe"
if (-not (Test-Path $nssmExe)) {
  Say "installing nssm $NssmVersion service wrapper"
  $nssmZip = Join-Path $DlDir "nssm.zip"
  Get-File "https://nssm.cc/release/nssm-$NssmVersion.zip" $nssmZip
  $tmp = Join-Path $DlDir "nssm-x"; Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
  Expand-Archive -Path $nssmZip -DestinationPath $tmp -Force
  Copy-Item (Join-Path $tmp "nssm-$NssmVersion\win64\nssm.exe") $nssmExe -Force
}
if (-not (Get-Service -Name "nginx" -ErrorAction SilentlyContinue)) {
  & $nssmExe install nginx (Join-Path $NginxHome "nginx.exe") | Out-Null
  & $nssmExe set nginx AppDirectory $NginxHome | Out-Null
  & $nssmExe set nginx AppParameters "-p `"$NginxHome`"" | Out-Null
  & $nssmExe set nginx Start SERVICE_AUTO_START | Out-Null
}
if ((Get-Service nginx).Status -eq "Running") { Restart-Service nginx } else { Start-Service nginx }

# Open :80 for the web/exploit endpoint (bank UI + Spring4Shell + webshell).
if (-not (Get-NetFirewallRule -DisplayName "Sirius Bank HTTP" -ErrorAction SilentlyContinue)) {
  New-NetFirewallRule -DisplayName "Sirius Bank HTTP" -Direction Inbound -Protocol TCP `
    -LocalPort 80 -Action Allow | Out-Null
}

# =============================================================================
# Done
# =============================================================================
$ip = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -notlike "127.*" -and $_.IPAddress -notlike "169.254.*" } |
        Select-Object -First 1).IPAddress
if (-not $ip) { $ip = "<this-vm-ip>" }
Write-Host ""
Say "done. Sirius Bank is live on this Windows VM (non-containerized)."
Write-Host ""
Write-Host "  Bank UI:   http://$ip/       login  susan / Password123!  -> `$5,000.00"
Write-Host "  API check: curl http://127.0.0.1/api/health"
Write-Host "  Services:  Get-Service Tomcat9, nginx, postgresql-x64-$PgVersion, SiriusBackup"
Write-Host ""
Write-Host "Next - from the LINUX ATTACKER VM (deploy/vm/attacker), point it at this box"
Write-Host "with TARGET_OS=windows so the attacker drives the Windows kill chain:"
Write-Host "  sudo TARGET_OS=windows deploy/vm/attacker/run.sh --target http://$ip --scripted"
Write-Host ""
Warn "this box must reach the attacker VM on tcp/9000 (PII exfil). DEMO ONLY - never expose to the internet."
