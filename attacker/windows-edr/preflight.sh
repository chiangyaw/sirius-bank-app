#!/usr/bin/env bash
# =============================================================================
# preflight.sh — verify the Windows EDR lab is ready to detonate.
# =============================================================================
# Checks, across box1 / box2 / Kali:
#   * Cortex XDR agent running (cyserver, xdrhealth)
#   * Windows Defender realtime protection OFF (detect-not-prevent)
#   * Vuln apps up   (LabDiagWeb :8080, LabStmtApi :9090)   -- starts Log4j app
#   * Kali payload server (:80) + rogue-jndi (:1389/:8000) up
#   * SG payload-pull rules present + reverse connectivity box1 -> Kali
#
# Run from this directory AFTER `aws sso login`.  Reads instance IDs from env.txt.
# =============================================================================
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck disable=SC1091
source "$HERE/env.txt"
SSM="$HERE/ssmrun.sh"

echo "########## BOX1 ($BOX1_ID) — agent / defender / vuln apps ##########"
cat > /tmp/pf_box1.ps1 <<'EOF'
"host=" + (hostname)
$cy="C:\Program Files\Palo Alto Networks\Traps\cytool.exe"; if(Test-Path $cy){& $cy info query 2>&1|Select-Object -First 6}
Get-Service | ? { $_.Name -in 'cyserver','xdrhealth' } | Select Name,Status | Format-Table -Auto
try { $m=Get-MpComputerStatus; "Defender RealTimeProtection=$($m.RealTimeProtectionEnabled) (want False)" } catch {}
Get-ScheduledTask | ? { $_.TaskName -in 'LabDiagWeb','LabStmtApi' } | Select TaskName,State | Format-Table -Auto
"starting LabStmtApi (Log4j app)..."; schtasks /run /tn LabStmtApi 2>&1 | Out-Null; Start-Sleep 8
netstat -ano | Select-String ":8080 |:9090 "
foreach ($port in 80,1389,8000) {
  $c=New-Object Net.Sockets.TcpClient; $ar=$c.BeginConnect($env:KALI_IP,$port,$null,$null)
  if($ar.AsyncWaitHandle.WaitOne(4000)){"kali:$port OPEN"}else{"kali:$port TIMEOUT"}; $c.Close()
}
EOF
# inject KALI_IP into the box1 script env
sed -i.bak "s/\$env:KALI_IP/'$KALI_IP'/g" /tmp/pf_box1.ps1 && rm -f /tmp/pf_box1.ps1.bak
"$SSM" "$BOX1_ID" AWS-RunPowerShellScript /tmp/pf_box1.ps1

echo "########## BOX2 ($BOX2_ID) — agent / defender ##########"
cat > /tmp/pf_box2.ps1 <<'EOF'
"host=" + (hostname)
Get-Service | ? { $_.Name -in 'cyserver','xdrhealth' } | Select Name,Status | Format-Table -Auto
try { $m=Get-MpComputerStatus; "Defender RealTimeProtection=$($m.RealTimeProtectionEnabled) (want False)" } catch {}
EOF
"$SSM" "$BOX2_ID" AWS-RunPowerShellScript /tmp/pf_box2.ps1

echo "########## KALI ($KALI_ID) — payload server + rogue-jndi + staging ##########"
cat > /tmp/pf_kali.sh <<EOF
echo '/root/www:'; ls -la /root/www 2>/dev/null
echo 'listeners 80/1389/8000:'; (ss -ltnp 2>/dev/null||netstat -ltnp 2>/dev/null)|grep -E ':80 |:1389 |:8000 '||echo 'DOWN'
echo 'kali -> box1:'; curl -s -o /dev/null -w '  8080=%{http_code}\n' --max-time 5 http://$BOX1_IP:8080/
curl -s -o /dev/null -w '  9090=%{http_code}\n' --max-time 5 http://$BOX1_IP:9090/
EOF
"$SSM" "$KALI_ID" AWS-RunShellScript /tmp/pf_kali.sh

echo
echo "If rogue-jndi is DOWN, restart it on Kali (see README 'Rebuilding Kali staging')."
echo "Preflight done. If all green, run ./detonate.sh"
