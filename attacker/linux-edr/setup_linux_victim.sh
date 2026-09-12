set -x
# --- low-priv service account (the foothold identity) ---
id svc_web >/dev/null 2>&1 || useradd -m -s /bin/bash svc_web
install -d -o svc_web -g svc_web /home/svc_web/.ssh /home/svc_web/.aws
# credential bait (FAKE - lab only) so credential-access TTPs have something to steal
cat > /home/svc_web/.ssh/id_rsa <<'K'
-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
FAKEKEYlabdemoONLYnotarealkey00000000000000000000000000000000000000000
-----END OPENSSH PRIVATE KEY-----
K
cat > /home/svc_web/.aws/credentials <<'K'
[default]
aws_access_key_id = AKIAFAKELABKEY1234XY
aws_secret_access_key = fakeSecretLabDemoOnly/notReal0000000000000
K
chown -R svc_web:svc_web /home/svc_web/.ssh /home/svc_web/.aws
chmod 600 /home/svc_web/.ssh/id_rsa

# --- vulnerable web app: OS command injection on /ping?host= ---
install -d -o svc_web -g svc_web /opt/labapp
cat > /opt/labapp/app.py <<'PY'
import subprocess
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        q = parse_qs(urlparse(self.path).query)
        host = q.get('host', ['127.0.0.1'])[0]
        try:
            out = subprocess.run("ping -c 1 "+host, shell=True, capture_output=True, text=True, timeout=20)
            body = (out.stdout + out.stderr)
        except Exception as e:
            body = str(e)
        self.send_response(200); self.send_header('Content-Type','text/plain'); self.end_headers()
        self.wfile.write(body.encode())
    def log_message(self, *a): pass
HTTPServer(('0.0.0.0', 8080), H).serve_forever()
PY
chown svc_web:svc_web /opt/labapp/app.py

# --- run it as svc_web via systemd (persistent -> python3 becomes causality root) ---
cat > /etc/systemd/system/labdiag.service <<'U'
[Unit]
Description=SingLife Network Diagnostics
After=network.target
[Service]
ExecStart=/usr/bin/python3 /opt/labapp/app.py
User=svc_web
Restart=always
[Install]
WantedBy=multi-user.target
U
systemctl daemon-reload
systemctl enable --now labdiag.service
sleep 3

# --- vulnerable SUID misconfig (GTFObins 'find') so svc_web can escalate to root ---
cp /usr/bin/find /opt/labapp/suid_find
chown root:root /opt/labapp/suid_find
chmod 4755 /opt/labapp/suid_find

echo "===== VERIFY ====="
systemctl is-active labdiag.service
ss -tlnp 2>/dev/null | grep ':8080' || netstat -tlnp 2>/dev/null | grep ':8080'
ls -la /opt/labapp/suid_find
echo "--- command injection test (should print 'uid=...svc_web' after ping) ---"
curl -s "http://127.0.0.1:8080/ping?host=127.0.0.1;id" | tail -2
echo "SETUP DONE"
