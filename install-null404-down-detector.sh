#!/usr/bin/env bash
set -euo pipefail

# uninstall script below:
# sudo systemctl stop null404-down-detector nginx 2>/dev/null; sudo systemctl disable null404-down-detector nginx 2>/dev/null; sudo rm -rf /opt/null404 /etc/systemd/system/null404-down-detector.service /etc/nginx/conf.d/null404-down-detector.conf; sudo userdel -r -f null404 2>/dev/null; sudo firewall-cmd --permanent --remove-service=http >/dev/null 2>&1; sudo firewall-cmd --permanent --remove-service=https >/dev/null 2>&1; sudo firewall-cmd --reload >/dev/null 2>&1; sudo systemctl daemon-reload; sudo systemctl restart firewalld nginx

################################################################################
# Null404 - VULNERABLE Down Detector installer 
#
# WARNING: THIS APP IS VULNERABLE BY DESIGN. DO NOT DEPLOY IN PRODUCTION.
#
# What it does:
#  - installs python3, nginx
#  - creates /opt/null404 app with a Python venv
#  - writes a Flask app that pings/HTTP-checks hosts
#  - creates an nginx proxy with basic rate-limiting to protect abuse
#  - creates a systemd service to run the app as a dedicated user
#  - configures firewalld and SELinux booleans required
#
# Run as root (sudo).
#
# The app runs on localhost:8080 and nginx handles public 80/443.
################################################################################

APP_USER=null404
APP_HOME=/opt/null404
VENV_DIR=${APP_HOME}/venv
APP_FILE=${APP_HOME}/down_detector.py
SYSTEMD_UNIT=/etc/systemd/system/null404-down-detector.service
NGINX_CONF=/etc/nginx/conf.d/null404-down-detector.conf

echo "==> Ensure system packages are up to date (fast check)..."
dnf -y makecache
dnf -y install python3 python3-pip nginx iputils curl policycoreutils-python-utils

echo "==> Creating app user and directories..."
if ! id -u "${APP_USER}" >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /sbin/nologin "${APP_USER}"
fi
mkdir -p "${APP_HOME}"
chown -R "${APP_USER}:${APP_USER}" "${APP_HOME}"
chmod 755 "${APP_HOME}"

echo "==> Creating Python virtualenv and installing dependencies..."
python3 -m venv "${VENV_DIR}"
"${VENV_DIR}/bin/pip" install --upgrade pip
"${VENV_DIR}/bin/pip" install flask requests

echo "==> Writing Flask application to ${APP_FILE}..."
cat > "${APP_FILE}" <<'PYAPP'
#!/usr/bin/env python3
"""
Null404 Down Detector

- Browser UI (POST form)
- curl GET API: /?target=example.com&mode=curl[&raw=1]
- curl GET auto-uses curl mode for http(s) targets

Returns HTML UI for browser POST, or plain text for GET/CLI usage.
"""

from flask import Flask, render_template_string, request, Response
import subprocess, re, ipaddress, socket, shutil, requests

app = Flask(__name__)

HTML = """
<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8">
    <title>Null404 Down Detector</title>
    <style>
      body { font-family: monospace; background: #0b0b0b; color: #e6fff8; }
      .wrap { max-width: 900px; margin: 2rem auto; padding:1rem; }
      input, select { font-size: 1rem; padding: .5rem; width: 300px; margin-right: .5rem; }
      button { padding: .5rem .8rem; }
      pre { background: #111; padding:1rem; overflow:auto; border:1px solid #333; }
      small { color:#bbb; }
    </style>
  </head>
  <body>
    <div class="wrap">
      <h1>Null404 — Down Detector</h1>
      <form method="post" action="/">
        <label>Target:</label><br>
        <input name="target" placeholder="example.com or 8.8.8.8" value="{{ target|default('') }}" required>
        <select name="mode">
          <option value="ping" {% if mode == 'ping' %}selected{% endif %}>Ping</option>
          <option value="curl" {% if mode == 'curl' %}selected{% endif %}>HTTP (curl)</option>
        </select>
        <button type="submit">Check</button>
      </form>
      <p><small>Supports GET (curl) or POST (form). Use ?target=example.com&mode=curl for CLI.</small></p>
      {% if result %}
        <h2>Result — {{ target }}</h2>
        <pre>{{ result }}</pre>
      {% endif %}
    </div>
  </body>
</html>
"""

# Validation regexes (allow http(s), IPv4/IPv6, ports, path/query)
HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})*$")
SIMPLE_HOST_RE = re.compile(r"^[\w\.\-:/?#=&%]+$", re.IGNORECASE)

BLOCKED_RANGES = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
]

PING_PATH = shutil.which("ping")
PING6_PATH = shutil.which("ping6") or PING_PATH
CURL_PATH = shutil.which("curl")


def is_blocked_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
        return any(ip in net for net in BLOCKED_RANGES)
    except ValueError:
        return False


def resolve_to_ips(target: str):
    """Return a set of resolved IP addresses for a hostname or empty set on failure."""
    try:
        infos = socket.getaddrinfo(target, None)
        return {info[4][0] for info in infos}
    except Exception:
        return set()


def normalize_input(raw: str) -> str:
    if raw is None:
        return ""
    s = raw.strip()
    s = re.sub(r"\s+", "", s)      # remove spaces
    s = re.sub(r"/{2,}", "/", s)   # collapse repeated slashes
    return s.strip()


def safe_target_check(raw_target: str):
    """Returns (ok: bool, cleaned_target_or_reason: str)."""
    if not raw_target:
        return False, "Empty target."

    orig = raw_target.strip()

    # If user provided a URL with scheme, extract host portion for validation, but
    # carry original for HTTP requests.
    has_scheme = bool(re.match(r"^(?:https?|ftp)://", orig, re.IGNORECASE))
    if has_scheme:
        hostpart = re.split(r"://", orig, 1)[1]
        hostpart = hostpart.split("/", 1)[0]
    else:
        hostpart = orig.split("/", 1)[0]

    hostpart = hostpart.strip().strip("/")

    # preliminary character whitelist check against entire original (allows URLs)
    if not SIMPLE_HOST_RE.match(orig):
        return False, "Invalid characters or URL format."

    # If hostpart is IP
    try:
        ipaddress.ip_address(hostpart)
        if is_blocked_ip(hostpart):
            return False, "Private/reserved IP blocked."
        return True, orig  # return original so HTTP requests keep scheme if present
    except ValueError:
        # hostpart is not a raw IP — validate hostname
        if not HOSTNAME_RE.match(hostpart):
            return False, f"Invalid hostname format: {hostpart}"
        # DNS resolve (optional) and ensure none of the resolved IPs are blocked
        ips = resolve_to_ips(hostpart)
        # If DNS fails, allow anyway — you may want to tighten this later
        for ip in ips:
            if is_blocked_ip(ip):
                return False, f"Resolved IP {ip} blocked."
        return True, orig


def run_ping(target: str) -> str:
    """Ping host using system ping when available, fallback to TCP connect."""
    if PING_PATH:
        try:
            ips = resolve_to_ips(target)
            use_ipv6 = any(':' in ip for ip in ips)
        except Exception:
            use_ipv6 = False
        cmd = [PING6_PATH if use_ipv6 else PING_PATH, "-c", "2", "-W", "2", target]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=8)
            return proc.stdout.strip() or proc.stderr.strip() or f"Exit code {proc.returncode}"
        except subprocess.TimeoutExpired:
            return "Ping timed out."
        except Exception as e:
            return f"Ping error: {e}"
    else:
        # TCP fallback: try common service ports 80 then 443
        for port in (80, 443):
            try:
                host = target.split("://", 1)[-1].split("/", 1)[0]
                ip = host if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host) else socket.gethostbyname(host)
                with socket.create_connection((ip, port), timeout=3):
                    return f"{host} reachable via TCP/{port} (ping fallback)"
            except Exception:
                continue
        return "Ping fallback: not reachable on ports 80 or 443."


def run_curl(target: str) -> str:
    # Ensure URL has scheme for requests
    url = target if re.match(r"^https?://", target, re.IGNORECASE) else ("http://" + target)
    if CURL_PATH:
        cmd = [CURL_PATH, "-L", "-s", "-D", "-", "--max-time", "8", url]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            out = proc.stdout or proc.stderr or ""
            if len(out) > 4000:
                out = out[:4000] + "\n...[truncated]..."
            return out
        except subprocess.TimeoutExpired:
            return "Curl timed out."
        except Exception as e:
            return f"System curl error: {e}"
    else:
        # Python requests fallback (follows redirects)
        try:
            resp = requests.get(url, timeout=8, allow_redirects=True)
            body = re.sub(r"[\x00-\x1F\x7F]", "", resp.text or "")
            if len(body) > 3500:
                body = body[:3500] + "\n...[truncated]..."
            return f"{url}\nHTTP {resp.status_code} ({resp.reason}) (final URL: {resp.url})\n\n--- BEGIN BODY PREVIEW ---\n{body}\n--- END BODY PREVIEW ---"
        except requests.exceptions.Timeout:
            return "HTTP request timed out."
        except Exception as e:
            return f"Python HTTP fallback error: {e}"


def make_response_for_request(result_text: str, is_get_plain: bool = False):
    """Return plain text for CLI (GET) or HTML page for browser (POST)."""
    if is_get_plain:
        return Response(result_text + "\n", mimetype="text/plain")
    else:
        return render_template_string(
            HTML,
            target=request.values.get("target", ""),
            result=result_text,
            mode=request.values.get("mode", "ping"),
        )


@app.route("/", methods=["GET", "POST"])
def index():
    # Normalize and read input from either GET or POST
    raw_target = request.values.get("target", "").strip()
    raw_mode = request.values.get("mode", "").strip().lower()

    # GET-specific flags
    raw_param = request.args.get("raw", "0")
    want_plain = (
        request.method == "GET"
        and (raw_param == "1" or request.headers.get("Accept", "").startswith("text/plain"))
    )

    # auto-switch to curl if URL scheme present
    if raw_target.lower().startswith(("http://", "https://")):
        raw_mode = raw_mode or "curl"
    mode = raw_mode if raw_mode in ("ping", "curl") else "ping"

    # validation
    ok, info = safe_target_check(raw_target)
    if not ok:
        return make_response_for_request(f"Rejected: {info}", is_get_plain=want_plain)

    target_for_ops = info

    # perform check
    if mode == "curl":
        result = run_curl(target_for_ops)
    else:
        result = run_ping(target_for_ops)

    # simple logging
    try:
        print(f"[QUERY] {request.remote_addr} ran {mode} on {target_for_ops}")
    except Exception:
        pass

    return make_response_for_request(result, is_get_plain=want_plain)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8080)
PYAPP

# Set ownership and permissions
chown "${APP_USER}:${APP_USER}" "${APP_FILE}"
chmod 755 "${APP_FILE}"

echo "==> Writing nginx config to ${NGINX_CONF}..."
cat > "${NGINX_CONF}" <<'NGINX'
# null404 down-detector nginx proxy config
limit_req_zone $binary_remote_addr zone=reqs:10m rate=20r/m;

server {
    listen 80 default_server;
    server_name _;

    location / {
        limit_req zone=reqs burst=5 nodelay;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_pass http://127.0.0.1:8080;
        proxy_read_timeout 10s;
        proxy_connect_timeout 5s;
    }
}
NGINX

echo "==> Ensure nginx enabled & will start..."
systemctl enable --now nginx

echo "==> Create systemd unit to run the Flask app as ${APP_USER}..."
cat > "${SYSTEMD_UNIT}" <<SYSTEMD
[Unit]
Description=null404 Down Detector
After=network.target

[Service]
Type=simple
User=${APP_USER}
Group=${APP_USER}
WorkingDirectory=${APP_HOME}
Environment=PATH=${VENV_DIR}/bin
ExecStart=${VENV_DIR}/bin/python ${APP_FILE}
Restart=on-failure
RestartSec=5
LimitNOFILE=4096
PrivateTmp=true

[Install]
WantedBy=multi-user.target
SYSTEMD


echo "==> Reload systemd, enable & start service..."
systemctl daemon-reload
systemctl enable --now null404-down-detector.service

echo "==> Configure firewalld (open HTTP/HTTPS only)..."
firewall-cmd --permanent --add-service=http
firewall-cmd --permanent --add-service=https
firewall-cmd --reload

echo "==> Configure SELinux booleans so nginx can connect to network (proxy to app)..."
setsebool -P httpd_can_network_connect 1 || true


echo "==> Ensure permissions: app files owned by ${APP_USER}"
chown -R "${APP_USER}:${APP_USER}" "${APP_HOME}"
chmod -R 750 "${APP_HOME}"


echo "==> Final status checks:"
echo " - systemd service: $(systemctl is-active null404-down-detector.service || echo 'inactive')"
echo " - nginx: $(systemctl is-active nginx || echo 'inactive')"
echo " - firewall (ports):"
firewall-cmd --list-all --zone=public || true


echo
echo "Installation complete."
echo "Visit http://<public-ip>/ to use the down detector (nginx is proxying to localhost:8080)."
