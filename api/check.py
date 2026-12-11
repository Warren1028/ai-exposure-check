"""Vercel function: POST {"url": ...} or {"workflow": {...}} -> {"score", "findings"}."""
import ipaddress, json, os, socket, sys
from http.server import BaseHTTPRequestHandler
from urllib.parse import urlparse

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import scan

MAX_BYTES = 1_000_000


def public(url):
    # shortcut: DNS rebinding between this check and the scan is not blocked
    p = urlparse(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        return False
    try:
        infos = socket.getaddrinfo(p.hostname, p.port or 80)
        return all(ipaddress.ip_address(i[4][0].split("%")[0]).is_global for i in infos)
    except (OSError, ValueError):
        return False


scan.check_url = public  # also applied to redirects, so a public site cannot bounce us to an internal one


def run(body):
    if "workflow" in body:
        if not isinstance(body["workflow"], dict):
            raise ValueError("Workflow file must be a JSON object.")
        return scan.scan_workflow(body["workflow"])
    url = str(body.get("url", ""))
    if not public(url):
        raise ValueError("Enter a public http(s) URL.")
    return scan.scan(url, proof=os.environ.get("REQUIRE_PROOF") == "1")  # set REQUIRE_PROOF=1 and SCAN_SECRET to demand ownership proof


class handler(BaseHTTPRequestHandler):
    def do_POST(self):
        try:
            n = int(self.headers.get("Content-Length", 0))
            if n > MAX_BYTES:
                raise ValueError("File too large (1 MB max).")
            f = run(json.loads(self.rfile.read(n)))
            out, code = {"score": scan.score(f), "findings": f}, 200
        except PermissionError as e:
            out, code = {"error": str(e)}, 403
        except (ValueError, TypeError, AttributeError) as e:  # JSONDecodeError is a ValueError
            out, code = {"error": str(e)}, 400
        data = json.dumps(out).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
