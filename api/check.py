"""Vercel function. POST one of:
  {"url": ..., "accept": true, "email"?: ..., "contact_ok"?: true}   site scan
  {"file": {"name": ..., "data": base64}}                             file threat check, in memory
  {"code": {"name": ..., "text": ...}}                                HTML or CSS check
  {"workflow": {...}}                                                  n8n / Make export, checked in memory
  {"agent_prompt": "..."}                                              system prompt review, checked in memory
Returns {"score", "findings", "info"?} or {"error"}."""
import base64, hashlib, ipaddress, json, os, re, socket, sys, time
from http.server import BaseHTTPRequestHandler
from urllib.parse import urlparse

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import checks, scan, store

MAX_BYTES = 3_000_000  # a 2 MB file is about 2.7 MB as base64
MAX_FILE = 2_000_000
EMAIL = re.compile(r"^[^@\s]{1,64}@[^@\s]+\.[^@\s]{2,}$")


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


def log(**event):
    """One JSON line per request. Metadata only: never file contents, prompts, secrets or email addresses."""
    print(json.dumps({"t": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), **event}), flush=True)


class Reply(Exception):
    def __init__(self, code, body):
        self.code, self.body = code, body


def run(body, cid):
    """Returns (kind, host, findings, info)."""
    if any(k in body for k in ("workflow", "agent_prompt", "file", "code")):
        if not store.allow("rl:file:" + cid, 30, 3600):
            raise Reply(429, {"error": "Too many requests. Try again later."})
        if "workflow" in body:
            if not isinstance(body["workflow"], dict):
                raise Reply(400, {"error": "Workflow file must be a JSON object."})
            return "workflow", None, scan.scan_workflow(body["workflow"]), None
        if "file" in body:
            f = body["file"]
            if not (isinstance(f, dict) and isinstance(f.get("name"), str) and isinstance(f.get("data"), str)):
                raise Reply(400, {"error": "Send a file name and its contents."})
            data = base64.b64decode(f["data"], validate=True)
            if not data or len(data) > MAX_FILE:
                raise Reply(400, {"error": "Choose a file between 1 byte and 2 MB."})
            return "file", None, checks.scan_file(f["name"], data), checks.file_info(data)
        if "code" in body:
            c = body["code"]
            if not (isinstance(c, dict) and isinstance(c.get("name"), str) and isinstance(c.get("text"), str) and c["text"].strip()):
                raise Reply(400, {"error": "There is no HTML or CSS to check."})
            if len(c["text"]) > 500_000:
                raise Reply(400, {"error": "Keep HTML and CSS under 500 KB."})
            return "code", None, checks.lint(c["name"], c["text"]), None
        text = body["agent_prompt"]
        if not isinstance(text, str) or not text.strip():
            raise Reply(400, {"error": "Prompt file is empty."})
        return "agent", None, scan.scan_agent(text), None
    url = str(body.get("url", ""))
    if body.get("accept") is not True:
        raise Reply(400, {"error": "Confirm that you own this site or have written permission to test it."})
    if not public(url):
        raise Reply(400, {"error": "Enter a public http(s) URL."})
    if not store.allow("rl:url:" + cid, 12, 3600):
        raise Reply(429, {"error": "Too many scans from your address. Try again in an hour."})
    host = urlparse(url).hostname.lower()
    return "site", host, scan.scan(url), None


class handler(BaseHTTPRequestHandler):
    def do_POST(self):
        fwd = self.headers.get("X-Forwarded-For", "").split(",")[0].strip() or self.client_address[0]
        cid = hashlib.sha256(fwd.encode()).hexdigest()[:12]  # hashed, so raw addresses are not logged by us
        kind, host, code, out = "unknown", None, 500, {"error": "Scan failed."}
        try:
            n = int(self.headers.get("Content-Length", 0))
            if not 0 < n <= MAX_BYTES:
                raise Reply(400, {"error": "Send a file of up to 2 MB."})
            try:
                body = json.loads(self.rfile.read(n))
            except (ValueError, RecursionError):
                raise Reply(400, {"error": "That is not valid JSON."})
            if not isinstance(body, dict):
                raise Reply(400, {"error": "Request body must be a JSON object."})
            kind, host, f, info = run(body, cid)
            out, code = {"score": scan.score(f), "findings": f}, 200
            if kind == "file" and f:  # one dangerous hit must not read as a mostly good score
                out["score"] = min(out["score"], {"critical": 10, "high": 45}.get(f[0]["severity"], 100))
            if info:
                out["info"] = info
            if host:
                email = str(body.get("email", "")).strip()
                if body.get("contact_ok") is True and EMAIL.match(email) and len(email) <= 254:
                    store.add_lead(email, host, out["score"])
        except Reply as r:
            code, out = r.code, r.body
        except (ValueError, TypeError, AttributeError, RecursionError) as e:
            code, out = 400, {"error": str(e) if isinstance(e, ValueError) else "That file could not be read."}
        except Exception:
            code, out = 500, {"error": "Scan failed. Try again."}
        log(kind=kind, host=host, client=cid, status=code, findings=len(out.get("findings", [])))
        data = json.dumps(out).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
