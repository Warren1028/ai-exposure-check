"""Vercel function. POST one of:
  {"url": ..., "accept": true, "email"?: ..., "contact_ok"?: true}   site scan (ownership proof required)
  {"workflow": {...}}                                                  n8n / Make export, checked in memory
  {"agent_prompt": "..."}                                              system prompt review, checked in memory
Returns {"score", "findings", "previous"?} or {"error", "proof"?}."""
import hashlib, ipaddress, json, os, re, socket, sys, time, urllib.request
from http.server import BaseHTTPRequestHandler
from urllib.parse import quote, urlparse

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import scan, store

MAX_BYTES = 1_000_000
EMAIL = re.compile(r"^[^@\s]{1,64}@[^@\s]+\.[^@\s]{2,}$")
REQUIRE_PROOF = os.environ.get("REQUIRE_PROOF", "1") != "0"
LEAD_TO = os.environ.get("LEAD_EMAIL", "warren10.ocampo@gmail.com")  # inbox that receives every lead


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


def notify(email, host, score, findings):
    """Email one lead to LEAD_TO through Formsubmit (no account or key). Returns True if it was accepted."""
    body = json.dumps({"_subject": f"New lead: {host} scored {score}/100", "_captcha": "false", "email": email,
                       "site": host, "score": score, "findings": findings,
                       "message": "This visitor asked to be contacted about fixing the findings."}).encode()
    req = urllib.request.Request("https://formsubmit.co/ajax/" + quote(LEAD_TO), body,
                                 {"Content-Type": "application/json", "Accept": "application/json", "User-Agent": "exposure-scan/0.2"})
    try:
        with urllib.request.urlopen(req, timeout=6) as r:
            return json.load(r).get("success") in (True, "true")
    except Exception:
        return False


def log(**event):
    """One JSON line per request. Metadata only: never file contents, prompts, secrets or email addresses."""
    print(json.dumps({"t": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), **event}), flush=True)


class Reply(Exception):
    def __init__(self, code, body):
        self.code, self.body = code, body


def run(body, cid):
    if "workflow" in body or "agent_prompt" in body:
        if not store.allow("rl:file:" + cid, 30, 3600):
            raise Reply(429, {"error": "Too many requests. Try again later."})
        if "workflow" in body:
            if not isinstance(body["workflow"], dict):
                raise Reply(400, {"error": "Workflow file must be a JSON object."})
            return "workflow", None, scan.scan_workflow(body["workflow"])
        text = body["agent_prompt"]
        if not isinstance(text, str) or not text.strip():
            raise Reply(400, {"error": "Prompt file is empty."})
        return "agent", None, scan.scan_agent(text)
    url = str(body.get("url", ""))
    if body.get("accept") is not True:
        raise Reply(400, {"error": "Confirm that you own this site or have written permission to test it."})
    if not public(url):
        raise Reply(400, {"error": "Enter a public http(s) URL."})
    if not store.allow("rl:url:" + cid, 12, 3600):
        raise Reply(429, {"error": "Too many scans from your address. Try again in an hour."})
    host = urlparse(url).hostname.lower()
    try:
        return "site", host, scan.scan(url, proof=REQUIRE_PROOF)
    except scan.ProofRequired as e:
        raise Reply(403, {"error": str(e), "proof": {"token": e.token, "file_url": e.file_url, "dns_name": e.dns_name}})


class handler(BaseHTTPRequestHandler):
    def do_POST(self):
        fwd = self.headers.get("X-Forwarded-For", "").split(",")[0].strip() or self.client_address[0]
        cid = hashlib.sha256(fwd.encode()).hexdigest()[:12]  # hashed, so raw addresses are not logged by us
        kind, host, code, out, lead = "unknown", None, 500, {"error": "Scan failed."}, None
        try:
            n = int(self.headers.get("Content-Length", 0))
            if not 0 < n <= MAX_BYTES:
                raise Reply(400, {"error": "Send a JSON body of up to 1 MB."})
            try:
                body = json.loads(self.rfile.read(n))
            except (ValueError, RecursionError):
                raise Reply(400, {"error": "That is not valid JSON."})
            if not isinstance(body, dict):
                raise Reply(400, {"error": "Request body must be a JSON object."})
            kind, host, f = run(body, cid)
            out, code = {"score": scan.score(f), "findings": f}, 200
            if host:
                prev = store.last_scan(host)
                if prev:
                    out["previous"] = {"score": prev["score"], "t": prev["t"]}
                store.save_scan(host, out["score"], len(f))
                email = str(body.get("email", "")).strip()
                if body.get("contact_ok") is True and EMAIL.match(email) and len(email) <= 254:
                    store.add_lead(email, host, out["score"])
                    lead = notify(email, host, out["score"], len(f))
        except Reply as r:
            code, out = r.code, r.body
        except (ValueError, TypeError, AttributeError, RecursionError) as e:
            code, out = 400, {"error": str(e) if isinstance(e, ValueError) else "That file could not be read."}
        except Exception:
            code, out = 500, {"error": "Scan failed. Try again."}
        log(kind=kind, host=host, client=cid, status=code, findings=len(out.get("findings", [])), **({"lead_mailed": lead} if lead is not None else {}))
        data = json.dumps(out).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
