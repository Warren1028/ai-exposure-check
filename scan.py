#!/usr/bin/env python3
"""AI exposure scanner, MVP: ownership-gated passive web checks. Stdlib only.
Usage: python scan.py <url> [--require-proof]   scan a site you own or may test (proof is optional)
       python scan.py <workflow.json>           check an n8n export or Make blueprint offline
       python scan.py --selftest
shortcut: web checks (W-01,04,05,07, S-01,03) and n8n N-01,02,03; Make gets N-02 only; agent checks, DNS proof, PDF, queue come later.
"""
import hashlib, json, os, re, secrets, sys, time, urllib.error, urllib.request
from urllib.parse import urljoin, urlparse

SECRET_FILE = ".scan_secret"
PROOF_PATH = "/.well-known/exposure-scan.txt"
WEIGHT = {"critical": 25, "high": 15, "medium": 7, "low": 3}
SECRETS = [r"AKIA[0-9A-Z]{16}", r"sk_live_[0-9a-zA-Z]{20,}", r"sk-[A-Za-z0-9]{32,}",
           r"AIza[0-9A-Za-z_\-]{35}", r"ghp_[A-Za-z0-9]{36}"]
HEADERS = ["Content-Security-Policy", "X-Content-Type-Options", "Strict-Transport-Security"]
AI_BOTS = ["gptbot", "ccbot", "claudebot", "google-extended", "perplexitybot"]


def token(host, secret_file=SECRET_FILE):
    secret = os.environ.get("SCAN_SECRET")  # hosted: serverless disk is not persistent
    if secret is None:
        if not os.path.exists(secret_file):
            open(secret_file, "w").write(secrets.token_hex(16))
        secret = open(secret_file).read()
    return hashlib.sha256((secret + host).encode()).hexdigest()[:32]


check_url = lambda url: True  # the hosted API swaps this to block redirects to non-public addresses


class _Redirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, hdrs, newurl):
        if not check_url(newurl):
            raise urllib.error.URLError("redirect to non-public address blocked")
        return super().redirect_request(req, fp, code, msg, hdrs, newurl)


opener = urllib.request.build_opener(_Redirect)


def get(url, headers=None):
    time.sleep(0.2)  # polite rate limit
    req = urllib.request.Request(url, headers={"User-Agent": "exposure-scan/0.1", **(headers or {})})
    try:
        with opener.open(req, timeout=10) as r:
            return r.status, dict(r.headers), r.read(500_000).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), ""
    except OSError:
        return 0, {}, ""


def scan(base, secret_file=SECRET_FILE, proof=False):
    p = urlparse(base)
    base = f"{p.scheme}://{p.netloc}"
    code, _, body = get(base + PROOF_PATH) if proof else (200, 0, "")
    if proof and (code != 200 or token(p.netloc, secret_file) not in body):
        raise PermissionError(f"Ownership not proven. Publish this at {base}{PROOF_PATH}: {token(p.netloc, secret_file)}")
    out = []
    add = lambda i, sev, what, proof, fix: out.append(dict(id=i, severity=sev, finding=what, proof=proof, fix=fix))

    code, h, home = get(base + "/")
    for name in HEADERS:
        if name not in h and not (name == "Strict-Transport-Security" and p.scheme == "http"):
            add("W-05", "medium", f"Missing header {name}", "absent from response", "Add the header in server settings")

    _, h2, _ = get(base + "/", {"Origin": "https://evil.example"})
    if h2.get("Access-Control-Allow-Origin") == "https://evil.example" and h2.get("Access-Control-Allow-Credentials") == "true":
        add("W-07", "medium", "CORS reflects any origin with credentials", "evil.example origin accepted", "Allow only your own domains")

    for path, pat in (("/.env", r"(?m)^[A-Z_]+=."), ("/.git/HEAD", r"^ref:")):
        c, _, b = get(base + path)
        if c == 200 and re.search(pat, b):
            add("W-04", "high", f"{path} is publicly readable", f"GET {path} returned 200", "Remove it from the public folder")

    scripts = [urljoin(base + "/", s) for s in re.findall(r'<script[^>]+src=["\']([^"\']+)', home)][:20]
    for js in (s for s in scripts if urlparse(s).netloc == p.netloc):
        _, _, src = get(js)
        for pat in SECRETS:
            for m in re.findall(pat, src):
                add("W-01", "critical", "Secret key in front-end code", f"{js} ...{m[-4:]}", "Move it to the server and rotate the key")
        c, _, b = get(js + ".map")
        if c == 200 and b.lstrip().startswith("{"):
            add("W-04", "high", "Source map is public", js + ".map", "Do not publish source maps")

    _, _, robots = get(base + "/robots.txt")
    if not any(b in robots.lower() for b in AI_BOTS):
        add("S-01", "medium", "No AI-crawler rules in robots.txt", "no GPTBot/ClaudeBot/CCBot entry", "Add robots.txt rules and bot protection")

    _, _, sm = get(base + "/sitemap.xml")
    for loc in re.findall(r"<loc>([^<]+)</loc>", sm):
        if re.search(r"admin|private|internal|staging", loc, re.I):
            add("S-03", "medium", "Sitemap lists a private-looking page", loc, "Remove it from the sitemap")

    return sorted(out, key=lambda f: -WEIGHT[f["severity"]])


def walk(o, path=""):
    if isinstance(o, dict):
        if isinstance(o.get("name"), str) and isinstance(o.get("value"), str):  # n8n header/param pair
            yield f"{path}.{o['name']}", o["value"]
        for k, v in o.items():
            yield from walk(v, f"{path}.{k}")
    elif isinstance(o, list):
        for i, v in enumerate(o):
            yield from walk(v, f"{path}[{i}]")
    elif isinstance(o, str):
        yield path, o


def scan_workflow(data):
    out = []
    add = lambda i, sev, what, proof, fix: out.append(dict(id=i, severity=sev, finding=what, proof=proof, fix=fix))
    nodes = data.get("nodes", [])  # n8n
    for n in nodes:
        if str(n.get("type", "")).lower().endswith("webhook") and str(n.get("parameters", {}).get("authentication", "none")).lower() == "none":
            add("N-01", "high", "Public webhook with no authentication", f"node '{n.get('name')}'", "Add header auth or a signature check")
    named = re.compile(r"(api[_-]?key|token|password|secret|authorization)", re.I)
    for path, val in walk(data):
        if val.startswith("=") or not val.strip():  # n8n expressions are not literals
            continue
        hit = next((m for pat in SECRETS for m in re.findall(pat, val)), None)
        if hit or (named.search(path.rsplit(".", 1)[-1]) and len(val) >= 8 and re.fullmatch(r"((Bearer|Basic) )?\S+", val.strip())):
            add("N-02", "critical", "Credential saved in plain text in the workflow", f"{path} ...{(hit or val)[-4:]}",
                "Move it to the tool's credential store and rotate it")
    if nodes and not data.get("settings", {}).get("errorWorkflow") and not any("errortrigger" in str(n.get("type", "")).lower() for n in nodes):
        add("N-03", "low", "No alert when the workflow fails", "no errorWorkflow or Error Trigger", "Add an error notification")
    return sorted(out, key=lambda f: -WEIGHT[f["severity"]])


def score(findings):
    return max(0, 100 - sum(WEIGHT[f["severity"]] for f in findings))


def selftest():
    import tempfile, threading
    from http.server import BaseHTTPRequestHandler, HTTPServer
    sf = os.path.join(tempfile.mkdtemp(), "secret")
    flawed = "sk_live_" + "a1B2c3D4e5F6g7H8i9J0k1L2"
    state = {"proof": False}

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_GET(self):
            host = self.headers["Host"]
            pages = {"/": '<script src="/app.js"></script>', "/app.js": f'var k="{flawed}";',
                     "/.env": "DB_PASS=hunter2", "/robots.txt": "User-agent: *",
                     "/sitemap.xml": "<loc>http://x/admin/panel</loc>",
                     PROOF_PATH: token(host, sf) if state["proof"] else "nope"}
            body = pages.get(self.path)
            self.send_response(200 if body else 404); self.end_headers()
            self.wfile.write((body or "").encode())

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_port}"
    try:
        scan(url, sf, proof=True); raise SystemExit("FAIL: scanned an unverified target")
    except PermissionError:
        pass
    state["proof"] = True
    f = scan(url, sf, proof=True)
    ids = {x["id"] for x in f}
    assert {"W-01", "W-04", "W-05", "S-01", "S-03"} <= ids, ids
    assert not any(flawed in json.dumps(x) for x in f), "secret leaked in full"
    assert score(f) < 100
    bad = {"nodes": [{"name": "In", "type": "n8n-nodes-base.webhook", "parameters": {"path": "x"}},
                     {"name": "Call", "type": "n8n-nodes-base.httpRequest", "parameters": {"headerValue": "Bearer " + flawed}}]}
    wf = scan_workflow(bad)
    assert {"N-01", "N-02", "N-03"} <= {x["id"] for x in wf}, wf
    assert flawed not in json.dumps(wf), "workflow secret leaked in full"
    pair = scan_workflow({"nodes": [{"name": "C", "type": "x", "parameters": {"p": [{"name": "Authorization", "value": "Bearer abcd1234efgh5678"}]}}]})
    assert any(x["id"] == "N-02" for x in pair) and "abcd1234efgh5678" not in json.dumps(pair), pair
    good = {"nodes": [{"name": "In", "type": "n8n-nodes-base.webhook", "parameters": {"authentication": "headerAuth"}},
                      {"name": "Call", "type": "n8n-nodes-base.httpRequest", "parameters": {"headerValue": "={{$env.KEY}}"}}],
            "settings": {"errorWorkflow": "abc"}}
    assert scan_workflow(good) == [], scan_workflow(good)
    print("selftest ok:", sorted(ids), "score", score(f))


if __name__ == "__main__":
    if sys.argv[1:] == ["--selftest"]:
        selftest()
    elif len(sys.argv) in (2, 3):
        target = [a for a in sys.argv[1:] if not a.startswith("--")][0]
        try:
            if target.endswith(".json"):
                f = scan_workflow(json.load(open(target, encoding="utf-8")))
            else:
                print("Only scan sites you own or have permission to test.", file=sys.stderr)
                f = scan(target, proof="--require-proof" in sys.argv)
        except PermissionError as e:
            sys.exit(str(e))
        print(f"Protection score: {score(f)}/100")
        for i, x in enumerate(f, 1):
            print(f"{i}. [{x['severity'].upper()}] {x['id']} {x['finding']}\n   proof: {x['proof']}\n   fix:   {x['fix']}")
    else:
        sys.exit(__doc__)
