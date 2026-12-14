"""Vercel function: GET with `Authorization: Bearer <password>` returns the saved leads, newest first."""
import hashlib, hmac, json, os, sys
from http.server import BaseHTTPRequestHandler

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import store

# PBKDF2-SHA256 of the admin password. Set ADMIN_PASSWORD in the host's environment to override it.
SALT = bytes.fromhex("b6a3b1782f95a29ec67706682874d662")
HASH = bytes.fromhex("9be4f4011ee27155176c8d390bedb1a3bccfb7006a5d236e427c08b49c7c66c6")


def derive(password, salt=SALT):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000)


def password_ok(password):
    env = os.environ.get("ADMIN_PASSWORD")
    return hmac.compare_digest(derive(env) if env else HASH, derive(password))


class handler(BaseHTTPRequestHandler):
    def do_GET(self):
        fwd = self.headers.get("X-Forwarded-For", "").split(",")[0].strip() or self.client_address[0]
        cid = hashlib.sha256(fwd.encode()).hexdigest()[:12]
        auth = self.headers.get("Authorization", "")
        if not store.allow("rl:admin:" + cid, 20, 900):  # slows password guessing
            code, out = 429, {"error": "Too many attempts. Try again in 15 minutes."}
        elif not auth.startswith("Bearer ") or not password_ok(auth[7:]):
            code, out = 401, {"error": "Wrong password."}
        else:
            try:
                leads = store.list_leads()
                if leads is None:
                    code, out = 503, {"error": "Storage is not connected, so no leads are saved.", "storage": store.diagnose()}
                else:
                    code, out = 200, {"leads": leads}
            except Exception as e:  # storage is connected but unreadable: say why, without secrets
                code, out = 502, {"error": "Storage error: " + type(e).__name__ + " " + str(e)[:120], "storage": store.diagnose()}
        print(json.dumps({"kind": "admin", "client": cid, "status": code}), flush=True)
        data = json.dumps(out).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
