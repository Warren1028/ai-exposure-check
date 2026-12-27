"""W-02 open Supabase/Firebase rules and W-03 API routes with no login.

Finding the database and routes in the site's own code is passive. Actually asking them for data is only done
when the site has opted in (OPT_IN_PATH), so this cannot be used to hunt for other people's open databases.
Requests are GET only, and no row values are read or reported.
"""
import base64, json, re
from urllib.parse import quote

OPT_IN_PATH = "/.well-known/athena-shield.txt"
OPT_IN_TEXT = "athena-shield: allow"
SENSITIVE = re.compile(r"user|profile|account|customer|client|order|payment|invoice|email|message|lead|admin|member|password|token|secret|phone|address", re.I)
SKIP_ROUTE = re.compile(r"delete|remove|logout|signout|send|create|update|reset|cron|unsubscribe|webhook|checkout|pay|trigger|run|sync|seed|migrate|auth|login|health|status|ping|public", re.I)
SUPABASE = re.compile(r"https://[a-z0-9]{8,40}\.supabase\.co")
JWT = re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.(eyJ[A-Za-z0-9_-]{10,})\.[A-Za-z0-9_-]{10,}")
PUBLISHABLE = re.compile(r"sb_publishable_[A-Za-z0-9_-]{20,}")
SECRET_KEY = re.compile(r"sb_secret_[A-Za-z0-9_-]{20,}")
RTDB = re.compile(r"https://[a-z0-9-]+(?:\.[a-z0-9-]+)?\.(?:firebaseio\.com|firebasedatabase\.app)")
PROJECT = re.compile(r"projectId[\"']?\s*:\s*[\"']([a-z0-9-]{4,40})[\"']")
ROUTE = re.compile(r"[\"'`](/api/[A-Za-z0-9_\-/]{1,60})[\"'`?]")


def role(token_payload):
    try:
        return json.loads(base64.urlsafe_b64decode(token_payload + "=" * (-len(token_payload) % 4))).get("role")
    except (ValueError, AttributeError):
        return None


def _json(body):
    try:
        return json.loads(body)
    except (ValueError, RecursionError):
        return None


def supabase(code, get, allowed, add):
    url = SUPABASE.search(code)
    for m in JWT.finditer(code):
        if role(m.group(1)) == "service_role":
            add("W-02", "critical", "Supabase service key is in the front-end code", f"service_role key ...{m.group(0)[-4:]}",
                "Remove it, rotate it now and use it only on your server. It ignores every database rule")
    secret = SECRET_KEY.search(code)
    if secret:
        add("W-02", "critical", "Supabase secret key is in the front-end code", f"...{secret.group(0)[-4:]}", "Remove it, rotate it now and use it only on your server")
    key = next((m.group(0) for m in JWT.finditer(code) if role(m.group(1)) == "anon"), None)
    if not key:
        found = PUBLISHABLE.search(code)
        key = found.group(0) if found else None
    if not (url and key):
        return False
    if not allowed:
        return True
    base, head = url.group(0), {"apikey": key, "Prefer": "count=exact"}
    if key.startswith("eyJ"):
        head["Authorization"] = "Bearer " + key
    tables = set(re.findall(r"\.from\([\"']([A-Za-z_][A-Za-z0-9_]{1,50})[\"']\)", code))
    spec = _json(get(base + "/rest/v1/", head)[2])
    if isinstance(spec, dict):
        tables |= {p.strip("/") for p in spec.get("paths", {}) if p != "/" and not p.startswith("/rpc/")}
    for table in sorted(tables)[:15]:
        status, headers, _ = get(f"{base}/rest/v1/{quote(table)}?select=*&limit=0", head)  # limit=0: a count, no rows
        total = next((v for k, v in headers.items() if k.lower() == "content-range"), "").rpartition("/")[2]
        if status in (200, 206) and total.isdigit() and int(total) > 0:
            add("W-02", "critical" if SENSITIVE.search(table) else "high", f"Anyone can read the Supabase table '{table}'",
                f"{total} rows readable with the public key", "Turn on Row Level Security and allow only the rows each user may see. Ignore if this data is meant to be public")
    return False


def firebase(code, get, allowed, add):
    db, project = RTDB.search(code), PROJECT.search(code)
    names = sorted(set(re.findall(r"\bcollection\([A-Za-z_$][\w$]{0,20},\s*[\"']([A-Za-z0-9_-]{2,50})[\"']", code)
                       + re.findall(r"\.collection\([\"']([A-Za-z0-9_-]{2,50})[\"']\)", code)))[:10]
    if not (db or (project and names)):
        return False
    if not allowed:
        return True
    if db:
        status, _, body = get(db.group(0) + "/.json?shallow=true")  # shallow=true: top-level names only
        if status == 200 and isinstance(_json(body), dict):
            add("W-02", "critical", "Firebase Realtime Database is open to anyone", "top level is readable without signing in",
                'Set rules so reading needs a signed-in user, for example ".read": "auth != null"')
    if project:
        for name in names:
            status, _, body = get(f"https://firestore.googleapis.com/v1/projects/{project.group(1)}/databases/(default)/documents/{name}?pageSize=1&mask.fieldPaths=__name__")
            data = _json(body)
            if status == 200 and isinstance(data, dict) and data.get("documents"):
                add("W-02", "critical" if SENSITIVE.search(name) else "high", f"Anyone can read the Firestore collection '{name}'",
                    "a document was listed without signing in", "Change Firestore rules so only the right signed-in user can read")
    return False


def api_routes(code, base, get, allowed, add):
    routes = sorted({r for r in ROUTE.findall(code) if not SKIP_ROUTE.search(r)})[:12]
    if not routes or not allowed:
        return bool(routes)
    for route in routes:
        status, headers, body = get(base + route)
        kind = next((v for k, v in headers.items() if k.lower() == "content-type"), "")
        data = _json(body) if status == 200 and "json" in kind else None
        first = data[0] if isinstance(data, list) and data else data
        if not isinstance(first, dict) or not first or set(first) <= {"error", "message", "ok", "success", "status"}:
            continue
        private = bool(SENSITIVE.search(" ".join(first)))
        add("W-03", "critical" if private else "high", f"API route answers without a login: {route}",
            "returned fields: " + ", ".join(list(first)[:6])[:120],
            "Check the signed-in user on the server before returning data. Ignore if this route is meant to be public")
    return False


def check(code, base, get, add):
    status, _, body = get(base + OPT_IN_PATH)
    allowed = status == 200 and OPT_IN_TEXT in body.lower()
    untested = []
    if supabase(code, get, allowed, add):
        untested.append(("W-02", "Supabase database rules"))
    if firebase(code, get, allowed, add):
        untested.append(("W-02", "Firebase database rules"))
    if api_routes(code, base, get, allowed, add):
        untested.append(("W-03", "API routes"))
    for ident, what in untested:
        add(ident, "low", f"{what} found but not tested", "no opt-in file on the site",
            f"If this is your site, publish a file at {OPT_IN_PATH} containing: {OPT_IN_TEXT} then scan again")
