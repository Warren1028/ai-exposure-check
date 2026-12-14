"""Small storage layer for scan history and saved leads, with two optional backends:
  1. Upstash/Vercel KV Redis over REST (UPSTASH_REDIS_REST_* or KV_REST_API_*): history, leads and rate limits shared across instances.
  2. Vercel Blob, private store (BLOB_READ_WRITE_TOKEN): history and leads as small JSON files.
With neither, nothing is saved and rate limits are kept in memory per server instance.
shortcut: Blob is read-modify-write on one file, so two leads in the same instant can overwrite each other; use Redis if volume grows."""
import json, os, re, time, urllib.error, urllib.request

URL = os.environ.get("UPSTASH_REDIS_REST_URL") or os.environ.get("KV_REST_API_URL")
TOKEN = os.environ.get("UPSTASH_REDIS_REST_TOKEN") or os.environ.get("KV_REST_API_TOKEN")
BLOB_TOKEN = os.environ.get("BLOB_READ_WRITE_TOKEN")
BLOB_API = os.environ.get("VERCEL_BLOB_API_URL", "https://vercel.com/api/blob")
_mem = {}


def redis_on():
    return bool(URL and TOKEN)


def blob_on():
    return bool(BLOB_TOKEN and BLOB_TOKEN.count("_") >= 4)


def enabled():
    return redis_on() or blob_on()


# ---- Redis ----
def cmd(*args):
    req = urllib.request.Request(URL, json.dumps(list(args)).encode(),
                                 {"Authorization": "Bearer " + TOKEN, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=5) as r:
        return json.load(r)["result"]


# ---- Blob (private store) ----
def _store_id():
    return BLOB_TOKEN.split("_")[3]  # vercel_blob_rw_<storeId>_<secret>


def _blob_get(path):
    """Parsed JSON of a private blob, or None if it does not exist."""
    url = f"https://{_store_id()}.private.blob.vercel-storage.com/{path}?cache=0"
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers={"Authorization": "Bearer " + BLOB_TOKEN}), timeout=8) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise


def _blob_put(path, data):
    req = urllib.request.Request(BLOB_API + "/?pathname=" + path, json.dumps(data).encode(), {
        "Authorization": "Bearer " + BLOB_TOKEN, "x-vercel-blob-store-id": _store_id(), "x-api-version": "13",
        "x-vercel-blob-access": "private", "x-allow-overwrite": "1", "x-add-random-suffix": "0",
        "x-content-type": "application/json", "Content-Type": "application/json"}, method="PUT")
    urllib.request.urlopen(req, timeout=10).close()


def _hist_path(host):
    return "hist/" + re.sub(r"[^a-z0-9.-]", "_", host.lower()) + ".json"


# ---- public API ----
def allow(key, limit, window):
    """True while `key` has made at most `limit` calls in the last `window` seconds."""
    if redis_on():
        try:
            n = cmd("INCR", key)
            if n == 1:
                cmd("EXPIRE", key, window)
            return n <= limit
        except Exception:
            pass  # storage down: fall through to the in-memory limit
    now = time.time()
    hits = [t for t in _mem.get(key, []) if now - t < window] + [now]
    _mem[key] = hits
    return len(hits) <= limit


def last_scan(host):
    try:
        if redis_on():
            r = cmd("LRANGE", "hist:" + host, 0, 0)
            return json.loads(r[0]) if r else None
        if blob_on():
            h = _blob_get(_hist_path(host)) or []
            return h[0] if h else None
    except Exception:
        pass
    return None


def save_scan(host, score, findings):
    entry = {"t": int(time.time()), "score": score, "findings": findings}
    try:
        if redis_on():
            cmd("LPUSH", "hist:" + host, json.dumps(entry))
            cmd("LTRIM", "hist:" + host, 0, 49)
        elif blob_on():
            _blob_put(_hist_path(host), ([entry] + (_blob_get(_hist_path(host)) or []))[:50])
    except Exception:
        pass


def add_lead(email, host, score):
    entry = {"t": int(time.time()), "email": email, "host": host, "score": score}
    try:
        if redis_on():
            cmd("RPUSH", "leads", json.dumps(entry))
            cmd("LTRIM", "leads", -5000, -1)
        elif blob_on():
            _blob_put("leads.json", ((_blob_get("leads.json") or []) + [entry])[-5000:])
    except Exception:
        pass


def list_leads():
    """Newest first. None means no storage is connected. Raises if storage is connected but cannot be read."""
    if redis_on():
        return [json.loads(x) for x in reversed(cmd("LRANGE", "leads", 0, -1) or [])]
    if blob_on():
        return list(reversed(_blob_get("leads.json") or []))
    return None


def diagnose():
    """Which storage settings this server can see. Variable names only, never values."""
    return {"redis": redis_on(), "blob": blob_on(),
            "vars": sorted(k for k in os.environ if k.startswith(("BLOB_", "KV_", "UPSTASH_")))}
