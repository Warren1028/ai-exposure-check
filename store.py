"""Tiny storage layer. Uses an Upstash/Vercel KV Redis over REST when its env vars are set, otherwise
falls back to in-memory limits (per server instance) and no saved history."""
import json, os, time, urllib.request

URL = os.environ.get("UPSTASH_REDIS_REST_URL") or os.environ.get("KV_REST_API_URL")
TOKEN = os.environ.get("UPSTASH_REDIS_REST_TOKEN") or os.environ.get("KV_REST_API_TOKEN")
_mem = {}  # shortcut: per-instance fallback, set the Redis env vars for limits shared across instances


def enabled():
    return bool(URL and TOKEN)


def cmd(*args):
    req = urllib.request.Request(URL, json.dumps(list(args)).encode(),
                                 {"Authorization": "Bearer " + TOKEN, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=5) as r:
        return json.load(r)["result"]


def allow(key, limit, window):
    """True while `key` has made at most `limit` calls in the last `window` seconds."""
    if enabled():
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
    if not enabled():
        return None
    try:
        r = cmd("LRANGE", "hist:" + host, 0, 0)
        return json.loads(r[0]) if r else None
    except Exception:
        return None


def save_scan(host, score, findings):
    if enabled():
        try:
            cmd("LPUSH", "hist:" + host, json.dumps({"t": int(time.time()), "score": score, "findings": findings}))
            cmd("LTRIM", "hist:" + host, 0, 49)
        except Exception:
            pass


def add_lead(email, host, score):
    if enabled():
        try:
            cmd("RPUSH", "leads", json.dumps({"t": int(time.time()), "email": email, "host": host, "score": score}))
        except Exception:
            pass


def list_leads():
    """Newest first. None means storage is not connected."""
    if not enabled():
        return None
    try:
        return [json.loads(x) for x in reversed(cmd("LRANGE", "leads", 0, -1) or [])]
    except Exception:
        return None
