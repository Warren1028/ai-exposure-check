# AthenaShield
Website scan, file virus check, HTML/CSS check, and n8n/Make/AI agent review. Python 3, stdlib only.

```
python ../serve.py                     # run locally at http://localhost:8000
# Database and API tests (W-02, W-03) need a file at /.well-known/athena-shield.txt containing: athena-shield: allow
python scan.py https://yoursite.com    # site scan
python scan.py workflow.json           # n8n export or Make blueprint, offline
python scan.py prompt.md               # AI agent system prompt, offline
python checks.py anyfile               # virus check; .html and .css get the code check
python scan.py --selftest
python checks.py --selftest
```

Sample files for the demo are in `samples/`.

Optional Vercel environment variables:
- `BLOB_READ_WRITE_TOKEN`: connect a private Vercel Blob store to save leads (no shared rate limits).
- `UPSTASH_REDIS_REST_URL` and `UPSTASH_REDIS_REST_TOKEN` (or `KV_REST_API_URL` and `KV_REST_API_TOKEN`): shared rate limits, lead capture.
- `ADMIN_PASSWORD`: replaces the built-in password for `/admin.html` (leads page).

Only scan sites you own or have written permission to test.
