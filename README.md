# AI Exposure Check
Web page (`index.html`), serverless API (`api/check.py`) and a passive scanner (`scan.py`, Python 3, stdlib only).

```
python scan.py https://yoursite.com    # site scan, needs ownership proof (file or DNS TXT), --no-proof to skip
python scan.py workflow.json           # n8n export or Make blueprint, offline
python scan.py prompt.md               # AI agent system prompt, offline
python scan.py --selftest
```

Optional Vercel environment variables:
- `SCAN_SECRET`: private salt for ownership tokens.
- `BLOB_READ_WRITE_TOKEN`: connect a private Vercel Blob store to save scan history and leads (no shared rate limits).
- `UPSTASH_REDIS_REST_URL` and `UPSTASH_REDIS_REST_TOKEN` (or `KV_REST_API_URL` and `KV_REST_API_TOKEN`): shared rate limits, scan history, lead capture.
- `ADMIN_PASSWORD`: replaces the built-in password for `/admin.html` (leads page).
- `REQUIRE_PROOF=0`: turn off the ownership check (testing only).

Only scan sites you own or have written permission to test.
