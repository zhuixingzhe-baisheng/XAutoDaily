#!/usr/bin/env python3
"""Fetch a URL through whateverorigin.org proxy (which can reach t.me)."""
import sys, json, urllib.parse, urllib.request, ssl

def fetch(url, timeout=60):
    api = "https://www.whateverorigin.org/get?url=" + urllib.parse.quote(url, safe="")
    req = urllib.request.Request(api, headers={"User-Agent": "Mozilla/5.0"})
    ctx = ssl.create_default_context()
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
        raw = r.read().decode("utf-8", errors="replace")
    try:
        obj = json.loads(raw)
        return obj.get("contents", ""), obj.get("status", {}).get("http_code")
    except Exception:
        return raw, None

if __name__ == "__main__":
    url = sys.argv[1]
    out = sys.argv[2] if len(sys.argv) > 2 else None
    content, code = fetch(url)
    if out:
        open(out, "w", encoding="utf-8").write(content)
        print(f"saved {out} ({len(content)} chars) http={code}")
    else:
        sys.stdout.write(content)
