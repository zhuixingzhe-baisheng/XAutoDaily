#!/usr/bin/env python3
"""Try multiple public proxies to fetch a URL (target: telegram). Returns content of first that works."""
import sys, json, urllib.parse, urllib.request, ssl, re

ctx = ssl.create_default_context()
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"

def _get(url, timeout=45):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            return r.read()
    except Exception as e:
        return None

def try_all(target, want_text=True):
    q = urllib.parse.quote(target, safe="")
    candidates = [
        ("allorigins-get",   f"https://api.allorigins.win/get?url={q}"),
        ("allorigins-raw",   f"https://api.allorigins.win/raw?url={q}"),
        ("codetabs",         f"https://api.codetabs.com/v1/proxy/?quest={target}"),
        ("corseuorg",        f"https://cors.eu.org/{target}"),
        ("whateverorigin",   f"https://www.whateverorigin.org/get?url={q}"),
        ("corsproxy",        f"https://corsproxy.io/?url={q}"),
    ]
    for name, url in candidates:
        raw = _get(url)
        if raw is None:
            print(f"  [FAIL {name}] no response", file=sys.stderr); continue
        txt = raw.decode("utf-8", errors="replace")
        # detect real telegram content
        ok = ("tgme_widget_message" in txt) or ("XAutoDaily" in txt and "3.1.0" in txt)
        print(f"  [{name}] {len(raw)}B  telegram_ok={ok}", file=sys.stderr)
        if ok:
            # for allorigins-get, unwrap JSON
            try:
                obj = json.loads(txt)
                if "contents" in obj:
                    return obj["contents"], name
            except Exception:
                pass
            return txt, name
    return None, None

if __name__ == "__main__":
    target = sys.argv[1]
    content, name = try_all(target)
    if content is None:
        print("ALL PROXIES FAILED", file=sys.stderr); sys.exit(1)
    out = sys.argv[2] if len(sys.argv) > 2 else None
    if out:
        open(out, "w", encoding="utf-8").write(content)
        print(f"saved via {name}: {out} ({len(content)} chars)")
    else:
        sys.stdout.write(content)
