"""Bulk people parsing and Clerk invitations / allowlist (development keys only). Stdlib only."""
import csv
import json
import re
import urllib.error
import urllib.request

EMAIL = re.compile(r"^[^@\sA-Z*]+@[^@\sA-Z*]+\.[^@\sA-Z*]+$")  # same rule as factory.py allowed_emails
API = "https://api.clerk.com"


def _clip(s, n=60):
    return s if len(s) <= n else s[:n]


def parse_people(text):
    """Return (emails, problems) from pasted text or CSV content."""
    emails, problems, seen = [], [], set()
    lines = text.lstrip("﻿").splitlines()

    def take(n, tok):
        tok = tok.strip().strip("\"'<>").strip().lower()
        if not tok:
            return
        if not EMAIL.match(tok):
            problems.append(f"line {n}: '{_clip(tok)}' is not an email address")
        elif tok not in seen:
            seen.add(tok)
            emails.append(tok)

    col = delim = start = None
    for i, ln in enumerate(lines):
        if ln.strip():
            d = ";" if ln.count(";") > ln.count(",") else ","
            cells = [c.strip().strip("\"'").lower() for c in next(csv.reader([ln], delimiter=d))]
            if "email" in cells:
                col, delim, start = cells.index("email"), d, i + 1
            break
    if col is not None:
        for n, ln in enumerate(lines[start:], start + 1):
            if ln.strip():
                row = next(csv.reader([ln], delimiter=delim))
                if col < len(row):
                    take(n, row[col])
    else:
        for n, ln in enumerate(lines, 1):
            for tok in re.split(r"[\s,;]+", ln):
                take(n, tok)
    return emails, problems


def _post(secret_key, url, body):
    req = urllib.request.Request(url, json.dumps(body).encode(), method="POST", headers={
        "Authorization": "Bearer " + secret_key, "Content-Type": "application/json", "Accept": "application/json"})
    try:
        with urllib.request.build_opener().open(req, timeout=15):
            return "ok"
    except urllib.error.HTTPError as e:
        try:
            err = (json.loads(e.read().decode("utf-8", "replace")).get("errors") or [{}])[0]
        except Exception:
            err = {}
        code, msg = str(err.get("code", "")).lower(), str(err.get("message") or err.get("long_message") or f"HTTP {e.code}")
        if 400 <= e.code < 500 and ("duplicate" in code or "exists" in code):
            return "already invited or member"
        return "failed: " + msg.replace(secret_key, "***")[:120]
    except Exception as e:
        return "failed: " + (str(getattr(e, "reason", None) or e) or type(e).__name__).replace(secret_key, "***")[:120]


def _run(secret_key, emails, path, make, api_url):
    if not isinstance(secret_key, str) or not secret_key.startswith("sk_test_"):
        raise ValueError("Clerk secret key must be a development key (starting with sk_test_)")
    url = api_url.rstrip("/") + path
    out = []
    for e in emails:
        r = _post(secret_key, url, make(e))
        out.append((e, "invited" if r == "ok" else r))
    return out


def invite(secret_key, emails, redirect_url, api_url=API):
    """Send a Clerk invitation per email -> [(email, outcome)]."""
    return _run(secret_key, emails, "/v1/invitations", lambda e: {
        "email_address": e, "redirect_url": redirect_url, "notify": True, "ignore_existing": True}, api_url)


def allowlist(secret_key, emails, api_url=API):
    """Add each email to Clerk's allowlist -> [(email, outcome)] (outcome 'invited' means added)."""
    return _run(secret_key, emails, "/v1/allowlist_identifiers", lambda e: {"identifier": e, "notify": False}, api_url)
