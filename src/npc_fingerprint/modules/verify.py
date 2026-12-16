""""Verify" stage: turns what jsrecon found into checked facts, and reads the small set of standard,
self-declared discovery files every well-behaved site already publishes. Nothing here is guessed or
brute-forced: every request either follows a literal reference the site's own code contains, or reads one of
a fixed, documented list of convention paths (the same category as /.well-known/security.txt, which the tool
already reads). `--passive` or `--skip verify` disables this whole stage.
"""
from __future__ import annotations

import json
import re
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urljoin

from ..fetch.snapshot import PageSnapshot
from ..util import origin_of, trunc
from .scope import in_scope

RANK = {"admin": 0, "auth": 1, "api": 2, "file": 3, "route": 4, "ops": 5, "other": 6}
MAX_CHECKS = 15
MAX_SHADOW = 6
WORKERS = 6           # concurrent read-only GETs per target (replaces the old one-at-a-time loop with a fixed sleep)
MAX_BACKOFF = 5.0     # cap for honouring Retry-After between batches
SHADOW_RX = re.compile(r"^(.*/)v(\d+)(/.*)?$", re.I)

# Standard, published convention paths — the same category as /.well-known/security.txt. Never guessed beyond
# this fixed list, and robots.txt/sitemap.xml are read by every web crawler as a matter of course.
SCHEMA_PATHS = ("/robots.txt", "/sitemap.xml", "/.well-known/openid-configuration",
               "/openapi.json", "/swagger.json", "/api-docs", "/v3/api-docs")


def pick_candidates(recon_endpoints: dict) -> list[dict]:
    items = []
    for kind, lst in (recon_endpoints or {}).get("by_kind", {}).items():
        for e in lst:
            if e["value"].startswith(("http://", "https://", "/")):
                items.append({"value": e["value"], "kind": kind})
    items.sort(key=lambda e: RANK.get(e["kind"], 8))
    return items[:MAX_CHECKS]


def shadow_versions(paths: list[str]) -> list[dict]:
    """For a path the app's own code names .../v3/..., also propose v1 and v2 of that SAME path: a convention
    the app itself declared by using versioned paths at all, not a guess at an unrelated path."""
    out, seen = [], set()
    for p in paths:
        m = SHADOW_RX.match(p)
        if not m:
            continue
        n = int(m.group(2))
        for v in range(1, min(n, 9)):
            cand = f"{m.group(1)}v{v}{m.group(3) or ''}"
            if cand in seen or cand == p:
                continue
            seen.add(cand)
            out.append({"value": cand, "kind": "shadow", "derived_from": trunc(p, 100)})
            if len(out) >= MAX_SHADOW:
                return out
    return out


def _classify(status: int) -> tuple[str, str]:
    if status in (401, 403):
        return "confirmed", f"HTTP {status}: exists, requires authentication"
    if 200 <= status < 300:
        return "confirmed", f"HTTP {status}: live"
    if status in (301, 302, 303, 307, 308):
        return "confirmed", f"HTTP {status}: redirects"
    if status in (404, 410):
        return "noise", f"HTTP {status}: not found (a stale reference in the site's own code)"
    if status == 429:
        return "lead", "HTTP 429: rate-limited by the server"
    return "lead", f"HTTP {status}"


def _batches(items: list, n: int):
    for i in range(0, len(items), n):
        yield items[i:i + n]


def _needs_recheck(r) -> bool:
    """A failed request or a 403 from the plain HTTP client may be bot protection reacting to the client rather than
    the path: worth one more look through the real browser when there is one."""
    return r is None or bool(r.error) or r.status == 403


def _get_all(fetcher, fallback, urls: list[str], status_only: bool = False, **kw) -> list:
    """Concurrent GETs through `fetcher` (the thread-safe static client), then a re-check through `fallback` (the
    browser) for responses that look like the client, not the path, was refused (bot protection often 403s plain
    HTTP clients). The re-check first runs concurrently inside the open page; anything it cannot settle (redirects,
    cross-origin or CSP refusals) is re-checked one by one through the browser's request API. When only the status
    code matters the re-check is a HEAD, with GET as the fallback for servers that refuse HEAD."""
    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        out = list(pool.map(lambda u: fetcher.get(u, **kw), urls))
    if fallback is not None and fallback is not fetcher:
        redo = [i for i, r in enumerate(out) if _needs_recheck(r)]
        if redo and hasattr(fallback, "get_many"):
            many = (fallback.get_many([urls[i] for i in redo], method="HEAD") if status_only
                    else fallback.get_many([urls[i] for i in redo], method="GET", max_bytes=kw.get("max_bytes", 50_000)))
            settled = set()
            for i, r2 in zip(redo, many):
                if r2 is not None and r2.status not in (405, 501):
                    out[i] = r2          # the browser's own answer, even a 403: no need to ask the browser twice
                    settled.add(i)
            redo = [i for i in redo if i not in settled]
        for i in redo:
            u = urls[i]
            r2 = fallback.get(u, **{**kw, "method": "HEAD"}) if status_only else None
            if r2 is None or r2.error or r2.status in (405, 501):
                r2 = fallback.get(u, **kw)
            if r2 is not None and not r2.error:
                out[i] = r2
    return out


def _retry_after(r) -> float:
    ra = r.header("retry-after") if r is not None and not r.error else None
    return min(MAX_BACKOFF, float(ra.strip())) if ra and ra.strip().isdigit() else 0.0


def reachability(snap: PageSnapshot, fetcher, recon_endpoints: dict, target_host: str, allowed_scope: list[str] | None = None,
                 fallback=None) -> dict:
    """A single read-only GET per candidate (first 256 bytes only), status-coded and scope-checked. Requests run in
    small concurrent batches; if the server sends Retry-After, the next batch waits for it. Nothing outside scope is
    ever requested: those are reported as suppressed, not fetched."""
    cands = pick_candidates(recon_endpoints)
    shadows = shadow_versions([c["value"] for c in cands if c["value"].startswith("/")])
    results: list[dict] = []
    todo: list[tuple[dict, str]] = []
    for item in cands + shadows:
        val = item["value"]
        url = val if val.startswith(("http://", "https://")) else urljoin(snap.final_url, val)
        if not in_scope(url, target_host, allowed_scope):
            results.append({**item, "url": trunc(url, 160), "state": "suppressed", "status_code": None, "note": "outside scope: not requested"})
        elif fetcher is None:
            results.append({**item, "url": trunc(url, 160), "state": "unverified", "status_code": None, "note": "no fetcher available"})
        else:
            todo.append((item, url))
    requests = 0
    for i, batch in enumerate(_batches(todo, WORKERS)):
        responses = _get_all(fetcher, fallback, [u for _, u in batch], status_only=True, max_bytes=256, follow=False)
        requests += len(batch)
        snap.extra_requests.extend(["verify:reachability"] * len(batch))
        for (item, url), r in zip(batch, responses):
            if r is None or r.error:
                results.append({**item, "url": trunc(url, 160), "state": "unverified", "status_code": None,
                                "note": (r.error or "request failed")[:80] if r else "request blocked"})
                continue
            state, note = _classify(r.status)
            results.append({**item, "url": trunc(url, 160), "state": state, "status_code": r.status, "note": note})
        wait = max((_retry_after(r) for r in responses), default=0.0)
        if wait and (i + 1) * WORKERS < len(todo):
            time.sleep(wait)
    return {"checked": len(results), "requests": requests, "items": results,
            "note": "One read-only GET per item; nothing guessed beyond the site's own JavaScript and the versioned-path convention it already uses."}


def schema_discovery(snap: PageSnapshot, fetcher, fallback=None) -> dict:
    found = []
    if fetcher is None:
        return {"found": found, "checked": 0}
    base = origin_of(snap.final_url)
    fetched = _get_all(fetcher, fallback, [base + path for path in SCHEMA_PATHS], max_bytes=50_000)
    snap.extra_requests.extend(f"verify:{path}" for path in SCHEMA_PATHS)
    for path, r in zip(SCHEMA_PATHS, fetched):
        if r is None or r.error or r.status != 200 or not r.body:
            continue
        ctype = (r.header("content-type") or "").lower()
        body = r.body
        if path != "/robots.txt" and "html" in ctype and not body.lstrip().startswith((b"{", b"<?xml", b"User-agent", b"Sitemap")):
            continue  # a soft-404 HTML page, not the real resource
        info = {"path": path, "status": r.status, "content_type": ctype, "summary": "present"}
        text = body.decode("utf-8", "replace")
        if path == "/robots.txt":
            disallow = [ln.split(":", 1)[1].strip() for ln in text.splitlines() if ln.lower().startswith("disallow:") and ln.split(":", 1)[1].strip()]
            info["summary"] = f"{len(disallow)} Disallow rule(s)" if disallow else "present, no Disallow rules"
        elif path == "/sitemap.xml":
            n = text.lower().count("<loc>")
            info["summary"] = f"{n} URL(s) listed" if n else "present"
        elif path.endswith("openid-configuration"):
            try:
                doc = json.loads(text)
                info["summary"] = f"issuer {trunc(doc.get('issuer', '?'), 60)}"
            except ValueError:
                continue
        elif path.endswith((".json",)) or "api-docs" in path:
            try:
                doc = json.loads(text)
                ver = doc.get("openapi") or doc.get("swagger")
                if not ver:
                    continue
                title = (doc.get("info") or {}).get("title", "API")
                info["summary"] = f"{trunc(title, 40)} (OpenAPI {ver}, {len(doc.get('paths') or {})} paths)"
            except ValueError:
                continue
        found.append(info)
    return {"found": found, "checked": len(SCHEMA_PATHS)}
