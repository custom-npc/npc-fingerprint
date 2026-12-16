"""Endpoint/schema verification: concurrency, the browser re-check path, scope and Retry-After handling.

All fetchers here are fakes: no network is used.
"""
import threading
import time
import unittest
from unittest import mock

from npc_fingerprint.fetch.snapshot import PageSnapshot
from npc_fingerprint.fetch.static import FetchResult
from npc_fingerprint.modules import verify


def res(url, status, headers=(), body=b"", error=None):
    return FetchResult(url=url, status=None if error else status, headers=list(headers), body=body, error=error)


class FakeStatic:
    """Thread-safe fake: answers from a table, records calls and peak concurrency."""

    def __init__(self, table, delay=0.0):
        self.table, self.delay = table, delay
        self.calls, self.active, self.peak = [], 0, 0
        self._lock = threading.Lock()

    def get(self, url, **kw):
        with self._lock:
            self.calls.append((url, kw.get("method", "GET")))
            self.active += 1
            self.peak = max(self.peak, self.active)
        try:
            if self.delay:
                time.sleep(self.delay)
            spec = self.table.get(url, 404)
            return spec(url) if callable(spec) else res(url, spec)
        finally:
            with self._lock:
                self.active -= 1


class FakeBrowser:
    """Fake browser fetcher: `get_many` answers from `many` (None = could not settle), `get` from `single`."""

    def __init__(self, many=None, single=None, with_many=True):
        self.many, self.single = many or {}, single or {}
        self.single_calls, self.many_calls = [], []
        if not with_many:
            self.get_many = None

    def get_many(self, urls, method="HEAD", max_bytes=0):
        self.many_calls.append((tuple(urls), method, max_bytes))
        out = []
        for u in urls:
            st = self.many.get(u)
            out.append(None if st is None else res(u, st, body=b"x" * 10 if max_bytes else b""))
        return out

    def get(self, url, **kw):
        self.single_calls.append((url, kw.get("method", "GET")))
        st = self.single.get((url, kw.get("method", "GET")), self.single.get(url, 404))
        return res(url, st)


class GetAll(unittest.TestCase):
    def test_static_results_kept_when_not_blocked(self):
        urls = [f"https://t.example/{i}" for i in range(4)]
        static = FakeStatic({u: 200 for u in urls})
        browser = FakeBrowser()
        out = verify._get_all(static, browser, urls, status_only=True, max_bytes=256)
        self.assertEqual([r.status for r in out], [200] * 4)
        self.assertEqual(browser.many_calls, [])
        self.assertEqual(browser.single_calls, [])

    def test_runs_concurrently(self):
        urls = [f"https://t.example/{i}" for i in range(6)]
        static = FakeStatic({u: 200 for u in urls}, delay=0.05)
        verify._get_all(static, None, urls, max_bytes=256)
        self.assertGreater(static.peak, 1, "static requests should overlap")

    def test_403_rechecked_concurrently_in_page_then_redirect_one_by_one(self):
        a, b, c = "https://t.example/a", "https://t.example/b", "https://t.example/c"
        static = FakeStatic({a: 403, b: 403, c: 200})
        # in-page: a settles as 200; b is a redirect (fetch hides it) -> None -> single HEAD gives the real 301
        browser = FakeBrowser(many={a: 200}, single={(b, "HEAD"): 301})
        out = verify._get_all(static, browser, [a, b, c], status_only=True, max_bytes=256)
        self.assertEqual([r.status for r in out], [200, 301, 200])
        self.assertEqual(browser.many_calls, [((a, b), "HEAD", 0)])
        self.assertEqual(browser.single_calls, [(b, "HEAD")])

    def test_head_refused_falls_back_to_get(self):
        a = "https://t.example/a"
        static = FakeStatic({a: 403})
        browser = FakeBrowser(many={a: 405}, single={(a, "HEAD"): 405, (a, "GET"): 200})
        out = verify._get_all(static, browser, [a], status_only=True, max_bytes=256)
        self.assertEqual(out[0].status, 200)
        self.assertEqual(browser.single_calls, [(a, "HEAD"), (a, "GET")])

    def test_body_recheck_uses_get_with_cap(self):
        a = "https://t.example/robots.txt"
        static = FakeStatic({a: 403})
        browser = FakeBrowser(many={a: 200})
        out = verify._get_all(static, browser, [a], max_bytes=50_000)
        self.assertEqual(out[0].status, 200)
        self.assertEqual(browser.many_calls, [((a,), "GET", 50_000)])

    def test_genuine_403_stays_403(self):
        a = "https://t.example/admin"
        static = FakeStatic({a: 403})
        browser = FakeBrowser(many={a: 403})
        out = verify._get_all(static, browser, [a], status_only=True, max_bytes=256)
        self.assertEqual(out[0].status, 403)

    def test_errors_rechecked(self):
        a = "https://t.example/a"
        static = FakeStatic({a: lambda u: res(u, None, error="ConnectionError: reset")})
        browser = FakeBrowser(many={a: 200})
        out = verify._get_all(static, browser, [a], status_only=True, max_bytes=256)
        self.assertEqual(out[0].status, 200)

    def test_fallback_without_get_many(self):
        a = "https://t.example/a"
        static = FakeStatic({a: 403})
        browser = FakeBrowser(single={(a, "HEAD"): 200}, with_many=False)
        browser.get_many = None
        del browser.get_many  # a fetcher that has no batch method at all
        out = verify._get_all(static, browser, [a], status_only=True, max_bytes=256)
        self.assertEqual(out[0].status, 200)


def snap_for(url="https://t.example/"):
    return PageSnapshot(mode="static", url=url, final_url=url, status=200)


def endpoints(*values, kind="api"):
    return {"by_kind": {kind: [{"value": v} for v in values]}}


class Reachability(unittest.TestCase):
    def test_classifies_and_suppresses_out_of_scope(self):
        static = FakeStatic({"https://t.example/api/v1/users": 200, "https://t.example/api/admin": 403})
        out = verify.reachability(snap_for(), static, endpoints("/api/v1/users", "/api/admin", "https://other.example/api/x"), "t.example")
        by = {i["value"]: i for i in out["items"]}
        self.assertEqual(by["/api/v1/users"]["state"], "confirmed")
        self.assertEqual(by["/api/admin"]["status_code"], 403)
        self.assertEqual(by["https://other.example/api/x"]["state"], "suppressed")
        self.assertNotIn("https://other.example/api/x", [u for u, _ in static.calls])
        self.assertEqual(out["requests"], 2)

    def test_scope_flag_allows_extra_domain(self):
        static = FakeStatic({"https://other.example/api/x": 200})
        out = verify.reachability(snap_for(), static, endpoints("https://other.example/api/x"), "t.example", ["other.example"])
        self.assertEqual(out["items"][0]["state"], "confirmed")

    def test_only_first_bytes_requested_without_redirects(self):
        static = FakeStatic({"https://t.example/api/v1/a": 200})
        verify.reachability(snap_for(), static, endpoints("/api/v1/a"), "t.example")
        # the fake records only url/method; check the kwargs through a spy instead
        spy = mock.Mock(side_effect=lambda u, **kw: res(u, 200))
        static.get = spy
        verify.reachability(snap_for(), static, endpoints("/api/v1/a"), "t.example")
        self.assertEqual(spy.call_args.kwargs, {"max_bytes": 256, "follow": False})

    def test_retry_after_pauses_between_batches_only(self):
        paths = [f"/api/v1/p{i}" for i in range(verify.WORKERS + 1)]
        table = {f"https://t.example{p}": (lambda u: res(u, 429, headers=[("Retry-After", "2")])) for p in paths}
        static = FakeStatic(table)
        with mock.patch.object(verify.time, "sleep") as slept:
            verify.reachability(snap_for(), static, endpoints(*paths), "t.example")
        slept.assert_called_once_with(2.0)

    def test_retry_after_is_capped(self):
        paths = [f"/api/v1/p{i}" for i in range(verify.WORKERS + 1)]
        table = {f"https://t.example{p}": (lambda u: res(u, 429, headers=[("Retry-After", "3600")])) for p in paths}
        with mock.patch.object(verify.time, "sleep") as slept:
            verify.reachability(snap_for(), FakeStatic(table), endpoints(*paths), "t.example")
        slept.assert_called_once_with(verify.MAX_BACKOFF)

    def test_no_pause_after_last_batch(self):
        table = {"https://t.example/api/v1/a": (lambda u: res(u, 429, headers=[("Retry-After", "2")]))}
        with mock.patch.object(verify.time, "sleep") as slept:
            verify.reachability(snap_for(), FakeStatic(table), endpoints("/api/v1/a"), "t.example")
        slept.assert_not_called()


class SchemaDiscovery(unittest.TestCase):
    def test_reads_robots_and_openapi_and_ignores_soft_404(self):
        base = "https://t.example"
        robots = lambda u: res(u, 200, [("content-type", "text/plain")], b"User-agent: *\nDisallow: /private\nDisallow: /tmp\n")
        spec = lambda u: res(u, 200, [("content-type", "application/json")], b'{"openapi":"3.0.1","info":{"title":"Shop"},"paths":{"/a":{},"/b":{}}}')
        soft404 = lambda u: res(u, 200, [("content-type", "text/html")], b"<html>not here</html>")
        static = FakeStatic({base + "/robots.txt": robots, base + "/openapi.json": spec, base + "/swagger.json": soft404})
        out = verify.schema_discovery(snap_for(), static)
        found = {f["path"]: f["summary"] for f in out["found"]}
        self.assertEqual(found["/robots.txt"], "2 Disallow rule(s)")
        self.assertIn("OpenAPI 3.0.1, 2 paths", found["/openapi.json"])
        self.assertNotIn("/swagger.json", found)
        self.assertEqual(out["checked"], len(verify.SCHEMA_PATHS))


if __name__ == "__main__":
    unittest.main()
