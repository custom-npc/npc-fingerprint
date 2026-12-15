"""A tiny local website for end-to-end tests: one page, one first-party script that references API endpoints,
robots.txt and an OpenAPI document. Runs on 127.0.0.1 on a free port; nothing leaves the machine."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PAGE = b"""<!doctype html>
<html><head><title>Fixture Shop</title>
<meta name="generator" content="WordPress 6.4.2">
<script src="/static/app.js"></script>
</head><body><h1>Fixture Shop</h1><p>Hello.</p></body></html>"""

APP_JS = b"""/*! fixture app v1.0.0 */
const API = "/api/v2/orders";
function load() { return fetch("/api/v1/users").then(r => r.json()); }
function admin() { return fetch("/admin/panel"); }
const gone = "/api/v1/legacy-report";
"""

OPENAPI = json.dumps({"openapi": "3.0.3", "info": {"title": "Fixture API", "version": "1"},
                      "paths": {"/api/v1/users": {}, "/api/v2/orders": {}, "/api/v2/orders/{id}": {}}}).encode()

ROUTES = {
    "/": (200, "text/html; charset=utf-8", PAGE),
    "/static/app.js": (200, "application/javascript", APP_JS),
    "/api/v1/users": (200, "application/json", b'[{"id":1}]'),
    "/api/v2/orders": (200, "application/json", b"[]"),
    "/admin/panel": (403, "text/plain", b"forbidden"),
    "/robots.txt": (200, "text/plain", b"User-agent: *\nDisallow: /internal/\nDisallow: /backup/\n"),
    "/openapi.json": (200, "application/json", OPENAPI),
}


class Handler(BaseHTTPRequestHandler):
    server_version = "nginx/1.18.0"
    sys_version = ""
    hits: list = []

    def _send(self, with_body: bool):
        path = self.path.split("?", 1)[0]
        Handler.hits.append((self.command, path))
        status, ctype, body = ROUTES.get(path, (404, "text/html", b"<h1>Not Found</h1>"))
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Powered-By", "PHP/7.4.3")
        self.end_headers()
        if with_body:
            self.wfile.write(body)

    def do_GET(self):
        self._send(True)

    def do_HEAD(self):
        self._send(False)

    def do_OPTIONS(self):
        Handler.hits.append(("OPTIONS", self.path.split("?", 1)[0]))
        self.send_response(204)
        self.send_header("Allow", "GET, HEAD, OPTIONS")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *a):
        pass


class FixtureSite:
    def __enter__(self):
        Handler.hits = []
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        return self

    @property
    def hits(self):
        return Handler.hits

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()
