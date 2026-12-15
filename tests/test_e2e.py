"""End-to-end: run the real CLI against a local fixture site (static mode, offline, no DNS). Only 127.0.0.1 is contacted."""
import contextlib
import io
import json
import re
import tempfile
import unittest

from npc_fingerprint.cli import main
from npc_fingerprint.render.report import SECTION_ORDER

from .fixture_site import FixtureSite

BASE_ARGS = ["--no-browser", "--offline", "--no-dns", "-q"]


def run_cli(args):
    out = io.StringIO()
    with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        rc = main(args + BASE_ARGS + ["--db-dir", d])
    return rc, out.getvalue()


class JsonScan(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with FixtureSite() as site:
            cls.rc, out = run_cli(["-u", site.url, "--json"])
            cls.hits = list(site.hits)
        cls.doc = json.loads(out)
        cls.rep = cls.doc["reports"][0]

    def test_exit_code_and_shape(self):
        self.assertEqual(self.rc, 0)
        self.assertEqual(self.doc["tool"], "npc-fingerprint")
        self.assertEqual(self.rep["target"]["status"], 200)

    def test_technologies_with_versions(self):
        techs = {t["name"]: t.get("version") for t in self.rep["technologies"]}
        self.assertEqual(techs.get("Nginx"), "1.18.0")
        self.assertEqual(techs.get("PHP"), "7.4.3")
        self.assertEqual(techs.get("WordPress"), "6.4.2")

    def test_endpoints_from_javascript_are_verified(self):
        items = {i["value"]: i for i in self.rep["recon"]["reachability"]["items"]}
        self.assertEqual(items["/api/v1/users"]["status_code"], 200)
        self.assertEqual(items["/api/v1/users"]["state"], "confirmed")
        self.assertEqual(items["/admin/panel"]["status_code"], 403)
        self.assertEqual(items["/api/v1/legacy-report"]["state"], "noise")
        self.assertEqual(items["/api/v1/orders"]["kind"], "shadow")      # v1 of a path the code names as v2

    def test_schema_files_found(self):
        found = {f["path"]: f["summary"] for f in self.rep["recon"]["schema_discovery"]["found"]}
        self.assertEqual(found["/robots.txt"], "2 Disallow rule(s)")
        self.assertIn("3 paths", found["/openapi.json"])

    def test_every_request_is_read_only(self):
        self.assertTrue(self.hits)
        self.assertLessEqual({m for m, _ in self.hits}, {"GET", "HEAD", "OPTIONS"})


class TextReport(unittest.TestCase):
    def test_sections_in_priority_order(self):
        with FixtureSite() as site:
            rc, out = run_cli(["-u", site.url, "--no-color", "--width", "100"])
        self.assertEqual(rc, 0)
        titles = re.findall(r"^(?:──|--) (.+?)  [─-]", out, re.M)     # Unicode or ASCII rules (ASCII when not a tty)
        self.assertIn("JavaScript recon", titles)
        self.assertIn("Security headers", titles)
        known = [t for t in titles if t in SECTION_ORDER]
        self.assertEqual(known, sorted(known, key=SECTION_ORDER.index))
        self.assertLess(titles.index("JavaScript recon"), titles.index("Security headers"))


class PassiveMode(unittest.TestCase):
    def test_no_verification_requests(self):
        with FixtureSite() as site:
            rc, _ = run_cli(["-u", site.url, "--passive", "--json"])
            paths = {p for _, p in site.hits}
        self.assertEqual(rc, 0)
        self.assertNotIn("/api/v1/users", paths)
        self.assertNotIn("/openapi.json", paths)
        self.assertNotIn("/admin/panel", paths)


if __name__ == "__main__":
    unittest.main()
