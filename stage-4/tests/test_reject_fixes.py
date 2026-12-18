"""Regression tests for the stage-3 review REJECT at 2d2e4e5:

1. The live `GET /summary` must reflect the highest accepted day after ANY accepted
   mutation raises it — including the non-exposure paths (releases, tokens, freezes,
   yanks, plans), which previously left a stale cached summary.
2. The request-time GC policy (1 s limit at the largest volume) must not trade latency
   for a leak: collections stay enabled with raised thresholds, and the per-request
   collect-then-freeze must leave no garbage in the permanent generation.
3. `scripts/container_check.py setup` must exit before the verify section, so the
   documented setup -> hard restart -> verify flow passes its own assertions.

Run: python -m unittest discover -s tests -v   (from stage-3/)
"""
from __future__ import annotations

import gc
import os
import subprocess
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app.server import serve  # noqa: E402
from test_api import Api  # noqa: E402

FEED, SCAN, OPS = "tok-feed", "tok-scan", "tok-ops"
RESET = {"teams": [{"team_id": "t1", "token": "tok-t1"}],
         "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3,
                          "windows": [0, 1, 2, 3, 4, 5, 6]}],
         "feed_token": FEED, "scanner_token": SCAN, "ops_token": OPS}
SCRIPT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                      "scripts", "container_check.py")


class _ServiceTestCase(unittest.TestCase):
    """An in-process service on a fresh database (one per test)."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.server = serve(0, os.path.join(self.dir.name, "state.db"))
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.port}"
        self.api = Api(self.port)

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.server.RequestHandlerClass.store.close()
        self.dir.cleanup()


class SummaryAdvanceTest(_ServiceTestCase):
    """The reviewer's day-8 repro, once per non-exposure day-advance path."""

    def _seed_day_zero(self, fixed=None):
        assert self.api.post("/_test/reset", RESET, None)[0] == 204
        for version in ("1.0.0", "1.1.0"):
            assert self.api.post("/releases", {"package": "libz", "version": version,
                                               "day": 0}, FEED, f"r{version}")[0] == 201
        assert self.api.post("/advisories", {
            "advisory_id": "A1", "package": "libz",
            "ranges": [{"introduced": None, "fixed": fixed}],
            "severity": 90, "likelihood": 100, "day": 0}, FEED, "a1")[0] == 201
        assert self.api.post("/deployments/d1/scans", {
            "day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]},
            SCAN, "s1")[0] == 200
        status, summary = self.api.get("/summary", OPS)
        self.assertEqual((status, summary), (200, {
            "day": 0, "open_exposures": 1, "overdue": 0, "exploited_open": 0,
            "risk": 270}))

    def _advance(self, how: str):
        if how == "release":
            return self.api.post("/releases", {"package": "libz", "version": "2.0.0",
                                               "day": 8}, FEED, "adv")
        if how == "token":
            return self.api.post("/tokens", {"team_id": "t1", "token": "tok-t1-x",
                                             "day": 8}, OPS, "adv")
        if how == "freeze":
            return self.api.post("/freezes", {"deployment_id": "d1", "from": 9,
                                              "until": 9, "day": 8}, OPS, "adv")
        if how == "yank":
            return self.api.post("/yanks", {"package": "libz", "version": "1.1.0",
                                            "day": 8}, FEED, "adv")
        if how == "plan":
            return self.api.post("/plans", {"day": 8, "slots": 0}, OPS, "adv")
        raise AssertionError(how)

    def test_live_summary_after_each_non_exposure_advance(self):
        for how in ("release", "token", "freeze", "yank", "plan"):
            with self.subTest(advance=how):
                self._seed_day_zero()
                status, _ = self._advance(how)
                self.assertIn(status, (200, 201))
                status, summary = self.api.get("/summary", OPS)
                self.assertEqual((status, summary), (200, {
                    "day": 8, "open_exposures": 1, "overdue": 1, "exploited_open": 0,
                    "risk": 1350}), f"stale live summary after {how} advance")
                # repeated reads stay consistent, and the past is still readable
                self.assertEqual(self.api.get("/summary", OPS)[1], summary)
                status, past = self.api.get("/summary?as_of=0", OPS)
                self.assertEqual((status, past["day"], past["risk"]), (200, 0, 270))

    def test_live_summary_after_exposure_advances_still_correct(self):
        self._seed_day_zero(fixed="2.0.0")
        # a scan on a later day closes the exposure and raises the day
        assert self.api.post("/releases", {"package": "libz", "version": "2.0.0",
                                           "day": 0}, FEED, "r2")[0] == 201
        assert self.api.post("/deployments/d1/scans", {
            "day": 9, "packages": [{"package": "libz", "version": "2.0.0"}]},
            SCAN, "s9")[0] == 200
        status, summary = self.api.get("/summary", OPS)
        self.assertEqual((status, summary), (200, {
            "day": 9, "open_exposures": 0, "overdue": 0, "exploited_open": 0,
            "risk": 0}))
        # a same-day advisory reopens an exposure; the cache must refresh too
        assert self.api.post("/advisories", {
            "advisory_id": "A2", "package": "libz",
            "ranges": [{"introduced": "2.0.0", "fixed": None}],
            "severity": 10, "likelihood": 100, "day": 9}, FEED, "a2")[0] == 201
        status, summary = self.api.get("/summary", OPS)
        self.assertEqual((status, summary["day"], summary["open_exposures"],
                          summary["risk"]), (200, 9, 1, 30))

    def test_summary_fresh_after_import_and_reset(self):
        self._seed_day_zero()
        self._advance("release")
        status, document = self.api.get("/_test/export")
        self.assertEqual(status, 200)
        assert self.api.post("/_test/import", document, None)[0] == 204
        status, summary = self.api.get("/summary", OPS)
        self.assertEqual((status, summary["day"], summary["risk"]), (200, 8, 1350))
        self._seed_day_zero()
        status, summary = self.api.get("/summary", OPS)
        self.assertEqual((status, summary["day"], summary["risk"]), (200, 0, 270))


class GcPolicyTest(_ServiceTestCase):
    """The GC policy behind the 1 s limit: enabled with raised thresholds, and no
    request may leave garbage in the permanent generation (frozen garbage is only
    released by the next reset/import; a heavy plan used to freeze megabytes of it)."""

    def _seed_working_world(self, deployments=8, packages=10):
        reset = {"teams": [{"team_id": "t1", "token": "tok-t1"}],
                 "deployments": [{"deployment_id": f"d{i}", "team_id": "t1",
                                  "criticality": 3, "windows": list(range(7))}
                                 for i in range(deployments)],
                 "feed_token": FEED, "scanner_token": SCAN, "ops_token": OPS}
        assert self.api.post("/_test/reset", reset, None)[0] == 204
        names = [f"p{j}" for j in range(packages)]
        for name in names:
            for version in ("1.0.0", "1.1.0", "1.2.0"):
                assert self.api.post("/releases", {"package": name, "version": version,
                                                   "day": 0}, FEED, f"r{name}{version}")[0] == 201
            assert self.api.post("/advisories", {
                "advisory_id": f"A-{name}", "package": name,
                "ranges": [{"introduced": None, "fixed": "1.1.0"}],
                "severity": 50, "likelihood": 100, "day": 0}, FEED, f"a{name}")[0] == 201
        for i in range(deployments):
            assert self.api.post(f"/deployments/d{i}/scans", {
                "day": 0, "packages": [{"package": name, "version": "1.0.0"}
                                       for name in names]}, SCAN, f"s{i}")[0] == 200

    def test_gc_enabled_with_raised_thresholds(self):
        self.assertTrue(gc.isenabled())
        self.assertEqual(gc.get_threshold(), (50_000, 100, 100))

    def test_requests_leave_no_garbage_in_the_permanent_generation(self):
        self._seed_working_world()
        for day in range(1, 16):
            status, body = self.api.post("/plans", {"day": day, "slots": 5}, OPS, f"plan{day}")
            self.assertEqual(status, 201, body)
            status, body = self.api.get("/summary", OPS)
            self.assertEqual((status, body["day"]), (200, day))
            status, _ = self.api.post("/releases", {"package": "p0", "version": "bad", "day": day},
                                     FEED, f"bad{day}")
            self.assertEqual(status, 422)          # the handled-exception path
        # Everything the requests kept alive was frozen; whatever a full collection now
        # finds was frozen garbage. The leaky variant (freeze without collecting first)
        # froze tens of thousands of objects here; the policy must leave only test debris.
        gc.unfreeze()
        collected = gc.collect()
        self.assertLess(collected, 2_000, f"{collected} objects were frozen as garbage")


class ContainerCheckFlowTest(_ServiceTestCase):
    """The documented container_check flow: setup exits before verify; verify then
    passes against the state setup left (here without the kill, which the durability
    tests cover separately)."""

    def _run(self, mode):
        return subprocess.run([sys.executable, SCRIPT, self.url, mode],
                              capture_output=True, text=True, timeout=120)

    def test_setup_exits_before_verify_and_verify_passes(self):
        setup = self._run("setup")
        self.assertEqual(setup.returncode, 0, setup.stdout + setup.stderr)
        self.assertIn("setup ok", setup.stdout)
        self.assertNotIn("verify ok", setup.stdout)
        # setup must leave the day at 3 (stage 4: day 3 carries the late scan) and create
        # no day-3 plan
        status, summary = self.api.get("/summary", "tok-ops")
        self.assertEqual((status, summary["day"]), (200, 3))
        status, document = self.api.get("/_test/export")
        self.assertEqual(status, 200)
        self.assertEqual([p["day"] for p in document["payload"]["plans"]], [0])
        verify = self._run("verify")
        self.assertEqual(verify.returncode, 0, verify.stdout + verify.stderr)
        self.assertIn("verify ok", verify.stdout)


if __name__ == "__main__":
    unittest.main()
