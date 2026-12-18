"""Stage-3 integration tests: release requirements, `via`, simultaneous upgrades and the
replaced rule 4, reads of the past (as_of), stage-2 import compatibility, durability of
the history across hard restarts, and concurrent historical reads.

Run: python -m unittest discover -s tests -v   (from stage-3/)
"""
from __future__ import annotations

import concurrent.futures as cf
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app.server import serve  # noqa: E402
from test_api import Api, FEED, OPS, SCANNER, fleet_body  # noqa: E402


class Stage3Test(unittest.TestCase):
    planner = "smart"

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.dir.name, "state.db")
        self.server = serve(0, self.db, self.planner)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.api = Api(self.port)
        status, _ = self.api.call("POST", "/_test/reset", body=fleet_body())
        assert status == 204, status

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.server.RequestHandlerClass.store.close()
        self.dir.cleanup()

    # --- helpers ---------------------------------------------------------------------

    def release(self, ecosystem, package, version, day=0, requires=None, key=None):
        body = {"package": package, "version": version, "day": day}
        if ecosystem is not None:
            body["ecosystem"] = ecosystem
        if requires is not None:
            body["requires"] = requires
        return self.api.post("/releases", body, FEED,
                             key or f"rel-{ecosystem}-{package}-{version}-{day}")

    def advise(self, advisory_id, ecosystem, package, introduced, fixed, day=0,
               severity=75, key=None):
        body = {"advisory_id": advisory_id, "package": package,
                "ranges": [{"introduced": introduced, "fixed": fixed}],
                "severity": severity, "likelihood": 100, "day": day}
        if ecosystem is not None:
            body["ecosystem"] = ecosystem
        return self.api.post("/advisories", body, FEED, key or f"adv-{advisory_id}")

    def scan(self, deployment_id, running, day=0, key=None):
        packages = [{"ecosystem": e, "package": p, "version": v} for e, p, v in running]
        return self.api.post(f"/deployments/{deployment_id}/scans",
                             {"day": day, "packages": packages}, SCANNER,
                             key or f"scan-{deployment_id}-{day}-{len(running)}-{key}")

    def change(self, deployment_id, day=0, key=None, **fields):
        return self.api.post(f"/deployments/{deployment_id}/changes",
                             {"day": day, **fields}, OPS, key or f"chg-{deployment_id}-{day}")

    def plan(self, day, slots, key=None):
        return self.api.post("/plans", {"day": day, "slots": slots}, OPS,
                             key or f"plan-{day}")

    def exposures(self, query="", token=OPS):
        return self.api.get(f"/exposures{query}", token)

    def summary(self, query=""):
        return self.api.get(f"/summary{query}", OPS)

    def deployment(self, deployment_id, query="", token=OPS):
        return self.api.get(f"/deployments/{deployment_id}{query}", token)

    def req(self, package, introduced=None, fixed=None):
        return {"package": package, "range": {"introduced": introduced, "fixed": fixed}}

    def bundle(self, day=0):
        """The spec's Plans example: libz, api and worker at 1.0.0; both clients require
        libz below 1.1.0; api 2.0.0 requires libz >= 1.1.0; worker 2.0.0 requires libz
        in [1.1.0, 2.0.0); libz 2.0.0 is also released."""
        self.release("wren", "libz", "1.0.0", day)
        self.release("wren", "libz", "1.1.0", day)
        self.release("wren", "libz", "2.0.0", day)
        self.release("wren", "api", "1.0.0", day, requires=[self.req("libz", None, "1.1.0")])
        self.release("wren", "api", "2.0.0", day, requires=[self.req("libz", "1.1.0", None)])
        self.release("wren", "worker", "1.0.0", day, requires=[self.req("libz", None, "1.1.0")])
        self.release("wren", "worker", "2.0.0", day,
                     requires=[self.req("libz", "1.1.0", "2.0.0")])
        self.advise("A1", "wren", "libz", None, "1.1.0", day)

    def run_bundle(self, deployment_id, day=0):
        self.scan(deployment_id, [("wren", "libz", "1.0.0"), ("wren", "api", "1.0.0"),
                                  ("wren", "worker", "1.0.0")], day)


class RequiresTests(Stage3Test):
    def test_release_record_always_shows_requires(self):
        status, body = self.release(None, "libz", "1.0.0")
        self.assertEqual((status, body["release"]["requires"]), (201, []))
        status, body = self.release("wren", "app", "2.1.0", day=3,
                                    requires=[self.req("libz", "1.2.0", "2.0.0")])
        self.assertEqual(status, 201)
        self.assertEqual(body["release"], {
            "ecosystem": "wren", "package": "app", "version": "2.1.0", "day": 3,
            "requires": [{"package": "libz",
                          "range": {"introduced": "1.2.0", "fixed": "2.0.0"}}]})
        # the named package need not have a release yet; empty list is accepted
        self.assertEqual(self.release(None, "x", "1.0.0", day=3, requires=[])[0], 201)
        # the record survives idempotent replay exactly
        replay = self.release("wren", "app", "2.1.0", day=3,
                              requires=[self.req("libz", "1.2.0", "2.0.0")])
        self.assertEqual(replay, (status, body))

    def test_requires_validation(self):
        ok = [self.req("libz")]
        cases = [
            ([self.req("app")], "self requirement"),
            ([self.req("libz"), self.req("libz")], "duplicate requirement"),
            ([self.req(f"p{i}") for i in range(11)], "eleven requirements"),
            ([{"package": "libz"}], "missing range"),
            ([{"package": "libz", "range": {"introduced": None}}], "missing fixed"),
            ([{"package": "libz", "range": {"introduced": None, "fixed": None,
                                            "extra": 1}}], "unknown range field"),
            ([{"package": "libz", "range": {"introduced": None, "fixed": None},
               "ecosystem": "plain"}], "unknown entry field"),
            ([{"package": "Libz", "range": {"introduced": None, "fixed": None}}], "bad name"),
            ([{"package": "libz", "range": {"introduced": "2.0.0", "fixed": "1.0.0"}}],
             "introduced not older"),
            ([{"package": "libz", "range": {"introduced": "1.0", "fixed": None}}],
             "not a plain version"),
            ("not a list", "not a list"),
            ([{"package": "libz", "range": None}], "range not an object"),
        ]
        for index, (requires, _) in enumerate(cases):
            status, body = self.release(None, "app", "1.0.0", requires=requires,
                                        key=f"bad-{index}")
            self.assertEqual((status, body["error"]["code"]), (422, "validation_failed"),
                             cases[index])
        # ten requirements are allowed, and a rejected body changed nothing
        self.assertEqual(self.release(None, "app", "1.0.0", day=3,
                                      requires=[self.req(f"p{i}") for i in range(10)])[0], 201)
        # ranges are in the release's ecosystem order
        self.assertEqual(self.release("wren", "w", "1.0.0", day=3, requires=[
            self.req("libz", "1.2.0-rc.1", "2.0.0+exp.7")])[0], 201)
        self.assertEqual(self.release("wren", "w2", "1.0.0", day=3, requires=[
            self.req("libz", "1.0", None)])[0], 422)
        self.assertEqual(self.release("heron", "h", "1.0", day=3, requires=[
            self.req("libz", None, "2.0rc1")])[0], 201)


class ViaTests(Stage3Test):
    def test_spec_example_via(self):
        self.bundle()
        self.run_bundle("d1")
        row = self.exposures()[1]["exposures"][0]
        self.assertEqual(row["via"], ["api", "worker"])
        self.assertEqual((row["ecosystem"], row["package"], row["version"]),
                         ("wren", "libz", "1.0.0"))

    def test_top_level_reaches_itself_and_chains(self):
        self.release(None, "top", "1.0.0", requires=[self.req("mid", "1.0.0", None)])
        self.release(None, "mid", "1.0.0", requires=[self.req("leaf", None, None)])
        self.release(None, "leaf", "1.0.0")
        self.release(None, "lonely", "1.0.0")
        self.advise("A1", None, "leaf", None, None)
        self.advise("A2", None, "lonely", None, None)
        self.advise("A3", None, "top", None, None)
        self.scan("d1", [("plain", "top", "1.0.0"), ("plain", "mid", "1.0.0"),
                         ("plain", "leaf", "1.0.0"), ("plain", "lonely", "1.0.0")])
        rows = {r["advisory_id"]: r for r in self.exposures()[1]["exposures"]}
        self.assertEqual(rows["A1"]["via"], ["top"])         # through the chain
        self.assertEqual(rows["A2"]["via"], ["lonely"])      # top-level itself
        self.assertEqual(rows["A3"]["via"], ["top"])

    def test_unreachable_when_only_required_packages_reach_it(self):
        # a cycle: neither package is top-level, so no top-level package reaches them
        self.release(None, "aa", "1.0.0", requires=[self.req("bb", None, None)])
        self.release(None, "bb", "1.0.0", requires=[self.req("aa", None, None)])
        self.advise("A1", None, "aa", None, None)
        self.scan("d1", [("plain", "aa", "1.0.0"), ("plain", "bb", "1.0.0")])
        self.assertEqual(self.exposures()[1]["exposures"][0]["via"], [])

    def test_via_ignores_requirements_on_packages_not_running(self):
        self.release(None, "app", "1.0.0", requires=[self.req("libz", None, None)])
        self.release(None, "libz", "1.0.0")
        self.advise("A1", None, "libz", None, None)
        self.scan("d1", [("plain", "libz", "1.0.0")])        # app not running
        self.assertEqual(self.exposures()[1]["exposures"][0]["via"], ["libz"])

    def test_via_names_dedup_and_order_across_ecosystems(self):
        for ecosystem, version in (("plain", "1.0.0"), ("wren", "1.0.0")):
            self.release(ecosystem, "zz", version, requires=[self.req("libz", None, None)])
            self.release(ecosystem, "libz", version)
        self.advise("A1", "plain", "libz", None, None)
        self.scan("d1", [("plain", "zz", "1.0.0"), ("plain", "libz", "1.0.0"),
                         ("wren", "zz", "1.0.0"), ("wren", "libz", "1.0.0")])
        row = self.exposures()[1]["exposures"][0]
        self.assertEqual(row["via"], ["zz"])                 # one name, no repeats

    def test_via_follows_the_running_versions_release(self):
        self.release(None, "app", "1.0.0", requires=[self.req("libz", None, None)])
        self.release(None, "app", "2.0.0")                   # requires nothing
        self.release(None, "libz", "1.0.0")
        self.advise("A1", None, "libz", None, None)
        self.scan("d1", [("plain", "app", "1.0.0"), ("plain", "libz", "1.0.0")])
        self.assertEqual(self.exposures()[1]["exposures"][0]["via"], ["app"])
        self.scan("d1", [("plain", "app", "2.0.0"), ("plain", "libz", "1.0.0")], day=1)
        self.assertEqual(self.exposures()[1]["exposures"][0]["via"], ["libz"])
        # a different spelling of the same version keeps the same requirements
        self.release("heron", "app", "1.0", day=1, requires=[self.req("libz", None, None)])
        self.release("heron", "libz", "1.0", day=1)
        self.advise("AH", "heron", "libz", None, None, day=1)
        self.scan("d2", [("heron", "app", "0!1.0.0"), ("heron", "libz", "1.0")], day=1)
        row = next(r for r in self.exposures()[1]["exposures"] if r["advisory_id"] == "AH")
        self.assertEqual(row["via"], ["app"])


class Rule3Rule4Tests(Stage3Test):
    def test_spec_example_two_slots_leave_it_open_three_close_it(self):
        self.bundle()
        self.run_bundle("d2")
        self.run_bundle("d3")
        # with two slots no set fits: the exposure may stay open
        self.assertEqual(self.plan(0, 2)[1]["plan"]["upgrades"], [])
        # with three slots the bundle must be closed (rule 4), on both deployments:
        # the second bundle reuses the paid shared slots for free
        upgrades = self.plan(3, 3)[1]["plan"]["upgrades"]
        by_deployment = {}
        for u in upgrades:
            by_deployment.setdefault(u["deployment_id"], {})[u["package"]] = u["version"]
        for deployment_id in ("d2", "d3"):
            self.assertEqual(by_deployment[deployment_id],
                             {"libz": "1.1.0", "api": "2.0.0", "worker": "2.0.0"})
        # three shared slots, six upgrades
        self.assertEqual(len(upgrades), 6)

    def test_libz_2_would_break_worker(self):
        self.bundle()
        self.run_bundle("d2")
        upgrades = self.plan(0, 3)[1]["plan"]["upgrades"]
        self.assertEqual({u["package"]: u["version"] for u in upgrades},
                         {"libz": "1.1.0", "api": "2.0.0", "worker": "2.0.0"})

    def test_mend_by_moving_the_required_package(self):
        self.release(None, "app", "1.0.0", requires=[self.req("libz", "1.0.0", "2.0.0")])
        self.release(None, "libz", "1.0.0")
        self.release(None, "libz", "1.5.0")
        self.advise("A1", None, "libz", "1.0.0", "1.5.0")
        self.scan("d2", [("plain", "app", "1.0.0"), ("plain", "libz", "1.0.0")])
        upgrades = self.plan(0, 1)[1]["plan"]["upgrades"]
        self.assertEqual(upgrades, [{"deployment_id": "d2", "ecosystem": "plain",
                                     "package": "libz", "version": "1.5.0"}])

    def test_mend_by_moving_the_requiring_package(self):
        self.release(None, "app", "1.0.0", requires=[self.req("libz", "1.0.0", "2.0.0")])
        self.release(None, "app", "2.0.0", requires=[self.req("libz", "2.0.0", None)])
        self.release(None, "libz", "1.0.0")
        self.release(None, "libz", "2.0.0")
        self.advise("A1", None, "libz", "1.0.0", "2.0.0")
        self.scan("d2", [("plain", "app", "1.0.0"), ("plain", "libz", "1.0.0")])
        # one slot cannot close it; two must (the set {libz 2.0.0, app 2.0.0})
        self.assertEqual(self.plan(0, 1)[1]["plan"]["upgrades"], [])
        upgrades = self.plan(3, 2)[1]["plan"]["upgrades"]
        self.assertEqual({u["package"]: u["version"] for u in upgrades},
                         {"libz": "2.0.0", "app": "2.0.0"})

    def test_cascade_of_requirements(self):
        # top -> mid -> leaf; closing leaf needs mid moved, which needs top moved
        self.release(None, "top", "1.0.0", requires=[self.req("mid", "1.0.0", "2.0.0")])
        self.release(None, "top", "2.0.0", requires=[self.req("mid", "2.0.0", None)])
        self.release(None, "mid", "1.0.0", requires=[self.req("leaf", "1.0.0", "2.0.0")])
        self.release(None, "mid", "2.0.0", requires=[self.req("leaf", "2.0.0", None)])
        self.release(None, "leaf", "1.0.0")
        self.release(None, "leaf", "2.0.0")
        self.advise("A1", None, "leaf", "1.0.0", "2.0.0")
        self.scan("d2", [("plain", "top", "1.0.0"), ("plain", "mid", "1.0.0"),
                         ("plain", "leaf", "1.0.0")])
        self.assertEqual(self.plan(0, 2)[1]["plan"]["upgrades"], [])
        upgrades = self.plan(3, 3)[1]["plan"]["upgrades"]
        self.assertEqual({u["package"]: u["version"] for u in upgrades},
                         {"leaf": "2.0.0", "mid": "2.0.0", "top": "2.0.0"})

    def test_requirement_on_unrunning_package_blocks_the_target(self):
        self.release(None, "app", "1.0.0")
        self.release(None, "app", "2.0.0", requires=[self.req("absent", None, None)])
        self.release(None, "libz", "1.0.0")
        self.advise("A1", None, "app", "1.0.0", "2.0.0")
        self.scan("d2", [("plain", "app", "1.0.0")])
        # app 2.0.0 requires a package the deployment does not run: no set can mend it
        self.assertEqual(self.plan(0, 5)[1]["plan"]["upgrades"], [])

    def test_requirements_between_unmoved_packages_are_not_checked(self):
        # app's requirement on mid is already broken and neither end moves: moving
        # libz (which nothing requires) is still allowed
        self.release(None, "app", "1.0.0", requires=[self.req("mid", "2.0.0", None)])
        self.release(None, "mid", "1.0.0")
        self.release(None, "libz", "1.0.0")
        self.release(None, "libz", "1.5.0")
        self.advise("A1", None, "libz", "1.0.0", "1.5.0")
        self.scan("d2", [("plain", "app", "1.0.0"), ("plain", "mid", "1.0.0"),
                         ("plain", "libz", "1.0.0")])
        upgrades = self.plan(0, 1)[1]["plan"]["upgrades"]
        self.assertEqual([u["package"] for u in upgrades], ["libz"])

    def test_yanked_and_frozen_still_respected_with_requirements(self):
        self.bundle()
        self.run_bundle("d2")
        self.api.post("/yanks", {"ecosystem": "wren", "package": "libz",
                                 "version": "1.1.0", "day": 0}, FEED, "yank-1")
        # the only closing bundle needed libz 1.1.0; with it yanked, libz 2.0.0 breaks
        # worker 2.0.0 and no worker release accepts it: nothing may be planned
        self.assertEqual(self.plan(0, 5)[1]["plan"]["upgrades"], [])


class AsOfTests(Stage3Test):
    def history(self):
        """A seven-day history on d3 (criticality 1, every-day windows, team t1)."""
        for version in ("1.0.0", "1.1.0", "1.2.0"):
            self.release(None, "libz", version)
        self.advise("A1", None, "libz", "1.0.0", "1.2.0")
        self.scan("d3", [("plain", "libz", "1.0.0")], day=0)
        self.scan("d3", [("plain", "libz", "1.1.0")], day=1)
        self.api.post("/advisories/A1/exploited", {"day": 2}, FEED, "flag")
        self.scan("d3", [("plain", "libz", "1.2.0")], day=3)
        self.scan("d3", [("plain", "libz", "1.0.0")], day=4)
        self.change("d3", day=5, criticality=5)
        self.advise("A2", None, "libz", "1.0.0", "1.1.0", day=6, severity=90)
        self.scan("d3", [("plain", "libz", "1.1.0")], day=7)

    def test_exposures_as_of(self):
        self.history()
        rows = self.exposures("?as_of=0")[1]["exposures"]
        self.assertEqual(rows, [{
            "deployment_id": "d3", "advisory_id": "A1", "ecosystem": "plain",
            "package": "libz", "version": "1.0.0", "opened_day": 0, "fix_by": 30,
            "exploited": False, "overdue": False, "via": ["libz"], "accepted_until": None}])
        self.assertEqual(self.exposures("?as_of=1")[1]["exposures"][0]["version"], "1.1.0")
        self.assertTrue(self.exposures("?as_of=2")[1]["exposures"][0]["exploited"])
        self.assertEqual(self.exposures("?as_of=3")[1]["exposures"], [])
        row = self.exposures("?as_of=4")[1]["exposures"][0]
        self.assertEqual((row["opened_day"], row["fix_by"], row["version"]), (4, 34, "1.0.0"))
        self.assertFalse(row["exploited"] is None)
        rows = self.exposures("?as_of=6")[1]["exposures"]
        self.assertEqual([r["advisory_id"] for r in rows], ["A1", "A2"])
        self.assertEqual(self.exposures("?as_of=7")[1]["exposures"][0]["version"], "1.1.0")
        # as_of at the highest day equals the live list
        self.assertEqual(self.exposures("?as_of=7")[1], self.exposures()[1])

    def test_summary_as_of(self):
        self.history()
        self.assertEqual(self.summary("?as_of=0")[1],
                         {"day": 0, "open_exposures": 1, "overdue": 0,
                          "exploited_open": 0, "risk": 75})
        self.assertEqual(self.summary("?as_of=2")[1]["risk"], 750)      # exploited x10
        self.assertEqual(self.summary("?as_of=3")[1],
                         {"day": 3, "open_exposures": 0, "overdue": 0,
                          "exploited_open": 0, "risk": 0})
        # criticality changed to 5 on day 5: weights on day 5 use 5, on day 4 use 1
        self.assertEqual(self.summary("?as_of=4")[1]["risk"], 750)
        self.assertEqual(self.summary("?as_of=5")[1]["risk"], 3750)
        self.assertEqual(self.summary("?as_of=6")[1],
                         {"day": 6, "open_exposures": 2, "overdue": 0,
                          "exploited_open": 1, "risk": 3750 + 450})
        self.assertEqual(self.summary("?as_of=7")[1], self.summary()[1])

    def test_overdue_as_of(self):
        self.release(None, "libz", "1.0.0")
        self.advise("A1", None, "libz", None, None, severity=90)   # fix_by = 7
        self.scan("d3", [("plain", "libz", "1.0.0")], day=0)
        self.release(None, "other", "1.0.0", day=8)
        self.assertFalse(self.exposures("?as_of=7")[1]["exposures"][0]["overdue"])
        self.assertTrue(self.exposures("?as_of=8")[1]["exposures"][0]["overdue"])
        self.assertEqual(self.summary("?as_of=8")[1]["overdue"], 1)
        self.assertEqual(self.summary("?as_of=8")[1]["risk"], 90 * 5)

    def test_deployment_as_of(self):
        self.history()
        row = self.deployment("d3", "?as_of=0")[1]["deployment"]
        self.assertEqual((row["criticality"], row["last_scan_day"]), (1, 0))
        self.assertEqual(row["packages"],
                         [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}])
        row = self.deployment("d3", "?as_of=3")[1]["deployment"]
        self.assertEqual((row["criticality"], row["last_scan_day"]), (1, 3))
        self.assertEqual(row["packages"][0]["version"], "1.2.0")
        row = self.deployment("d3", "?as_of=5")[1]["deployment"]
        self.assertEqual(row["criticality"], 5)
        self.assertEqual(row["last_scan_day"], 4)
        # a deployment that had no scan yet
        row = self.deployment("d1", "?as_of=7")[1]["deployment"]
        self.assertEqual((row["packages"], row["last_scan_day"]), ([], None))
        self.assertEqual(self.deployment("d3", "?as_of=7")[1],
                         self.deployment("d3")[1])

    def test_as_of_validation_and_order(self):
        self.history()
        for query in ("?as_of=-1", "?as_of=x", "?as_of=8", "?as_of=1.0", "?as_of=",
                      "?as_of=007x"):
            self.assertEqual(self.exposures(query)[0], 422, query)
            self.assertEqual(self.summary(query)[0], 422, query)
            self.assertEqual(self.deployment("d3", query)[0], 422, query)
        # checked after limit and after
        status, body = self.exposures("?limit=0&as_of=999")
        self.assertEqual((status, body["error"]["code"]), (422, "validation_failed"))
        self.assertIn("limit", body["error"]["message"])
        status, body = self.exposures("?after=bad&as_of=999")
        self.assertEqual(status, 422)
        self.assertIn("after", body["error"]["message"])
        # state checks still come after validation
        self.assertEqual(self.exposures("?as_of=1&deployment_id=nope")[0], 404)
        self.assertEqual(self.deployment("nope", "?as_of=999")[0], 404)
        self.assertEqual(self.exposures("?as_of=1&ecosystem=bogus")[0], 422)

    def test_as_of_filters_pagination_and_team_visibility(self):
        self.history()
        self.advise("A3", None, "libz", "1.1.0", "1.2.0", day=7, severity=50)
        # day 7 now has A1 (version 1.1.0) and A3 open on d3
        page = self.exposures("?as_of=7&limit=1")[1]
        self.assertTrue(page["has_more"])
        self.assertEqual([r["advisory_id"] for r in page["exposures"]], ["A1"])
        page = self.exposures("?as_of=7&limit=1&after=d3/A1")[1]
        self.assertFalse(page["has_more"])
        self.assertEqual([r["advisory_id"] for r in page["exposures"]], ["A3"])
        self.assertEqual(self.exposures("?as_of=7&ecosystem=wren")[1]["exposures"], [])
        self.assertEqual(self.exposures("?as_of=7&deployment_id=d3")[1]["exposures"],
                         self.exposures("?as_of=7")[1]["exposures"])
        self.assertEqual(self.exposures("?as_of=7&deployment_id=d1")[1]["exposures"], [])
        # team t2 sees nothing of d3 (team t1's), at any day
        self.assertEqual(self.exposures("?as_of=6", token="team-token-t2")[1]["exposures"],
                         [])
        self.assertEqual(self.deployment("d3", "?as_of=6", token="team-token-t2")[0], 404)
        rows = self.exposures("?as_of=6", token="team-token-t1")[1]["exposures"]
        self.assertEqual([r["advisory_id"] for r in rows], ["A1", "A2"])

    def test_as_of_via_uses_the_running_set_of_that_day(self):
        self.release(None, "app", "1.0.0", requires=[self.req("libz", None, None)])
        self.release(None, "app", "2.0.0")
        self.release(None, "libz", "1.0.0")
        self.advise("A1", None, "libz", None, None)
        self.scan("d3", [("plain", "app", "1.0.0"), ("plain", "libz", "1.0.0")], day=0)
        self.scan("d3", [("plain", "app", "2.0.0"), ("plain", "libz", "1.0.0")], day=1)
        self.assertEqual(self.exposures("?as_of=0")[1]["exposures"][0]["via"], ["app"])
        self.assertEqual(self.exposures("?as_of=1")[1]["exposures"][0]["via"], ["libz"])

    def test_as_of_before_any_event_and_gaps(self):
        self.release(None, "libz", "1.0.0", day=5)
        self.advise("A1", None, "libz", None, None, day=5)
        self.scan("d3", [("plain", "libz", "1.0.0")], day=5)
        for day in range(5):
            self.assertEqual(self.exposures(f"?as_of={day}")[1]["exposures"], [])
            self.assertEqual(self.summary(f"?as_of={day}")[1]["open_exposures"], 0)
        self.assertEqual(len(self.exposures("?as_of=5")[1]["exposures"]), 1)


class ImportTests(Stage3Test):
    def stage2_document(self, highest=4):
        """A minimal stage-2 export (format version 2): ecosystems, no requires."""
        payload = {
            "highest_day": highest,
            "callers": [{"caller": "feed", "token": FEED},
                        {"caller": "ops", "token": OPS},
                        {"caller": "scanner", "token": SCANNER},
                        {"caller": "team:t1", "token": "team-token-t1"},
                        {"caller": "team:t2", "token": "team-token-t2"}],
            "token_history": [{"token": FEED, "caller": "feed"},
                              {"token": OPS, "caller": "ops"},
                              {"token": SCANNER, "caller": "scanner"},
                              {"token": "team-token-t1", "caller": "team:t1"},
                              {"token": "team-token-t2", "caller": "team:t2"}],
            "deployments": [
                {"deployment_id": "d1", "team_id": "t1", "criticality": 3,
                 "windows": [0], "running": [{"ecosystem": "plain", "package": "libz",
                                              "version": "1.0.0"}], "last_scan_day": 0},
                {"deployment_id": "d2", "team_id": "t2", "criticality": 5,
                 "windows": [0, 3], "running": [], "last_scan_day": None},
                {"deployment_id": "d3", "team_id": "t1", "criticality": 1,
                 "windows": [0, 1, 2, 3, 4, 5, 6], "running": [], "last_scan_day": None}],
            "releases": [{"ecosystem": "plain", "package": "libz", "version": "1.0.0",
                          "day": 0},
                         {"ecosystem": "plain", "package": "libz", "version": "1.2.0",
                          "day": 0}],
            "advisories": [{"advisory_id": "A1", "ecosystem": "plain", "package": "libz",
                            "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                            "severity": 75, "likelihood": 100, "published_day": 0,
                            "exploited_day": None}],
            "scans": [{"deployment_id": "d1", "seq": 0, "day": 0,
                       "packages": [{"ecosystem": "plain", "package": "libz",
                                     "version": "1.0.0"}]}],
            "changes": [], "token_events": [],
            "exposures": [{"deployment_id": "d1", "advisory_id": "A1", "ecosystem": "plain",
                           "package": "libz", "version": "1.0.0", "opened_day": 0,
                           "fix_by": 30, "closed_day": None}],
            "plans": [], "yanks": [], "freezes": [],
            "idempotency": [{"caller": "feed", "key": "rel-libz-1.0.0", "path": "/releases",
                             "body": json.dumps({"package": "libz", "version": "1.0.0",
                                                 "day": 0}, sort_keys=True,
                                                separators=(",", ":")),
                             "status": 201,
                             "response": {"release": {"ecosystem": "plain",
                                                      "package": "libz",
                                                      "version": "1.0.0", "day": 0}}}],
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        checksum = hashlib.sha256((canonical + "|exposure-state|2").encode()).hexdigest()
        return {"format": "exposure-state", "version": 2, "payload": payload,
                "sha256": checksum}

    def test_stage2_import_floor_replay_and_continuation(self):
        document = self.stage2_document()
        self.assertEqual(self.api.call("POST", "/_test/import", body=document)[0], 204)
        self.assertEqual(self.summary()[1]["day"], 4)
        row = self.exposures()[1]["exposures"][0]
        self.assertEqual((row["ecosystem"], row["version"], row["via"]),
                         ("plain", "1.0.0", ["libz"]))
        # a completed stage-2 response replays exactly as it was (no requires field)
        replay = self.api.post("/releases", {"package": "libz", "version": "1.0.0",
                                             "day": 0}, FEED, "rel-libz-1.0.0")
        self.assertEqual(replay, (201, {"release": {"ecosystem": "plain",
                                                    "package": "libz",
                                                    "version": "1.0.0", "day": 0}}))
        # new releases after the import require nothing by default
        self.assertEqual(self.release(None, "libz", "1.4.0", day=4)[1]["release"]
                         ["requires"], [])
        # as_of must be at least the document's highest day
        self.assertEqual(self.exposures("?as_of=4")[0], 200)
        self.assertEqual(self.summary("?as_of=4")[1]["day"], 4)
        for day in (0, 3):
            self.assertEqual(self.exposures(f"?as_of={day}")[0], 422)
            self.assertEqual(self.summary(f"?as_of={day}")[0], 422)
            self.assertEqual(self.deployment("d1", f"?as_of={day}")[0], 422)
        # the quarter continues from the export
        self.assertEqual(self.api.post("/releases", {"package": "libz", "version": "1.3.0",
                                                     "day": 3}, FEED, "stale")[1]["error"]
                         ["code"], "stale_time")
        self.assertEqual(self.release(None, "libz", "1.3.0", day=4)[0], 201)
        plan = self.plan(7, 2)[1]["plan"]
        self.assertEqual(plan["upgrades"], [{"deployment_id": "d1", "ecosystem": "plain",
                                             "package": "libz", "version": "1.2.0"}])
        # the floor stays while the quarter moves on
        self.assertEqual(self.exposures("?as_of=3")[0], 422)
        self.assertEqual(self.exposures("?as_of=5")[0], 200)

    def test_stage3_roundtrip_preserves_the_past(self):
        AsOfTests.history(self)
        self.advise("A3", None, "libz", "1.1.0", "1.2.0", day=7, severity=50)
        before = {day: (self.exposures(f"?as_of={day}")[1], self.summary(f"?as_of={day}")[1],
                        self.deployment("d3", f"?as_of={day}")[1]) for day in range(8)}
        document = self.api.get("/_test/export")[1]
        self.assertEqual(document["version"], 4)
        self.api.call("POST", "/_test/reset", body=fleet_body())
        self.assertEqual(self.api.call("POST", "/_test/import", body=document)[0], 204)
        for day in range(8):
            self.assertEqual(self.exposures(f"?as_of={day}")[1], before[day][0], day)
            self.assertEqual(self.summary(f"?as_of={day}")[1], before[day][1], day)
            self.assertEqual(self.deployment("d3", f"?as_of={day}")[1], before[day][2], day)
        # the export is deterministic and a tampered document changes nothing
        self.assertEqual(self.api.get("/_test/export")[1], document)
        tampered = json.loads(json.dumps(document))
        tampered["payload"]["highest_day"] = 999
        self.assertEqual(self.api.call("POST", "/_test/import", body=tampered)[0], 422)
        self.assertEqual(self.api.get("/_test/export")[1], document)

    def test_stage3_roundtrip_with_foreign_floor(self):
        self.assertEqual(self.api.call("POST", "/_test/import",
                                       body=self.stage2_document())[0], 204)
        self.release(None, "libz", "1.3.0", day=6)
        document = self.api.get("/_test/export")[1]
        self.api.call("POST", "/_test/reset", body=fleet_body())
        self.assertEqual(self.api.call("POST", "/_test/import", body=document)[0], 204)
        self.assertEqual(self.exposures("?as_of=3")[0], 422)   # floor carried through
        self.assertEqual(self.exposures("?as_of=4")[0], 200)
        self.assertEqual(self.exposures("?as_of=6")[0], 200)

    def test_import_requires_validation(self):
        document = self.stage2_document()
        # a stage-2 release may not carry requires
        bad = json.loads(json.dumps(document))
        bad["payload"]["releases"][0]["requires"] = []
        canonical = json.dumps(bad["payload"], sort_keys=True, separators=(",", ":"))
        bad["sha256"] = hashlib.sha256(
            (canonical + "|exposure-state|2").encode()).hexdigest()
        self.assertEqual(self.api.call("POST", "/_test/import", body=bad)[0], 422)


class DurabilityTests(Stage3Test):
    def test_history_survives_hard_restart(self):
        AsOfTests.history(self)
        expected = self.exposures("?as_of=4")[1]
        expected_summary = self.summary("?as_of=6")[1]
        self.server.shutdown()
        self.server.server_close()
        env = {**os.environ, "PORT": str(self.port), "EXPOSURE_DB": self.db}
        proc = subprocess.Popen(
            [sys.executable, "-m", "app.server"],
            cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            deadline = time.time() + 15
            while time.time() < deadline:
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{self.port}/health",
                                                timeout=1) as response:
                        if response.status == 200:
                            break
                except OSError:
                    time.sleep(0.1)
            else:
                self.fail("subprocess service never became healthy")
            api = Api(self.port)
            self.assertEqual(api.get("/exposures?as_of=4", OPS)[1], expected)
            self.assertEqual(api.get("/summary?as_of=6", OPS)[1], expected_summary)
            proc.kill()                                # no chance to shut down
            proc.wait(timeout=10)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=10)
            proc.stdout.close()
            proc.stderr.close()
        server2 = serve(self.port, self.db)
        thread2 = threading.Thread(target=server2.serve_forever, daemon=True)
        thread2.start()
        try:
            api = Api(self.port)
            self.assertEqual(api.get("/exposures?as_of=4", OPS)[1], expected)
            self.assertEqual(api.get("/summary?as_of=6", OPS)[1], expected_summary)
            self.assertEqual(api.get("/deployments/d3?as_of=5", OPS)[1]["deployment"]
                             ["criticality"], 5)
        finally:
            server2.shutdown()
            server2.server_close()
            server2.RequestHandlerClass.store.close()

    def test_concurrent_historical_reads_and_writes(self):
        AsOfTests.history(self)
        expected = {day: self.exposures(f"?as_of={day}")[1] for day in range(8)}

        def read(day):
            started = time.monotonic()
            status, body = self.api.get(f"/exposures?as_of={day}", OPS)
            elapsed = time.monotonic() - started
            return status, body, elapsed

        with cf.ThreadPoolExecutor(50) as pool:
            results = list(pool.map(read, [day % 8 for day in range(50)]))
        for (status, body, elapsed), day in zip(results, [d % 8 for d in range(50)]):
            self.assertEqual(status, 200)
            self.assertEqual(body, expected[day])
            self.assertLess(elapsed, 1.0)
        # writes still work while historical reads are in flight
        def mix(i):
            if i % 2:
                return self.api.get(f"/summary?as_of={i % 8}", OPS)[0]
            return self.release(None, f"p{i:03}", "1.0.0", day=8, key=f"mix-{i}")[0]
        with cf.ThreadPoolExecutor(50) as pool:
            statuses = list(pool.map(mix, range(50)))
        self.assertEqual(set(statuses), {200, 201})


class BaselineStage3Tests(Stage3Test):
    planner = "baseline"

    def test_spec_example(self):
        self.bundle()
        self.run_bundle("d2")
        self.run_bundle("d3")
        self.assertEqual(self.plan(0, 2)[1]["plan"]["upgrades"], [])
        upgrades = self.plan(3, 3)[1]["plan"]["upgrades"]
        by_deployment = {}
        for u in upgrades:
            by_deployment.setdefault(u["deployment_id"], {})[u["package"]] = u["version"]
        for deployment_id in ("d2", "d3"):
            self.assertEqual(by_deployment[deployment_id],
                             {"libz": "1.1.0", "api": "2.0.0", "worker": "2.0.0"})

    def test_set_phase_takes_the_fewest_upgrades(self):
        # two mends exist: moving the holder (1 extra upgrade) or moving the required
        # package into range (also 1) — but a 2-upgrade mend chain also exists; the
        # policy must pick a smallest set, not the first the walk stumbles on
        self.release(None, "app", "1.0.0", requires=[self.req("libz", "1.0.0", "2.0.0")])
        self.release(None, "app", "1.5.0", requires=[self.req("libz", "1.0.0", "3.0.0")])
        self.release(None, "app", "2.0.0", requires=[self.req("libz", "2.0.0", None)])
        self.release(None, "libz", "1.0.0")
        self.release(None, "libz", "1.5.0")
        self.release(None, "libz", "2.0.0")
        self.advise("A1", None, "libz", "1.0.0", "1.5.0")
        self.scan("d2", [("plain", "app", "1.0.0"), ("plain", "libz", "1.0.0")])
        upgrades = self.plan(0, 3)[1]["plan"]["upgrades"]
        # libz 1.5.0 closes and app 1.0.0's requirement still holds: one upgrade
        self.assertEqual(upgrades, [{"deployment_id": "d2", "ecosystem": "plain",
                                     "package": "libz", "version": "1.5.0"}])


if __name__ == "__main__":
    unittest.main()
