"""Stage-2 integration tests: ecosystems, version orders, shared slots, yanks, freezes,
stage-1 import compatibility and the dashboard contract.

Run: python -m unittest discover -s tests -v   (from stage-2/)
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app import versions as vs  # noqa: E402
from app.server import serve  # noqa: E402
from test_api import Api, FEED, OPS, SCANNER, fleet_body  # noqa: E402


class Stage2Test(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.dir.name, "state.db")
        self.server = serve(0, self.db, getattr(self, "planner", "smart"))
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

    def release(self, ecosystem, package, version, day=0, key=None):
        body = {"package": package, "version": version, "day": day}
        if ecosystem is not None:
            body["ecosystem"] = ecosystem
        return self.api.post("/releases", body, FEED,
                             key or f"rel-{ecosystem}-{package}-{version}")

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
                             key or f"scan-{deployment_id}-{day}-{len(running)}")

    def plan(self, day, slots, key=None):
        return self.api.post("/plans", {"day": day, "slots": slots}, OPS,
                             key or f"plan-{day}")

    def yank(self, ecosystem, package, version, day=0, key=None):
        body = {"package": package, "version": version, "day": day}
        if ecosystem is not None:
            body["ecosystem"] = ecosystem
        return self.api.post("/yanks", body, FEED, key or f"yank-{ecosystem}-{package}-{version}")

    def freeze(self, deployment_id, start, until, day=0, token=OPS, key=None):
        return self.api.post("/freezes",
                             {"deployment_id": deployment_id, "from": start,
                              "until": until, "day": day}, token,
                             key or f"freeze-{deployment_id}-{start}-{until}-{token}")

    def exposures(self, query="", token=OPS):
        return self.api.get(f"/exposures{query}", token)


class VersionOrderTests(unittest.TestCase):
    """The four parsers against the spec's rules, including order equality."""

    def assertOlder(self, ecosystem, older, newer):
        self.assertLess(vs.order(ecosystem, older), vs.order(ecosystem, newer),
                        f"{ecosystem}: {older} < {newer}")

    def assertSame(self, ecosystem, a, b):
        self.assertEqual(vs.order(ecosystem, a), vs.order(ecosystem, b),
                         f"{ecosystem}: {a} == {b}")

    def test_plain(self):
        self.assertOlder("plain", "1.9.0", "1.10.0")
        self.assertOlder("plain", "1.0.0", "1.0.1")
        for bad in ("1.0", "01.0.0", "1.0.0.0", "1.0.0-rc1", "1.0.0+build", "",
                    "1.0.0 ", "1234567890.0.0"):
            with self.assertRaises(ValueError, msg=bad):
                vs.order("plain", bad)

    def test_wren(self):
        for older, newer in (("1.0.0-alpha", "1.0.0-alpha.1"),
                             ("1.0.0-alpha.1", "1.0.0-alpha.2"),
                             ("1.0.0-alpha.9", "1.0.0-alpha.10"),
                             ("1.0.0-beta.2", "1.0.0-beta.11"),
                             ("1.0.0-rc.1", "1.0.0-rc.2"),
                             ("1.0.0-rc.2", "1.0.0"),
                             ("1.0.0", "1.0.1"),
                             ("1.0.0-alpha.beta", "1.0.0-alpha.1"),  # numeric is newer
                             ("1.0.0-alpha", "1.0.0-beta"),
                             ("1.0.0-1", "1.0.0-2"),
                             ("1.0.0-a", "1.0.0-1")):                # numeric is newer
            self.assertOlder("wren", older, newer)
        self.assertSame("wren", "1.0.0", "1.0.0+exp.7")
        self.assertSame("wren", "1.0.0-rc.2+exp.7", "1.0.0-rc.2+b1")
        for bad in ("1.0", "1.0.0-01", "1.0.0-1234567890", "1.0.0-", "1.0.0+",
                    "1.0.0-rc..1", "01.0.0", "1.0.0-rc.1+", "1.0.0+build..1"):
            with self.assertRaises(ValueError, msg=bad):
                vs.order("wren", bad)
        self.assertSame("wren", "1.0.0--", "1.0.0--")     # '-' is an alphanumeric identifier

    def test_heron(self):
        for older, newer in (("1.0.dev0", "1.0a1"), ("1.0a1", "1.0b1"),
                             ("1.0b1", "1.0rc1"), ("1.0rc1", "1.0"),
                             ("1.0", "1.0.post1"), ("1.0a1", "1.0a2"),
                             ("1.0.post1", "1.0.post2"), ("9.9", "1!0.1"),
                             ("1!0.1", "1!0.2"), ("1!9.0", "2!0.1"),
                             ("1.9", "1.10"), ("1.0rc2", "1.0rc10")):
            self.assertOlder("heron", older, newer)
        self.assertSame("heron", "2.0", "2.0.0")
        self.assertSame("heron", "2.0", "2.0.0.0.0")
        self.assertSame("heron", "1.0", "0!1.0")
        self.assertSame("heron", "1.2.0.0", "1.2")
        for bad in ("1.2.3.4.5.6", "1.0rc", "1.0.post", "1.0x1", "1.0dev1",
                    "1.0a01", "1.0.0-rc1", "1.0+build", "!1.0", "1.0.post1.dev2"):
            with self.assertRaises(ValueError, msg=bad):
                vs.order("heron", bad)
        vs.order("heron", "1.2.3.4.5")                    # five components are allowed

    def test_crane(self):
        for older, newer in (("1.0~rc1", "1.0"), ("1.0", "1.0a"),
                             ("1.0a", "1.0."), ("1.0.", "1.0+"),
                             ("1.2", "1.2-1"), ("1.2-1", "1.2-2"),
                             ("1.9", "1.10"), ("1:9.9", "2:0.1"),
                             ("1.0~rc1-1", "1.0-1"), ("1.0-1", "1.0-10"),
                             ("1.0+dfsg.1", "1.0+dfsg.2"), ("1.0~", "1.0~a")):
            self.assertOlder("crane", older, newer)
        self.assertSame("crane", "1.2", "1.2-0")
        self.assertSame("crane", "1.2", "0:1.2")
        self.assertSame("crane", "1.2", "0:1.2-0")
        self.assertSame("crane", "1.007", "1.7")          # leading zeros allowed, numeric runs
        for bad in ("a1.0", "1.1234567890", "1.2-1234567890", "1.0_rc1", "1.0-",
                    "-1.0", "1.0-1-2", ""):
            with self.assertRaises(ValueError, msg=bad):
                vs.order("crane", bad)

    def test_length_and_ecosystem_limits(self):
        ok = "1.0.0+" + "a" * 58                        # exactly 64 characters
        self.assertEqual(len(ok), 64)
        vs.order("wren", ok)
        with self.assertRaises(ValueError):
            vs.order("wren", ok + "a")
        with self.assertRaises(ValueError):
            vs.order("pip", "1.0.0")
        with self.assertRaises(ValueError):
            vs.order("plain", "1.0.0\u00e9")


class EcosystemApiTests(Stage2Test):
    def test_a_package_is_its_ecosystem_and_name(self):
        self.assertEqual(self.release("wren", "libz", "1.0.0")[0], 201)
        self.assertEqual(self.release("crane", "libz", "1.0-1")[0], 201)
        self.assertEqual(self.release(None, "libz", "1.0.0")[0], 201)   # plain
        self.assertEqual(self.advise("A1", "wren", "libz", None, "1.1.0")[0], 201)
        self.assertEqual(self.release("wren", "libz", "1.1.0")[0], 201)
        status, body = self.scan("d1", [("wren", "libz", "1.0.0"),
                                        ("crane", "libz", "1.0-1"),
                                        ("plain", "libz", "1.0.0")])
        self.assertEqual(status, 200)
        packages = body["deployment"]["packages"]
        self.assertEqual([(p["ecosystem"], p["package"]) for p in packages],
                         [("crane", "libz"), ("plain", "libz"), ("wren", "libz")])
        rows = self.exposures()[1]["exposures"]
        self.assertEqual([(r["ecosystem"], r["package"], r["advisory_id"]) for r in rows],
                         [("wren", "libz", "A1")])
        # the same advisory id space is shared, but packages are not
        self.assertEqual(self.advise("A2", "crane", "libz", None, "1.0-2")[0], 201)
        self.assertEqual(self.release("crane", "libz", "1.0-2")[0], 201)
        rows = self.exposures()[1]["exposures"]
        self.assertEqual({(r["ecosystem"], r["advisory_id"]) for r in rows},
                         {("wren", "A1"), ("crane", "A2")})

    def test_unknown_ecosystem_is_422_everywhere(self):
        self.assertEqual(self.release("pip", "libz", "1.0.0")[0], 422)
        self.assertEqual(self.advise("A1", "pip", "libz", None, "1.0.0")[0], 422)
        self.assertEqual(self.scan("d1", [("pip", "libz", "1.0.0")])[0], 422)
        self.assertEqual(self.yank("pip", "libz", "1.0.0")[0], 422)
        self.assertEqual(self.exposures("?ecosystem=pip")[0], 422)
        self.assertEqual(self.exposures("?ecosystem=")[0], 422)

    def test_version_text_validated_in_its_ecosystem(self):
        self.assertEqual(self.release("heron", "libz", "1.0.0-rc1")[0], 422)
        self.assertEqual(self.release("wren", "libz", "1.0")[0], 422)
        self.assertEqual(self.release("crane", "libz", "1.0-1234567890")[0], 422)
        self.assertEqual(self.release("plain", "libz", "1.0.0+build")[0], 422)
        self.assertEqual(self.release("heron", "libz", "2.0")[0], 201)
        # range bounds are in the advisory's ecosystem
        self.assertEqual(self.advise("A1", "heron", "libz", "1.0.0-rc1", None)[0], 422)
        self.assertEqual(self.advise("A2", "heron", "libz", "1.0", "2.0")[0], 201)
        self.assertEqual(self.advise("A3", "heron", "libz", "2.0", "1.0")[0], 422)
        # equal-by-order bounds are not older
        self.assertEqual(self.advise("A4", "heron", "libz", "2.0", "2.0.0")[0], 422)

    def test_order_equality_across_surfaces(self):
        self.assertEqual(self.release("heron", "libz", "2.0")[0], 201)
        status, body = self.release("heron", "libz", "2.0.0")
        self.assertEqual((status, body["error"]["code"]), (409, "already_released"))
        # a scan may write the same version another way; the record keeps the scan's text
        status, body = self.scan("d1", [("heron", "libz", "2.0.0")])
        self.assertEqual(status, 200)
        self.assertEqual(body["deployment"]["packages"][0]["version"], "2.0.0")
        self.assertEqual(self.advise("A1", "heron", "libz", None, "2.1")[0], 201)
        row = self.exposures()[1]["exposures"][0]
        self.assertEqual(row["version"], "2.0.0")
        # wren build metadata: same version
        self.assertEqual(self.release("wren", "libq", "1.0.0+exp.7")[0], 201)
        self.assertEqual(self.release("wren", "libq", "1.0.0")[1]["error"]["code"],
                         "already_released")
        # crane implicit revision and epoch
        self.assertEqual(self.release("crane", "libq", "1.2")[0], 201)
        self.assertEqual(self.release("crane", "libq", "0:1.2-0")[1]["error"]["code"],
                         "already_released")
        self.assertEqual(self.scan("d2", [("crane", "libq", "1.2-0")])[0], 200)
        # unknown release by order, not text
        self.assertEqual(self.scan("d3", [("heron", "libz", "9.9")])[1]["error"]["code"],
                         "unknown_release")

    def test_exposures_ecosystem_filter(self):
        for ecosystem, package, version in (("wren", "libz", "1.0.0"),
                                            ("heron", "libz", "1.0"),
                                            ("crane", "libz", "1.0-1"),
                                            (None, "libz", "1.0.0")):
            self.release(ecosystem, package, version)
        self.advise("AW", "wren", "libz", None, None)
        self.advise("AH", "heron", "libz", None, None)
        self.advise("AC", "crane", "libz", None, None)
        self.advise("AP", None, "libz", None, None)
        self.scan("d1", [("wren", "libz", "1.0.0"), ("heron", "libz", "1.0"),
                         ("crane", "libz", "1.0-1"), ("plain", "libz", "1.0.0")])
        for ecosystem, advisory in (("wren", "AW"), ("heron", "AH"),
                                    ("crane", "AC"), ("plain", "AP")):
            rows = self.exposures(f"?ecosystem={ecosystem}")[1]["exposures"]
            self.assertEqual([r["advisory_id"] for r in rows], [advisory])
        self.assertEqual(len(self.exposures()[1]["exposures"]), 4)
        # ordering is still deployment_id then advisory_id across ecosystems
        self.assertEqual([r["advisory_id"] for r in self.exposures()[1]["exposures"]],
                         ["AC", "AH", "AP", "AW"])


class SharedSlotTests(Stage2Test):
    def test_one_version_shares_a_slot(self):
        self.release("crane", "libq", "1.0-1")
        self.release("crane", "libq", "1.0-2")
        self.advise("A1", "crane", "libq", None, "1.0-2")
        for deployment in ("d1", "d2", "d3"):
            self.scan(deployment, [("crane", "libq", "1.0-1")])
        plan = self.plan(0, 1)[1]["plan"]
        self.assertEqual(sorted(u["deployment_id"] for u in plan["upgrades"]),
                         ["d1", "d2", "d3"])
        self.assertTrue(all(u["version"] == "1.0-2" for u in plan["upgrades"]))
        self.assertTrue(all(u["ecosystem"] == "crane" for u in plan["upgrades"]))

    def test_different_versions_take_different_slots(self):
        self.release("heron", "libz", "1.0")
        self.release("heron", "libz", "2.0")
        self.release("heron", "libz", "2.1")
        self.advise("A1", "heron", "libz", None, "2.0", severity=90)
        self.advise("A2", "heron", "libz", "2.0", "2.1", severity=50)
        self.scan("d1", [("heron", "libz", "1.0")])
        self.scan("d2", [("heron", "libz", "2.0")])
        self.scan("d3", [("heron", "libz", "1.0")])
        plan = self.plan(0, 2)[1]["plan"]
        # d1+d3 share the slot to 2.0; d2 needs 2.1: two slots, three upgrades
        self.assertEqual(len(plan["upgrades"]), 3)
        by_deployment = {u["deployment_id"]: u["version"] for u in plan["upgrades"]}
        self.assertEqual(by_deployment["d2"], "2.1")
        self.assertEqual(by_deployment["d1"], by_deployment["d3"])

    def test_plain_upgrades_do_not_share(self):
        self.release(None, "libz", "1.0.0")
        self.release(None, "libz", "1.2.0")
        self.advise("A1", None, "libz", None, "1.2.0")
        for deployment in ("d1", "d2", "d3"):
            self.scan(deployment, [("plain", "libz", "1.0.0")])
        plan = self.plan(0, 2)[1]["plan"]
        self.assertEqual(len(plan["upgrades"]), 2)       # one slot each

    def test_maximality_counts_slots_not_upgrades(self):
        # one shared crane group (three deployments, one slot) plus one plain upgrade:
        # counting upgrades instead of slots would stop after two upgrades
        self.release("crane", "libq", "1.0-1")
        self.release("crane", "libq", "1.0-2")
        self.release(None, "libp", "1.0.0")
        self.release(None, "libp", "1.1.0")
        self.advise("A1", "crane", "libq", None, "1.0-2", severity=90)
        self.advise("A2", None, "libp", None, "1.1.0", severity=50)
        self.scan("d1", [("crane", "libq", "1.0-1")])
        self.scan("d2", [("crane", "libq", "1.0-1")])
        self.scan("d3", [("crane", "libq", "1.0-1"), ("plain", "libp", "1.0.0")])
        plan = self.plan(0, 2)[1]["plan"]
        pairs = {(u["deployment_id"], u["ecosystem"], u["package"]) for u in plan["upgrades"]}
        self.assertEqual(pairs, {(d, "crane", "libq") for d in ("d1", "d2", "d3")}
                         | {("d3", "plain", "libp")})

    def test_rule4_forces_a_net_negative_close(self):
        # closing A1 opens the heavier A2: the smart score is negative, but with a spare
        # slot rule 4 still demands the close
        self.release("wren", "libz", "1.0.0")
        self.release("wren", "libz", "2.0.0")
        self.advise("A1", "wren", "libz", None, "2.0.0", severity=5)
        self.advise("A2", "wren", "libz", "2.0.0", None, severity=95)
        self.scan("d3", [("wren", "libz", "1.0.0")])
        plan = self.plan(0, 1)[1]["plan"]
        self.assertEqual([(u["deployment_id"], u["version"]) for u in plan["upgrades"]],
                         [("d3", "2.0.0")])


class YankTests(Stage2Test):
    def test_yank_lifecycle(self):
        self.assertEqual(self.yank("heron", "libz", "2.0")[1]["error"]["code"],
                         "unknown_release")
        self.release("heron", "libz", "2.0")
        status, body = self.yank("heron", "libz", "2.0.0", day=3)
        self.assertEqual(status, 200)
        self.assertEqual(body, {"yank": {"ecosystem": "heron", "package": "libz",
                                         "version": "2.0", "day": 3}})
        self.assertEqual(self.api.get("/summary", OPS)[1]["day"], 3)
        # already yanked, by order equality, with another spelling
        self.assertEqual(self.yank("heron", "libz", "0!2.0.0", day=3, key="y2")[1]
                         ["error"]["code"], "already_yanked")
        # idempotent replay
        replay = self.api.post("/yanks", {"ecosystem": "heron", "package": "libz",
                                          "version": "2.0.0", "day": 3}, FEED,
                               "yank-heron-libz-2.0.0")
        self.assertEqual(replay, (status, body))
        # feed only
        self.assertEqual(self.api.post("/yanks", {"package": "libz", "version": "2.0",
                                                  "day": 3}, OPS, "y-ops")[0], 403)

    def test_plans_never_target_yanked_but_scans_may_report(self):
        self.release("wren", "libz", "1.0.0")
        self.release("wren", "libz", "1.1.0")
        self.release("wren", "libz", "1.2.0")
        self.advise("A1", "wren", "libz", None, "1.1.0")
        self.scan("d3", [("wren", "libz", "1.0.0")])
        self.assertEqual(self.yank("wren", "libz", "1.1.0")[0], 200)
        plan = self.plan(0, 2)[1]["plan"]
        self.assertEqual([(u["deployment_id"], u["version"]) for u in plan["upgrades"]],
                         [("d3", "1.2.0")])
        # a scan may still report the yanked release
        self.assertEqual(self.scan("d3", [("wren", "libz", "1.1.0")], day=1,
                                   key="scan-yanked")[0], 200)
        self.assertEqual(len(self.exposures()[1]["exposures"]), 0)

    def test_yank_of_the_only_fix_leaves_no_target(self):
        self.release("crane", "libq", "1.0-1")
        self.release("crane", "libq", "1.0-2")
        self.advise("A1", "crane", "libq", None, "1.0-2")
        self.scan("d3", [("crane", "libq", "1.0-1")])
        self.yank("crane", "libq", "1.0-2")
        self.assertEqual(self.plan(0, 5)[1]["plan"]["upgrades"], [])


class FreezeTests(Stage2Test):
    def test_freeze_validation_and_ownership(self):
        self.assertEqual(self.freeze("d1", 0, 2)[0], 201)
        self.assertEqual(self.freeze("nope", 0, 2)[0], 404)
        self.assertEqual(self.freeze("d1", 0, 2, token="team-token-t2")[0], 404)
        self.assertEqual(self.freeze("d1", 0, 2, token="team-token-t1")[0], 201)
        self.assertEqual(self.freeze("d2", 0, 2, token="team-token-t2")[0], 201)
        self.assertEqual(self.freeze("d1", 3, 2, day=4)[0], 422)   # until < from
        self.assertEqual(self.freeze("d1", 3, 5, day=4)[0], 422)   # from < day
        self.assertEqual(self.freeze("d1", -1, 2)[0], 422)
        self.assertEqual(self.api.post("/freezes", {"deployment_id": "d1", "from": 0,
                                                    "until": 2, "day": 0}, FEED, "f-feed")[0],
                         403)
        status, body = self.freeze("d1", 4, 6, day=2, key="f-echo")
        self.assertEqual((status, body), (201, {"freeze": {"deployment_id": "d1", "from": 4,
                                                           "until": 6, "day": 2}}))
        replay = self.api.post("/freezes", {"deployment_id": "d1", "from": 4, "until": 6,
                                            "day": 2}, OPS, "f-echo")
        self.assertEqual(replay, (status, body))

    def test_frozen_deployments_are_not_planned(self):
        self.release("crane", "libq", "1.0-1")
        self.release("crane", "libq", "1.0-2")
        self.advise("A1", "crane", "libq", None, "1.0-2")
        for deployment in ("d1", "d2", "d3"):
            self.scan(deployment, [("crane", "libq", "1.0-1")])
        # d3 is windowed every day; freeze it days 0..2 inclusive
        self.freeze("d3", 0, 2)
        plan = self.plan(0, 5)[1]["plan"]
        self.assertEqual({u["deployment_id"] for u in plan["upgrades"]}, {"d1", "d2"})
        # day 3: the freeze has ended (until is inclusive)
        self.scan("d3", [("crane", "libq", "1.0-1")], day=3, key="scan-d3-again")
        plan = self.plan(3, 5)[1]["plan"]
        self.assertIn("d3", {u["deployment_id"] for u in plan["upgrades"]})

    def test_freeze_boundaries_are_inclusive(self):
        self.release("crane", "libq", "1.0-1")
        self.release("crane", "libq", "1.0-2")
        self.advise("A1", "crane", "libq", None, "1.0-2")
        self.scan("d3", [("crane", "libq", "1.0-1")])
        self.freeze("d3", 2, 4, day=0)
        self.assertEqual(len(self.plan(1, 5)[1]["plan"]["upgrades"]), 1)  # before the freeze
        self.scan("d3", [("crane", "libq", "1.0-1")], day=2, key="s2")
        self.assertEqual(self.plan(2, 5)[1]["plan"]["upgrades"], [])   # from: frozen
        self.scan("d3", [("crane", "libq", "1.0-1")], day=4, key="s4")
        self.assertEqual(self.plan(4, 5)[1]["plan"]["upgrades"], [])   # until: frozen
        self.scan("d3", [("crane", "libq", "1.0-1")], day=5, key="s5")
        self.assertEqual(len(self.plan(5, 5)[1]["plan"]["upgrades"]), 1)


class TransferTests(Stage2Test):
    def test_stage2_roundtrip_with_yanks_and_freezes(self):
        self.release("heron", "libz", "2.0")
        self.release("heron", "libz", "2.1")
        self.advise("A1", "heron", "libz", None, "2.1")
        self.scan("d1", [("heron", "libz", "2.0.0")])
        self.yank("heron", "libz", "2.1", day=1)
        self.freeze("d3", 2, 5, day=1)
        self.plan(1, 3)
        document = self.api.get("/_test/export")[1]
        self.assertEqual(document["version"], 3)
        self.api.call("POST", "/_test/reset", body=fleet_body())
        self.assertEqual(self.api.call("POST", "/_test/import", body=document)[0], 204)
        self.assertEqual(self.api.get("/summary", OPS)[1]["day"], 1)
        row = self.exposures()[1]["exposures"][0]
        self.assertEqual((row["ecosystem"], row["version"]), ("heron", "2.0.0"))
        # the yanked fix is still excluded after the transfer
        self.assertEqual(self.plan(2, 3)[1]["plan"]["upgrades"], [])
        # the freeze survived: d3 is windowed every day but frozen days 2..5
        self.release("crane", "libq", "1.0-1", day=2, key="r1")
        self.release("crane", "libq", "1.0-2", day=2, key="r2")
        self.advise("A2", "crane", "libq", None, "1.0-2", day=2, key="a2")
        self.scan("d3", [("crane", "libq", "1.0-1")], day=2, key="s-d3")
        self.assertEqual(self.plan(3, 3)[1]["plan"]["upgrades"], [])
        # idempotent responses replay exactly
        replay = self.api.post("/yanks", {"ecosystem": "heron", "package": "libz",
                                          "version": "2.1", "day": 1}, FEED,
                               "yank-heron-libz-2.1")
        self.assertEqual(replay[0], 200)
        self.assertEqual(replay[1]["yank"]["version"], "2.1")

    def test_stage1_document_imports_as_plain(self):
        # a minimal stage-1 export: no ecosystem anywhere, version 1 checksum
        payload = {
            "highest_day": 4,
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
                 "windows": [0], "running": [{"package": "libz", "version": "1.0.0"}],
                 "last_scan_day": 0},
                {"deployment_id": "d2", "team_id": "t2", "criticality": 5,
                 "windows": [0, 3], "running": [], "last_scan_day": None},
                {"deployment_id": "d3", "team_id": "t1", "criticality": 1,
                 "windows": [0, 1, 2, 3, 4, 5, 6], "running": [], "last_scan_day": None}],
            "releases": [{"package": "libz", "version": "1.0.0", "day": 0},
                         {"package": "libz", "version": "1.2.0", "day": 0}],
            "advisories": [{"advisory_id": "A1", "package": "libz",
                            "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                            "severity": 75, "likelihood": 100, "published_day": 0,
                            "exploited_day": None}],
            "scans": [{"deployment_id": "d1", "seq": 0, "day": 0,
                       "packages": [{"package": "libz", "version": "1.0.0"}]}],
            "changes": [], "token_events": [],
            "exposures": [{"deployment_id": "d1", "advisory_id": "A1", "package": "libz",
                           "version": "1.0.0", "opened_day": 0, "fix_by": 30,
                           "closed_day": None}],
            "plans": [], "idempotency": [],
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        checksum = hashlib.sha256((canonical + "|exposure-state|1").encode()).hexdigest()
        document = {"format": "exposure-state", "version": 1, "payload": payload,
                    "sha256": checksum}
        self.assertEqual(self.api.call("POST", "/_test/import", body=document)[0], 204)
        self.assertEqual(self.api.get("/summary", OPS)[1]["day"], 4)
        row = self.exposures()[1]["exposures"][0]
        self.assertEqual((row["ecosystem"], row["package"], row["version"]),
                         ("plain", "libz", "1.0.0"))
        packages = self.api.get("/deployments/d1", OPS)[1]["deployment"]["packages"]
        self.assertEqual(packages, [{"ecosystem": "plain", "package": "libz",
                                     "version": "1.0.0"}])
        # the quarter continues: plans work in plain, and a stage-1-style request replays
        plan = self.plan(7, 2)[1]["plan"]
        self.assertEqual(plan["upgrades"], [{"deployment_id": "d1", "ecosystem": "plain",
                                             "package": "libz", "version": "1.2.0"}])
        # tampered stage-1 documents are refused
        bad = json.loads(json.dumps(document))
        bad["payload"]["highest_day"] = 99
        self.assertEqual(self.api.call("POST", "/_test/import", body=bad)[0], 422)

    def test_import_rejects_foreign_documents(self):
        self.assertEqual(self.api.call("POST", "/_test/import",
                                       body={"hello": "world"})[0], 422)
        document = self.api.get("/_test/export")[1]
        for field, value in (("version", 99), ("format", "other")):
            bad = {**document, field: value}
            self.assertEqual(self.api.call("POST", "/_test/import", body=bad)[0], 422)


class BaselinePolicyTests(Stage2Test):
    """The stage-2 starting policy: the walk goes on to the end of the list, so an
    exposure closable at zero extra cost on an already-paid shared slot is taken even
    after the last slot is paid (reviewer REJECT regression)."""

    planner = "baseline"

    def test_zero_cost_closures_taken_after_slots_full(self):
        self.release("heron", "libz", "1.0")
        self.release("heron", "libz", "2.0")
        self.release("heron", "libz", "3.0")
        self.advise("A1", "heron", "libz", "1.0", "2.0")
        for deployment in ("d1", "d2", "d3"):
            self.scan(deployment, [("heron", "libz", "1.0")])
        status, body = self.plan(0, 1)
        self.assertEqual(status, 201)
        upgrades = body["plan"]["upgrades"]
        # one shared slot, three deployments; the oldest closing version is chosen
        self.assertEqual({u["deployment_id"] for u in upgrades}, {"d1", "d2", "d3"})
        for upgrade in upgrades:
            self.assertEqual((upgrade["ecosystem"], upgrade["package"],
                              upgrade["version"]), ("heron", "libz", "2.0"))

    def test_walk_continues_past_exposures_it_cannot_close(self):
        self.release("heron", "libz", "1.0")
        self.release("heron", "libz", "2.0")
        self.advise("A1", "heron", "libz", "1.0", "2.0")
        self.release("plain", "alpha", "1.0.0")
        self.release("plain", "alpha", "2.0.0")
        self.advise("A2", "plain", "alpha", "1.0.0", "2.0.0")
        self.scan("d1", [("plain", "alpha", "1.0.0")])
        self.scan("d2", [("heron", "libz", "1.0")])
        self.scan("d3", [("heron", "libz", "1.0")])
        status, body = self.plan(0, 1)
        self.assertEqual(status, 201)
        upgrades = body["plan"]["upgrades"]
        # d2 (criticality 5) pays the only slot; d1's plain upgrade (criticality 3)
        # cannot fit and is passed over; the walk still reaches d3, which joins the
        # paid shared slot for free.
        self.assertEqual([(u["deployment_id"], u["ecosystem"], u["package"],
                           u["version"]) for u in upgrades],
                         [("d2", "heron", "libz", "2.0"),
                          ("d3", "heron", "libz", "2.0")])

    def test_plain_upgrades_still_respect_slots(self):
        self.release("plain", "alpha", "1.0.0")
        self.release("plain", "alpha", "2.0.0")
        self.advise("A1", "plain", "alpha", "1.0.0", "2.0.0")
        for deployment in ("d1", "d2", "d3"):
            self.scan(deployment, [("plain", "alpha", "1.0.0")])
        status, body = self.plan(0, 1)
        self.assertEqual(status, 201)
        upgrades = body["plan"]["upgrades"]
        self.assertEqual(len(upgrades), 1)
        self.assertEqual(upgrades[0]["deployment_id"], "d2")  # highest criticality


class DashboardTests(Stage2Test):
    def test_dashboard_is_self_contained_and_complete(self):
        import http.client
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.request("GET", "/dashboard")
        response = conn.getresponse()
        self.assertEqual(response.status, 200)
        self.assertIn("text/html", response.getheader("Content-Type"))
        html = response.read().decode("utf-8")
        conn.close()
        for testid in ("dashboard-token", "dashboard-open", "dashboard-refresh",
                       "dashboard-error", "summary-day", "summary-open-exposures",
                       "summary-overdue", "summary-exploited-open", "summary-risk",
                       "exposures-ecosystem", "exposures"):
            self.assertIn(f'data-testid="{testid}"', html)
        # five ecosystem options: empty plus the four
        self.assertIn('<option value="">', html)
        for ecosystem in ("plain", "wren", "heron", "crane"):
            self.assertIn(f'<option value="{ecosystem}">', html)
        # nothing loads from another host
        self.assertNotIn("http://", html)
        self.assertNotIn("https://", html)
        self.assertNotIn("//cdn", html)
        self.assertNotIn("<link rel=\"stylesheet\"", html)
        self.assertNotIn("src=", html)
        # fleet sections start hidden; the error starts hidden
        self.assertIn('id="summary-panel" hidden', html)
        self.assertIn('id="exposures-panel" hidden', html)
        self.assertIn('id="error-box" hidden', html)
        # row testids are built from the exposure's ids, fields as specified
        self.assertIn('"exposure-" + exposure.deployment_id + "/" + exposure.advisory_id',
                      html)
        self.assertIn('exposure.ecosystem + " " + exposure.package', html)
        self.assertIn("String(exposure.fix_by)", html)
        self.assertIn('exposure.exploited ? "exploited"', html)
        # the page reads only the same-origin JSON API
        self.assertIn('"/summary"', html)
        self.assertIn('"/exposures?limit=50"', html)

    def test_every_element_lookup_resolves(self):
        """Regression: panel lookups once used data-testid selectors for elements that
        only carried ids, so every lookup returned null and the fleet never rendered."""
        import http.client
        import re
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.request("GET", "/dashboard")
        html = conn.getresponse().read().decode("utf-8")
        conn.close()
        for name in re.findall(r'tid\("([^"]+)"\)', html):
            self.assertIn(f'data-testid="{name}"', html,
                          f"tid({name!r}) has no matching element")
        for name in re.findall(r'getElementById\("([^"]+)"\)', html):
            self.assertIn(f'id="{name}"', html,
                          f"getElementById({name!r}) has no matching element")


if __name__ == "__main__":
    unittest.main()
