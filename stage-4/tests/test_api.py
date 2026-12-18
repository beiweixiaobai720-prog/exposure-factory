"""Integration tests carried over from stage 1: real HTTP against a threaded server.

Run: python -m unittest discover -s tests -v   (from stage-2/)
Records now carry their ecosystem; absent means plain.
"""
from __future__ import annotations

import http.client
import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.server import serve  # noqa: E402

FEED, SCANNER, OPS = "feed-token", "scanner-token", "ops-token"


def fleet_body():
    return {
        "teams": [{"team_id": "t1", "token": "team-token-t1"},
                  {"team_id": "t2", "token": "team-token-t2"}],
        "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]},
            {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [0, 3]},
            {"deployment_id": "d3", "team_id": "t1", "criticality": 1,
             "windows": [0, 1, 2, 3, 4, 5, 6]}],
        "feed_token": FEED, "scanner_token": SCANNER, "ops_token": OPS,
    }


class Api:
    def __init__(self, port):
        self.port = port

    def call(self, method, path, body=None, token=None, key=None, raw=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        headers = {}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        if key is not None:
            headers["Idempotency-Key"] = key
        payload = raw if raw is not None else (
            json.dumps(body).encode() if body is not None else None)
        if payload is not None:
            headers["Content-Type"] = "application/json"
        try:
            conn.request(method, path, body=payload, headers=headers)
            response = conn.getresponse()
            data = response.read()
            return response.status, (json.loads(data) if data else None)
        finally:
            conn.close()

    def post(self, path, body, token, key="k"):
        return self.call("POST", path, body=body, token=token, key=key)

    def get(self, path, token=None):
        return self.call("GET", path, token=token)


class ServiceTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.dir.name, "state.db")
        self.server = serve(0, self.db)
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

    def release(self, version, day=0, package="libz", key=None):
        return self.api.post("/releases", {"package": package, "version": version, "day": day},
                             FEED, key or f"rel-{package}-{version}")

    def advise(self, advisory_id="A1", day=0, severity=75, package="libz",
               introduced="1.0.0", fixed="1.2.0", key=None, **extra):
        body = {"advisory_id": advisory_id, "package": package,
                "ranges": [{"introduced": introduced, "fixed": fixed}],
                "severity": severity, "likelihood": 100, "day": day, **extra}
        return self.api.post("/advisories", body, FEED, key or f"adv-{advisory_id}")

    def scan(self, deployment_id, day=0, packages=None, key=None):
        packages = packages if packages is not None else [{"package": "libz", "version": "1.0.0"}]
        return self.api.post(f"/deployments/{deployment_id}/scans",
                             {"day": day, "packages": packages}, SCANNER,
                             key or f"scan-{deployment_id}-{day}-{len(packages)}")

    def plan(self, day, slots, key=None):
        return self.api.post("/plans", {"day": day, "slots": slots}, OPS,
                             key or f"plan-{day}")

    def exposures(self, token=OPS, query=""):
        return self.api.get(f"/exposures{query}", token)

    def libz(self):
        self.release("1.0.0")
        self.release("1.2.0")
        self.advise()
        self.scan("d1")

    # --- basic surfaces -----------------------------------------------------------------

    def test_health_and_reset(self):
        self.assertEqual(self.api.get("/health")[0], 200)
        status, body = self.api.call("POST", "/_test/reset", body={"teams": []})
        self.assertEqual(status, 422)
        self.assertEqual(body["error"]["code"], "validation_failed")
        # the refused reset changed nothing
        self.assertEqual(self.api.get("/summary", OPS)[1]["day"], 0)

    def test_auth_order(self):
        self.assertEqual(self.api.get("/summary")[0], 401)
        self.assertEqual(self.api.get("/summary", "nope")[0], 401)
        self.assertEqual(self.api.get("/summary", FEED)[0], 403)
        self.assertEqual(self.api.get("/deployments/d1", "team-token-t2")[0], 404)
        self.assertEqual(self.api.get("/deployments/d1", "team-token-t1")[0], 200)
        self.assertEqual(self.api.get("/deployments/nope", OPS)[0], 404)
        self.assertEqual(self.api.post("/releases", {"package": "libz", "version": "1.0.0",
                                                     "day": 0}, SCANNER)[0], 403)
        # token check comes before path check
        self.assertEqual(self.api.get("/deployments/nope")[0], 401)
        # permission before path id
        self.assertEqual(self.api.post("/deployments/nope/scans", {"day": 0, "packages": []},
                                       FEED)[0], 403)

    def test_release_and_advisory_lifecycle(self):
        status, body = self.release("1.0.0")
        self.assertEqual((status, body), (201, {"release": {"ecosystem": "plain",
                                                            "package": "libz",
                                                            "version": "1.0.0", "day": 0,
                                                            "requires": []}}))
        status, body = self.release("1.0.0", key="other-key")
        self.assertEqual(status, 409)
        self.assertEqual(body["error"]["code"], "already_released")
        status, body = self.advise()
        self.assertEqual(status, 201)
        self.assertEqual(body["advisory"], {
            "advisory_id": "A1", "ecosystem": "plain", "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
            "severity": 75, "likelihood": 100, "published_day": 0, "exploited_day": None,
            "amended_day": None, "withdrawn_day": None})
        self.assertEqual(self.advise(key="adv-again")[1]["error"]["code"], "already_exists")
        status, body = self.api.post("/advisories/A1/exploited", {"day": 2}, FEED, "flag")
        self.assertEqual(status, 200)
        self.assertEqual(body["advisory"]["exploited_day"], 2)
        self.assertEqual(self.api.post("/advisories/A1/exploited", {"day": 3}, FEED,
                                       "flag2")[1]["error"]["code"], "already_exploited")
        self.assertEqual(self.api.get("/advisories/A1", OPS)[1]["advisory"]["exploited_day"], 2)
        self.assertEqual(self.api.get("/advisories/A1", FEED)[0], 403)
        self.assertEqual(self.api.get("/advisories/NOPE", OPS)[0], 404)

    def test_validation_shapes(self):
        cases = [
            ({"package": "libz", "version": "1.0", "day": 0}, "bad version"),
            ({"package": "libz", "version": "01.0.0", "day": 0}, "leading zero"),
            ({"package": "libz", "version": "1.0.0", "day": -1}, "negative day"),
            ({"package": "libz", "version": "1.0.0", "day": True}, "bool day"),
            ({"package": "Libz", "version": "1.0.0", "day": 0}, "bad name"),
            ({"package": "libz", "version": "1.0.0", "day": 0, "extra": 1}, "unknown field"),
        ]
        for body, _ in cases:
            self.assertEqual(self.api.post("/releases", body, FEED)[0], 422, body)
        # duplicate JSON keys anywhere
        raw = b'{"package": "libz", "version": "1.0.0", "day": 0, "day": 1}'
        status, body = self.api.call("POST", "/releases", raw=raw, token=FEED, key="dup")
        self.assertEqual(status, 422)
        raw = b'{"day": 0, "packages": [{"package": "libz", "version": "1.0.0", ' \
              b'"version": "1.1.0"}]}'
        self.assertEqual(self.api.call("POST", "/deployments/d1/scans", raw=raw,
                                       token=SCANNER, key="dup2")[0], 422)
        self.assertEqual(self.api.call("POST", "/releases", raw=b"{oops", token=FEED,
                                       key="bad")[0], 422)
        # ranges validation
        self.assertEqual(self.advise(introduced="1.2.0", fixed="1.0.0")[0], 422)
        self.assertEqual(self.advise(severity=101)[0], 422)
        self.assertEqual(self.advise(likelihood=1001)[0], 422)
        self.assertEqual(self.advise(ranges=[])[0], 422)
        # scan with duplicate package and unknown release
        self.assertEqual(self.scan("d1", packages=[{"package": "libz", "version": "1.0.0"},
                                                   {"package": "libz", "version": "1.0.0"}])[0],
                         422)
        self.assertEqual(self.scan("d1")[1]["error"]["code"], "unknown_release")

    def test_exposure_open_close_reopen_and_fix_by(self):
        self.libz()
        status, body = self.exposures()
        self.assertEqual(status, 200)
        self.assertEqual(body["exposures"], [{
            "deployment_id": "d1", "advisory_id": "A1", "ecosystem": "plain",
            "package": "libz", "version": "1.0.0",
            "opened_day": 0, "fix_by": 30, "exploited": False, "overdue": False,
            "via": ["libz"], "accepted_until": None}])
        self.assertFalse(body["has_more"])
        # version moves inside the range: same exposure, new version
        self.release("1.1.0")
        self.scan("d1", day=1, packages=[{"package": "libz", "version": "1.1.0"}], key="s2")
        row = self.exposures()[1]["exposures"][0]
        self.assertEqual((row["opened_day"], row["fix_by"], row["version"]), (0, 30, "1.1.0"))
        # fix closes it
        self.scan("d1", day=2, packages=[{"package": "libz", "version": "1.2.0"}], key="s3")
        self.assertEqual(self.exposures()[1]["exposures"], [])
        # downgrade re-opens as a NEW exposure with a new fix-by
        self.scan("d1", day=3, packages=[{"package": "libz", "version": "1.0.0"}], key="s4")
        row = self.exposures()[1]["exposures"][0]
        self.assertEqual((row["opened_day"], row["fix_by"]), (3, 33))
        # empty scan closes everything
        self.scan("d1", day=4, packages=[], key="s5")
        self.assertEqual(self.exposures()[1]["exposures"], [])

    def test_fix_by_bands(self):
        self.release("1.0.0")
        for severity, offset in ((90, 7), (100, 7), (70, 30), (89, 30),
                                 (40, 90), (69, 90), (39, 180), (0, 180)):
            aid = f"S{severity}"
            self.advise(advisory_id=aid, severity=severity, fixed=None, key=f"adv-{aid}")
            self.scan("d3", day=0, packages=[{"package": "libz", "version": "1.0.0"}],
                      key=f"scan-band-{severity}")
            rows = self.exposures(query=f"?deployment_id=d3&limit=500")[1]["exposures"]
            row = next(r for r in rows if r["advisory_id"] == aid)
            self.assertEqual(row["fix_by"], offset, severity)
            self.scan("d3", day=0, packages=[], key=f"clear-{severity}")

    def test_publication_opens_exposure(self):
        self.release("1.0.0")
        self.scan("d2")
        self.assertEqual(self.exposures()[1]["exposures"], [])
        self.advise(day=4)
        row = self.exposures()[1]["exposures"][0]
        self.assertEqual((row["deployment_id"], row["opened_day"], row["fix_by"]),
                         ("d2", 4, 34))

    def test_stale_time_and_day_advance(self):
        self.assertEqual(self.release("1.0.0", day=5)[0], 201)
        self.assertEqual(self.api.get("/summary", OPS)[1]["day"], 5)
        status, body = self.release("1.1.0", day=4, key="stale")
        self.assertEqual(status, 409)
        self.assertEqual(body["error"]["code"], "stale_time")
        self.assertEqual(self.api.get("/summary", OPS)[1]["day"], 5)
        # a refused request does not raise the day; a later success does
        self.assertEqual(self.release("1.1.0", day=5, key="ok5")[0], 201)
        self.assertEqual(self.api.get("/summary", OPS)[1]["day"], 5)
        # reset returns the highest day to 0
        self.api.call("POST", "/_test/reset", body=fleet_body())
        self.assertEqual(self.api.get("/summary", OPS)[1]["day"], 0)
        self.assertEqual(self.release("1.0.0", day=0, key="after-reset")[0], 201)

    def test_idempotency_replay_and_reuse(self):
        status, body = self.release("1.0.0", day=3)
        self.assertEqual(status, 201)
        # replay verbatim, even though day 3 is now stale
        again = self.api.post("/releases", {"package": "libz", "version": "1.0.0", "day": 3},
                              FEED, "rel-libz-1.0.0")
        self.assertEqual(again, (status, body))
        self.assertEqual(self.api.get("/summary", OPS)[1]["day"], 3)
        # same key, different body
        status, body = self.api.post("/releases", {"package": "libz", "version": "9.9.9",
                                                   "day": 3}, FEED, "rel-libz-1.0.0")
        self.assertEqual((status, body["error"]["code"]), (409, "idempotency_key_reuse"))
        # same key, different path
        status, body = self.api.post("/advisories", {
            "advisory_id": "A1", "package": "libz",
            "ranges": [{"introduced": None, "fixed": None}],
            "severity": 50, "likelihood": 10, "day": 3}, FEED, "rel-libz-1.0.0")
        self.assertEqual((status, body["error"]["code"]), (409, "idempotency_key_reuse"))
        # a refusal is replayed verbatim too
        first = self.api.post("/releases", {"package": "libz", "version": "1.0.0", "day": 3},
                              FEED, "dup-release")
        self.assertEqual(first[1]["error"]["code"], "already_released")
        self.assertEqual(self.api.post("/releases", {"package": "libz", "version": "1.0.0",
                                                     "day": 3}, FEED, "dup-release"), first)
        # stale refusal replayed even after the day moves on
        stale = self.api.post("/releases", {"package": "libz", "version": "2.0.0", "day": 1},
                              FEED, "stale-key")
        self.assertEqual(stale[1]["error"]["code"], "stale_time")
        self.release("3.0.0", day=9, key="advance")
        self.assertEqual(self.api.post("/releases", {"package": "libz", "version": "2.0.0",
                                                     "day": 1}, FEED, "stale-key"), stale)
        # header rules
        self.assertEqual(self.api.call("POST", "/releases", body={
            "package": "libz", "version": "4.0.0", "day": 9}, token=FEED)[0], 422)
        self.assertEqual(self.api.post("/releases", {"package": "libz", "version": "4.0.0",
                                                     "day": 9}, FEED, "x" * 201)[0], 422)
        # keys are scoped to the caller: ops may use the feed's key
        self.assertEqual(self.api.post("/plans", {"day": 9, "slots": 0}, OPS,
                                       "rel-libz-1.0.0")[0], 201)

    def test_idempotency_survives_token_rotation(self):
        self.assertEqual(self.release("1.0.0", day=0)[0], 201)
        status, body = self.api.post("/tokens", {"role": "feed", "token": "feed-2", "day": 1},
                                     OPS, "rotate")
        self.assertEqual(status, 200)
        self.assertEqual(body, {"token": {"role": "feed", "day": 1}})
        self.assertEqual(self.api.get("/summary", FEED)[0], 401)
        replay = self.api.post("/releases", {"package": "libz", "version": "1.0.0", "day": 0},
                               "feed-2", "rel-libz-1.0.0")
        self.assertEqual(replay[0], 201)
        # old tokens stay taken
        self.assertEqual(self.api.post("/tokens", {"role": "feed", "token": FEED, "day": 1},
                                       OPS, "rotate-back")[1]["error"]["code"], "token_taken")
        self.assertEqual(self.api.post("/tokens", {"team_id": "nope", "token": "x", "day": 1},
                                       OPS, "rotate-nope")[0], 404)
        self.assertEqual(self.api.post("/tokens", {"role": "feed", "team_id": "t1",
                                                   "token": "y", "day": 1}, OPS, "both")[0], 422)
        status, body = self.api.post("/tokens", {"team_id": "t1", "token": "t1-new", "day": 2},
                                     OPS, "rotate-t1")
        self.assertEqual((status, body), (200, {"token": {"team_id": "t1", "day": 2}}))
        self.assertEqual(self.api.get("/deployments/d1", "team-token-t1")[0], 401)
        self.assertEqual(self.api.get("/deployments/d1", "t1-new")[0], 200)

    def test_exposures_pagination_and_filters(self):
        self.release("1.0.0")
        for aid in ("A3", "A1", "A2"):
            self.advise(advisory_id=aid, fixed=None, key=f"adv-{aid}")
        for deployment in ("d2", "d1", "d3"):
            self.scan(deployment, key=f"scan-{deployment}")
        status, body = self.exposures(query="?limit=2")
        self.assertEqual(status, 200)
        self.assertTrue(body["has_more"])
        pairs = [(r["deployment_id"], r["advisory_id"]) for r in body["exposures"]]
        self.assertEqual(pairs, [("d1", "A1"), ("d1", "A2")])
        rest = self.exposures(query="?limit=2&after=d1/A2")[1]
        self.assertEqual([(r["deployment_id"], r["advisory_id"]) for r in rest["exposures"]],
                         [("d1", "A3"), ("d2", "A1")])
        self.assertTrue(rest["has_more"])
        tail = self.exposures(query="?after=d3/A2")[1]
        self.assertEqual([(r["deployment_id"], r["advisory_id"]) for r in tail["exposures"]],
                         [("d3", "A3")])
        self.assertFalse(tail["has_more"])
        # team sees only its own
        mine = self.exposures("team-token-t1")[1]["exposures"]
        self.assertEqual({r["deployment_id"] for r in mine}, {"d1", "d3"})
        self.assertEqual(self.exposures(query="?deployment_id=d2")[1]["exposures"][0]
                         ["deployment_id"], "d2")
        self.assertEqual(self.exposures("team-token-t1", "?deployment_id=d2")[0], 404)
        self.assertEqual(self.exposures(query="?deployment_id=nope")[0], 404)
        for bad in ("?limit=0", "?limit=501", "?limit=x", "?after=d1", "?after=d1/A1/extra",
                    "?after=/A1", "?bogus=1"):
            self.assertEqual(self.exposures(query=bad)[0], 422, bad)

    def test_summary_weights(self):
        self.libz()
        self.assertEqual(self.api.get("/summary", OPS)[1], {
            "day": 0, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 225})
        self.api.post("/advisories/A1/exploited", {"day": 1}, FEED, "flag")
        self.assertEqual(self.api.get("/summary", OPS)[1]["risk"], 2250)
        # overdue: severity 90 on libq opens day 2, fix_by 9; advance to day 10
        self.release("1.0.0", package="libq", day=2, key="rel-libq")
        self.advise(advisory_id="A2", day=2, severity=90, package="libq",
                    fixed=None, key="adv-A2")
        self.scan("d3", day=2, packages=[{"package": "libq", "version": "1.0.0"}],
                  key="scan-d3")
        self.release("9.0.0", day=10, key="rel-9")
        summary = self.api.get("/summary", OPS)[1]
        self.assertEqual(summary["day"], 10)
        self.assertEqual(summary["overdue"], 1)
        # d3 criticality 1 severity 90 exploited? A2 not exploited: 1*90*5 = 450
        self.assertEqual(summary["risk"], 2250 + 450)
        # a change of criticality re-weights without moving fix_by
        self.api.post("/deployments/d3/changes", {"day": 10, "criticality": 5}, OPS, "chg")
        summary = self.api.get("/summary", OPS)[1]
        self.assertEqual(summary["risk"], 2250 + 5 * 90 * 5)
        row = next(r for r in self.exposures(query="?deployment_id=d3")[1]["exposures"]
                   if r["advisory_id"] == "A2")
        self.assertEqual(row["fix_by"], 9)

    def test_plans_rules_and_already_planned(self):
        self.libz()
        self.scan("d2", key="scan-d2")
        status, body = self.plan(0, 1)
        self.assertEqual(status, 201)
        plan = body["plan"]
        self.assertEqual((plan["day"], plan["slots"]), (0, 1))
        # d2 has criticality 5 > d1's 3, so its exposure outranks d1's
        self.assertEqual(plan["upgrades"], [{"deployment_id": "d2", "ecosystem": "plain",
                                             "package": "libz", "version": "1.2.0"}])
        # a plan changes nothing a deployment runs
        self.assertEqual(self.api.get("/deployments/d2", OPS)[1]["deployment"]["packages"],
                         [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}])
        self.assertEqual(len(self.exposures()[1]["exposures"]), 2)
        status, body = self.plan(0, 5, key="plan-again")
        self.assertEqual((status, body["error"]["code"]), (409, "already_planned"))
        # day 1: only d3 is windowed; it runs nothing, so no upgrades
        self.assertEqual(self.plan(1, 5)[1]["plan"]["upgrades"], [])
        # slots 0
        self.assertEqual(self.plan(2, 0)[1]["plan"]["upgrades"], [])
        self.assertEqual(self.api.post("/plans", {"day": 3, "slots": 1001}, OPS, "big")[0], 422)

    def test_change_validation(self):
        self.assertEqual(self.api.post("/deployments/d1/changes", {"day": 0}, OPS, "c0")[0], 422)
        self.assertEqual(self.api.post("/deployments/d1/changes",
                                       {"day": 0, "criticality": 6}, OPS, "c1")[0], 422)
        self.assertEqual(self.api.post("/deployments/d1/changes",
                                       {"day": 0, "windows": []}, OPS, "c2")[0], 422)
        self.assertEqual(self.api.post("/deployments/d1/changes",
                                       {"day": 0, "windows": [0, 0]}, OPS, "c3")[0], 422)
        status, body = self.api.post("/deployments/d1/changes",
                                     {"day": 0, "criticality": 5, "windows": [1, 4]}, OPS, "c4")
        self.assertEqual(status, 200)
        self.assertEqual((body["deployment"]["criticality"], body["deployment"]["windows"]),
                         (5, [1, 4]))
        self.assertEqual(self.api.post("/deployments/nope/changes",
                                       {"day": 0, "criticality": 5}, OPS, "c5")[0], 404)

    def test_export_import_roundtrip(self):
        self.libz()
        self.plan(0, 2)
        self.api.post("/advisories/A1/exploited", {"day": 1}, FEED, "flag")
        document = self.api.get("/_test/export")[1]
        # wipe, then restore
        self.api.call("POST", "/_test/reset", body=fleet_body())
        self.assertEqual(self.api.get("/summary", OPS)[1]["open_exposures"], 0)
        status, _ = self.api.call("POST", "/_test/import", body=document)
        self.assertEqual(status, 204)
        summary = self.api.get("/summary", OPS)[1]
        self.assertEqual((summary["day"], summary["open_exposures"], summary["exploited_open"]),
                         (1, 1, 1))
        # idempotent responses survive the transfer
        replay = self.api.post("/releases", {"package": "libz", "version": "1.0.0", "day": 0},
                               FEED, "rel-libz-1.0.0")
        self.assertEqual(replay[0], 201)
        replay = self.api.post("/plans", {"day": 0, "slots": 2}, OPS, "plan-0")
        self.assertEqual(replay[0], 201)
        self.assertEqual(len(replay[1]["plan"]["upgrades"]), 1)
        # foreign and tampered documents are refused and change nothing
        before = self.api.get("/_test/export")[1]
        for bad in ({"hello": "world"}, {**document, "sha256": "0" * 64}):
            status, body = self.api.call("POST", "/_test/import", body=bad)
            self.assertEqual((status, body["error"]["code"]), (422, "validation_failed"))
        tampered = json.loads(json.dumps(document))
        tampered["payload"]["highest_day"] = 999
        self.assertEqual(self.api.call("POST", "/_test/import", body=tampered)[0], 422)
        self.assertEqual(self.api.get("/_test/export")[1], before)

    def test_concurrent_requests(self):
        import concurrent.futures as cf

        def release(i):
            return self.api.post("/releases",
                                 {"package": f"p{i:03}", "version": "1.0.0", "day": 0},
                                 FEED, f"conc-{i}")[0]

        with cf.ThreadPoolExecutor(50) as pool:
            statuses = list(pool.map(release, range(50)))
        self.assertEqual(set(statuses), {201})
        # 50 threads race one key: exactly one write, every answer identical
        body = {"package": "race", "version": "2.0.0", "day": 0}
        with cf.ThreadPoolExecutor(50) as pool:
            answers = list(pool.map(
                lambda _: self.api.post("/releases", body, FEED, "race-key"), range(50)))
        self.assertEqual({status for status, _ in answers}, {201})
        self.assertTrue(all(answer == answers[0] for answer in answers))
        self.assertEqual(self.api.get("/summary", OPS)[1]["day"], 0)

    def test_restart_persistence(self):
        self.libz()
        self.plan(0, 1)
        # hard-kill a subprocess service and bring it back on the same disk
        self.server.shutdown()
        self.server.server_close()
        env = {**os.environ, "PORT": str(self.port), "EXPOSURE_DB": self.db}
        proc = subprocess.Popen([sys.executable, "-m", "app.server"],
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
            self.assertEqual(api.get("/summary", OPS)[1]["open_exposures"], 1)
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
            self.assertEqual(api.get("/summary", OPS)[1]["open_exposures"], 1)
            self.assertEqual(api.get("/summary", OPS)[1]["day"], 0)
            replay = api.post("/releases", {"package": "libz", "version": "1.0.0", "day": 0},
                              FEED, "rel-libz-1.0.0")
            self.assertEqual(replay[0], 201)
            self.assertEqual(api.post("/plans", {"day": 0, "slots": 1}, OPS,
                                      "plan-0-new")[1]["error"]["code"], "already_planned")
        finally:
            server2.shutdown()
            server2.server_close()
            server2.RequestHandlerClass.store.close()


if __name__ == "__main__":
    unittest.main()
