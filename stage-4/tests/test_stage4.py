"""Stage-4 integration tests: amendments and withdrawals, exploit flags with `since`,
exposures over time (moments), late scans, reading what was known (`known`), accepted
risk, plans that ignore accepted exposures, the stage-3 import floor, the v4 export round
trip (known views and replays survive), durability of moments across hard restarts and
concurrent reads of the past.

Run: python -m unittest discover -s tests -v   (from stage-4/)
"""
from __future__ import annotations

import concurrent.futures as cf
import copy
import hashlib
import importlib.util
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
from test_api import FEED, OPS, SCANNER, Api, fleet_body  # noqa: E402
from test_stage3 import Stage3Test  # noqa: E402

T1, T2 = "team-token-t1", "team-token-t2"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class Stage4Test(Stage3Test):
    """The stage-3 harness plus the stage-4 requests."""

    def amend(self, advisory_id, body, key=None):
        return self.api.post(f"/advisories/{advisory_id}/amendments", body, FEED,
                             key or f"amend-{advisory_id}-{json.dumps(body, sort_keys=True)}")

    def withdraw(self, advisory_id, day, key=None):
        return self.api.post(f"/advisories/{advisory_id}/withdrawal", {"day": day}, FEED,
                             key or f"withdraw-{advisory_id}-{day}")

    def flag(self, advisory_id, day, since=None, key=None):
        body = {"day": day} if since is None else {"day": day, "since": since}
        return self.api.post(f"/advisories/{advisory_id}/exploited", body, FEED,
                             key or f"flag-{advisory_id}-{day}")

    def accept(self, body, token=T1, key=None):
        return self.api.post("/acceptances", body, token,
                             key or f"accept-{json.dumps(body, sort_keys=True)}")

    def advise_wren(self, advisory_id, day=0):
        return self.advise(advisory_id, "wren", "libz", "1.0.0", "2.0.0", day=day)

    def libz(self):
        """libz 1.0.0-1.2.0, A1 (severity 50, fix 1.1.0) from day 0, d3 running 1.0.0."""
        for version in ("1.0.0", "1.1.0", "1.2.0"):
            self.assertEqual(self.release(None, "libz", version)[0], 201)
        self.assertEqual(self.advise("A1", None, "libz", None, "1.1.0", severity=50)[0], 201)
        self.assertEqual(self.scan("d3", [("plain", "libz", "1.0.0")])[0], 200)

    def to_day(self, day, tag="q"):
        """Advance the highest accepted day with a release that exposes nothing."""
        self.assertEqual(self.release(None, f"{tag}{day:03}", "1.0.0", day=day)[0], 201)

    def row(self, rows, deployment_id, advisory_id="A1"):
        found = [r for r in rows if (r["deployment_id"], r["advisory_id"]) ==
                 (deployment_id, advisory_id)]
        self.assertLessEqual(len(found), 1, found)
        return found[0] if found else None

    def brief(self, rows):
        return [(r["deployment_id"], r["advisory_id"], r["version"], r["opened_day"],
                 r["fix_by"], r["exploited"], r["overdue"], r["accepted_until"]) for r in rows]

    def ids(self, rows):
        return [r["deployment_id"] for r in rows]


class AmendmentTests(Stage4Test):
    def test_partial_amendments_keep_the_other_values(self):
        self.libz()
        got = self.amend("A1", {"day": 2, "ranges": [{"introduced": None, "fixed": "1.2.0"}]})
        self.assertEqual(got, (200, {"advisory": {
            "advisory_id": "A1", "ecosystem": "plain", "package": "libz",
            "ranges": [{"introduced": None, "fixed": "1.2.0"}], "severity": 50,
            "likelihood": 100, "published_day": 0, "exploited_day": None,
            "amended_day": 2, "withdrawn_day": None}}))
        got = self.amend("A1", {"day": 3, "severity": 85})
        self.assertEqual(got[1]["advisory"]["ranges"], [{"introduced": None, "fixed": "1.2.0"}])
        self.assertEqual((got[1]["advisory"]["severity"], got[1]["advisory"]["amended_day"],
                          got[1]["advisory"]["withdrawn_day"]), (85, 3, None))
        self.assertEqual(self.api.get("/advisories/A1", OPS)[1], got[1])
        # fix_by follows the severity on the day read
        self.assertEqual(self.brief(self.exposures()[1]["exposures"]),
                         [("d3", "A1", "1.0.0", 0, 30, False, False, None)])
        self.assertEqual(self.exposures("?as_of=2")[1]["exposures"][0]["fix_by"], 90)
        self.assertEqual(self.exposures("?as_of=0")[1]["exposures"][0]["fix_by"], 90)
        self.assertEqual(self.summary()[1], {"day": 3, "open_exposures": 1, "overdue": 0,
                                             "exploited_open": 0, "risk": 85})
        self.assertEqual(self.summary("?as_of=2")[1]["risk"], 50)

    def test_an_amendment_changes_what_is_exposed_from_its_day(self):
        self.libz()
        self.assertEqual(self.scan("d1", [("plain", "libz", "1.1.0")], day=1)[0], 200)
        self.assertEqual(self.ids(self.exposures()[1]["exposures"]), ["d3"])
        self.amend("A1", {"day": 2, "ranges": [{"introduced": None, "fixed": "1.2.0"}]})
        self.assertEqual([(r["deployment_id"], r["opened_day"], r["fix_by"])
                          for r in self.exposures()[1]["exposures"]],
                         [("d1", 2, 92), ("d3", 0, 90)])
        self.assertEqual(self.ids(self.exposures("?as_of=1")[1]["exposures"]), ["d3"])
        self.assertEqual(self.ids(self.exposures("?as_of=2")[1]["exposures"]), ["d1", "d3"])
        # back to the old ranges: d1 closes; forward again: a new exposure with a new day
        self.amend("A1", {"day": 4, "ranges": [{"introduced": None, "fixed": "1.1.0"}]})
        self.assertEqual(self.ids(self.exposures("?as_of=3")[1]["exposures"]), ["d1", "d3"])
        self.assertEqual(self.ids(self.exposures("?as_of=4")[1]["exposures"]), ["d3"])
        self.amend("A1", {"day": 5, "ranges": [{"introduced": None, "fixed": "1.2.0"}]})
        self.assertEqual([(r["deployment_id"], r["opened_day"])
                          for r in self.exposures("?as_of=5")[1]["exposures"]],
                         [("d1", 5), ("d3", 0)])
        self.assertEqual(self.summary("?as_of=5")[1]["open_exposures"], 2)
        # a withdrawn advisory exposes nothing from its withdrawal day on
        self.withdraw("A1", 6)
        self.assertEqual(self.row(self.exposures("?as_of=5")[1]["exposures"], "d3")["opened_day"],
                         0)
        self.assertEqual(self.exposures("?as_of=6")[1]["exposures"], [])

    def test_a_severity_amendment_moves_fix_by_on_the_read_day(self):
        self.libz()
        self.to_day(8)
        self.assertEqual(self.summary()[1], {"day": 8, "open_exposures": 1, "overdue": 0,
                                             "exploited_open": 0, "risk": 50})
        self.amend("A1", {"day": 8, "severity": 95})          # fix_by 0 + 7 = 7 < 8
        self.assertEqual(self.summary()[1], {"day": 8, "open_exposures": 1, "overdue": 1,
                                             "exploited_open": 0, "risk": 475})
        self.assertEqual(self.exposures()[1]["exposures"][0]["fix_by"], 7)
        self.assertEqual(self.summary("?as_of=7")[1]["overdue"], 0)
        self.assertEqual(self.exposures("?as_of=7")[1]["exposures"][0]["fix_by"], 90)
        self.amend("A1", {"day": 9, "severity": 10})
        self.assertEqual(self.exposures()[1]["exposures"][0]["fix_by"], 180)
        self.assertEqual(self.summary()[1]["overdue"], 0)

    def test_amendment_validation_and_check_order(self):
        self.libz()
        self.to_day(2)
        bad = [{}, {"day": 1}, {"day": 1, "ranges": []}, {"day": 1, "ranges": [{}]},
               {"day": 1, "severity": 101}, {"day": 1, "severity": "50"},
               {"day": 1, "severity": 50, "likelihood": 5}, {"day": -1, "severity": 50},
               {"day": 1, "ranges": [{"introduced": None, "fixed": "1.2.0"}] * 11},
               {"day": 1, "ranges": [{"introduced": "1.2.0", "fixed": "1.1.0"}]},
               {"day": 1, "ranges": [{"introduced": "1.0", "fixed": "1.1.0"}]},
               {"day": 1, "ranges": [{"introduced": "1.0.0", "fixed": None}, "junk"]},
               {"day": 1, "severity": True}]
        for i, body in enumerate(bad):
            self.assertEqual(self.amend("A1", body, key=f"bad-{i}")[0], 422, body)
        self.assertEqual(self.api.get("/advisories/A1", OPS)[1]["advisory"]["severity"], 50)
        # bounds are versions of the advisory's ecosystem
        self.assertEqual(self.advise_wren("W1", day=2)[0], 201)
        self.assertEqual(self.amend("W1", {"day": 2, "ranges": [
            {"introduced": "1.0", "fixed": "2.0.0"}]}, key="wren-bad")[0], 422)
        self.assertEqual(self.amend("W1", {"day": 2, "ranges": [
            {"introduced": "1.0.0", "fixed": "2.0.0"}]}, key="wren-ok")[0], 200)
        # unknown id is 404, before the body; a stale amendment is stale_time, before state
        self.assertEqual(self.amend("nope", {"day": 1, "severity": 5})[0], 404)
        self.assertEqual(self.amend("nope", {"junk": True})[0], 404)
        self.assertEqual(self.amend("A1", {"day": 1, "severity": 5})[1]["error"]["code"],
                         "stale_time")
        self.assertEqual(self.api.post("/advisories/A1/amendments", {"day": 2, "severity": 5},
                                      OPS, "ops-amend")[0], 403)
        self.assertEqual(self.api.post("/advisories/A1/amendments", {"day": 2, "severity": 5},
                                      None, "noauth")[0], 401)
        self.assertEqual(self.api.post("/advisories/A1/amendments", {"day": 2, "severity": 5},
                                      SCANNER, "scanner-amend")[0], 403)
        # idempotency: same key and body replays; same key, other body is a reuse
        first = self.amend("A1", {"day": 2, "severity": 60}, key="amend-key")
        self.assertEqual(first[0], 200)
        self.assertEqual(self.amend("A1", {"day": 2, "severity": 60}, key="amend-key"), first)
        self.assertEqual(self.amend("A1", {"day": 2, "severity": 61}, key="amend-key")[1]
                         ["error"]["code"], "idempotency_key_reuse")
        self.assertEqual(self.api.post("/advisories/A1/withdrawal", {"day": 2}, FEED,
                                      "amend-key")[1]["error"]["code"],
                         "idempotency_key_reuse")                 # another path with the key
        self.assertEqual(self.api.post("/advisories/A1/amendments", {"day": 2, "severity": 61},
                                      FEED, "")[0], 422)
        self.assertEqual(self.api.post("/advisories/A1/amendments", {"day": 2, "severity": 61},
                                      FEED, "x" * 201)[0], 422)
        self.assertEqual(self.api.call("POST", "/advisories/A1/amendments",
                                       raw=b'{"day": 2, "day": 3, "severity": 5}',
                                       token=FEED, key="dup")[0], 422)
        self.assertEqual(self.api.call("POST", "/advisories/A1/amendments", raw=b"{",
                                       token=FEED, key="not-json")[0], 422)
        # the replay is recognised before stale_time: the day has moved on since
        self.to_day(4)
        self.assertEqual(self.amend("A1", {"day": 2, "severity": 60}, key="amend-key"), first)
        self.assertEqual(self.api.get("/advisories/A1", OPS)[1]["advisory"]["severity"], 60)
        self.assertEqual(self.api.get("/advisories/A1", OPS)[1]["advisory"]["amended_day"], 2)

    def test_withdrawal_closes_every_exposure_and_blocks_the_feed(self):
        self.libz()
        self.assertEqual(self.scan("d1", [("plain", "libz", "1.1.0")])[0], 200)
        self.assertEqual(self.amend("A1", {"day": 1, "severity": 80})[0], 200)
        self.assertEqual(self.api.post("/advisories/A1/withdrawal", {"day": 0, "x": 1},
                                      FEED, "w-bad")[0], 422)
        self.assertEqual(self.api.post("/advisories/A1/withdrawal", {}, FEED, "w-bad2")[0], 422)
        self.assertEqual(self.api.post("/advisories/A1/withdrawal", {"day": 1, "severity": 5},
                                      FEED, "w-bad4")[0], 422)
        self.assertEqual(self.withdraw("A1", 0, key="w-stale")[1]["error"]["code"], "stale_time")
        self.assertEqual(self.api.post("/advisories/nope/withdrawal", {"day": 2}, FEED, "w")[0],
                         404)
        self.assertEqual(self.api.post("/advisories/A1/withdrawal", {"day": 2}, OPS, "w")[0],
                         403)
        got = self.withdraw("A1", 3, key="w-once")
        self.assertEqual(got, (200, {"advisory": {
            "advisory_id": "A1", "ecosystem": "plain", "package": "libz",
            "ranges": [{"introduced": None, "fixed": "1.1.0"}], "severity": 80,
            "likelihood": 100, "published_day": 0, "exploited_day": None,
            "amended_day": 1, "withdrawn_day": 3}}))
        self.assertEqual(self.withdraw("A1", 3, key="w-once"), got)      # replay
        self.assertEqual(self.api.post("/advisories/A1/withdrawal", {"day": 4}, FEED,
                                      "w-once")[1]["error"]["code"], "idempotency_key_reuse")
        self.assertEqual(self.exposures()[1]["exposures"], [])
        self.assertEqual(self.summary()[1]["risk"], 0)
        self.assertEqual(self.ids(self.exposures("?as_of=2")[1]["exposures"]), ["d3"])
        self.assertEqual(self.exposures("?as_of=3")[1]["exposures"], [])
        self.assertEqual(self.api.get("/advisories/A1", OPS)[1], got[1])
        # withdrawn: no amendment, withdrawal or flag, whatever else is wrong with it
        self.assertEqual(self.amend("A1", {"day": 3, "severity": 1})[1]["error"]["code"],
                         "withdrawn")
        self.assertEqual(self.withdraw("A1", 3)[1]["error"]["code"], "withdrawn")
        self.assertEqual(self.flag("A1", 3, key="f-plain")[1]["error"]["code"], "withdrawn")
        self.assertEqual(self.flag("A1", 3, since=0, key="f-since")[1]["error"]["code"],
                         "withdrawn")
        # but stale_time still comes first
        self.assertEqual(self.withdraw("A1", 2)[1]["error"]["code"], "stale_time")
        self.assertEqual(self.flag("A1", 2)[1]["error"]["code"], "stale_time")
        # withdrawn exposures expose nothing to plans or acceptances either: one slot,
        # nothing to close, so the pre-emptive walk takes the newest safe version
        self.assertEqual(self.plan(7, 1)[1]["plan"]["upgrades"], [
            {"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "1.2.0"}])
        self.assertEqual(self.api.post("/acceptances", {"deployment_id": "d3", "advisory_id":
                                                        "A1", "until": 9, "day": 7}, T1,
                                      "acc-withdrawn")[1]["error"]["code"], "not_exposed")


class ExploitedSinceTests(Stage4Test):
    def test_since_sets_the_day_exploitation_began(self):
        for version in ("1.0.0", "1.1.0"):
            self.release(None, "libz", version)
        self.advise("A1", None, "libz", None, "1.1.0", day=2, severity=50)
        self.scan("d3", [("plain", "libz", "1.0.0")], day=2)
        self.assertEqual(self.exposures()[1]["exposures"][0]["opened_day"], 2)
        self.to_day(5)
        got = self.flag("A1", 5, since=3)
        self.assertEqual(got, (200, {"advisory": {
            "advisory_id": "A1", "ecosystem": "plain", "package": "libz",
            "ranges": [{"introduced": None, "fixed": "1.1.0"}], "severity": 50,
            "likelihood": 100, "published_day": 2, "exploited_day": 3,
            "amended_day": None, "withdrawn_day": None}}))
        self.assertEqual(self.flag("A1", 5, since=3, key="flag-again")[1]["error"]["code"],
                         "already_exploited")
        self.assertEqual(self.flag("A1", 5, since=3), got)          # the same request replays
        row = self.exposures()[1]["exposures"][0]
        self.assertEqual((row["exploited"], row["fix_by"]), (True, 92))
        self.assertEqual(self.summary()[1]["risk"], 500)
        self.assertEqual(self.exposures("?as_of=2")[1]["exposures"][0]["exploited"], False)
        self.assertEqual(self.summary("?as_of=2")[1]["risk"], 50)
        self.assertEqual(self.exposures("?as_of=3")[1]["exposures"][0]["exploited"], True)
        self.assertEqual(self.summary("?as_of=3")[1]["risk"], 500)
        self.assertEqual(self.summary("?as_of=3")[1]["exploited_open"], 1)
        self.assertEqual(self.summary("?as_of=2")[1]["exploited_open"], 0)

    def test_since_validation_and_the_order_of_refusals(self):
        for version in ("1.0.0", "1.1.0"):
            self.release(None, "libz", version)
        self.advise("A1", None, "libz", None, "1.1.0", day=2)
        self.to_day(5)
        for since in (-1, 6, "3", 2.0, True, 3.5):
            self.assertEqual(self.flag("A1", 5, since=since)[0], 422, since)
        self.assertEqual(self.api.post("/advisories/A1/exploited", {"day": 5, "since": None},
                                      FEED, "f-null")[0], 422)
        self.assertEqual(self.api.post("/advisories/A1/exploited", {"day": 5, "junk": 1},
                                      FEED, "f")[0], 422)
        self.assertEqual(self.api.post("/advisories/A1/exploited", {"since": 1}, FEED, "f")[0],
                         422)
        self.assertEqual(self.api.post("/advisories/A1/exploited", {"day": 5, "since": 2},
                                      FEED, "")[0], 422)
        # since earlier than publication: before_publication (0 and 1 are before day 2)
        self.assertEqual(self.flag("A1", 5, since=0, key="s0")[1]["error"]["code"],
                         "before_publication")
        self.assertEqual(self.flag("A1", 5, since=1, key="s1")[1]["error"]["code"],
                         "before_publication")
        self.assertEqual(self.flag("A1", 5, since=2, key="s2")[0], 200)
        self.assertEqual(self.flag("A1", 5, since=3, key="s3")[1]["error"]["code"], "already_exploited")
        self.assertEqual(self.flag("A1", 6, key="s6")[1]["error"]["code"], "already_exploited")
        # order: withdrawn, before_publication, already_exploited
        self.advise("A2", None, "libz", None, "1.1.0", day=5)
        self.advise("A3", None, "libz", None, "1.1.0", day=5)
        self.advise("A4", None, "libz", None, "1.1.0", day=5)
        self.assertEqual(self.flag("A2", 5, since=5, key="a2")[0], 200)
        self.assertEqual(self.flag("A3", 5, key="a3")[0], 200)   # exploited_day 5 (no since)
        self.assertEqual(self.withdraw("A4", 5, key="w4")[0], 200)
        self.assertEqual(self.flag("A4", 5, since=0, key="a4")[1]["error"]["code"], "withdrawn")
        self.assertEqual(self.flag("A3", 5, since=1, key="a3b")[1]["error"]["code"],
                         "before_publication")
        self.assertEqual(self.flag("A2", 5, since=5, key="a2b")[1]["error"]["code"],
                         "already_exploited")
        self.assertEqual(self.flag("A2", 5, since=5, key="a2c")[1]["error"]["code"],
                         "already_exploited")
        # stale_time precedes them all; unknown advisory 404; ops may not flag
        self.assertEqual(self.flag("A4", 4)[1]["error"]["code"], "stale_time")
        self.assertEqual(self.flag("A3", 4, since=0, key="a3c")[1]["error"]["code"],
                         "stale_time")
        self.assertEqual(self.flag("A3", 4, since=9, key="a3d")[0], 422)      # body first
        self.assertEqual(self.flag("nope", 5)[0], 404)
        self.assertEqual(self.api.post("/advisories/A1/exploited", {"day": 5}, OPS, "o")[0], 403)

    def test_flag_without_since_keeps_the_stage1_rule(self):
        self.libz()
        self.to_day(4)
        got = self.flag("A1", 4)
        self.assertEqual(got[1]["advisory"]["exploited_day"], 4)
        self.assertEqual(self.exposures("?as_of=3")[1]["exposures"][0]["exploited"], False)
        self.assertEqual(self.exposures("?as_of=4")[1]["exposures"][0]["exploited"], True)


class LateScanTests(Stage4Test):
    def test_a_late_scan_rewrites_the_days_it_covers(self):
        self.libz()
        self.to_day(20)
        got = self.scan("d1", [("plain", "libz", "1.0.0")], day=6, key="late-6")
        self.assertEqual(got[0], 200)
        self.assertEqual(got[1]["deployment"], {
            "deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0],
            "packages": [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}],
            "last_scan_day": 6})
        self.assertEqual(self.api.get("/deployments/d1", OPS)[1], got[1])
        self.assertEqual(self.api.get("/deployments/d1", T1)[1], got[1])
        self.assertEqual([(r["deployment_id"], r["opened_day"], r["fix_by"])
                          for r in self.exposures()[1]["exposures"]],
                         [("d1", 6, 96), ("d3", 0, 90)])
        self.assertEqual(self.ids(self.exposures("?as_of=5")[1]["exposures"]), ["d3"])
        self.assertEqual(self.ids(self.exposures("?as_of=6")[1]["exposures"]), ["d1", "d3"])
        self.assertEqual(self.summary()[1]["day"], 20)            # never lowered
        self.assertEqual(self.api.get("/deployments/d1", OPS)[1]["deployment"]["last_scan_day"],
                         6)
        self.assertEqual(self.api.get("/deployments/d1?as_of=5", OPS)[1]["deployment"]
                         ["last_scan_day"], None)
        self.assertEqual(self.api.get("/deployments/d1?as_of=6", OPS)[1]["deployment"]
                         ["packages"], [{"ecosystem": "plain", "package": "libz",
                                         "version": "1.0.0"}])
        # the floor is highest - 14: day 6 passes, day 5 is stale; others keep section 3
        self.assertEqual(self.scan("d2", [], day=5)[1]["error"]["code"], "stale_time")
        self.assertEqual(self.scan("d2", [], day=6)[0], 200)
        self.assertEqual(self.api.get("/deployments/d2", OPS)[1]["deployment"]["last_scan_day"],
                         6)
        self.assertEqual(self.release(None, "libx", "1.0.0", day=19)[1]["error"]["code"],
                         "stale_time")
        self.assertEqual(self.change("d1", day=19, criticality=5)[1]["error"]["code"],
                         "stale_time")
        self.assertEqual(self.amend("A1", {"day": 19, "severity": 1})[1]["error"]["code"],
                         "stale_time")
        self.assertEqual(self.api.post("/acceptances", {"deployment_id": "d3", "advisory_id":
                                                        "A1", "until": 29, "day": 19}, T1,
                                      "late-acc")[1]["error"]["code"], "stale_time")
        # a replay of the late scan is the same response, and does not lower the day
        self.assertEqual(self.scan("d1", [("plain", "libz", "1.0.0")], day=6, key="late-6"),
                         got)
        self.assertEqual(self.summary()[1]["day"], 20)
        self.assertEqual(self.scan("d1", [("plain", "libz", "1.1.0")], day=6, key="late-6")[1]
                         ["error"]["code"], "idempotency_key_reuse")
        # a late scan that would lower nothing still exposes a package newly covered
        self.assertEqual(self.scan("d2", [("plain", "libz", "1.0.0")], day=20)[0], 200)
        self.assertEqual(self.ids(self.exposures()[1]["exposures"]), ["d1", "d2", "d3"])

    def test_a_late_scan_changes_only_the_days_before_the_later_scan(self):
        for version in ("1.0.0", "1.1.0", "1.2.0"):
            self.release(None, "libz", version)
        self.advise("A1", None, "libz", None, "1.1.0", severity=50)
        self.scan("d1", [("plain", "libz", "1.1.0")], day=0)
        self.to_day(10)
        self.scan("d1", [("plain", "libz", "1.1.0")], day=10, key="scan-10")
        self.assertEqual(self.scan("d1", [("plain", "libz", "1.0.0")], day=4, key="late-4")[0],
                         200)
        self.assertEqual(self.exposures()[1]["exposures"], [])       # closed by the day-10 scan
        for day in (0, 3, 10):
            self.assertEqual(self.exposures(f"?as_of={day}")[1]["exposures"], [], day)
        for day in range(4, 10):
            row = self.exposures(f"?as_of={day}")[1]["exposures"]
            self.assertEqual([(r["opened_day"], r["version"], r["fix_by"]) for r in row],
                             [(4, "1.0.0", 94)], day)
        self.assertEqual(self.summary("?as_of=7")[1]["open_exposures"], 1)
        self.assertEqual(self.api.get("/deployments/d1?as_of=7", OPS)[1]["deployment"]
                         ["packages"][0]["version"], "1.0.0")
        self.assertEqual(self.api.get("/deployments/d1?as_of=10", OPS)[1]["deployment"]
                         ["packages"][0]["version"], "1.1.0")
        # a second late scan inside the interval keeps the exposure; one before the later
        # scan's day but after the first narrows it
        self.assertEqual(self.scan("d1", [("plain", "libz", "1.0.0")], day=8, key="late-8")[0],
                         200)
        self.assertEqual(self.exposures("?as_of=5")[1]["exposures"][0]["opened_day"], 4)
        self.assertEqual([(r["opened_day"], r["fix_by"]) for r in
                          self.exposures("?as_of=7")[1]["exposures"]], [(4, 94)])
        self.assertEqual([(r["opened_day"], r["fix_by"]) for r in
                          self.exposures("?as_of=9")[1]["exposures"]], [(4, 94)])
        self.assertEqual(self.scan("d1", [("plain", "libz", "1.1.0")], day=6, key="late-6")[0],
                         200)
        self.assertEqual(self.exposures("?as_of=5")[1]["exposures"][0]["opened_day"], 4)
        self.assertEqual(self.exposures("?as_of=6")[1]["exposures"], [])
        self.assertEqual(self.exposures("?as_of=7")[1]["exposures"], [])
        self.assertEqual([(r["opened_day"], r["fix_by"]) for r in
                          self.exposures("?as_of=8")[1]["exposures"]], [(8, 98)])
        self.assertEqual([(r["opened_day"], r["fix_by"]) for r in
                          self.exposures("?as_of=9")[1]["exposures"]], [(8, 98)])
        self.assertEqual(self.exposures()[1]["exposures"], [])
        # a late scan accepted after a later day's requests is unknown to that day's
        # known views: as of day 2, d1 ran 1.0.0 only once day 11's report is known
        self.to_day(11)
        self.assertEqual(self.scan("d1", [("plain", "libz", "1.0.0")], day=2, key="late-2")[0],
                         200)
        self.assertEqual(self.exposures("?as_of=2&known=10")[1]["exposures"], [])
        self.assertEqual(self.exposures("?as_of=2")[1]["exposures"][0]["opened_day"], 2)
        self.assertEqual(self.exposures("?as_of=2&known=11")[1]["exposures"][0]["opened_day"], 2)
        self.assertEqual(self.exposures()[1]["exposures"], [])

    def test_same_day_scans_the_later_accepted_wins(self):
        self.libz()
        self.scan("d3", [("plain", "libz", "1.1.0")], day=0, key="same-a")
        self.assertEqual(self.exposures()[1]["exposures"], [])
        self.assertEqual(self.api.get("/deployments/d3", OPS)[1]["deployment"]["packages"][0]
                         ["version"], "1.1.0")
        self.assertEqual(self.scan("d3", [("plain", "libz", "1.0.0")], day=0, key="same-b")[0],
                         200)
        self.assertEqual(self.exposures()[1]["exposures"][0]["opened_day"], 0)
        self.assertEqual(self.exposures("?as_of=0")[1]["exposures"][0]["version"], "1.0.0")
        self.assertEqual(self.api.get("/deployments/d3", T1)[1]["deployment"]["last_scan_day"],
                         0)

    def test_a_failed_upgrade_needs_no_api(self):
        """The plan moves nothing by itself: until a scan reports the upgrade, the
        exposure stays as it was, and the scan that reports no change is a no-op."""
        self.libz()
        self.scan("d1", [("plain", "libz", "1.0.0")], day=0)
        plan = self.plan(0, 1)
        self.assertEqual(plan[1]["plan"]["upgrades"], [
            {"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "1.1.0"}])
        self.assertEqual(len(self.exposures()[1]["exposures"]), 2)
        self.to_day(1)
        before = self.exposures()[1]
        self.scan("d1", [("plain", "libz", "1.0.0")], day=1, key="no-change")   # not carried out
        self.assertEqual(self.exposures()[1], before)
        self.assertEqual(self.scan("d1", [("plain", "libz", "1.1.0")], day=1)[0], 200)
        self.assertEqual(self.ids(self.exposures()[1]["exposures"]), ["d3"])


class KnownTests(Stage4Test):
    def test_known_shows_the_day_as_the_service_knew_it_then(self):
        self.libz()                                  # d3 runs 1.0.0 from day 0
        self.scan("d3", [("plain", "libz", "1.1.0")], day=1)      # d3 closes on day 1
        self.to_day(2)
        # as known at the end of day 1: the cut is the day-2 release, the first day > 1
        snap1 = {"one": self.exposures("?as_of=1&known=1")[1],
                 "zero": self.exposures("?as_of=0&known=1")[1],
                 "one_summary": self.summary("?as_of=1&known=1")[1],
                 "zero_summary": self.summary("?as_of=0&known=1")[1]}
        self.assertEqual(snap1["one"]["exposures"], [])
        self.assertEqual(self.brief(snap1["zero"]["exposures"]),
                         [("d3", "A1", "1.0.0", 0, 90, False, False, None)])
        # day 2, after that: a late scan, an amendment, a late flag and an acceptance
        self.scan("d3", [("plain", "libz", "1.0.0")], day=1, key="late-1")
        self.amend("A1", {"day": 2, "severity": 90})
        self.flag("A1", 2, since=1)
        self.assertEqual(self.accept({"deployment_id": "d3", "advisory_id": "A1", "until": 5,
                                      "day": 2})[0], 201)
        self.assertEqual(self.brief(self.exposures("?as_of=2")[1]["exposures"]),
                         [("d3", "A1", "1.0.0", 1, 8, True, False, 5)])
        snap2 = {"two": self.exposures("?as_of=2&known=2")[1],
                 "one": self.exposures("?as_of=1&known=2")[1],
                 "zero": self.exposures("?as_of=0&known=2")[1],
                 "two_summary": self.summary("?as_of=2&known=2")[1]}
        self.assertEqual(snap2["two"]["exposures"], self.exposures("?as_of=2")[1]["exposures"])
        self.assertEqual(snap2["one"]["exposures"][0]["opened_day"], 1)   # the late scan, known
        self.assertEqual(snap2["one"]["exposures"][0]["fix_by"], 91)      # severity 50 on day 1
        self.assertEqual(snap2["zero"]["exposures"][0]["opened_day"], 0)
        self.to_day(3)                                            # the cut moves past day 2
        self.assertEqual(self.exposures("?as_of=2&known=2")[1], snap2["two"])
        self.assertEqual(self.summary("?as_of=2&known=2")[1], snap2["two_summary"])
        self.assertEqual(self.exposures("?as_of=1&known=1")[1], snap1["one"])
        self.assertEqual(self.exposures("?as_of=0&known=1")[1], snap1["zero"])
        self.assertEqual(self.summary("?as_of=0&known=1")[1], snap1["zero_summary"])
        self.assertEqual(self.exposures("?as_of=1&known=2")[1], snap2["one"])
        self.to_day(4)
        self.amend("A1", {"day": 4, "severity": 10})
        self.assertEqual(self.exposures("?as_of=2&known=2")[1], snap2["two"])
        self.assertEqual(self.exposures("?as_of=3&known=3")[1]["exposures"][0]["fix_by"], 8)
        self.assertEqual(self.exposures("?as_of=3")[1]["exposures"][0]["fix_by"], 8)
        self.assertEqual(self.exposures("?as_of=4")[1]["exposures"][0]["fix_by"], 181)
        # known = highest is the live view
        self.assertEqual(self.exposures("?as_of=4&known=4")[1], self.exposures("?as_of=4")[1])
        self.assertEqual(self.summary("?as_of=4&known=4")[1], self.summary("?as_of=4")[1])

    def test_known_views_of_days_without_requests(self):
        self.libz()
        self.scan("d3", [("plain", "libz", "1.1.0")], day=1)
        self.to_day(5)
        self.scan("d3", [("plain", "libz", "1.0.0")], day=5, key="reopen")
        for known in (1, 2, 3, 4):                      # days 2-4 carry no request at all
            body = self.exposures(f"?as_of={known}&known={known}")[1]
            self.assertEqual(body["exposures"], [], known)
            self.assertEqual(self.summary(f"?as_of={known}&known={known}")[1], {
                "day": known, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0})
        # as of day 0, as known on day 1..4: the exposure opened on day 0, fix_by 30
        for known in (1, 2, 3, 4):
            self.assertEqual(self.brief(self.exposures(f"?as_of=0&known={known}")[1]
                                        ["exposures"]),
                             [("d3", "A1", "1.0.0", 0, 90, False, False, None)])
        # known = 5: the reopen is known
        self.assertEqual(self.brief(self.exposures("?as_of=5&known=5")[1]["exposures"]),
                         [("d3", "A1", "1.0.0", 5, 95, False, False, None)])
        self.assertEqual(self.exposures("?as_of=4&known=5")[1]["exposures"], [])

    def test_known_cut_moves_only_with_accepted_requests(self):
        self.libz()
        self.scan("d3", [("plain", "libz", "1.1.0")], day=1)      # d3 closed from day 1
        self.to_day(2)
        live = self.exposures()[1]
        # a refused request on day 3 does not move the cut for known=2 ...
        self.assertEqual(self.accept({"deployment_id": "d3", "advisory_id": "A1", "until": 9,
                                      "day": 3})[1]["error"]["code"], "not_exposed")
        self.assertEqual(self.scan("d1", [("plain", "libz", "9.9.9")], day=3)[1]["error"]["code"],
                         "unknown_release")
        self.assertEqual(self.amend("A1", {"day": 3, "severity": 1, "junk": 1})[0], 422)
        self.assertEqual(self.api.post("/advisories/A1/amendments", {"day": 3, "severity": 1},
                                      OPS, "ops")[0], 403)
        self.assertEqual(self.exposures("?as_of=2&known=2")[1], live)      # nothing past day 2
        # ... nor does a replay of an earlier request (same key, same body, day 2)
        self.assertEqual(self.release(None, "q002", "1.0.0", day=2,
                                      key="rel-None-q002-1.0.0-2"),
                         (201, {"release": {"ecosystem": "plain", "package": "q002",
                                            "version": "1.0.0", "day": 2, "requires": []}}))
        self.assertEqual(self.summary("?as_of=2&known=2")[1]["day"], 2)
        # the first accepted request with day > 2 is the cut
        self.scan("d3", [("plain", "libz", "1.0.0")], day=3, key="scan-3")
        self.amend("A1", {"day": 3, "severity": 95})
        self.assertEqual(self.exposures("?as_of=2&known=2")[1], live)
        self.assertEqual(self.exposures("?as_of=2")[1]["exposures"], [])    # scan is day 3
        self.assertEqual(self.brief(self.exposures("?as_of=3&known=3")[1]["exposures"]),
                         [("d3", "A1", "1.0.0", 3, 10, False, False, None)])
        self.assertEqual(self.brief(self.exposures("?as_of=3")[1]["exposures"]),
                         [("d3", "A1", "1.0.0", 3, 10, False, False, None)])

    def test_known_validation_and_check_order(self):
        self.libz()
        self.to_day(3)
        for query in ("known=2", "as_of=1&known=0", "as_of=2&known=4", "as_of=2&known=-1",
                      "as_of=2&known=abc", "as_of=2&known=2.0", "as_of=2&known=",
                      "as_of=2&known=+2", "as_of=x&known=2", "as_of=2&known=2&known=3",
                      "limit=0&as_of=2&known=2", "after=1&as_of=2&known=2",
                      "deployment_id=zzz&known=2", "as_of=2&known=0&deployment_id=zzz",
                      "ecosystem=x&as_of=2&known=2"):
            self.assertEqual(self.exposures(f"?{query}")[0], 422, query)
        for query in ("known=2", "as_of=1&known=0", "as_of=2&known=4", "as_of=2&known=-1",
                      "as_of=2&known=abc", "as_of=2&known=2.0", "as_of=2&known=",
                      "as_of=2&known=+2", "as_of=x&known=2", "as_of=2&known=2&known=3"):
            self.assertEqual(self.summary(f"?{query}")[0], 422, query)
        self.assertEqual(self.api.get("/deployments/d3?as_of=2&known=3", OPS)[0], 422)
        self.assertEqual(self.api.get("/deployments/d3?known=3", OPS)[0], 422)
        self.assertEqual(self.api.get("/deployments/zzz?as_of=2&known=3", OPS)[0], 404)
        self.assertEqual(self.api.get("/deployments/d2?known=3", T1)[0], 404)
        self.assertEqual(self.summary("?as_of=2&known=3")[1]["day"], 2)
        self.assertEqual(self.summary("?as_of=3&known=3")[1]["day"], 3)
        self.assertEqual(self.exposures("?as_of=2&known=3&limit=1")[0], 200)
        self.assertEqual(self.exposures("?deployment_id=zzz&as_of=2&known=3")[0], 404)
        self.assertEqual(self.exposures("?deployment_id=d1&as_of=2&known=3")[0], 200)
        self.assertEqual(self.exposures("?deployment_id=d1&as_of=2&known=3", T2)[0], 404)
        self.assertEqual(self.api.get("/exposures?as_of=2&known=3", SCANNER)[0], 403)
        self.assertEqual(self.api.get("/summary?as_of=2&known=3", T1)[0], 403)

    def test_known_with_team_filters_and_pagination(self):
        self.libz()
        self.scan("d1", [("plain", "libz", "1.0.0")], day=1, key="d1-late")
        self.to_day(4)
        self.scan("d2", [("plain", "libz", "1.0.0")], day=4, key="d2-4")
        both = self.exposures("?as_of=3&known=3")[1]["exposures"]
        self.assertEqual(self.ids(both), ["d1", "d3"])
        self.assertEqual(self.ids(self.exposures()[1]["exposures"]), ["d1", "d2", "d3"])
        self.assertEqual(self.ids(self.api.get("/exposures?as_of=3&known=3", T1)[1]["exposures"]),
                         ["d1", "d3"])
        self.assertEqual(self.api.get("/exposures?as_of=3&known=3", T2)[1]["exposures"], [])
        page = self.api.get("/exposures?as_of=3&known=3&limit=1", OPS)[1]
        self.assertEqual((len(page["exposures"]), page["has_more"]), (1, True))
        after = self.api.get("/exposures?as_of=3&known=3&limit=1&after=d1/A1", OPS)[1]
        self.assertEqual(self.ids(after["exposures"]), ["d3"])
        self.assertEqual(self.api.get("/exposures?as_of=3&known=3&ecosystem=wren", OPS)[1]
                         ["exposures"], [])
        self.assertEqual(self.summary("?as_of=3&known=3")[1]["open_exposures"], 2)
        self.assertEqual(self.summary("?as_of=3")[1]["open_exposures"], 2)
        self.assertEqual(self.summary()[1]["open_exposures"], 3)

    def test_known_reads_are_cached_and_fast(self):
        self.libz()
        self.scan("d1", [("plain", "libz", "1.0.0")], day=1, key="d1-1")
        self.to_day(30)
        for day in (1, 5, 12):
            self.scan("d3", [("plain", "libz", "1.0.0" if day % 2 else "1.1.0")], day=day,
                      key=f"d3-{day}")
        for _ in range(3):
            for known in (5, 10, 20, 30):
                for as_of in (known - 2, known):
                    started = time.monotonic()
                    status, _ = self.exposures(f"?as_of={as_of}&known={known}")
                    self.assertLess(time.monotonic() - started, 1.0)
                    self.assertEqual(status, 200)


class AcceptanceTests(Stage4Test):
    def exposed(self):
        self.libz()
        self.assertEqual(self.scan("d1", [("plain", "libz", "1.0.0")])[0], 200)

    def test_an_acceptance_weighs_nothing_and_is_never_overdue(self):
        self.exposed()
        got = self.accept({"deployment_id": "d3", "advisory_id": "A1", "until": 20, "day": 0})
        self.assertEqual(got, (201, {"acceptance": {"deployment_id": "d3", "advisory_id": "A1",
                                                    "from": 0, "until": 20}}))
        rows = self.exposures()[1]["exposures"]
        self.assertEqual([(r["deployment_id"], r["accepted_until"]) for r in rows],
                         [("d1", None), ("d3", 20)])
        self.assertEqual(self.summary()[1], {"day": 0, "open_exposures": 2, "overdue": 0,
                                             "exploited_open": 0, "risk": 150})
        self.to_day(100)                       # past fix_by 90, past the acceptance: both overdue
        self.assertEqual(self.summary()[1], {"day": 100, "open_exposures": 2, "overdue": 2,
                                             "exploited_open": 0, "risk": 1000})
        d3 = self.row(self.exposures()[1]["exposures"], "d3")
        self.assertEqual((d3["overdue"], d3["accepted_until"], d3["fix_by"]), (True, None, 90))
        self.assertEqual(self.summary("?as_of=10")[1], {"day": 10, "open_exposures": 2,
                                                        "overdue": 0, "exploited_open": 0,
                                                        "risk": 150})
        self.assertEqual(self.exposures("?as_of=10")[1]["exposures"][1]["accepted_until"],
                         20)
        self.assertEqual(self.summary("?as_of=19")[1]["risk"], 150)
        self.assertEqual(self.summary("?as_of=20")[1]["risk"], 150)
        self.assertEqual(self.summary("?as_of=21")[1], {"day": 21, "open_exposures": 2,
                                                        "overdue": 0, "exploited_open": 0,
                                                        "risk": 200})
        self.assertEqual(self.exposures("?as_of=21")[1]["exposures"][1]["accepted_until"], None)
        self.assertEqual(self.summary("?as_of=89")[1]["overdue"], 0)
        self.assertEqual(self.summary("?as_of=91")[1], {"day": 91, "open_exposures": 2,
                                                        "overdue": 2, "exploited_open": 0,
                                                        "risk": 1000})
        self.assertEqual(self.exposures("?as_of=0")[1]["exposures"][1]["accepted_until"], 20)
        self.assertEqual(self.api.get("/deployments/d3", T1)[1]["deployment"]["packages"],
                         [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}])

    def test_several_acceptances_the_highest_until_covering_wins(self):
        self.exposed()
        self.assertEqual(self.accept({"deployment_id": "d1", "advisory_id": "A1", "until": 10,
                                      "day": 0})[0], 201)
        self.to_day(5)
        self.assertEqual(self.accept({"deployment_id": "d1", "advisory_id": "A1", "until": 12,
                                      "day": 5})[0], 201)
        self.to_day(25)
        self.assertEqual(self.accept({"deployment_id": "d1", "advisory_id": "A1", "until": 40,
                                      "day": 25})[0], 201)
        self.to_day(45)
        self.assertEqual(self.accept({"deployment_id": "d1", "advisory_id": "A1", "until": 60,
                                      "day": 45}, token=OPS, key="ops-accept")[0], 201)
        for day, until in ((0, 10), (5, 12), (9, 12), (10, 12), (11, 12), (12, 12), (13, None),
                           (20, None), (24, None), (25, 40), (39, 40), (40, 40), (41, None),
                           (45, 60)):
            row = self.row(self.exposures(f"?as_of={day}")[1]["exposures"], "d1")
            self.assertEqual((row["accepted_until"], row["overdue"]),
                             (until, until is None and day > 90), day)
        self.assertEqual(self.ids(self.api.get("/exposures", T1)[1]["exposures"]), ["d1", "d3"])

    def test_acceptance_validation_and_check_order(self):
        self.exposed()
        self.to_day(2)
        body = {"deployment_id": "d3", "advisory_id": "A1", "until": 5, "day": 2}
        for i, bad in enumerate(({**body, "until": 1}, {**body, "until": "5"},
                                 {k: v for k, v in body.items() if k != "until"},
                                 {**body, "extra": 1}, {**body, "day": -1},
                                 {**body, "until": None}, {**body, "deployment_id": "bad id!"},
                                 {**body, "until": 5.0})):
            self.assertEqual(self.api.post("/acceptances", bad, T1, f"bad-{i}")[0], 422, bad)
        self.assertEqual(self.api.call("POST", "/acceptances", raw=b"[]", token=T1, key="bad")[0],
                         422)
        self.assertEqual(self.api.post("/acceptances", {**body, "day": 1}, T1, "stale")[1]
                         ["error"]["code"], "stale_time")
        self.assertEqual(self.api.post("/acceptances", {**body, "deployment_id": "zzz"}, T1,
                                      "unk")[0], 404)
        self.assertEqual(self.api.post("/acceptances", {**body, "deployment_id": "d2"}, T1,
                                      "other")[0], 404)                  # another team's, to a team
        self.assertEqual(self.api.post("/acceptances", {**body, "deployment_id": "d2"}, T2,
                                      "own-d2")[1]["error"]["code"], "not_exposed")
        self.assertEqual(self.api.post("/acceptances", {**body, "advisory_id": "zzz"}, T1,
                                      "unk-adv")[1]["error"]["code"], "not_exposed")
        self.assertEqual(self.api.post("/acceptances", {**body, "deployment_id": "d1",
                                                        "advisory_id": "A9"}, T1,
                                      "unk-adv2")[1]["error"]["code"], "not_exposed")
        self.assertEqual(self.api.post("/acceptances", body, SCANNER, "scanner")[0], 403)
        self.assertEqual(self.api.post("/acceptances", body, FEED, "feed")[0], 403)
        self.assertEqual(self.api.post("/acceptances", body, None, "noauth")[0], 401)
        self.assertEqual(self.api.post("/acceptances", body, T1, "")[0], 422)
        self.assertEqual(self.api.post("/acceptances", body, T1, "x" * 201)[0], 422)
        # keys are scoped to the caller: ops may use the same key with another body
        self.assertEqual(self.api.post("/acceptances", {**body, "until": 6}, OPS, "k")[0], 201)
        self.assertEqual(self.api.post("/acceptances", body, T1)[0], 201)   # default key "k"
        self.assertEqual(self.api.post("/acceptances", body, T1)[1]["acceptance"]["from"], 2)
        self.assertEqual(self.api.post("/acceptances", {**body, "until": 7}, T1)[1]["error"]
                         ["code"], "idempotency_key_reuse")
        self.assertEqual(self.exposures()[1]["exposures"][1]["accepted_until"], 6)
        # an advisory the deployment is not exposed to is not_exposed, unknown or not
        self.advise("A2", None, "libz", None, "1.0.0", day=2)
        self.assertEqual(self.api.post("/acceptances", {**body, "advisory_id": "A2"}, T1,
                                      "closed")[1]["error"]["code"], "not_exposed")
        self.withdraw("A1", 3)
        self.assertEqual(self.api.post("/acceptances", {**body, "day": 3}, T1, "gone")[1]
                         ["error"]["code"], "not_exposed")
        # a stale request on a withdrawn advisory: stale first
        self.assertEqual(self.api.post("/acceptances", {**body, "day": 2}, T1, "gone2")[1]
                         ["error"]["code"], "stale_time")
        # an acceptance on a day the request advances to is judged at that day
        self.assertEqual(self.api.post("/acceptances", {"deployment_id": "d1", "advisory_id":
                                                        "A2", "until": 9, "day": 4}, T1,
                                      "next-day")[1]["error"]["code"], "not_exposed")
        self.assertEqual(self.api.post("/acceptances", {"deployment_id": "d1", "advisory_id":
                                                        "A1", "until": 9, "day": 4}, T1,
                                      "next-day-2")[1]["error"]["code"], "not_exposed")

    def test_plans_ignore_exposures_accepted_on_the_plan_day(self):
        for planner in ("smart", "baseline"):
            for accepted in (False, True):
                with self.subTest(planner=planner, accepted=accepted):
                    self.api.call("POST", "/_test/reset", body=fleet_body())
                    self.server.RequestHandlerClass.store.planner = planner
                    self.libz()                                            # d3 exposed
                    self.scan("d1", [("plain", "libz", "1.0.0")], key="d1-0")
                    self.scan("d2", [("plain", "libz", "1.0.0")], key="d2-0")
                    if accepted:
                        self.assertEqual(self.accept({"deployment_id": "d2", "advisory_id": "A1",
                                                      "until": 0, "day": 0}, token=OPS)[0], 201)
                    plan = self.plan(0, 2)[1]["plan"]
                    want = [("d1", "1.1.0"), ("d3", "1.1.0")] if accepted else \
                           [("d1", "1.1.0"), ("d2", "1.1.0")]
                    self.assertEqual(sorted((u["deployment_id"], u["version"])
                                            for u in plan["upgrades"]), want)
                    # with one slot the accepted exposure is passed over as well
                    self.api.call("POST", "/_test/reset", body=fleet_body())
                    self.server.RequestHandlerClass.store.planner = planner
                    self.libz()
                    self.scan("d1", [("plain", "libz", "1.0.0")], key="d1-0")
                    self.assertEqual(self.accept({"deployment_id": "d1", "advisory_id": "A1",
                                                  "until": 0, "day": 0})[0], 201)
                    self.assertEqual(self.plan(0, 1)[1]["plan"]["upgrades"], [
                        {"deployment_id": "d3", "ecosystem": "plain", "package": "libz",
                         "version": "1.1.0"}])
        self.server.RequestHandlerClass.store.planner = "smart"

    def test_plan_uses_the_ranges_of_the_day(self):
        self.libz()                                       # d1 exposed, A1 fixed 1.1.0
        self.scan("d1", [("plain", "libz", "1.0.0")], key="d1-0")
        self.amend("A1", {"day": 0, "ranges": [{"introduced": None, "fixed": "1.2.0"}]})
        self.assertEqual(self.plan(0, 1)[1]["plan"]["upgrades"], [
            {"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "1.2.0"}])
        self.api.call("POST", "/_test/reset", body=fleet_body())
        self.libz()
        self.scan("d1", [("plain", "libz", "1.0.0")], key="d1-0")
        self.withdraw("A1", 0)
        # nothing is exposed: one slot closes nothing, so the closing upgrade d1 -> 1.1.0
        # (chosen only to leave A1's range) is never the plan's choice
        self.assertEqual(self.plan(0, 1)[1]["plan"]["upgrades"], [
            {"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "1.2.0"}])

    def test_accepted_exposure_record(self):
        self.exposed()
        self.accept({"deployment_id": "d3", "advisory_id": "A1", "until": 100, "day": 0})
        self.to_day(100)
        row = self.row(self.exposures()[1]["exposures"], "d3")
        self.assertEqual((row["overdue"], row["accepted_until"]), (False, 100))
        self.assertEqual(self.row(self.exposures()[1]["exposures"], "d1")["overdue"], True)
        self.assertEqual(self.api.get("/exposures?deployment_id=d3", T1)[1]["exposures"][0]
                         ["accepted_until"], 100)

    def test_an_acceptance_is_judged_as_the_service_knows_the_day_now(self):
        """Late scans included: what holds at the request's day as known now decides."""
        self.libz()                                            # d3 exposed from day 0
        self.scan("d1", [("plain", "libz", "1.1.0")], key="d1-safe")
        self.scan("d2", [], key="d2-empty")
        self.to_day(5)
        body = {"deployment_id": "d1", "advisory_id": "A1", "until": 9, "day": 5}
        self.assertEqual(self.api.post("/acceptances", body, T1, "d1-closed")[1]["error"]
                         ["code"], "not_exposed")
        # a late scan says d1 ran 1.0.0 from day 3 on: exposed now
        self.assertEqual(self.scan("d1", [("plain", "libz", "1.0.0")], day=3, key="d1-late")[0],
                         200)
        self.assertEqual(self.api.post("/acceptances", body, T1, "d1-open")[0], 201)
        self.assertEqual(self.row(self.exposures()[1]["exposures"], "d1")["accepted_until"], 9)
        # d2 runs nothing now; a late scan dated day 4 opens it, and only then
        body = {"deployment_id": "d2", "advisory_id": "A1", "until": 9, "day": 5}
        self.assertEqual(self.api.post("/acceptances", body, T2, "d2-closed")[1]["error"]
                         ["code"], "not_exposed")
        self.assertEqual(self.scan("d2", [("plain", "libz", "1.0.0")], day=4, key="d2-late")[0],
                         200)
        self.assertEqual(self.api.post("/acceptances", body, T2, "d2-open")[0], 201)
        self.assertEqual([(r["deployment_id"], r["opened_day"], r["accepted_until"]) for r in
                          self.exposures()[1]["exposures"]], [("d1", 3, 9), ("d2", 4, 9), ("d3", 0, None)])
        # a withdrawn advisory exposes nothing, however the scan reads
        self.to_day(6)
        self.withdraw("A1", 6)
        self.assertEqual(self.api.post("/acceptances", {**body, "day": 6}, T2, "d2-gone")[1]
                         ["error"]["code"], "not_exposed")


class ImportTests(Stage4Test):
    """`POST /_test/import` accepts the stage-3 service's own export."""

    @staticmethod
    def stage3_app():
        root = os.path.join(ROOT, "..", "stage-3", "app")
        spec = importlib.util.spec_from_file_location(
            "stage3_app", os.path.join(root, "__init__.py"), submodule_search_locations=[root])
        module = importlib.util.module_from_spec(spec)
        sys.modules["stage3_app"] = module
        spec.loader.exec_module(module)
        importlib.import_module("stage3_app.server")
        return module

    def stage3_document(self):
        """A real stage-3 export: days 0-3 played against the repo's stage-3 app."""
        stage3 = self.stage3_app()
        directory = tempfile.TemporaryDirectory()
        server = stage3.server.serve(0, os.path.join(directory.name, "s3.db"), "smart")
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            api = Api(server.server_address[1])
            self.assertEqual(api.call("POST", "/_test/reset", body=fleet_body())[0], 204)
            for version in ("1.0.0", "1.1.0", "1.2.0"):
                api.post("/releases", {"package": "libz", "version": version, "day": 0}, FEED,
                         f"rel-{version}")
            api.post("/advisories", {"advisory_id": "A1", "package": "libz",
                                     "ranges": [{"introduced": None, "fixed": "1.1.0"}],
                                     "severity": 50, "likelihood": 100, "day": 0}, FEED, "adv-A1")
            api.post("/deployments/d3/scans", {"day": 0, "packages": [
                {"package": "libz", "version": "1.0.0"}]}, SCANNER, "scan-d3-0")
            api.post("/deployments/d1/scans", {"day": 0, "packages": [
                {"package": "libz", "version": "1.0.0"}]}, SCANNER, "scan-d1-0")
            plan = api.post("/plans", {"day": 0, "slots": 1}, OPS, "plan-0")
            self.assertEqual(plan[0], 201)
            api.post("/deployments/d3/scans", {"day": 1, "packages": [
                {"package": "libz", "version": "1.1.0"}]}, SCANNER, "scan-d3-1")
            api.post("/deployments/d3/changes", {"day": 2, "criticality": 4}, OPS, "chg-d3-2")
            api.post("/advisories/A1/exploited", {"day": 2}, FEED, "flag-A1")
            release = api.post("/releases", {"package": "libq", "version": "1.0.0", "day": 3},
                               FEED, "rel-libq")
            self.assertEqual(release[0], 201)
            status, document = api.get("/_test/export")
            self.assertEqual((status, document["version"]), (200, 3))
            return document, {"release": release, "plan": plan}
        finally:
            server.shutdown()
            server.server_close()
            server.RequestHandlerClass.store.close()
            directory.cleanup()

    def test_a_stage3_export_imports_and_the_quarter_continues(self):
        document, answers = self.stage3_document()
        self.assertEqual(self.api.call("POST", "/_test/import", body=document)[0], 204)
        self.assertEqual(self.summary()[1], {"day": 3, "open_exposures": 1, "overdue": 0,
                                             "exploited_open": 1, "risk": 1500})
        rows = self.exposures()[1]["exposures"]
        self.assertEqual(self.brief(rows), [("d1", "A1", "1.0.0", 0, 90, True, False, None)])
        self.assertEqual(rows[0]["via"], ["libz"])
        self.assertEqual(self.api.get("/advisories/A1", OPS)[1]["advisory"], {
            "advisory_id": "A1", "ecosystem": "plain", "package": "libz",
            "ranges": [{"introduced": None, "fixed": "1.1.0"}], "severity": 50,
            "likelihood": 100, "published_day": 0, "exploited_day": 2,
            "amended_day": None, "withdrawn_day": None})
        self.assertEqual(self.api.get("/deployments/d3", OPS)[1]["deployment"], {
            "deployment_id": "d3", "team_id": "t1", "criticality": 4, "windows": list(range(7)),
            "packages": [{"ecosystem": "plain", "package": "libz", "version": "1.1.0"}],
            "last_scan_day": 1})
        self.assertEqual(self.api.get("/deployments/d3?as_of=1", OPS)[0], 422)   # below the floor
        self.assertEqual(self.api.get("/deployments/d3?as_of=3", OPS)[1]["deployment"]
                         ["criticality"], 4)
        # the pre-export responses repeat exactly as they were
        replay = self.api.post("/releases", {"package": "libq", "version": "1.0.0", "day": 3},
                               FEED, "rel-libq")
        self.assertEqual(replay, answers["release"])
        self.assertEqual(self.api.post("/plans", {"day": 0, "slots": 1}, OPS, "plan-0"),
                         answers["plan"])
        self.assertEqual(self.api.post("/advisories/A1/exploited", {"day": 2}, FEED, "flag-A1"),
                         (200, {"advisory": {
                             "advisory_id": "A1", "ecosystem": "plain", "package": "libz",
                             "ranges": [{"introduced": None, "fixed": "1.1.0"}],
                             "severity": 50, "likelihood": 100, "published_day": 0,
                             "exploited_day": 2}}))
        # the past below the floor is not readable; from the floor on it reads as it stood
        self.assertEqual(self.exposures("?as_of=0")[0], 422)
        self.assertEqual(self.brief(self.exposures("?as_of=3")[1]["exposures"]),
                         [("d1", "A1", "1.0.0", 0, 90, True, False, None)])
        self.assertEqual(self.summary("?as_of=3")[1]["risk"], 1500)
        for day in (0, 1, 2):
            self.assertEqual(self.exposures(f"?as_of={day}")[0], 422)
            self.assertEqual(self.summary(f"?as_of={day}")[0], 422)
            self.assertEqual(self.api.get(f"/deployments/d1?as_of={day}", OPS)[0], 422)
        self.assertEqual(self.exposures("?as_of=3&known=2")[0], 422)
        self.assertEqual(self.ids(self.exposures("?as_of=3&known=3")[1]["exposures"]), ["d1"])
        # a scan dated before the document's highest day is stale; the floor stays
        self.assertEqual(self.scan("d1", [("plain", "libz", "1.1.0")], day=2)[1]["error"]["code"],
                         "stale_time")
        self.assertEqual(self.scan("d1", [("plain", "libz", "1.1.0")], day=3, key="s-3")[0], 200)
        self.assertEqual(self.exposures()[1]["exposures"], [])
        self.to_day(4)
        self.assertEqual(self.release(None, "libq", "1.1.0", day=3)[1]["error"]["code"],
                         "stale_time")
        self.assertEqual(self.exposures("?as_of=3")[0], 200)
        self.assertEqual(self.exposures("?as_of=2")[0], 422)
        # the quarter goes on with every stage-4 surface
        plan = self.plan(7, 1)[1]["plan"]["upgrades"]
        self.assertTrue(all(u["version"] == "1.2.0" for u in plan), plan)
        self.scan("d3", [("plain", "libz", "1.0.0")], day=7, key="s-7")
        self.assertEqual(self.accept({"deployment_id": "d3", "advisory_id": "A1", "until": 9,
                                      "day": 7})[0], 201)
        self.assertEqual(self.amend("A1", {"day": 7, "severity": 95})[0], 200)
        # a late scan dated at the floor is fine; it reaches back over the day-1 scan
        self.assertEqual(self.scan("d3", [("plain", "libz", "1.0.0")], day=3, key="s-3-late")[0],
                         200)
        self.assertEqual(self.exposures("?as_of=3&known=3")[1]["exposures"], [])
        self.assertEqual(self.brief(self.exposures("?as_of=3")[1]["exposures"]),
                         [("d3", "A1", "1.0.0", 3, 93, True, False, None)])
        self.assertEqual(self.brief(self.exposures()[1]["exposures"]),
                         [("d3", "A1", "1.0.0", 3, 10, True, False, 9)])
        # the state, floor included, round-trips through the stage-4 format
        again = self.api.get("/_test/export")[1]
        self.assertEqual(again["version"], 4)
        self.api.call("POST", "/_test/reset", body=fleet_body())
        self.assertEqual(self.api.call("POST", "/_test/import", body=again)[0], 204)
        self.assertEqual(self.exposures("?as_of=2")[0], 422)
        self.assertEqual(self.scan("d1", [], day=2)[1]["error"]["code"], "stale_time")
        self.assertEqual(self.brief(self.exposures("?as_of=3")[1]["exposures"]),
                         [("d3", "A1", "1.0.0", 3, 93, True, False, None)])
        self.assertEqual(self.brief(self.exposures()[1]["exposures"]),
                         [("d3", "A1", "1.0.0", 3, 10, True, False, 9)])

    def test_stage4_roundtrip_keeps_known_views_and_replays(self):
        self.libz()
        self.scan("d1", [("plain", "libz", "1.0.0")], day=1, key="d1-1")
        self.scan("d3", [("plain", "libz", "1.1.0")], day=2, key="d3-2")
        self.amend("A1", {"day": 2, "severity": 90})
        self.flag("A1", 3, since=2)
        self.to_day(5)
        self.scan("d3", [("plain", "libz", "1.0.0")], day=4, key="d3-late-4")
        self.accept({"deployment_id": "d1", "advisory_id": "A1", "until": 8, "day": 5},
                    key="acc-d1")
        self.advise("A2", None, "libz", "1.1.0", "1.2.0", day=5)
        self.withdraw("A2", 6)
        self.to_day(7)
        self.assertEqual(self.api.post("/advisories/A1/exploited", {"day": 7, "since": 5},
                                      FEED, "flag-again")[1]["error"]["code"],
                         "already_exploited")
        before = {}
        for known in range(8):
            for as_of in range(known, 8):
                before[("exposures", as_of, known)] = self.exposures(
                    f"?as_of={as_of}&known={known}")[1]
                before[("summary", as_of, known)] = self.summary(
                    f"?as_of={as_of}&known={known}")[1]
            before[("exposures", known, None)] = self.exposures(f"?as_of={known}")[1]
            before[("summary", known, None)] = self.summary(f"?as_of={known}")[1]
            before[("deployment", known, None)] = self.api.get(f"/deployments/d3?as_of={known}",
                                                               OPS)[1]
        before[("live", None, None)] = (self.exposures()[1], self.summary()[1],
                                        self.api.get("/advisories/A1", OPS)[1],
                                        self.api.get("/advisories/A2", OPS)[1],
                                        self.api.get("/deployments/d3", OPS)[1])
        self.assertEqual(self.brief(before[("live", None, None)][0]["exposures"]),
                         [("d1", "A1", "1.0.0", 1, 8, True, False, 8),
                          ("d3", "A1", "1.0.0", 4, 11, True, False, None)])
        self.assertEqual(self.brief(before[("exposures", 1, 1)]["exposures"]),
                         [("d1", "A1", "1.0.0", 1, 91, False, False, None),
                          ("d3", "A1", "1.0.0", 0, 90, False, False, None)])
        self.assertEqual(self.brief(before[("exposures", 4, None)]["exposures"]),
                         [("d1", "A1", "1.0.0", 1, 8, True, False, None),
                          ("d3", "A1", "1.0.0", 4, 11, True, False, None)])
        document = self.api.get("/_test/export")[1]
        self.assertEqual(document["version"], 4)
        self.api.call("POST", "/_test/reset", body=fleet_body())
        self.assertEqual(self.api.call("POST", "/_test/import", body=document)[0], 204)
        for (kind, as_of, known), want in before.items():
            query = f"?as_of={as_of}" + (f"&known={known}" if known is not None else "")
            if kind == "live":
                self.assertEqual((self.exposures()[1], self.summary()[1],
                                  self.api.get("/advisories/A1", OPS)[1],
                                  self.api.get("/advisories/A2", OPS)[1],
                                  self.api.get("/deployments/d3", OPS)[1]), want)
            elif kind == "exposures":
                self.assertEqual(self.exposures(query)[1], want, (kind, as_of, known))
            elif kind == "summary":
                self.assertEqual(self.summary(query)[1], want, (kind, as_of, known))
            else:
                self.assertEqual(self.api.get(f"/deployments/d3?as_of={as_of}", OPS)[1], want)
        # replays and the quarter continue exactly
        self.assertEqual(self.accept({"deployment_id": "d1", "advisory_id": "A1", "until": 8,
                                      "day": 5}, key="acc-d1"),
                         (201, {"acceptance": {"deployment_id": "d1", "advisory_id": "A1",
                                               "from": 5, "until": 8}}))
        self.assertEqual(self.api.post("/advisories/A1/exploited", {"day": 7, "since": 5}, FEED,
                                      "flag-again")[1]["error"]["code"], "already_exploited")
        self.assertEqual(self.api.post("/releases", {"package": "libz", "version": "1.0.0",
                                                     "day": 0}, FEED,
                                      "rel-None-libz-1.0.0-0"),
                         (201, {"release": {"ecosystem": "plain", "package": "libz",
                                            "version": "1.0.0", "day": 0, "requires": []}}))
        self.assertEqual(self.api.get("/_test/export")[1], document)     # deterministic
        self.to_day(8)
        self.assertEqual(self.amend("A1", {"day": 8, "severity": 20})[0], 200)
        self.assertEqual(self.exposures()[1]["exposures"][1]["fix_by"], 184)
        self.assertEqual(self.exposures("?as_of=7")[1]["exposures"][1]["fix_by"], 11)
        self.assertEqual(self.exposures("?as_of=7&known=7")[1]["exposures"][1]["fix_by"], 11)
        self.assertEqual(self.exposures("?as_of=7&known=8")[1]["exposures"][1]["fix_by"], 11)
        # read on day 8: the amendment is in force, unless asked for as known on day 7
        self.assertEqual(self.exposures("?as_of=8")[1]["exposures"][1]["fix_by"], 184)
        self.assertEqual(self.exposures("?as_of=8&known=8")[1]["exposures"][1]["fix_by"], 184)
        self.assertEqual(self.scan("d3", [("plain", "libz", "1.1.0")], day=8, key="d3-8")[0], 200)
        self.assertEqual(self.ids(self.exposures()[1]["exposures"]), ["d1"])

    def test_import_refuses_what_it_did_not_produce(self):
        self.libz()
        self.amend("A1", {"day": 1, "severity": 60})
        self.to_day(2)
        document = self.api.get("/_test/export")[1]
        self.assertEqual(self.api.call("POST", "/_test/import", body=document)[0], 204)
        state = self.api.get("/_test/export")[1]
        self.assertEqual(document["payload"]["events"], [
            [1, 0, "release"], [2, 0, "release"], [3, 0, "release"], [4, 0, "advisory"],
            [5, 0, "scan"], [6, 1, "amendment"], [7, 2, "release"]])

        def tamper(mutate, recompute=True):
            bad = copy.deepcopy(document)
            mutate(bad["payload"])
            if recompute:
                canonical = json.dumps(bad["payload"], sort_keys=True, separators=(",", ":"))
                bad["sha256"] = hashlib.sha256(
                    (canonical + "|exposure-state|4").encode()).hexdigest()
            return self.api.call("POST", "/_test/import", body=bad)[0]

        self.assertEqual(tamper(lambda p: p.update(highest_day=99), recompute=False), 422)
        self.assertEqual(tamper(lambda p: p["events"][0].__setitem__(0, 99)), 422)
        self.assertEqual(tamper(lambda p: p["revisions"][1].update(kind="publish")), 422)
        self.assertEqual(tamper(lambda p: p["revisions"][1].update(seq=5)), 422)   # the scan's
        self.assertEqual(tamper(lambda p: p["revisions"][1].update(seq=8)), 422)   # no event
        self.assertEqual(tamper(lambda p: p["events"].pop(5)), 422)        # amendment's event
        self.assertEqual(tamper(lambda p: p["advisories"][0].update(withdrawn_day=1)), 422)
        self.assertEqual(tamper(lambda p: p["advisories"][0].update(amended_day=None)), 422)
        self.assertEqual(tamper(lambda p: p.update(acceptances=[{
            "seq": 1, "day": 1, "deployment_id": "d3", "advisory_id": "A1", "until": 0}])),
                         422)
        self.assertEqual(tamper(lambda p: p.update(acceptances=[{
            "seq": 1, "day": 1, "deployment_id": "d9", "advisory_id": "A1", "until": 3}])),
                         422)
        self.assertEqual(tamper(lambda p: p.update(junk=[])), 422)
        self.assertEqual(tamper(lambda p: p["scans"][0]["packages"][0].update(version="x")),
                         422)
        self.assertEqual(self.api.get("/_test/export")[1], state)
        bad = copy.deepcopy(document)
        bad["version"] = 5
        self.assertEqual(self.api.call("POST", "/_test/import", body=bad)[0], 422)
        self.assertEqual(self.api.call("POST", "/_test/import", raw=b"{", token=None)[0], 422)
        self.assertEqual(self.api.get("/_test/export")[1], state)

    def test_hard_restart_keeps_moments_and_the_cut(self):
        self.libz()
        self.scan("d1", [("plain", "libz", "1.0.0")], day=1, key="d1-1")
        self.amend("A1", {"day": 2, "severity": 90})
        self.to_day(3)
        self.scan("d3", [("plain", "libz", "1.1.0")], day=3, key="d3-3")
        body = {"deployment_id": "d1", "advisory_id": "A1", "until": 6, "day": 3}
        self.assertEqual(self.accept(body)[0], 201)
        expected = {q: (self.exposures(q)[1], self.summary(q)[1]) for q in (
            "", "?as_of=1", "?as_of=2&known=2", "?as_of=3&known=3", "?as_of=2&known=3")}
        expected["advisory"] = self.api.get("/advisories/A1", OPS)[1]
        self.server.shutdown()
        self.server.server_close()
        env = {**os.environ, "PORT": str(self.port), "EXPOSURE_DB": self.db}
        proc = subprocess.Popen([sys.executable, "-m", "app.server"], cwd=ROOT, env=env,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            deadline = time.time() + 20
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
            for query, want in expected.items():
                if query == "advisory":
                    continue
                self.assertEqual((api.get(f"/exposures{query}", OPS)[1],
                                  api.get(f"/summary{query}", OPS)[1]), want, query)
            self.assertEqual(api.get("/advisories/A1", OPS)[1], expected["advisory"])
            self.assertEqual(api.post("/acceptances", body, T1, "accept-" + json.dumps(
                body, sort_keys=True)), (201, {"acceptance": {
                    "deployment_id": "d1", "advisory_id": "A1", "from": 3, "until": 6}}))
            proc.kill()                                   # no chance to shut down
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
            for query, want in expected.items():
                if query != "advisory":
                    self.assertEqual((api.get(f"/exposures{query}", OPS)[1],
                                      api.get(f"/summary{query}", OPS)[1]), want, query)
            # the counter carries on: new requests get later moments, the cut still holds
            self.assertEqual(api.post("/acceptances", {"deployment_id": "d3", "advisory_id": "A1",
                                                       "until": 9, "day": 3}, T1,
                                      "acc-d3")[0], 409)        # d3 runs 1.1.0: not exposed
            api.post("/releases", {"package": "libq", "version": "1.0.0", "day": 4}, FEED, "q4")
            api.post("/deployments/d3/scans", {"day": 4, "packages": [
                {"package": "libz", "version": "1.0.0"}]}, SCANNER, "d3-4")
            self.assertEqual(api.post("/acceptances", {"deployment_id": "d3", "advisory_id": "A1",
                                                       "until": 9, "day": 4}, T1, "acc-d3-4")[0],
                             201)
            self.assertEqual(api.get("/exposures?as_of=3&known=4", OPS)[1]["exposures"][0]
                             ["deployment_id"], "d1")
            self.assertEqual(api.get("/exposures?as_of=4", OPS)[1]["exposures"][1]
                             ["accepted_until"], 9)
            self.assertEqual(api.get("/exposures?as_of=3&known=4", OPS)[1],
                             expected["?as_of=3&known=3"][0])
        finally:
            server2.shutdown()
            server2.server_close()
            server2.RequestHandlerClass.store.close()


class DurabilityTests(Stage4Test):
    def test_concurrent_reads_of_the_past_with_writes(self):
        self.libz()
        self.scan("d1", [("plain", "libz", "1.0.0")], day=1, key="d1-1")
        self.amend("A1", {"day": 2, "severity": 90})
        self.to_day(3)
        frozen = {("known", 2): self.exposures("?as_of=2&known=2")[1],
                  ("known", 3): self.exposures("?as_of=3&known=3")[1],
                  ("summary", 3): self.summary("?as_of=3&known=3")[1]}

        def reader(i):
            started = time.monotonic()
            if i % 3 == 0:
                status, body = self.api.get("/exposures?as_of=2&known=2", OPS)
                want = frozen[("known", 2)]
            elif i % 3 == 1:
                status, body = self.api.get("/summary?as_of=3&known=3", OPS)
                want = frozen[("summary", 3)]
            else:
                status, body = self.api.get("/exposures?as_of=3&known=3", OPS)
                want = frozen[("known", 3)]
            return status, body, want, time.monotonic() - started

        def writer(i):
            started = time.monotonic()
            if i % 4 == 0:
                status = self.release(None, f"c{i:03}", "1.0.0", day=4, key=f"w-{i}")[0]
            elif i % 4 == 1:
                status = self.scan("d3", [("plain", "libz", "1.1.0")], day=4, key=f"w-{i}")[0]
            elif i % 4 == 2:
                status = self.accept({"deployment_id": "d1", "advisory_id": "A1", "until": 4 + i,
                                      "day": 4}, key=f"w-{i}")[0]
            else:
                status = self.amend("A1", {"day": 4, "severity": 40 + i % 50}, key=f"w-{i}")[0]
            return status, time.monotonic() - started

        with cf.ThreadPoolExecutor(50) as pool:
            reads = list(pool.map(reader, [i for i in range(50) if i % 2 == 0]))
            writes = list(pool.map(writer, range(50)))
        for status, body, want, elapsed in reads:
            self.assertEqual(status, 200)
            self.assertEqual(body, want)
            self.assertLess(elapsed, 1.0)
        self.assertEqual({s for s, _ in writes}, {200, 201})
        self.assertLess(max(e for _, e in writes), 1.0)
        self.assertEqual(self.exposures("?as_of=2&known=2")[1], frozen[("known", 2)])
        self.assertEqual(self.exposures()[1]["exposures"][0]["accepted_until"], 50)

    def test_live_summary_refreshes_on_every_path_that_changes_the_view(self):
        self.libz()                                         # d3: 1 x 50
        self.scan("d1", [("plain", "libz", "1.0.0")], day=1, key="d1-1")   # d1: 3 x 50
        self.assertEqual(self.summary()[1]["risk"], 200)
        self.amend("A1", {"day": 1, "severity": 80})
        self.assertEqual(self.summary()[1]["risk"], 320)
        self.assertEqual(self.summary("?as_of=0")[1]["risk"], 50)      # d3 only, severity 50
        self.flag("A1", 2, since=0)
        self.assertEqual(self.summary()[1]["risk"], 3200)
        self.assertEqual(self.summary("?as_of=1")[1]["risk"], 3200)
        self.assertEqual(self.summary("?as_of=0")[1]["risk"], 500)      # d3 only, exploited
        self.accept({"deployment_id": "d3", "advisory_id": "A1", "until": 3, "day": 2})
        self.assertEqual(self.summary()[1]["risk"], 2400)
        self.assertEqual(self.summary("?as_of=1")[1]["risk"], 3200)
        self.scan("d1", [("plain", "libz", "1.1.0")], day=2, key="d1-2")
        self.assertEqual(self.summary()[1]["risk"], 0)
        self.scan("d1", [("plain", "libz", "1.0.0")], day=1, key="d1-late-1")
        self.assertEqual(self.summary()[1]["risk"], 0)          # closed again on day 2
        self.assertEqual(self.summary("?as_of=1")[1]["risk"], 3200)
        self.scan("d1", [("plain", "libz", "1.1.0")], day=1, key="d1-late-1b")
        self.assertEqual(self.summary()[1]["risk"], 0)
        self.assertEqual(self.summary("?as_of=1")[1]["risk"], 800)
        self.withdraw("A1", 3)
        self.assertEqual(self.summary()[1]["risk"], 0)
        self.assertEqual(self.summary("?as_of=2")[1]["risk"], 0)
        self.assertEqual(self.summary("?as_of=1")[1]["risk"], 800)
        self.assertEqual(self.ids(self.exposures("?as_of=1")[1]["exposures"]), ["d3"])


try:
    from playwright.sync_api import sync_playwright  # noqa: E402
    HAVE_PLAYWRIGHT = True
except ImportError:
    HAVE_PLAYWRIGHT = False


@unittest.skipUnless(HAVE_PLAYWRIGHT, "playwright is not installed")
class DashboardStage4Tests(Stage4Test):
    def test_due_follows_the_read_day_and_accepted_is_open(self):
        self.libz()
        self.to_day(40)
        self.amend("A1", {"day": 40, "severity": 95})          # fix_by 7 < 40: overdue
        summary = self.api.get("/summary", OPS)[1]
        self.assertEqual((summary["overdue"], summary["risk"]), (1, 475))
        with sync_playwright() as p:
            browser = p.chromium.launch()
            try:
                page = browser.new_page()
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.goto(f"http://127.0.0.1:{self.port}/dashboard")
                page.fill('[data-testid="dashboard-token"]', OPS)
                page.click('[data-testid="dashboard-open"]')
                page.wait_for_selector('[data-testid="exposure-d3/A1-due"]:visible')
                self.assertEqual(page.text_content('[data-testid="summary-day"]'),
                                 str(summary["day"]))
                self.assertEqual(page.text_content('[data-testid="exposure-d3/A1-due"]'), "7")
                self.assertEqual(page.text_content('[data-testid="exposure-d3/A1-state"]'),
                                 "overdue")
                # accepted on the read day: never overdue, state open
                self.assertEqual(self.accept({"deployment_id": "d3", "advisory_id": "A1",
                                              "until": 100, "day": 40})[0], 201)
                page.click('[data-testid="dashboard-refresh"]')
                page.wait_for_function(
                    "document.querySelector('[data-testid=\"exposure-d3/A1-state\"]')."
                    "textContent.trim() === 'open'")
                self.assertEqual(page.text_content('[data-testid="exposure-d3/A1-due"]'), "7")
                self.assertEqual(page.text_content('[data-testid="summary-overdue"]'), "0")
                self.assertEqual(page.text_content('[data-testid="summary-risk"]'), "0")
                self.assertEqual(errors, [])
            finally:
                browser.close()


if __name__ == "__main__":
    unittest.main()
