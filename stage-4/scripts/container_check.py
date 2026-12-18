"""Container contract check: run against a service on an isolated (no-outbound) network.

  python container_check.py <base-url> setup     # reset + a stage-4 happy path
  python container_check.py <base-url> verify    # state, moments and history survived a hard kill

Covers stage 1+2 non-regression (ecosystems, yanks, freezes, shared slots, idempotency,
dashboard), stage 3 (release requirements, via, reads of the past) and stage 4
(amendments, withdrawals, late scans, flags with `since`, `known` reads, acceptances).
"""
from __future__ import annotations

import json
import sys
import time
import urllib.error
import urllib.request

BASE = sys.argv[1].rstrip("/")
MODE = sys.argv[2] if len(sys.argv) > 2 else "setup"


def call(method, path, body=None, token=None, key=None):
    request = urllib.request.Request(BASE + path, method=method)
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    if key:
        request.add_header("Idempotency-Key", key)
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        request.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(request, data, timeout=10) as response:
            raw = response.read()
            return response.status, json.loads(raw) if raw else None
    except urllib.error.HTTPError as error:
        raw = error.read()
        return error.code, json.loads(raw) if raw else None


def wait_healthy():
    deadline = time.time() + 60
    while time.time() < deadline:
        try:
            if call("GET", "/health")[0] == 200:
                return
        except OSError:
            pass
        time.sleep(0.25)
    raise SystemExit("service never became healthy")


FLEET = {
    "teams": [{"team_id": "t1", "token": "tok-t1"}],
    "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3,
                     "windows": [0, 1, 2, 3, 4, 5, 6]}],
    "feed_token": "tok-feed", "scanner_token": "tok-scan", "ops_token": "tok-ops",
}

PLAIN_UPGRADE = {"deployment_id": "d1", "ecosystem": "plain", "package": "libz",
                 "version": "1.2.0"}
REQUIRES = [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}]

wait_healthy()
if MODE == "setup":
    assert call("POST", "/_test/reset", FLEET)[0] == 204
    for version, key in (("1.0.0", "r1"), ("1.2.0", "r2")):
        assert call("POST", "/releases", {"package": "libz", "version": version, "day": 0},
                    "tok-feed", key)[0] == 201
    assert call("POST", "/advisories", {
        "advisory_id": "A1", "package": "libz",
        "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
        "severity": 75, "likelihood": 100, "day": 0}, "tok-feed", "a1")[0] == 201
    # a heron package: the scan writes 2.0 another way; the only fix is yanked
    for version, key in (("2.0", "h1"), ("2.1", "h2")):
        assert call("POST", "/releases", {"ecosystem": "heron", "package": "libz",
                                          "version": version, "day": 0},
                    "tok-feed", key)[0] == 201
    assert call("POST", "/advisories", {
        "advisory_id": "A2", "ecosystem": "heron", "package": "libz",
        "ranges": [{"introduced": None, "fixed": "2.1"}],
        "severity": 50, "likelihood": 100, "day": 0}, "tok-feed", "a2")[0] == 201
    # stage 3: a release with requirements; the record always shows requires
    status, body = call("POST", "/releases",
                        {"package": "app", "version": "1.0.0", "day": 0,
                         "requires": REQUIRES}, "tok-feed", "rapp")
    assert (status, body["release"]["requires"]) == (201, REQUIRES), body
    assert call("POST", "/deployments/d1/scans",
                {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"},
                                        {"ecosystem": "heron", "package": "libz",
                                         "version": "2.0.0"}]},
                "tok-scan", "s1")[0] == 200
    status, yank = call("POST", "/yanks", {"ecosystem": "heron", "package": "libz",
                                           "version": "2.1.0", "day": 0}, "tok-feed", "y1")
    assert (status, yank) == (200, {"yank": {"ecosystem": "heron", "package": "libz",
                                             "version": "2.1", "day": 0}}), yank
    assert call("POST", "/freezes", {"deployment_id": "d1", "from": 40, "until": 45,
                                     "day": 0}, "tok-ops", "f1")[0] == 201
    status, plan = call("POST", "/plans", {"day": 0, "slots": 4}, "tok-ops", "p0")
    assert status == 201 and plan["plan"]["upgrades"] == [PLAIN_UPGRADE], plan
    # day 1: the deployment also runs app, which requires libz below 2.0.0
    assert call("POST", "/deployments/d1/scans",
                {"day": 1, "packages": [{"package": "libz", "version": "1.0.0"},
                                        {"package": "app", "version": "1.0.0"},
                                        {"ecosystem": "heron", "package": "libz",
                                         "version": "2.0.0"}]},
                "tok-scan", "s2")[0] == 200
    assert call("POST", "/releases", {"package": "other", "version": "1.0.0", "day": 2},
                "tok-feed", "r3")[0] == 201
    assert call("POST", "/advisories/A1/exploited", {"day": 2}, "tok-feed", "x1")[0] == 200
    # stage 4: an amendment moves fix_by; a team accepts the risk of A1 until day 5
    status, body = call("POST", "/advisories/A2/amendments", {"day": 2, "severity": 90},
                        "tok-feed", "am2")
    assert (status, body["advisory"]["severity"], body["advisory"]["amended_day"]) == \
        (200, 90, 2), body
    status, body = call("POST", "/acceptances", {"deployment_id": "d1", "advisory_id": "A1",
                                                  "until": 5, "day": 2}, "tok-t1", "acc1")
    assert (status, body) == (201, {"acceptance": {"deployment_id": "d1", "advisory_id": "A1",
                                                   "from": 2, "until": 5}}), body
    # day 3: a late scan dated day 1 replaces what d1 was reported to run then; a scan
    # of day 3 then runs app and heron libz again (A2 reopens on day 3)
    assert call("POST", "/releases", {"package": "other", "version": "1.1.0", "day": 3},
                "tok-feed", "r4")[0] == 201
    assert call("POST", "/deployments/d1/scans",
                {"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]},
                "tok-scan", "late1")[0] == 200
    assert call("POST", "/deployments/d1/scans",
                {"day": 3, "packages": [{"package": "libz", "version": "1.0.0"},
                                        {"package": "app", "version": "1.0.0"},
                                        {"ecosystem": "heron", "package": "libz",
                                         "version": "2.0.0"}]},
                "tok-scan", "s3")[0] == 200
    print("setup ok")
    # setup only builds the pre-restart state; the verify section below must run in a
    # separate invocation after the hard restart (it would otherwise raise the day).
    raise SystemExit(0)

status, body = call("GET", "/exposures", token="tok-ops")
assert status == 200 and len(body["exposures"]) == 2, body
rows = {row["advisory_id"]: row for row in body["exposures"]}
assert (rows["A1"]["ecosystem"], rows["A1"]["fix_by"], rows["A1"]["accepted_until"]) == \
    ("plain", 30, 5), rows
# stage 4: A2 was closed on day 1 by the late scan and reopened on day 3; its fix_by
# follows the amended severity 90 from the day it reopened: 3 + 7
assert (rows["A2"]["ecosystem"], rows["A2"]["version"], rows["A2"]["opened_day"],
        rows["A2"]["fix_by"], rows["A2"]["accepted_until"]) == \
    ("heron", "2.0.0", 3, 10, None), rows
# stage 3: via names the top-level packages that bring the vulnerable one in
assert rows["A1"]["via"] == ["app"], rows
assert rows["A2"]["via"] == ["libz"], rows
assert rows["A1"]["exploited"] is True, rows
status, summary = call("GET", "/summary", token="tok-ops")
# A1 is accepted on day 3 (weight 0, never overdue); A2 weighs 3 x 90
assert (status, summary) == (200, {"day": 3, "open_exposures": 2, "overdue": 0,
                                   "exploited_open": 1, "risk": 270}), summary
# the past: as_of reads show the fleet as it stood at the end of each day, as known now
status, past = call("GET", "/exposures?as_of=0", token="tok-ops")
assert status == 200, past
past_rows = {row["advisory_id"]: row for row in past["exposures"]}
assert past_rows["A1"]["via"] == ["libz"], past_rows
assert past_rows["A1"]["exploited"] is False, past_rows
# A2 read on day 0 with the severity it had then (50): fix_by 90, not the amended 7
assert (past_rows["A2"]["fix_by"], past_rows["A2"]["accepted_until"]) == (90, None), past_rows
status, past = call("GET", "/exposures?as_of=1", token="tok-ops")
# the late scan of day 3 says d1 ran libz only on day 1: A2 (heron) was not exposed then
assert {r["advisory_id"]: r["via"] for r in past["exposures"]} == {"A1": ["libz"]}, past
# as it was known at the end of day 1: before the late scan, app and heron libz ran
status, known = call("GET", "/exposures?as_of=1&known=1", token="tok-ops")
assert {r["advisory_id"]: r["via"] for r in known["exposures"]} == \
    {"A1": ["app"], "A2": ["libz"]}, known
assert known["exposures"][1]["fix_by"] == 90, known           # severity 50 on day 1
status, summary = call("GET", "/summary?as_of=0", token="tok-ops")
assert (status, summary["risk"], summary["day"], summary["exploited_open"]) == \
    (200, 375, 0, 0), summary
assert call("GET", "/summary?as_of=1&known=1", token="tok-ops")[1] == {
    "day": 1, "open_exposures": 2, "overdue": 0, "exploited_open": 0, "risk": 375}, summary
assert call("GET", "/summary?as_of=2", token="tok-ops")[1] == {
    "day": 2, "open_exposures": 1, "overdue": 0, "exploited_open": 1, "risk": 0}, summary
status, dep = call("GET", "/deployments/d1?as_of=0", token="tok-ops")
assert dep["deployment"]["last_scan_day"] == 0, dep
assert [p["package"] for p in dep["deployment"]["packages"]] == ["libz", "libz"], dep
status, dep = call("GET", "/deployments/d1?as_of=1", token="tok-ops")
assert (dep["deployment"]["last_scan_day"], [p["ecosystem"] for p in dep["deployment"]["packages"]]) \
    == (1, ["plain"]), dep                                   # the late scan, as known now
assert call("GET", "/exposures?as_of=4", token="tok-ops")[0] == 422
assert call("GET", "/exposures?known=1", token="tok-ops")[0] == 422
# the idempotent first responses survive the restart verbatim
status, plan = call("POST", "/plans", {"day": 0, "slots": 4}, "tok-ops", "p0")
assert status == 201 and plan["plan"]["upgrades"] == [PLAIN_UPGRADE], (status, plan)
status, body = call("POST", "/releases",
                    {"package": "app", "version": "1.0.0", "day": 0, "requires": REQUIRES},
                    "tok-feed", "rapp")
assert (status, body["release"]["requires"]) == (201, REQUIRES), (status, body)
status, body = call("POST", "/advisories/A2/amendments", {"day": 2, "severity": 90},
                    "tok-feed", "am2")
assert (status, body["advisory"]["amended_day"], body["advisory"]["severity"]) == (200, 2, 90), body
status, body = call("POST", "/acceptances", {"deployment_id": "d1", "advisory_id": "A1",
                                              "until": 5, "day": 2}, "tok-t1", "acc1")
assert (status, body["acceptance"]["from"]) == (201, 2), body
# the moments carry on: a second acceptance of the same pair gets a later moment
status, body = call("POST", "/acceptances", {"deployment_id": "d1", "advisory_id": "A1",
                                              "until": 9, "day": 3}, "tok-t1", "acc2")
assert status == 201, body
assert call("GET", "/exposures", token="tok-ops")[1]["exposures"][0]["accepted_until"] == 9
assert call("GET", "/exposures?as_of=1&known=3", token="tok-ops")[1]["exposures"][0] \
    ["accepted_until"] is None                      # the cut is before the day-2 acceptance
# stage 4: a withdrawal closes every exposure from its day on; a flag found late
status, body = call("POST", "/advisories/A2/withdrawal", {"day": 3}, "tok-feed", "w2")
assert (status, body["advisory"]["withdrawn_day"]) == (200, 3), body
assert call("POST", "/advisories/A2/amendments", {"day": 3, "severity": 1},
            "tok-feed", "am3")[1]["error"]["code"] == "withdrawn"
assert call("POST", "/advisories/A2/exploited", {"day": 3}, "tok-feed", "x2")[1] \
    ["error"]["code"] == "withdrawn"
assert [r["advisory_id"] for r in call("GET", "/exposures", token="tok-ops")[1]["exposures"]] \
    == ["A1"]
assert [r["advisory_id"] for r in call("GET", "/exposures?as_of=0", token="tok-ops")[1]
        ["exposures"]] == ["A1", "A2"]                      # before the withdrawal
assert call("POST", "/advisories", {
    "advisory_id": "A3", "package": "libz", "ranges": [{"introduced": None, "fixed": "1.1.0"}],
    "severity": 20, "likelihood": 900, "day": 3}, "tok-feed", "a3")[0] == 201
assert call("POST", "/advisories/A3/exploited", {"day": 3, "since": 2}, "tok-feed", "x3")[1] \
    ["error"]["code"] == "before_publication"
status, body = call("POST", "/advisories/A3/exploited", {"day": 3, "since": 3}, "tok-feed", "x4")
assert (status, body["advisory"]["exploited_day"]) == (200, 3), body
status, body = call("GET", "/exposures?deployment_id=d1", token="tok-t1")
assert [(r["advisory_id"], r["fix_by"], r["overdue"]) for r in body["exposures"]] == \
    [("A1", 30, False), ("A3", 183, False)], body   # A1 accepted: never overdue
# the yank survived: a later plan still never targets the yanked heron fix; the
# requirement of app on libz still holds at 1.2.0, so the plain upgrade is allowed
status, plan = call("POST", "/plans", {"day": 3, "slots": 4}, "tok-ops", "p3")
assert status == 201 and PLAIN_UPGRADE in plan["plan"]["upgrades"], (status, plan)
# the dashboard is served by the service itself, with no token
with urllib.request.urlopen(BASE + "/dashboard", timeout=10) as response:
    page = response.read().decode("utf-8")
    assert response.status == 200 and 'data-testid="dashboard-token"' in page
print("verify ok: state, moments (known views, replays), yanks, freezes and idempotency "
      "survived")
