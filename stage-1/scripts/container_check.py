"""Container contract check: run against a service on an isolated (no-outbound) network.

  python container_check.py <base-url> setup     # reset + a small happy path
  python container_check.py <base-url> verify    # state survived a hard kill/restart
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

wait_healthy()
if MODE == "setup":
    assert call("POST", "/_test/reset", FLEET)[0] == 204
    assert call("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 0},
                "tok-feed", "r1")[0] == 201
    assert call("POST", "/releases", {"package": "libz", "version": "1.2.0", "day": 0},
                "tok-feed", "r2")[0] == 201
    assert call("POST", "/advisories", {
        "advisory_id": "A1", "package": "libz",
        "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
        "severity": 75, "likelihood": 100, "day": 0}, "tok-feed", "a1")[0] == 201
    assert call("POST", "/deployments/d1/scans",
                {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]},
                "tok-scan", "s1")[0] == 200
    status, plan = call("POST", "/plans", {"day": 0, "slots": 4}, "tok-ops", "p0")
    assert status == 201 and plan["plan"]["upgrades"] == [
        {"deployment_id": "d1", "package": "libz", "version": "1.2.0"}], plan
    print("setup ok")

status, body = call("GET", "/exposures", token="tok-ops")
assert status == 200 and len(body["exposures"]) == 1, body
row = body["exposures"][0]
assert (row["deployment_id"], row["advisory_id"], row["fix_by"]) == ("d1", "A1", 30), row
status, summary = call("GET", "/summary", token="tok-ops")
assert (status, summary["risk"], summary["day"]) == (200, 225, 0), summary
# the idempotent first response survives the restart verbatim
status, plan = call("POST", "/plans", {"day": 0, "slots": 4}, "tok-ops", "p0")
assert status == 201 and plan["plan"]["upgrades"] == [
    {"deployment_id": "d1", "package": "libz", "version": "1.2.0"}], (status, plan)
print("verify ok: state and idempotency survived")
