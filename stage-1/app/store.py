"""Durable state of the Exposure service: SQLite, one writer, crash-safe commits.

Every mutation runs inside a transaction that commits before the response is sent, so a
hard kill never loses an acknowledged write (spec section 2).
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading

from . import validate as v
from .planner import plan_upgrades

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, val TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS callers (caller TEXT PRIMARY KEY, token TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS token_history (token TEXT PRIMARY KEY, caller TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS deployments (
    deployment_id TEXT PRIMARY KEY, team_id TEXT NOT NULL,
    criticality INTEGER NOT NULL, windows TEXT NOT NULL,
    running TEXT NOT NULL, last_scan_day INTEGER);
CREATE TABLE IF NOT EXISTS releases (
    package TEXT NOT NULL, version TEXT NOT NULL, day INTEGER NOT NULL,
    PRIMARY KEY (package, version));
CREATE TABLE IF NOT EXISTS advisories (
    advisory_id TEXT PRIMARY KEY, package TEXT NOT NULL, ranges TEXT NOT NULL,
    severity INTEGER NOT NULL, likelihood INTEGER NOT NULL,
    published_day INTEGER NOT NULL, exploited_day INTEGER);
CREATE TABLE IF NOT EXISTS scans (
    deployment_id TEXT NOT NULL, seq INTEGER NOT NULL, day INTEGER NOT NULL,
    packages TEXT NOT NULL, PRIMARY KEY (deployment_id, seq));
CREATE TABLE IF NOT EXISTS changes (
    deployment_id TEXT NOT NULL, seq INTEGER NOT NULL, day INTEGER NOT NULL,
    criticality INTEGER, windows TEXT, PRIMARY KEY (deployment_id, seq));
CREATE TABLE IF NOT EXISTS token_events (
    seq INTEGER PRIMARY KEY, caller TEXT NOT NULL, token TEXT NOT NULL, day INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS exposures (
    deployment_id TEXT NOT NULL, advisory_id TEXT NOT NULL, package TEXT NOT NULL,
    version TEXT NOT NULL, opened_day INTEGER NOT NULL, fix_by INTEGER NOT NULL,
    closed_day INTEGER);
CREATE INDEX IF NOT EXISTS exposures_open ON exposures (deployment_id, advisory_id)
    WHERE closed_day IS NULL;
CREATE INDEX IF NOT EXISTS exposures_deployment ON exposures (deployment_id)
    WHERE closed_day IS NULL;
CREATE TABLE IF NOT EXISTS plans (
    day INTEGER PRIMARY KEY, slots INTEGER NOT NULL, upgrades TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS idem (
    caller TEXT NOT NULL, key TEXT NOT NULL, path TEXT NOT NULL, body TEXT NOT NULL,
    status INTEGER NOT NULL, response TEXT NOT NULL, PRIMARY KEY (caller, key));
"""

EXPORT_FORMAT = "exposure-state"
EXPORT_VERSION = 1


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message

    def body(self) -> dict:
        return {"error": {"code": self.code, "message": self.message}}


def not_found(what: str) -> ApiError:
    return ApiError(404, "not_found", f"unknown {what}")


def conflict(code: str, message: str) -> ApiError:
    return ApiError(409, code, message)


class Store:
    """All state lives here; the HTTP layer holds `lock` for the whole of each request."""

    def __init__(self, path: str, planner: str = "smart"):
        self.lock = threading.RLock()
        self.planner = planner
        parent = os.path.dirname(os.path.abspath(path))
        os.makedirs(parent, exist_ok=True)
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.executescript(SCHEMA)
        row = self.db.execute("SELECT val FROM meta WHERE k='highest_day'").fetchone()
        self.highest_day = int(row[0]) if row else 0

    def close(self):
        self.db.close()

    # --- transactions ---------------------------------------------------------------

    def begin(self):
        self.db.execute("BEGIN IMMEDIATE")

    def commit(self):
        self.db.execute("COMMIT")

    def rollback(self):
        self.db.execute("ROLLBACK")

    def _set_highest(self, day: int):
        self.highest_day = day
        self.db.execute("INSERT INTO meta (k, val) VALUES ('highest_day', ?) "
                        "ON CONFLICT(k) DO UPDATE SET val=excluded.val", (str(day),))

    # --- callers ----------------------------------------------------------------------

    def caller_for(self, token: str) -> str | None:
        row = self.db.execute("SELECT caller FROM callers WHERE token=?", (token,)).fetchone()
        return row[0] if row else None

    def team_of(self, caller: str) -> str | None:
        return caller[5:] if caller.startswith("team:") else None

    # --- reset ------------------------------------------------------------------------

    def reset(self, body: dict):
        clean = v.reset_body(body)
        self.begin()
        try:
            for table in ("meta", "callers", "token_history", "deployments", "releases",
                          "advisories", "scans", "changes", "token_events", "exposures",
                          "plans", "idem"):
                self.db.execute(f"DELETE FROM {table}")
            for team in clean["teams"]:
                caller = f"team:{team['team_id']}"
                self.db.execute("INSERT INTO callers VALUES (?, ?)", (caller, team["token"]))
                self.db.execute("INSERT INTO token_history VALUES (?, ?)",
                                (team["token"], caller))
            for role in ("feed", "scanner", "ops"):
                token = clean[f"{role}_token"]
                self.db.execute("INSERT INTO callers VALUES (?, ?)", (role, token))
                self.db.execute("INSERT INTO token_history VALUES (?, ?)", (token, role))
            for d in clean["deployments"]:
                self.db.execute("INSERT INTO deployments VALUES (?, ?, ?, ?, '[]', NULL)",
                                (d["deployment_id"], d["team_id"], d["criticality"],
                                 json.dumps(d["windows"])))
            self._set_highest(0)
            self.commit()
        except BaseException:
            self.rollback()
            raise

    # --- deployments --------------------------------------------------------------------

    def deployment_row(self, deployment_id: str) -> dict | None:
        row = self.db.execute(
            "SELECT deployment_id, team_id, criticality, windows, running, last_scan_day "
            "FROM deployments WHERE deployment_id=?", (deployment_id,)).fetchone()
        if row is None:
            return None
        return {"deployment_id": row[0], "team_id": row[1], "criticality": row[2],
                "windows": json.loads(row[3]),
                "packages": sorted(json.loads(row[4]), key=lambda p: p["package"]),
                "last_scan_day": row[5]}

    def get_deployment(self, caller: str, deployment_id: str) -> dict:
        row = self.deployment_row(deployment_id)
        if row is None:
            raise not_found("deployment")
        team = self.team_of(caller)
        if team is not None and row["team_id"] != team:
            raise not_found("deployment")
        return {"deployment": row}

    def running_map(self, deployment_id: str) -> dict[str, str]:
        row = self.db.execute("SELECT running FROM deployments WHERE deployment_id=?",
                              (deployment_id,)).fetchone()
        return {p["package"]: p["version"] for p in json.loads(row[0])} if row else {}

    # --- releases ------------------------------------------------------------------------

    def post_release(self, body: dict):
        clean = v.release_body(body)
        exists = self.db.execute("SELECT 1 FROM releases WHERE package=? AND version=?",
                                 (clean["package"], clean["version"])).fetchone()
        if exists:
            raise conflict("already_released", "this package and version are already released")
        self.db.execute("INSERT INTO releases VALUES (?, ?, ?)",
                        (clean["package"], clean["version"], clean["day"]))
        return 201, {"release": clean}

    # --- advisories ----------------------------------------------------------------------

    def advisory_record(self, row) -> dict:
        return {"advisory_id": row[0], "package": row[1], "ranges": json.loads(row[2]),
                "severity": row[3], "likelihood": row[4], "published_day": row[5],
                "exploited_day": row[6]}

    def advisory_row(self, advisory_id: str):
        return self.db.execute(
            "SELECT advisory_id, package, ranges, severity, likelihood, published_day, "
            "exploited_day FROM advisories WHERE advisory_id=?", (advisory_id,)).fetchone()

    def post_advisory(self, body: dict):
        clean = v.advisory_body(body)
        if self.advisory_row(clean["advisory_id"]):
            raise conflict("already_exists", "this advisory_id already exists")
        self.db.execute("INSERT INTO advisories VALUES (?, ?, ?, ?, ?, ?, NULL)",
                        (clean["advisory_id"], clean["package"], json.dumps(clean["ranges"]),
                         clean["severity"], clean["likelihood"], clean["day"]))
        self._open_for_advisory(clean)
        record = {key: value for key, value in clean.items() if key != "day"}
        record["published_day"] = clean["day"]
        record["exploited_day"] = None
        return 201, {"advisory": record}

    def _open_for_advisory(self, advisory: dict):
        ranges = v.parsed_ranges(advisory["ranges"])
        due = v.fix_by_day(advisory["day"], advisory["severity"])
        rows = self.db.execute(
            "SELECT deployment_id, running FROM deployments").fetchall()
        for deployment_id, running in rows:
            for entry in json.loads(running):
                if entry["package"] == advisory["package"] and \
                        v.inside(v.version_tuple(entry["version"]), ranges):
                    self.db.execute(
                        "INSERT INTO exposures VALUES (?, ?, ?, ?, ?, ?, NULL)",
                        (deployment_id, advisory["advisory_id"], advisory["package"],
                         entry["version"], advisory["day"], due))

    def post_exploited(self, advisory_id: str, body: dict):
        clean = v.day_body(body)
        row = self.advisory_row(advisory_id)
        if row is None:
            raise not_found("advisory")
        if row[6] is not None:
            raise conflict("already_exploited", "this advisory is already flagged exploited")
        self.db.execute("UPDATE advisories SET exploited_day=? WHERE advisory_id=?",
                        (clean["day"], advisory_id))
        record = self.advisory_record(self.advisory_row(advisory_id))
        return 200, {"advisory": record}

    def get_advisory(self, advisory_id: str) -> dict:
        row = self.advisory_row(advisory_id)
        if row is None:
            raise not_found("advisory")
        return {"advisory": self.advisory_record(row)}

    # --- scans and exposures ---------------------------------------------------------------

    def post_scan(self, deployment_id: str, body: dict):
        clean = v.scan_body(body)
        if self.deployment_row(deployment_id) is None:
            raise not_found("deployment")
        for entry in clean["packages"]:
            if not self.db.execute("SELECT 1 FROM releases WHERE package=? AND version=?",
                                   (entry["package"], entry["version"])).fetchone():
                raise conflict("unknown_release",
                               f"{entry['package']} {entry['version']} has not been released")
        day = clean["day"]
        packages = clean["packages"]
        self.db.execute("UPDATE deployments SET running=?, last_scan_day=? WHERE deployment_id=?",
                        (json.dumps(packages), day, deployment_id))
        seq = self.db.execute("SELECT COALESCE(MAX(seq)+1, 0) FROM scans WHERE deployment_id=?",
                              (deployment_id,)).fetchone()[0]
        self.db.execute("INSERT INTO scans VALUES (?, ?, ?, ?)",
                        (deployment_id, seq, day, json.dumps(packages)))
        self._recompute_exposures(deployment_id, day, packages)
        return 200, {"deployment": self.deployment_row(deployment_id)}

    def _recompute_exposures(self, deployment_id: str, day: int, packages: list[dict]):
        running = {p["package"]: p["version"] for p in packages}
        holding: dict[str, tuple[str, str]] = {}
        if running:
            marks = ",".join("?" for _ in running)
            rows = self.db.execute(
                f"SELECT advisory_id, package, ranges, severity FROM advisories "
                f"WHERE package IN ({marks})", tuple(running)).fetchall()
            for advisory_id, package, ranges, severity in rows:
                version = running[package]
                if v.inside(v.version_tuple(version), v.parsed_ranges(json.loads(ranges))):
                    holding[advisory_id] = (package, version)
        open_rows = self.db.execute(
            "SELECT advisory_id, version FROM exposures "
            "WHERE deployment_id=? AND closed_day IS NULL", (deployment_id,)).fetchall()
        open_ids = {row[0] for row in open_rows}
        for advisory_id, version in open_rows:
            if advisory_id not in holding:
                self.db.execute(
                    "UPDATE exposures SET closed_day=? WHERE deployment_id=? AND advisory_id=? "
                    "AND closed_day IS NULL", (day, deployment_id, advisory_id))
            elif holding[advisory_id][1] != version:
                self.db.execute(
                    "UPDATE exposures SET version=? WHERE deployment_id=? AND advisory_id=? "
                    "AND closed_day IS NULL",
                    (holding[advisory_id][1], deployment_id, advisory_id))
        for advisory_id, (package, version) in holding.items():
            if advisory_id not in open_ids:
                severity = self.db.execute(
                    "SELECT severity FROM advisories WHERE advisory_id=?",
                    (advisory_id,)).fetchone()[0]
                self.db.execute("INSERT INTO exposures VALUES (?, ?, ?, ?, ?, ?, NULL)",
                                (deployment_id, advisory_id, package, version, day,
                                 v.fix_by_day(day, severity)))

    def post_change(self, deployment_id: str, body: dict):
        clean = v.change_body(body)
        row = self.deployment_row(deployment_id)
        if row is None:
            raise not_found("deployment")
        criticality = clean.get("criticality", row["criticality"])
        windows = clean.get("windows", row["windows"])
        self.db.execute("UPDATE deployments SET criticality=?, windows=? WHERE deployment_id=?",
                        (criticality, json.dumps(windows), deployment_id))
        seq = self.db.execute("SELECT COALESCE(MAX(seq)+1, 0) FROM changes WHERE deployment_id=?",
                              (deployment_id,)).fetchone()[0]
        self.db.execute("INSERT INTO changes VALUES (?, ?, ?, ?, ?)",
                        (deployment_id, seq, clean["day"], clean.get("criticality"),
                         json.dumps(clean["windows"]) if "windows" in clean else None))
        return 200, {"deployment": self.deployment_row(deployment_id)}

    # --- tokens ----------------------------------------------------------------------------

    def post_token(self, body: dict):
        clean = v.token_body(body)
        if "team_id" in clean:
            caller = f"team:{clean['team_id']}"
            if not self.db.execute("SELECT 1 FROM callers WHERE caller=?", (caller,)).fetchone():
                raise not_found("team")
        else:
            caller = clean["role"]
        if self.db.execute("SELECT 1 FROM token_history WHERE token=?",
                           (clean["token"],)).fetchone():
            raise conflict("token_taken", "this token is or was held by a caller")
        self.db.execute("UPDATE callers SET token=? WHERE caller=?", (clean["token"], caller))
        self.db.execute("INSERT INTO token_history VALUES (?, ?)", (clean["token"], caller))
        seq = self.db.execute("SELECT COALESCE(MAX(seq)+1, 0) FROM token_events").fetchone()[0]
        self.db.execute("INSERT INTO token_events VALUES (?, ?, ?, ?)",
                        (seq, caller, clean["token"], clean["day"]))
        answer = {"day": clean["day"]}
        if "team_id" in clean:
            answer["team_id"] = clean["team_id"]
        else:
            answer["role"] = clean["role"]
        return 200, {"token": answer}

    # --- exposures list and summary -----------------------------------------------------------

    def list_exposures(self, caller: str, query: dict) -> dict:
        clean = v.exposures_query(query)
        team = self.team_of(caller)
        if "deployment_id" in clean:
            row = self.deployment_row(clean["deployment_id"])
            if row is None or (team is not None and row["team_id"] != team):
                raise not_found("deployment")
        sql = ("SELECT e.deployment_id, e.advisory_id, e.package, e.version, e.opened_day, "
               "e.fix_by, a.exploited_day FROM exposures e "
               "JOIN advisories a ON a.advisory_id = e.advisory_id "
               "JOIN deployments d ON d.deployment_id = e.deployment_id "
               "WHERE e.closed_day IS NULL")
        args: list = []
        if team is not None:
            sql += " AND d.team_id=?"
            args.append(team)
        if "deployment_id" in clean:
            sql += " AND e.deployment_id=?"
            args.append(clean["deployment_id"])
        if "after" in clean:
            sql += " AND (e.deployment_id, e.advisory_id) > (?, ?)"
            args.extend(clean["after"])
        sql += " ORDER BY e.deployment_id, e.advisory_id LIMIT ?"
        args.append(clean["limit"] + 1)
        rows = self.db.execute(sql, args).fetchall()
        has_more = len(rows) > clean["limit"]
        rows = rows[:clean["limit"]]
        exposures = [{"deployment_id": r[0], "advisory_id": r[1], "package": r[2],
                      "version": r[3], "opened_day": r[4], "fix_by": r[5],
                      "exploited": r[6] is not None, "overdue": self.highest_day > r[5]}
                     for r in rows]
        return {"exposures": exposures, "has_more": has_more}

    def summary(self) -> dict:
        rows = self.db.execute(
            "SELECT e.fix_by, a.severity, a.exploited_day, d.criticality "
            "FROM exposures e JOIN advisories a ON a.advisory_id=e.advisory_id "
            "JOIN deployments d ON d.deployment_id=e.deployment_id "
            "WHERE e.closed_day IS NULL").fetchall()
        day = self.highest_day
        risk = overdue = exploited_open = 0
        for fix_by, severity, exploited_day, criticality in rows:
            late = day > fix_by
            exploited = exploited_day is not None and exploited_day <= day
            overdue += late
            exploited_open += exploited_day is not None
            risk += criticality * severity * (10 if exploited else 1) * (5 if late else 1)
        return {"day": day, "open_exposures": len(rows), "overdue": overdue,
                "exploited_open": exploited_open, "risk": risk}

    # --- plans ---------------------------------------------------------------------------------

    def post_plan(self, body: dict):
        clean = v.plan_body(body)
        if self.db.execute("SELECT 1 FROM plans WHERE day=?", (clean["day"],)).fetchone():
            raise conflict("already_planned", "this day already has a plan")
        upgrades = plan_upgrades(self, clean["day"], clean["slots"], self.planner)
        self.db.execute("INSERT INTO plans VALUES (?, ?, ?)",
                        (clean["day"], clean["slots"], json.dumps(upgrades)))
        return 201, {"plan": {"day": clean["day"], "slots": clean["slots"],
                              "upgrades": upgrades}}

    # --- idempotency ------------------------------------------------------------------------------

    def idem_get(self, caller: str, key: str):
        return self.db.execute("SELECT path, body, status, response FROM idem "
                               "WHERE caller=? AND key=?", (caller, key)).fetchone()

    def idem_put(self, caller: str, key: str, path: str, body: str, status: int, response: dict):
        self.db.execute("INSERT INTO idem VALUES (?, ?, ?, ?, ?, ?)",
                        (caller, key, path, body, status, json.dumps(response)))

    # --- export / import ----------------------------------------------------------------------------

    def export(self) -> str:
        """The full document as JSON text, serialized once; the checksum covers the exact
        payload text so an import can verify it by re-serializing deterministically."""
        db = self.db
        payload = {
            "highest_day": self.highest_day,
            "callers": [{"caller": r[0], "token": r[1]}
                        for r in db.execute("SELECT caller, token FROM callers ORDER BY caller")],
            "token_history": [{"token": r[0], "caller": r[1]} for r in db.execute(
                "SELECT token, caller FROM token_history ORDER BY token")],
            "deployments": [
                {"deployment_id": r[0], "team_id": r[1], "criticality": r[2],
                 "windows": json.loads(r[3]), "running": json.loads(r[4]),
                 "last_scan_day": r[5]}
                for r in db.execute("SELECT deployment_id, team_id, criticality, windows, "
                                    "running, last_scan_day FROM deployments "
                                    "ORDER BY deployment_id")],
            "releases": [{"package": r[0], "version": r[1], "day": r[2]} for r in db.execute(
                "SELECT package, version, day FROM releases ORDER BY package, version")],
            "advisories": [self.advisory_record(r) for r in db.execute(
                "SELECT advisory_id, package, ranges, severity, likelihood, published_day, "
                "exploited_day FROM advisories ORDER BY advisory_id")],
            "scans": [{"deployment_id": r[0], "seq": r[1], "day": r[2],
                       "packages": json.loads(r[3])} for r in db.execute(
                "SELECT deployment_id, seq, day, packages FROM scans "
                "ORDER BY deployment_id, seq")],
            "changes": [{"deployment_id": r[0], "seq": r[1], "day": r[2],
                         "criticality": r[3],
                         "windows": json.loads(r[4]) if r[4] is not None else None}
                        for r in db.execute("SELECT deployment_id, seq, day, criticality, "
                                            "windows FROM changes ORDER BY deployment_id, seq")],
            "token_events": [{"seq": r[0], "caller": r[1], "token": r[2], "day": r[3]}
                             for r in db.execute("SELECT seq, caller, token, day "
                                                 "FROM token_events ORDER BY seq")],
            "exposures": [{"deployment_id": r[0], "advisory_id": r[1], "package": r[2],
                           "version": r[3], "opened_day": r[4], "fix_by": r[5],
                           "closed_day": r[6]} for r in db.execute(
                "SELECT deployment_id, advisory_id, package, version, opened_day, fix_by, "
                "closed_day FROM exposures ORDER BY deployment_id, advisory_id, opened_day")],
            "plans": [{"day": r[0], "slots": r[1], "upgrades": json.loads(r[2])}
                      for r in db.execute("SELECT day, slots, upgrades FROM plans ORDER BY day")],
            "idempotency": [{"caller": r[0], "key": r[1], "path": r[2], "body": r[3],
                             "status": r[4], "response": json.loads(r[5])}
                            for r in db.execute("SELECT caller, key, path, body, status, "
                                                "response FROM idem ORDER BY caller, key")],
        }
        payload_text = v.canonical(payload)
        checksum = hashlib.sha256(
            (payload_text + f"|{EXPORT_FORMAT}|{EXPORT_VERSION}").encode("utf-8")).hexdigest()
        return ('{"format":' + json.dumps(EXPORT_FORMAT) + ',"version":' +
                str(EXPORT_VERSION) + ',"payload":' + payload_text +
                ',"sha256":' + json.dumps(checksum) + '}')

    def import_document(self, document):
        payload = _validate_document(document)
        self.begin()
        try:
            for table in ("meta", "callers", "token_history", "deployments", "releases",
                          "advisories", "scans", "changes", "token_events", "exposures",
                          "plans", "idem"):
                self.db.execute(f"DELETE FROM {table}")
            for row in payload["callers"]:
                self.db.execute("INSERT INTO callers VALUES (?, ?)",
                                (row["caller"], row["token"]))
            for row in payload["token_history"]:
                self.db.execute("INSERT INTO token_history VALUES (?, ?)",
                                (row["token"], row["caller"]))
            for row in payload["deployments"]:
                self.db.execute("INSERT INTO deployments VALUES (?, ?, ?, ?, ?, ?)",
                                (row["deployment_id"], row["team_id"], row["criticality"],
                                 json.dumps(row["windows"]), json.dumps(row["running"]),
                                 row["last_scan_day"]))
            for row in payload["releases"]:
                self.db.execute("INSERT INTO releases VALUES (?, ?, ?)",
                                (row["package"], row["version"], row["day"]))
            for row in payload["advisories"]:
                self.db.execute("INSERT INTO advisories VALUES (?, ?, ?, ?, ?, ?, ?)",
                                (row["advisory_id"], row["package"], json.dumps(row["ranges"]),
                                 row["severity"], row["likelihood"], row["published_day"],
                                 row["exploited_day"]))
            for row in payload["scans"]:
                self.db.execute("INSERT INTO scans VALUES (?, ?, ?, ?)",
                                (row["deployment_id"], row["seq"], row["day"],
                                 json.dumps(row["packages"])))
            for row in payload["changes"]:
                self.db.execute("INSERT INTO changes VALUES (?, ?, ?, ?, ?)",
                                (row["deployment_id"], row["seq"], row["day"],
                                 row["criticality"],
                                 json.dumps(row["windows"]) if row["windows"] is not None
                                 else None))
            for row in payload["token_events"]:
                self.db.execute("INSERT INTO token_events VALUES (?, ?, ?, ?)",
                                (row["seq"], row["caller"], row["token"], row["day"]))
            for row in payload["exposures"]:
                self.db.execute("INSERT INTO exposures VALUES (?, ?, ?, ?, ?, ?, ?)",
                                (row["deployment_id"], row["advisory_id"], row["package"],
                                 row["version"], row["opened_day"], row["fix_by"],
                                 row["closed_day"]))
            for row in payload["plans"]:
                self.db.execute("INSERT INTO plans VALUES (?, ?, ?)",
                                (row["day"], row["slots"], json.dumps(row["upgrades"])))
            for row in payload["idempotency"]:
                self.db.execute("INSERT INTO idem VALUES (?, ?, ?, ?, ?, ?)",
                                (row["caller"], row["key"], row["path"], row["body"],
                                 row["status"], json.dumps(row["response"])))
            self._set_highest(payload["highest_day"])
            self.commit()
        except BaseException:
            self.rollback()
            raise


def _validate_document(document) -> dict:
    """Full schema validation of an import document; anything foreign is refused."""
    v.object_fields(document, {"format", "version", "payload", "sha256"}, what="document")
    if document["format"] != EXPORT_FORMAT or document["version"] != EXPORT_VERSION \
            or not isinstance(document["sha256"], str):
        raise v.ValidationError("not an exposure-state document")
    payload = document["payload"]
    v.object_fields(payload, {
        "highest_day", "callers", "token_history", "deployments", "releases", "advisories",
        "scans", "changes", "token_events", "exposures", "plans", "idempotency"},
        what="payload")
    digest = hashlib.sha256(
        (v.canonical(payload) + f"|{EXPORT_FORMAT}|{EXPORT_VERSION}").encode("utf-8")) \
        .hexdigest()
    if digest != document["sha256"]:
        raise v.ValidationError("checksum mismatch")
    v.check_day(payload["highest_day"])

    def rows(name):
        if not isinstance(payload[name], list):
            raise v.ValidationError(f"{name} must be a list")
        return payload[name]

    callers = {}
    for row in rows("callers"):
        v.object_fields(row, {"caller", "token"}, what="caller")
        v.check_token(row["caller"])
        v.check_token(row["token"])
        if row["caller"] in callers:
            raise v.ValidationError("duplicate caller")
        callers[row["caller"]] = row["token"]
    if not {"feed", "scanner", "ops"} <= set(callers):
        raise v.ValidationError("missing role callers")
    history = set()
    for row in rows("token_history"):
        v.object_fields(row, {"token", "caller"}, what="token history")
        v.check_token(row["token"])
        if row["token"] in history or row["caller"] not in callers:
            raise v.ValidationError("bad token history")
        history.add(row["token"])
    if set(callers.values()) - history:
        raise v.ValidationError("current tokens missing from history")
    teams = {c[5:] for c in callers if c.startswith("team:")}
    deployments = {}
    for row in rows("deployments"):
        v.object_fields(row, {"deployment_id", "team_id", "criticality", "windows",
                              "running", "last_scan_day"}, what="deployment")
        v.check_id(row["deployment_id"])
        v.check_id(row["team_id"])
        v.check_int_range(row["criticality"], 1, 5, "criticality")
        v.check_windows(row["windows"])
        if row["deployment_id"] in deployments or row["team_id"] not in teams:
            raise v.ValidationError("bad deployment")
        if not isinstance(row["running"], list):
            raise v.ValidationError("running must be a list")
        seen = set()
        for entry in row["running"]:
            v.object_fields(entry, {"package", "version"}, what="running entry")
            v.check_name(entry["package"])
            v.check_version(entry["version"])
            if entry["package"] in seen:
                raise v.ValidationError("duplicate running package")
            seen.add(entry["package"])
        if row["last_scan_day"] is not None:
            v.check_day(row["last_scan_day"])
        deployments[row["deployment_id"]] = row
    releases = set()
    for row in rows("releases"):
        v.object_fields(row, {"package", "version", "day"}, what="release")
        v.check_name(row["package"])
        v.check_version(row["version"])
        v.check_day(row["day"])
        if (row["package"], row["version"]) in releases:
            raise v.ValidationError("duplicate release")
        releases.add((row["package"], row["version"]))
    advisories = {}
    for row in rows("advisories"):
        v.object_fields(row, {"advisory_id", "package", "ranges", "severity", "likelihood",
                              "published_day", "exploited_day"}, what="advisory")
        v.check_id(row["advisory_id"])
        v.check_name(row["package"])
        v.check_ranges(row["ranges"])
        v.check_int_range(row["severity"], 0, 100, "severity")
        v.check_int_range(row["likelihood"], 0, 1000, "likelihood")
        v.check_day(row["published_day"])
        if row["exploited_day"] is not None:
            v.check_day(row["exploited_day"])
        if row["advisory_id"] in advisories:
            raise v.ValidationError("duplicate advisory")
        advisories[row["advisory_id"]] = row
    scan_seqs: dict[str, int] = {}
    for row in rows("scans"):
        v.object_fields(row, {"deployment_id", "seq", "day", "packages"}, what="scan")
        v.check_id(row["deployment_id"])
        v.check_day(row["seq"])
        v.check_day(row["day"])
        if row["deployment_id"] not in deployments:
            raise v.ValidationError("scan of unknown deployment")
        if scan_seqs.get(row["deployment_id"], -1) + 1 != row["seq"]:
            raise v.ValidationError("scan sequence broken")
        scan_seqs[row["deployment_id"]] = row["seq"]
        if not isinstance(row["packages"], list):
            raise v.ValidationError("scan packages must be a list")
        for entry in row["packages"]:
            v.object_fields(entry, {"package", "version"}, what="scan entry")
            v.check_name(entry["package"])
            v.check_version(entry["version"])
    change_seqs: dict[str, int] = {}
    for row in rows("changes"):
        v.object_fields(row, {"deployment_id", "seq", "day", "criticality", "windows"},
                      what="change")
        v.check_id(row["deployment_id"])
        v.check_day(row["seq"])
        v.check_day(row["day"])
        if row["deployment_id"] not in deployments:
            raise v.ValidationError("change of unknown deployment")
        if change_seqs.get(row["deployment_id"], -1) + 1 != row["seq"]:
            raise v.ValidationError("change sequence broken")
        change_seqs[row["deployment_id"]] = row["seq"]
        if row["criticality"] is not None:
            v.check_int_range(row["criticality"], 1, 5, "criticality")
        if row["windows"] is not None:
            v.check_windows(row["windows"])
        if row["criticality"] is None and row["windows"] is None:
            raise v.ValidationError("empty change")
    event_seq = 0
    for row in rows("token_events"):
        v.object_fields(row, {"seq", "caller", "token", "day"}, what="token event")
        v.check_day(row["seq"])
        v.check_day(row["day"])
        if row["seq"] != event_seq or row["caller"] not in callers \
                or row["token"] not in history:
            raise v.ValidationError("bad token event")
        event_seq += 1
    open_pairs = set()
    for row in rows("exposures"):
        v.object_fields(row, {"deployment_id", "advisory_id", "package", "version",
                              "opened_day", "fix_by", "closed_day"}, what="exposure")
        v.check_id(row["deployment_id"])
        v.check_id(row["advisory_id"])
        v.check_name(row["package"])
        v.check_version(row["version"])
        v.check_day(row["opened_day"])
        v.check_day(row["fix_by"])
        if row["deployment_id"] not in deployments or row["advisory_id"] not in advisories:
            raise v.ValidationError("exposure references unknown record")
        if row["closed_day"] is not None:
            v.check_day(row["closed_day"])
        else:
            pair = (row["deployment_id"], row["advisory_id"])
            if pair in open_pairs:
                raise v.ValidationError("duplicate open exposure")
            open_pairs.add(pair)
    plan_days = set()
    for row in rows("plans"):
        v.object_fields(row, {"day", "slots", "upgrades"}, what="plan")
        v.check_day(row["day"])
        v.check_int_range(row["slots"], 0, 1000, "slots")
        if row["day"] in plan_days or not isinstance(row["upgrades"], list):
            raise v.ValidationError("bad plan")
        plan_days.add(row["day"])
        for upgrade in row["upgrades"]:
            v.object_fields(upgrade, {"deployment_id", "package", "version"}, what="upgrade")
            v.check_id(upgrade["deployment_id"])
            v.check_name(upgrade["package"])
            v.check_version(upgrade["version"])
    idem_keys = set()
    for row in rows("idempotency"):
        v.object_fields(row, {"caller", "key", "path", "body", "status", "response"},
                      what="idempotency record")
        v.check_token(row["caller"])
        v.check_token(row["key"])
        v.check_token(row["path"])
        v.check_token(row["body"])
        if not v.is_int(row["status"]) or not isinstance(row["response"], dict):
            raise v.ValidationError("bad idempotency record")
        if (row["caller"], row["key"]) in idem_keys or row["caller"] not in callers:
            raise v.ValidationError("duplicate or foreign idempotency key")
        idem_keys.add((row["caller"], row["key"]))
    return payload
