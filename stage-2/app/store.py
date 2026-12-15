"""Durable state of the Exposure stage-2 service: SQLite, one writer, crash-safe commits.

Every mutation runs inside a transaction that commits before the response is sent, so a
hard kill never loses an acknowledged write (spec section 2). Packages are identified by
(ecosystem, package); version identity is order equality, never text equality.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading

from . import validate as v
from . import versions as vs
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
    ecosystem TEXT NOT NULL, package TEXT NOT NULL, version TEXT NOT NULL,
    vkey TEXT NOT NULL, day INTEGER NOT NULL,
    PRIMARY KEY (ecosystem, package, vkey));
CREATE TABLE IF NOT EXISTS advisories (
    advisory_id TEXT PRIMARY KEY, ecosystem TEXT NOT NULL, package TEXT NOT NULL,
    ranges TEXT NOT NULL, severity INTEGER NOT NULL, likelihood INTEGER NOT NULL,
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
    deployment_id TEXT NOT NULL, advisory_id TEXT NOT NULL, ecosystem TEXT NOT NULL,
    package TEXT NOT NULL, version TEXT NOT NULL, opened_day INTEGER NOT NULL,
    fix_by INTEGER NOT NULL, closed_day INTEGER);
CREATE INDEX IF NOT EXISTS exposures_open ON exposures (deployment_id, advisory_id)
    WHERE closed_day IS NULL;
CREATE INDEX IF NOT EXISTS exposures_deployment ON exposures (deployment_id)
    WHERE closed_day IS NULL;
CREATE TABLE IF NOT EXISTS plans (
    day INTEGER PRIMARY KEY, slots INTEGER NOT NULL, upgrades TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS yanks (
    ecosystem TEXT NOT NULL, package TEXT NOT NULL, vkey TEXT NOT NULL,
    version TEXT NOT NULL, day INTEGER NOT NULL,
    PRIMARY KEY (ecosystem, package, vkey));
CREATE TABLE IF NOT EXISTS freezes (
    id INTEGER PRIMARY KEY, deployment_id TEXT NOT NULL,
    from_day INTEGER NOT NULL, until_day INTEGER NOT NULL, day INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS freezes_deployment ON freezes (deployment_id);
CREATE TABLE IF NOT EXISTS idem (
    caller TEXT NOT NULL, key TEXT NOT NULL, path TEXT NOT NULL, body TEXT NOT NULL,
    status INTEGER NOT NULL, response TEXT NOT NULL, PRIMARY KEY (caller, key));
"""

EXPORT_FORMAT = "exposure-state"
EXPORT_VERSION = 2          # stage 2; version 1 documents (stage 1) are still importable

TABLES = ("meta", "callers", "token_history", "deployments", "releases", "advisories",
          "scans", "changes", "token_events", "exposures", "plans", "yanks", "freezes",
          "idem")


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


def _package_sort(entry: dict) -> tuple:
    return entry["ecosystem"], entry["package"]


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
            for table in TABLES:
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
                "packages": sorted(json.loads(row[4]), key=_package_sort),
                "last_scan_day": row[5]}

    def get_deployment(self, caller: str, deployment_id: str) -> dict:
        row = self.deployment_row(deployment_id)
        if row is None:
            raise not_found("deployment")
        team = self.team_of(caller)
        if team is not None and row["team_id"] != team:
            raise not_found("deployment")
        return {"deployment": row}

    def running_map(self, deployment_id: str) -> dict[tuple, str]:
        row = self.db.execute("SELECT running FROM deployments WHERE deployment_id=?",
                              (deployment_id,)).fetchone()
        return {(p["ecosystem"], p["package"]): p["version"]
                for p in json.loads(row[0])} if row else {}

    # --- releases ------------------------------------------------------------------------

    def post_release(self, body: dict):
        clean = v.release_body(body)
        vkey = vs.key_text(clean["ecosystem"], clean["version"])
        exists = self.db.execute(
            "SELECT 1 FROM releases WHERE ecosystem=? AND package=? AND vkey=?",
            (clean["ecosystem"], clean["package"], vkey)).fetchone()
        if exists:
            raise conflict("already_released", "this package and version are already released")
        self.db.execute("INSERT INTO releases VALUES (?, ?, ?, ?, ?)",
                        (clean["ecosystem"], clean["package"], clean["version"], vkey,
                         clean["day"]))
        return 201, {"release": clean}

    # --- advisories ----------------------------------------------------------------------

    def advisory_record(self, row) -> dict:
        return {"advisory_id": row[0], "ecosystem": row[1], "package": row[2],
                "ranges": json.loads(row[3]), "severity": row[4], "likelihood": row[5],
                "published_day": row[6], "exploited_day": row[7]}

    def advisory_row(self, advisory_id: str):
        return self.db.execute(
            "SELECT advisory_id, ecosystem, package, ranges, severity, likelihood, "
            "published_day, exploited_day FROM advisories WHERE advisory_id=?",
            (advisory_id,)).fetchone()

    def post_advisory(self, body: dict):
        clean = v.advisory_body(body)
        if self.advisory_row(clean["advisory_id"]):
            raise conflict("already_exists", "this advisory_id already exists")
        self.db.execute("INSERT INTO advisories VALUES (?, ?, ?, ?, ?, ?, ?, NULL)",
                        (clean["advisory_id"], clean["ecosystem"], clean["package"],
                         json.dumps(clean["ranges"]), clean["severity"], clean["likelihood"],
                         clean["day"]))
        self._open_for_advisory(clean)
        record = {key: value for key, value in clean.items() if key != "day"}
        record["published_day"] = clean["day"]
        record["exploited_day"] = None
        return 201, {"advisory": record}

    def _open_for_advisory(self, advisory: dict):
        ecosystem, package = advisory["ecosystem"], advisory["package"]
        ranges = v.parsed_ranges(advisory["ranges"], ecosystem)
        due = v.fix_by_day(advisory["day"], advisory["severity"])
        rows = self.db.execute(
            "SELECT deployment_id, running FROM deployments").fetchall()
        for deployment_id, running in rows:
            for entry in json.loads(running):
                if entry["ecosystem"] == ecosystem and entry["package"] == package and \
                        v.inside(vs.order(ecosystem, entry["version"]), ranges):
                    self.db.execute(
                        "INSERT INTO exposures VALUES (?, ?, ?, ?, ?, ?, ?, NULL)",
                        (deployment_id, advisory["advisory_id"], ecosystem, package,
                         entry["version"], advisory["day"], due))

    def post_exploited(self, advisory_id: str, body: dict):
        clean = v.day_body(body)
        row = self.advisory_row(advisory_id)
        if row is None:
            raise not_found("advisory")
        if row[7] is not None:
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
            vkey = vs.key_text(entry["ecosystem"], entry["version"])
            if not self.db.execute(
                    "SELECT 1 FROM releases WHERE ecosystem=? AND package=? AND vkey=?",
                    (entry["ecosystem"], entry["package"], vkey)).fetchone():
                raise conflict("unknown_release",
                               f"{entry['ecosystem']} {entry['package']} {entry['version']} "
                               "has not been released")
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
        running = {(p["ecosystem"], p["package"]): p["version"] for p in packages}
        holding: dict[str, tuple] = {}
        if running:
            marks = ",".join("(?, ?)" for _ in running)
            args = [value for pair in running for value in pair]
            rows = self.db.execute(
                f"SELECT advisory_id, ecosystem, package, ranges, severity FROM advisories "
                f"WHERE (ecosystem, package) IN (VALUES {marks})", args).fetchall()
            for advisory_id, ecosystem, package, ranges, severity in rows:
                version = running[(ecosystem, package)]
                if v.inside(vs.order(ecosystem, version),
                            v.parsed_ranges(json.loads(ranges), ecosystem)):
                    holding[advisory_id] = (ecosystem, package, version)
        open_rows = self.db.execute(
            "SELECT advisory_id, version FROM exposures "
            "WHERE deployment_id=? AND closed_day IS NULL", (deployment_id,)).fetchall()
        open_ids = {row[0] for row in open_rows}
        for advisory_id, version in open_rows:
            if advisory_id not in holding:
                self.db.execute(
                    "UPDATE exposures SET closed_day=? WHERE deployment_id=? AND advisory_id=? "
                    "AND closed_day IS NULL", (day, deployment_id, advisory_id))
            elif holding[advisory_id][2] != version:
                self.db.execute(
                    "UPDATE exposures SET version=? WHERE deployment_id=? AND advisory_id=? "
                    "AND closed_day IS NULL",
                    (holding[advisory_id][2], deployment_id, advisory_id))
        for advisory_id, (ecosystem, package, version) in holding.items():
            if advisory_id not in open_ids:
                severity = self.db.execute(
                    "SELECT severity FROM advisories WHERE advisory_id=?",
                    (advisory_id,)).fetchone()[0]
                self.db.execute("INSERT INTO exposures VALUES (?, ?, ?, ?, ?, ?, ?, NULL)",
                                (deployment_id, advisory_id, ecosystem, package, version, day,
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

    # --- yanks and freezes -------------------------------------------------------------------

    def post_yank(self, body: dict):
        clean = v.yank_body(body)
        ecosystem, package = clean["ecosystem"], clean["package"]
        vkey = vs.key_text(ecosystem, clean["version"])
        row = self.db.execute(
            "SELECT version FROM releases WHERE ecosystem=? AND package=? AND vkey=?",
            (ecosystem, package, vkey)).fetchone()
        if row is None:
            raise conflict("unknown_release",
                           f"{ecosystem} {package} {clean['version']} has not been released")
        if self.db.execute("SELECT 1 FROM yanks WHERE ecosystem=? AND package=? AND vkey=?",
                           (ecosystem, package, vkey)).fetchone():
            raise conflict("already_yanked", "this release is already yanked")
        self.db.execute("INSERT INTO yanks VALUES (?, ?, ?, ?, ?)",
                        (ecosystem, package, vkey, row[0], clean["day"]))
        return 200, {"yank": {"ecosystem": ecosystem, "package": package,
                              "version": row[0], "day": clean["day"]}}

    def post_freeze(self, body: dict, caller: str):
        clean = v.freeze_body(body)
        row = self.deployment_row(clean["deployment_id"])
        if row is None:
            raise not_found("deployment")
        team = self.team_of(caller)
        if team is not None and row["team_id"] != team:
            raise not_found("deployment")
        self.db.execute("INSERT INTO freezes (deployment_id, from_day, until_day, day) "
                        "VALUES (?, ?, ?, ?)",
                        (clean["deployment_id"], clean["from"], clean["until"], clean["day"]))
        return 201, {"freeze": clean}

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
        sql = ("SELECT e.deployment_id, e.advisory_id, e.ecosystem, e.package, e.version, "
               "e.opened_day, e.fix_by, a.exploited_day FROM exposures e "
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
        if "ecosystem" in clean:
            sql += " AND e.ecosystem=?"
            args.append(clean["ecosystem"])
        if "after" in clean:
            sql += " AND (e.deployment_id, e.advisory_id) > (?, ?)"
            args.extend(clean["after"])
        sql += " ORDER BY e.deployment_id, e.advisory_id LIMIT ?"
        args.append(clean["limit"] + 1)
        rows = self.db.execute(sql, args).fetchall()
        has_more = len(rows) > clean["limit"]
        rows = rows[:clean["limit"]]
        exposures = [{"deployment_id": r[0], "advisory_id": r[1], "ecosystem": r[2],
                      "package": r[3], "version": r[4], "opened_day": r[5], "fix_by": r[6],
                      "exploited": r[7] is not None, "overdue": self.highest_day > r[6]}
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
            "releases": [{"ecosystem": r[0], "package": r[1], "version": r[2], "day": r[3]}
                         for r in db.execute(
                             "SELECT ecosystem, package, version, day FROM releases "
                             "ORDER BY ecosystem, package, version")],
            "advisories": [self.advisory_record(r) for r in db.execute(
                "SELECT advisory_id, ecosystem, package, ranges, severity, likelihood, "
                "published_day, exploited_day FROM advisories ORDER BY advisory_id")],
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
            "exposures": [{"deployment_id": r[0], "advisory_id": r[1], "ecosystem": r[2],
                           "package": r[3], "version": r[4], "opened_day": r[5],
                           "fix_by": r[6], "closed_day": r[7]} for r in db.execute(
                "SELECT deployment_id, advisory_id, ecosystem, package, version, opened_day, "
                "fix_by, closed_day FROM exposures "
                "ORDER BY deployment_id, advisory_id, opened_day")],
            "plans": [{"day": r[0], "slots": r[1], "upgrades": json.loads(r[2])}
                      for r in db.execute("SELECT day, slots, upgrades FROM plans ORDER BY day")],
            "yanks": [{"ecosystem": r[0], "package": r[1], "version": r[2], "day": r[3]}
                      for r in db.execute("SELECT ecosystem, package, version, day FROM yanks "
                                          "ORDER BY ecosystem, package, version")],
            "freezes": [{"deployment_id": r[0], "from": r[1], "until": r[2], "day": r[3]}
                        for r in db.execute("SELECT deployment_id, from_day, until_day, day "
                                            "FROM freezes ORDER BY id")],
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
            for table in TABLES:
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
                                 json.dumps(row["windows"]),
                                 json.dumps(sorted(row["running"], key=_package_sort)),
                                 row["last_scan_day"]))
            for row in payload["releases"]:
                self.db.execute("INSERT INTO releases VALUES (?, ?, ?, ?, ?)",
                                (row["ecosystem"], row["package"], row["version"],
                                 vs.key_text(row["ecosystem"], row["version"]), row["day"]))
            for row in payload["advisories"]:
                self.db.execute("INSERT INTO advisories VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                                (row["advisory_id"], row["ecosystem"], row["package"],
                                 json.dumps(row["ranges"]), row["severity"], row["likelihood"],
                                 row["published_day"], row["exploited_day"]))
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
                self.db.execute("INSERT INTO exposures VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                                (row["deployment_id"], row["advisory_id"], row["ecosystem"],
                                 row["package"], row["version"], row["opened_day"],
                                 row["fix_by"], row["closed_day"]))
            for row in payload["plans"]:
                self.db.execute("INSERT INTO plans VALUES (?, ?, ?)",
                                (row["day"], row["slots"], json.dumps(row["upgrades"])))
            for row in payload["yanks"]:
                self.db.execute("INSERT INTO yanks VALUES (?, ?, ?, ?, ?)",
                                (row["ecosystem"], row["package"],
                                 vs.key_text(row["ecosystem"], row["version"]),
                                 row["version"], row["day"]))
            for row in payload["freezes"]:
                self.db.execute("INSERT INTO freezes (deployment_id, from_day, until_day, day) "
                                "VALUES (?, ?, ?, ?)",
                                (row["deployment_id"], row["from"], row["until"], row["day"]))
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
    """Full schema validation of an import document; anything foreign is refused.
    Version 1 (stage 1) and version 2 (stage 2) documents are both accepted."""
    v.object_fields(document, {"format", "version", "payload", "sha256"}, what="document")
    version = document["version"]
    if document["format"] != EXPORT_FORMAT or version not in (1, EXPORT_VERSION) \
            or not isinstance(document["sha256"], str):
        raise v.ValidationError("not an exposure-state document")
    stage1 = version == 1
    payload = document["payload"]
    fields = {"highest_day", "callers", "token_history", "deployments", "releases",
              "advisories", "scans", "changes", "token_events", "exposures", "plans",
              "idempotency"}
    if not stage1:
        fields |= {"yanks", "freezes"}
    v.object_fields(payload, fields, what="payload")
    digest = hashlib.sha256(
        (v.canonical(payload) + f"|{EXPORT_FORMAT}|{version}").encode("utf-8")).hexdigest()
    if digest != document["sha256"]:
        raise v.ValidationError("checksum mismatch")
    v.check_day(payload["highest_day"])

    def rows(name):
        if not isinstance(payload[name], list):
            raise v.ValidationError(f"{name} must be a list")
        return payload[name]

    def ecosystem_of(row, what):
        if stage1:
            if "ecosystem" in row:
                raise v.ValidationError(f"stage-1 {what} carries no ecosystem")
            return "plain"
        if "ecosystem" not in row:
            raise v.ValidationError(f"missing ecosystem in {what}")
        return v.check_ecosystem(row["ecosystem"])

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
            v.object_fields(entry, {"package", "version"},
                            set() if stage1 else {"ecosystem"}, what="running entry")
            ecosystem = ecosystem_of(entry, "running entry")
            v.check_name(entry["package"])
            v.check_version(entry["version"], ecosystem)
            entry["ecosystem"] = ecosystem
            if (ecosystem, entry["package"]) in seen:
                raise v.ValidationError("duplicate running package")
            seen.add((ecosystem, entry["package"]))
        if row["last_scan_day"] is not None:
            v.check_day(row["last_scan_day"])
        deployments[row["deployment_id"]] = row
    releases = set()
    for row in rows("releases"):
        v.object_fields(row, {"package", "version", "day"},
                        set() if stage1 else {"ecosystem"}, what="release")
        ecosystem = ecosystem_of(row, "release")
        v.check_name(row["package"])
        v.check_version(row["version"], ecosystem)
        v.check_day(row["day"])
        row["ecosystem"] = ecosystem
        identity = (ecosystem, row["package"], vs.key_text(ecosystem, row["version"]))
        if identity in releases:
            raise v.ValidationError("duplicate release")
        releases.add(identity)
    advisories = {}
    for row in rows("advisories"):
        v.object_fields(row, {"advisory_id", "package", "ranges", "severity", "likelihood",
                              "published_day", "exploited_day"},
                        set() if stage1 else {"ecosystem"}, what="advisory")
        ecosystem = ecosystem_of(row, "advisory")
        v.check_id(row["advisory_id"])
        v.check_name(row["package"])
        v.check_ranges(row["ranges"], ecosystem)
        v.check_int_range(row["severity"], 0, 100, "severity")
        v.check_int_range(row["likelihood"], 0, 1000, "likelihood")
        v.check_day(row["published_day"])
        if row["exploited_day"] is not None:
            v.check_day(row["exploited_day"])
        if row["advisory_id"] in advisories:
            raise v.ValidationError("duplicate advisory")
        row["ecosystem"] = ecosystem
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
            v.object_fields(entry, {"package", "version"},
                            set() if stage1 else {"ecosystem"}, what="scan entry")
            ecosystem = ecosystem_of(entry, "scan entry")
            v.check_name(entry["package"])
            v.check_version(entry["version"], ecosystem)
            entry["ecosystem"] = ecosystem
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
                              "opened_day", "fix_by", "closed_day"},
                        set() if stage1 else {"ecosystem"}, what="exposure")
        ecosystem = ecosystem_of(row, "exposure")
        v.check_id(row["deployment_id"])
        v.check_id(row["advisory_id"])
        v.check_name(row["package"])
        v.check_version(row["version"], ecosystem)
        v.check_day(row["opened_day"])
        v.check_day(row["fix_by"])
        if row["deployment_id"] not in deployments or row["advisory_id"] not in advisories:
            raise v.ValidationError("exposure references unknown record")
        row["ecosystem"] = ecosystem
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
            v.object_fields(upgrade, {"deployment_id", "package", "version"},
                            set() if stage1 else {"ecosystem"}, what="upgrade")
            ecosystem = ecosystem_of(upgrade, "upgrade")
            v.check_id(upgrade["deployment_id"])
            v.check_name(upgrade["package"])
            v.check_version(upgrade["version"], ecosystem)
            upgrade["ecosystem"] = ecosystem
    if not stage1:
        yanked = set()
        for row in rows("yanks"):
            v.object_fields(row, {"ecosystem", "package", "version", "day"}, what="yank")
            ecosystem = v.check_ecosystem(row["ecosystem"])
            v.check_name(row["package"])
            v.check_version(row["version"], ecosystem)
            v.check_day(row["day"])
            identity = (ecosystem, row["package"], vs.key_text(ecosystem, row["version"]))
            if identity in yanked:
                raise v.ValidationError("duplicate yank")
            yanked.add(identity)
        for row in rows("freezes"):
            v.object_fields(row, {"deployment_id", "from", "until", "day"}, what="freeze")
            v.check_id(row["deployment_id"])
            day = v.check_day(row["day"])
            start = v.check_day(row["from"])
            until = v.check_day(row["until"])
            if row["deployment_id"] not in deployments or start < day or until < start:
                raise v.ValidationError("bad freeze")
    else:
        payload["yanks"], payload["freezes"] = [], []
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
