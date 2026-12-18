"""Durable state of the Exposure stage-4 service: SQLite, one writer, crash-safe commits.

Every mutation runs inside a transaction that commits before the response is sent, so a
hard kill never loses an acknowledged write (spec section 2). Packages are identified by
(ecosystem, package); version identity is order equality, never text equality.

Stage 4 model. Every accepted state-changing request gets a moment `(day, seq)`, `seq`
being a persisted acceptance counter (`events`). What a deployment runs at a moment is
what its last scan up to that moment reported; what an advisory covers at a moment is the
ranges and severity of its last revision (publication, amendment, withdrawal) up to that
moment. An exposure is one contiguous hold of rule 2 in moment order, so no exposure is
stored: every view — live, `as_of` (as known now) and `known` (events with `seq < cut`) —
is derived from the scan and revision timelines, and a late scan or an amendment rewrites
the days it covers by itself. Derived views are cached by the exact state they were
computed in.
"""
from __future__ import annotations

import bisect
import collections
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
    vkey TEXT NOT NULL, day INTEGER NOT NULL, requires TEXT NOT NULL DEFAULT '[]',
    PRIMARY KEY (ecosystem, package, vkey));
CREATE TABLE IF NOT EXISTS advisories (
    advisory_id TEXT PRIMARY KEY, ecosystem TEXT NOT NULL, package TEXT NOT NULL,
    likelihood INTEGER NOT NULL, published_day INTEGER NOT NULL,
    exploited_day INTEGER, flag_day INTEGER, flag_seq INTEGER,
    amended_day INTEGER, withdrawn_day INTEGER, withdrawn_seq INTEGER);
CREATE TABLE IF NOT EXISTS revisions (
    advisory_id TEXT NOT NULL, seq INTEGER NOT NULL, day INTEGER NOT NULL, kind TEXT NOT NULL,
    ranges TEXT, severity INTEGER, PRIMARY KEY (advisory_id, seq));
CREATE TABLE IF NOT EXISTS scans (
    deployment_id TEXT NOT NULL, seq INTEGER NOT NULL, day INTEGER NOT NULL,
    packages TEXT NOT NULL, PRIMARY KEY (deployment_id, seq));
CREATE TABLE IF NOT EXISTS changes (
    deployment_id TEXT NOT NULL, seq INTEGER NOT NULL, day INTEGER NOT NULL,
    criticality INTEGER, windows TEXT, PRIMARY KEY (deployment_id, seq));
CREATE TABLE IF NOT EXISTS settings (
    deployment_id TEXT NOT NULL, seq INTEGER NOT NULL, day INTEGER NOT NULL,
    criticality INTEGER NOT NULL, windows TEXT NOT NULL,
    PRIMARY KEY (deployment_id, seq));
CREATE TABLE IF NOT EXISTS token_events (
    seq INTEGER PRIMARY KEY, caller TEXT NOT NULL, token TEXT NOT NULL, day INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS acceptances (
    seq INTEGER PRIMARY KEY, day INTEGER NOT NULL, deployment_id TEXT NOT NULL,
    advisory_id TEXT NOT NULL, until_day INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS plans (
    day INTEGER PRIMARY KEY, slots INTEGER NOT NULL, upgrades TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS yanks (
    ecosystem TEXT NOT NULL, package TEXT NOT NULL, vkey TEXT NOT NULL,
    version TEXT NOT NULL, day INTEGER NOT NULL,
    PRIMARY KEY (ecosystem, package, vkey));
CREATE TABLE IF NOT EXISTS freezes (
    id INTEGER PRIMARY KEY, deployment_id TEXT NOT NULL,
    from_day INTEGER NOT NULL, until_day INTEGER NOT NULL, day INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS idem (
    caller TEXT NOT NULL, key TEXT NOT NULL, path TEXT NOT NULL, body TEXT NOT NULL,
    status INTEGER NOT NULL, response TEXT NOT NULL, PRIMARY KEY (caller, key));
CREATE TABLE IF NOT EXISTS events (seq INTEGER PRIMARY KEY, day INTEGER NOT NULL, kind TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS events_day ON events (day, seq);
"""

EXPORT_FORMAT = "exposure-state"
EXPORT_VERSION = 4          # stage 4; versions 1 (stage 1), 2 (stage 2) and 3 (stage 3) import

TABLES = ("meta", "callers", "token_history", "deployments", "releases", "advisories",
          "revisions", "scans", "changes", "settings", "token_events", "acceptances",
          "plans", "yanks", "freezes", "idem", "events")

LATE_SCAN_DAYS = 14         # spec stage 4, Late scans
VIEW_CACHE_SIZE = 24        # derived (day, cut) views kept in memory
BASE_SEQ = -2               # the moment of an imported document's base state
END_OF_DAY = 1 << 62        # sorts after every real seq of the same day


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


def _running_of(packages: list) -> dict:
    """{key: (version text, order key)} of a scan's package list."""
    return {(p["ecosystem"], p["package"]): (p["version"], vs.order(p["ecosystem"], p["version"]))
            for p in packages}


def _change_moments(key: tuple, scans: list, base: "Base | None") -> list:
    """[(day, seq, version key), ...] of the scans, in moment order, at which the
    version the deployment runs of `key` changed, from the base state on (its first
    appearance included)."""
    found = []
    previous = base
    for scan in scans:
        before = previous.running[key][1] if previous is not None and key in \
            previous.running else None
        after = scan.running[key][1] if key in scan.running else None
        if before != after:
            found.append((scan.day, scan.seq, after))
        previous = scan
    return found


class Revision:
    """An advisory's ranges, severity and coverage from its moment on."""
    __slots__ = ("day", "seq", "kind", "ranges", "parsed", "severity")

    def __init__(self, day: int, seq: int, kind: str, ranges: list | None,
                 parsed: list | None, severity: int | None):
        self.day, self.seq, self.kind = day, seq, kind
        self.ranges = ranges                  # as given: [{introduced, fixed}, ...] or None
        self.parsed = parsed                  # [(introduced, fixed), ...] order keys or None
        self.severity = severity

    @property
    def covering(self) -> bool:
        return self.kind != "withdraw"


class Running:
    """What a deployment runs from a moment on: a scan, or an imported base state."""
    __slots__ = ("day", "seq", "packages", "running", "_via")

    def __init__(self, day: int, seq: int, packages: list):
        self.day, self.seq = day, seq
        self.packages = sorted(packages, key=_package_sort)
        self.running = _running_of(self.packages)
        self._via = None

    def via(self, store) -> dict:
        if self._via is None:
            self._via = store.via_map({key: text for key, (text, _) in self.running.items()})
        return self._via


class Scan(Running):
    __slots__ = ()

    @classmethod
    def stored(cls, day: int, seq: int, text: str) -> "Scan":
        return cls(day, seq, json.loads(text))


class Base(Running):
    """The state an imported document left: what each deployment ran, its last scan day,
    and the exposures open at the floor with their opened days."""
    __slots__ = ("last_scan_day", "open")

    def __init__(self, day: int, packages: list, last_scan_day: int | None, open: dict):
        super().__init__(day, BASE_SEQ, packages)
        self.last_scan_day, self.open = last_scan_day, open


class Advisory:
    __slots__ = ("advisory_id", "ecosystem", "package", "likelihood", "published_day",
                 "exploited_day", "flag_day", "flag_seq", "amended_day", "withdrawn_day",
                 "withdrawn_seq", "revisions", "_keys")

    def __init__(self, row):
        (self.advisory_id, self.ecosystem, self.package, self.likelihood, self.published_day,
         self.exploited_day, self.flag_day, self.flag_seq, self.amended_day,
         self.withdrawn_day, self.withdrawn_seq) = row
        self.revisions: list[Revision] = []
        self._keys: list | None = None

    @property
    def key(self) -> tuple:
        return self.ecosystem, self.package

    def ranges(self) -> list:
        """The advisory's current ranges, as published or last amended."""
        for revision in reversed(self.revisions):
            if revision.ranges is not None:
                return revision.ranges
        return []

    def parsed_ranges(self) -> list:
        """The current ranges with bounds as order keys, for `inside`."""
        for revision in reversed(self.revisions):
            if revision.parsed is not None:
                return revision.parsed
        return []

    def severity(self) -> int:
        for revision in reversed(self.revisions):
            if revision.severity is not None:
                return revision.severity
        return 0

    def record(self) -> dict:
        return {"advisory_id": self.advisory_id, "ecosystem": self.ecosystem,
                "package": self.package, "ranges": self.ranges(), "severity": self.severity(),
                "likelihood": self.likelihood, "published_day": self.published_day,
                "exploited_day": self.exploited_day, "amended_day": self.amended_day,
                "withdrawn_day": self.withdrawn_day}

    def moment_keys(self) -> list:
        if self._keys is None:
            self._keys = [(r.day, r.seq) for r in self.revisions]
        return self._keys

    def at_moment(self, day: int, seq: int) -> Revision | None:
        """The revision in force at moment `(day, seq)`: the last one up to it."""
        keys = self.moment_keys()
        index = bisect.bisect_right(keys, (day, seq))
        return self.revisions[index - 1] if index else None

    def at_day(self, day: int) -> Revision | None:
        return self.at_moment(day, END_OF_DAY)


class Deployment:
    """A deployment's in-memory timeline: scans and settings in moment order."""
    __slots__ = ("deployment_id", "team_id", "criticality", "windows", "scans", "settings",
                 "base", "_keys", "_changes")

    def __init__(self, deployment_id: str, team_id: str, criticality: int, windows: list,
                 base: Base | None):
        self.deployment_id, self.team_id = deployment_id, team_id
        self.criticality, self.windows = criticality, windows
        self.scans: list[Scan] = []
        self.settings: list[tuple] = []      # (day, seq, criticality, windows), ascending
        self.base = base
        self._keys: list | None = None
        self._changes: dict | None = {}      # key -> change moments, built on first use

    def add_scan(self, scan: Scan):
        index = bisect.bisect_right(self.scan_keys(), (scan.day, scan.seq))
        self.scans.insert(index, scan)
        self._keys = None
        self._changes = None

    def change_moments(self, key: tuple) -> list:
        """The moments the version of `key` changed, over every scan from the base on.
        Cached per key: the walk of every scan is done once per key."""
        if self._changes is None:
            self._changes = {}
        found = self._changes.get(key)
        if found is None:
            found = self._changes[key] = _change_moments(key, self.scans, self.base)
        return found

    def scan_keys(self) -> list:
        if self._keys is None:
            self._keys = [(s.day, s.seq) for s in self.scans]
        return self._keys

    def scans_up_to(self, day: int, cut: int | None) -> list:
        keys = self.scan_keys()
        index = bisect.bisect_right(keys, (day, END_OF_DAY))
        selected = self.scans[:index]
        if cut is None:
            return selected
        return [s for s in selected if s.seq < cut]

    def latest(self) -> Scan | None:
        return self.scans[-1] if self.scans else None

    def running_at(self, day: int, cut: int | None) -> Running | None:
        """What runs at the end of `day`, and the scan or base that says so."""
        scans = self.scans_up_to(day, cut)
        if scans:
            return scans[-1]
        if self.base is not None and day >= self.base.day:
            return self.base
        return None

    def last_scan_day_at(self, day: int) -> int | None:
        days = [s.day for s in self.scans if s.day <= day]
        if self.base is not None and self.base.last_scan_day is not None \
                and day >= self.base.day:
            days.append(self.base.last_scan_day)
        return max(days) if days else None

    def settings_at(self, day: int) -> tuple[int, list]:
        best = None
        for entry in self.settings:
            if entry[0] <= day:
                best = entry
            else:
                break
        return (best[2], best[3]) if best else (self.criticality, self.windows)

    def record(self, day: int | None = None) -> dict:
        if day is None:
            source = self.latest() or self.base
            criticality, windows = self.criticality, self.windows
        else:
            source = self.running_at(day, None)
            criticality, windows = self.settings_at(day)
        return {"deployment_id": self.deployment_id, "team_id": self.team_id,
                "criticality": criticality, "windows": list(windows),
                "packages": [dict(p) for p in source.packages] if source else [],
                "last_scan_day": self.last_scan_day_at(END_OF_DAY if day is None else day)}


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
        self.highest_day = self._meta_int("highest_day", 0)
        self.history_floor = self._meta_int("history_floor", 0)
        self.accept_seq = self._meta_int("accept_seq", 0)
        self.pending_seq = 0                 # the seq the request being run gets if accepted
        self.base_day = self._meta_int("base_day", -1)
        self._base_text = self._meta("base", "")
        self._state_ver = 0
        self._summary_cache: tuple | None = None
        self._views: collections.OrderedDict[tuple, list] = collections.OrderedDict()
        self._deployments: dict[str, Deployment] = {}
        self._advisories: dict[str, Advisory] = {}
        self._by_package: dict[tuple, list] | None = None
        self._req_cache: dict[tuple, list] = {}
        self._acceptance_cache: tuple | None = None
        self._load_all()

    def close(self):
        self.db.close()

    # --- transactions ---------------------------------------------------------------

    def begin(self):
        self.db.execute("BEGIN IMMEDIATE")

    def commit(self):
        self.db.execute("COMMIT")

    def rollback(self):
        self.db.execute("ROLLBACK")
        self._reload()                       # in-memory timelines follow the database

    def _meta(self, key: str, default: str) -> str:
        row = self.db.execute("SELECT val FROM meta WHERE k=?", (key,)).fetchone()
        return row[0] if row else default

    def _meta_int(self, key: str, default: int) -> int:
        return int(self._meta(key, str(default)))

    def _set_meta(self, key: str, value: str):
        self.db.execute("INSERT INTO meta (k, val) VALUES (?, ?) "
                        "ON CONFLICT(k) DO UPDATE SET val=excluded.val", (key, value))

    def _touch(self):
        """Every accepted mutation: the live view and the summary are derived anew."""
        self._state_ver += 1
        self._summary_cache = None

    def _reload(self):
        self._deployments.clear()
        self._advisories.clear()
        self._by_package = None
        self._req_cache.clear()
        self._views.clear()
        self._summary_cache = None
        self._acceptance_cache = None
        self._state_ver += 1
        self._load_all()

    # --- callers ----------------------------------------------------------------------

    def caller_for(self, token: str) -> str | None:
        row = self.db.execute("SELECT caller FROM callers WHERE token=?", (token,)).fetchone()
        return row[0] if row else None

    def team_of(self, caller: str) -> str | None:
        return caller[5:] if caller.startswith("team:") else None

    # --- in-memory world ----------------------------------------------------------------

    def _load_all(self):
        bases = self._bases()
        for row in self.db.execute(
                "SELECT deployment_id, team_id, criticality, windows FROM deployments "
                "ORDER BY deployment_id"):
            dep = Deployment(row[0], row[1], row[2], json.loads(row[3]), bases.get(row[0]))
            for day, seq, text in self.db.execute(
                    "SELECT day, seq, packages FROM scans WHERE deployment_id=? "
                    "ORDER BY day, seq", (row[0],)):
                dep.add_scan(Scan.stored(day, seq, text))
            for day, seq, criticality, windows in self.db.execute(
                    "SELECT day, seq, criticality, windows FROM settings "
                    "WHERE deployment_id=? ORDER BY day, seq", (row[0],)):
                dep.settings.append((day, seq, criticality, json.loads(windows)))
            self._deployments[row[0]] = dep
        for row in self.db.execute(
                "SELECT advisory_id, ecosystem, package, likelihood, published_day, "
                "exploited_day, flag_day, flag_seq, amended_day, withdrawn_day, withdrawn_seq "
                "FROM advisories ORDER BY advisory_id"):
            advisory = Advisory(row)
            for seq, day, kind, ranges, severity in self.db.execute(
                    "SELECT seq, day, kind, ranges, severity FROM revisions "
                    "WHERE advisory_id=? ORDER BY day, seq", (row[0],)):
                parsed = None if ranges is None else v.parsed_ranges(
                    json.loads(ranges), advisory.ecosystem)
                advisory.revisions.append(Revision(day, seq, kind, json.loads(ranges) if ranges
                                                    else None, parsed, severity))
            self._advisories[row[0]] = advisory

    def _bases(self) -> dict[str, Base]:
        if not self._base_text:
            return {}
        saved = json.loads(self._base_text)
        bases = {}
        for deployment_id, packages, last in saved["running"]:
            bases[deployment_id] = Base(self.base_day, packages, last, {})
        for deployment_id, advisory_id, opened in saved["open"]:
            bases[deployment_id].open[(deployment_id, advisory_id)] = opened
        return bases

    def deployment(self, deployment_id: str) -> Deployment | None:
        return self._deployments.get(deployment_id)

    def deployment_row(self, deployment_id: str, day: int | None = None) -> dict | None:
        dep = self._deployments.get(deployment_id)
        return dep.record(day) if dep else None

    def advisory(self, advisory_id: str) -> Advisory | None:
        return self._advisories.get(advisory_id)

    def advisories_for(self, key: tuple) -> list:
        if self._by_package is None:
            index: dict[tuple, list] = {}
            for advisory in self._advisories.values():
                index.setdefault(advisory.key, []).append(advisory)
            self._by_package = index
        return self._by_package.get(key, [])

    def live_running(self, deployment_id: str) -> dict:
        """{key: order key} of what the deployment runs now."""
        dep = self._deployments[deployment_id]
        source = dep.latest() or dep.base
        return {key: vkey for key, (_, vkey) in source.running.items()} if source else {}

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
                self.db.execute("INSERT INTO settings VALUES (?, ?, 0, ?, ?)",
                                (d["deployment_id"], BASE_SEQ, d["criticality"],
                                 json.dumps(d["windows"])))
            for key, value in (("highest_day", "0"), ("history_floor", "0"),
                               ("accept_seq", "0"), ("base", ""), ("base_day", "-1")):
                self._set_meta(key, value)
            self.commit()
            self._read_meta()
            self._reload()
        except BaseException:
            self.rollback()
            raise

    def _read_meta(self):
        self.highest_day = self._meta_int("highest_day", 0)
        self.history_floor = self._meta_int("history_floor", 0)
        self.accept_seq = self._meta_int("accept_seq", 0)
        self.base_day = self._meta_int("base_day", -1)
        self._base_text = self._meta("base", "")

    # --- moments ----------------------------------------------------------------------

    def prepare(self):
        """The seq the request being run gets if accepted."""
        self.pending_seq = self.accept_seq + 1

    def accept(self, kind: str, day: int):
        """Record an accepted state-changing request at its moment."""
        seq = self.pending_seq
        self.db.execute("INSERT INTO events VALUES (?, ?, ?)", (seq, day, kind))
        self._set_meta("accept_seq", str(seq))
        self.accept_seq = seq
        if day > self.highest_day:
            self.highest_day = day
            self._set_meta("highest_day", str(day))
        self._touch()

    def cut_for(self, known: int) -> int:
        """Reading what was known: the seq of the first accepted request with `day` greater
        than `known`; events with a lower seq are what the service knew by then."""
        row = self.db.execute("SELECT MIN(seq) FROM events WHERE day>?", (known,)).fetchone()
        return int(row[0]) if row[0] is not None else self.accept_seq + 1

    def scan_floor(self) -> int:
        """After an import of an earlier stage's document, no scan may be dated before the
        day that document records as its highest."""
        return self.base_day if self.base_day >= 0 else 0

    # --- deployments and scans ------------------------------------------------------------

    def get_deployment(self, caller: str, deployment_id: str, query: dict | None = None) -> dict:
        if query and "known" in query:
            raise v.ValidationError("deployments do not take known")
        as_of = v.as_of_value(query or {}, self.highest_day, self.history_floor)
        row = self.deployment_row(deployment_id, as_of)
        if row is None:
            raise not_found("deployment")
        team = self.team_of(caller)
        if team is not None and row["team_id"] != team:
            raise not_found("deployment")
        return {"deployment": row}

    def post_scan(self, deployment_id: str, body: dict):
        clean = v.scan_body(body)
        dep = self._deployments.get(deployment_id)
        if dep is None:
            raise not_found("deployment")
        for entry in clean["packages"]:
            vkey = vs.key_text(entry["ecosystem"], entry["version"])
            if not self.db.execute(
                    "SELECT 1 FROM releases WHERE ecosystem=? AND package=? AND vkey=?",
                    (entry["ecosystem"], entry["package"], vkey)).fetchone():
                raise conflict("unknown_release",
                               f"{entry['ecosystem']} {entry['package']} {entry['version']} "
                               "has not been released")
        day, seq = clean["day"], self.pending_seq
        self.db.execute("INSERT INTO scans VALUES (?, ?, ?, ?)",
                        (deployment_id, seq, day, json.dumps(clean["packages"])))
        dep.add_scan(Scan(day, seq, clean["packages"]))
        latest = dep.latest()
        self.db.execute("UPDATE deployments SET running=?, last_scan_day=? WHERE deployment_id=?",
                        (json.dumps(latest.packages), dep.last_scan_day_at(END_OF_DAY),
                         deployment_id))
        return 200, {"deployment": dep.record()}

    def post_change(self, deployment_id: str, body: dict):
        clean = v.change_body(body)
        dep = self._deployments.get(deployment_id)
        if dep is None:
            raise not_found("deployment")
        criticality = clean.get("criticality", dep.criticality)
        windows = clean.get("windows", dep.windows)
        seq = self.pending_seq
        self.db.execute("UPDATE deployments SET criticality=?, windows=? WHERE deployment_id=?",
                        (criticality, json.dumps(windows), deployment_id))
        self.db.execute("INSERT INTO changes VALUES (?, ?, ?, ?, ?)",
                        (deployment_id, seq, clean["day"], clean.get("criticality"),
                         json.dumps(clean["windows"]) if "windows" in clean else None))
        self.db.execute("INSERT INTO settings VALUES (?, ?, ?, ?, ?)",
                        (deployment_id, seq, clean["day"], criticality, json.dumps(windows)))
        dep.criticality, dep.windows = criticality, windows
        dep.settings.append((clean["day"], seq, criticality, list(windows)))
        return 200, {"deployment": dep.record()}

    # --- releases and requirements ---------------------------------------------------------

    def post_release(self, body: dict):
        clean = v.release_body(body)
        vkey = vs.key_text(clean["ecosystem"], clean["version"])
        exists = self.db.execute(
            "SELECT 1 FROM releases WHERE ecosystem=? AND package=? AND vkey=?",
            (clean["ecosystem"], clean["package"], vkey)).fetchone()
        if exists:
            raise conflict("already_released", "this package and version are already released")
        self.db.execute("INSERT INTO releases VALUES (?, ?, ?, ?, ?, ?)",
                        (clean["ecosystem"], clean["package"], clean["version"], vkey,
                         clean["day"], json.dumps(clean["requires"])))
        return 201, {"release": clean}

    def requires_of(self, ecosystem: str, package: str, vkey: str) -> list[tuple]:
        """What the release of this exact version requires: [((eco, pkg), (lo, hi)), ...]
        with parsed range bounds. Cached: a release's requirements never change."""
        key = (ecosystem, package, vkey)
        found = self._req_cache.get(key)
        if found is None:
            row = self.db.execute(
                "SELECT requires FROM releases WHERE ecosystem=? AND package=? AND vkey=?",
                key).fetchone()
            found = []
            if row is not None:
                for entry in json.loads(row[0]):
                    lo, hi = entry["range"]["introduced"], entry["range"]["fixed"]
                    found.append(((ecosystem, entry["package"]),
                                  (None if lo is None else vs.order(ecosystem, lo),
                                   None if hi is None else vs.order(ecosystem, hi))))
            self._req_cache[key] = found
        return found

    def via_map(self, running: dict[tuple, tuple]) -> dict[tuple, list[str]]:
        """Top-level packages: for each running package (key -> order key), the top-level
        packages that reach it through requirements between running packages, as sorted names."""
        keys = sorted(running)
        edges = {}
        for key in keys:
            ecosystem, package = key
            needs = self.requires_of(ecosystem, package, vs.key_text(ecosystem, running[key]))
            edges[key] = [dep for dep, _ in needs if dep in running]
        required = {dep for found in edges.values() for dep in found}
        via: dict[tuple, set] = {key: set() for key in keys}
        for top in keys:
            if top in required:
                continue
            stack, seen = [top], set()
            while stack:
                key = stack.pop()
                if key in seen:
                    continue
                seen.add(key)
                via[key].add(top[1])
                stack.extend(edges[key])
        return {key: sorted(names) for key, names in via.items()}

    # --- advisories: publication, amendments, withdrawals, flags ----------------------------

    def _publish_revision(self, advisory: Advisory, seq: int, day: int, kind: str,
                          ranges: list | None, severity: int | None):
        parsed = None if ranges is None else v.parsed_ranges(ranges, advisory.ecosystem)
        self.db.execute("INSERT INTO revisions VALUES (?, ?, ?, ?, ?, ?)",
                        (advisory.advisory_id, seq, day, kind,
                         None if ranges is None else json.dumps(ranges), severity))
        advisory.revisions.append(Revision(day, seq, kind, ranges, parsed, severity))
        advisory._keys = None

    def post_advisory(self, body: dict):
        clean = v.advisory_body(body)
        if clean["advisory_id"] in self._advisories:
            raise conflict("already_exists", "this advisory_id already exists")
        advisory = Advisory((clean["advisory_id"], clean["ecosystem"], clean["package"],
                             clean["likelihood"], clean["day"], None, None, None, None,
                             None, None))
        self.db.execute(
            "INSERT INTO advisories VALUES (?, ?, ?, ?, ?, NULL, NULL, NULL, NULL, NULL, NULL)",
            (advisory.advisory_id, advisory.ecosystem, advisory.package, advisory.likelihood,
             advisory.published_day))
        self._advisories[advisory.advisory_id] = advisory
        self._by_package = None
        self._publish_revision(advisory, self.pending_seq, clean["day"], "publish",
                               clean["ranges"], clean["severity"])
        return 201, {"advisory": advisory.record()}

    def _advisory_for_change(self, advisory_id: str) -> Advisory:
        advisory = self._advisories.get(advisory_id)
        if advisory is None:
            raise not_found("advisory")
        return advisory

    @staticmethod
    def _ensure_open(advisory: Advisory):
        if advisory.withdrawn_day is not None:
            raise conflict("withdrawn", "this advisory is withdrawn")

    def refine_amendment(self, clean: dict, ids: dict) -> dict:
        """The body of an amendment, once its advisory is known to exist: the range bounds
        must be versions of its ecosystem, in its order (still 422, before stale_time)."""
        if "ranges" in clean:
            ecosystem = self._advisories[ids["advisory_id"]].ecosystem
            clean = {**clean, "ranges": v.check_ranges(clean["ranges"], ecosystem)}
        return clean

    def post_amendment(self, advisory_id: str, body: dict):
        clean = v.amendment_body(body)
        advisory = self._advisory_for_change(advisory_id)
        clean = self.refine_amendment(clean, {"advisory_id": advisory_id})
        self._ensure_open(advisory)
        ranges = clean.get("ranges")
        if ranges is None:
            ranges = [dict(r) for r in advisory.ranges()]
        severity = clean.get("severity")
        if severity is None:
            severity = advisory.severity()
        self.db.execute("UPDATE advisories SET amended_day=? WHERE advisory_id=?",
                        (clean["day"], advisory_id))
        self._publish_revision(advisory, self.pending_seq, clean["day"], "amend",
                               ranges, severity)
        advisory.amended_day = clean["day"]
        return 200, {"advisory": advisory.record()}

    def post_withdrawal(self, advisory_id: str, body: dict):
        clean = v.day_body(body)
        advisory = self._advisory_for_change(advisory_id)
        self._ensure_open(advisory)
        self.db.execute("UPDATE advisories SET withdrawn_day=?, withdrawn_seq=? "
                        "WHERE advisory_id=?", (clean["day"], self.pending_seq, advisory_id))
        self._publish_revision(advisory, self.pending_seq, clean["day"], "withdraw",
                               None, None)
        advisory.withdrawn_day, advisory.withdrawn_seq = clean["day"], self.pending_seq
        return 200, {"advisory": advisory.record()}

    def post_exploited(self, advisory_id: str, body: dict):
        clean = v.exploited_body(body)
        advisory = self._advisory_for_change(advisory_id)
        # Order among the three refusals: withdrawn, before_publication, already_exploited.
        self._ensure_open(advisory)
        since = clean.get("since", clean["day"])
        if since < advisory.published_day:
            raise conflict("before_publication",
                           "since is earlier than the advisory's published_day")
        if advisory.exploited_day is not None:
            raise conflict("already_exploited", "this advisory is already flagged exploited")
        self.db.execute("UPDATE advisories SET exploited_day=?, flag_day=?, flag_seq=? "
                        "WHERE advisory_id=?",
                        (since, clean["day"], self.pending_seq, advisory_id))
        advisory.exploited_day, advisory.flag_day, advisory.flag_seq = \
            since, clean["day"], self.pending_seq
        return 200, {"advisory": advisory.record()}

    def get_advisory(self, advisory_id: str) -> dict:
        return {"advisory": self._advisory_for_change(advisory_id).record()}

    # --- acceptances -----------------------------------------------------------------------

    def _pair_holds(self, dep: Deployment, advisory: Advisory, day: int) -> bool:
        """Whether (dep, advisory) is an open exposure at the end of `day`, as the service
        knows it now: rule 2 at that day (the pair's own timelines only, no fleet view)."""
        key = advisory.key
        base = dep.base if dep.base is not None and day >= dep.base.day else None
        current = dep.running_at(day, None)
        if current is None or key not in current.running:
            return False
        revision = advisory.at_day(day)
        if revision is None or not revision.covering \
                or not v.inside(current.running[key][1], revision.parsed):
            return False
        return self._opened_day(dep, advisory, key, day, dep.scans_up_to(day, None),
                                base, None) is not None

    def post_acceptance(self, body: dict, caller: str):
        clean = v.acceptance_body(body)
        dep = self._deployments.get(clean["deployment_id"])
        if dep is None:
            raise not_found("deployment")
        team = self.team_of(caller)
        if team is not None and dep.team_id != team:
            raise not_found("deployment")
        # open at the request's day, which is never below the highest accepted day
        advisory = self._advisories.get(clean["advisory_id"])
        if advisory is None or not self._pair_holds(dep, advisory, clean["day"]):
            raise conflict("not_exposed", "the deployment has no open exposure to the advisory")
        self.db.execute("INSERT INTO acceptances VALUES (?, ?, ?, ?, ?)",
                        (self.pending_seq, clean["day"], clean["deployment_id"],
                         clean["advisory_id"], clean["until"]))
        return 201, {"acceptance": {"deployment_id": clean["deployment_id"],
                                    "advisory_id": clean["advisory_id"],
                                    "from": clean["day"], "until": clean["until"]}}

    def _acceptances(self) -> list:
        """[(deployment_id, advisory_id, from, until, seq)] of every acceptance."""
        if self._acceptance_cache is None or self._acceptance_cache[0] != self._state_ver:
            self._acceptance_cache = (self._state_ver, self.db.execute(
                "SELECT deployment_id, advisory_id, day, until_day, seq FROM acceptances "
                "ORDER BY seq").fetchall())
        return self._acceptance_cache[1]

    # --- derived views -------------------------------------------------------------------------

    @staticmethod
    def _changes_over(key: tuple, scans: list, base: Base | None) -> list:
        """`_change_moments` over the scans a view at a cut keeps."""
        return _change_moments(key, scans, base)

    def _opened_day(self, dep: Deployment, advisory: Advisory, key: tuple, day: int,
                    scans: list, base: Base | None, cut: int | None = None,
                    changes: dict | None = None) -> int | None:
        """The day the contiguous hold of (dep, advisory) that holds at the end of `day`
        began: walk, in moment order, every moment that could change the pair — the scans
        that changed the package's version and the advisory's revisions — and take the day
        hold first holds after not holding. `changes` (a view at a cut) caches the walk of
        the cut's scans per package for the deployment."""
        if cut is None:
            moments = [(d, s, vkey, None) for d, s, vkey in dep.change_moments(key)
                       if d <= day]
        else:
            found = changes.get(key)
            if found is None:
                found = changes[key] = self._changes_over(key, scans, base)
            moments = [(d, s, vkey, None) for d, s, vkey in found if d <= day]
        keys = advisory.moment_keys()
        index = bisect.bisect_right(keys, (day, END_OF_DAY))
        for revision in advisory.revisions[:index]:
            if cut is None or revision.seq < cut:
                moments.append((revision.day, revision.seq, None, revision))
        moments.sort(key=lambda m: (m[0], m[1]))
        version = base.running[key][1] if base is not None and key in base.running else None
        state = advisory.at_moment(base.day, base.seq) if base is not None else None
        pair = (dep.deployment_id, advisory.advisory_id)
        holding = base is not None and pair in base.open
        opened = base.open.get(pair) if holding else None
        for moment_day, _, scanned, revision in moments:
            if revision is None:
                version = scanned
            else:
                state = revision
            holds = version is not None and state is not None and state.covering and \
                v.inside(version, state.parsed)
            if holds and not holding:
                opened = moment_day
            if not holds:
                opened = None
            holding = holds
        return opened if holding else None

    def rows_at(self, day: int, cut: int | None = None) -> list[dict]:
        """Exposure rows at the end of `day`, in spec section 9 order, as the service knew
        the day: now (cut None, late scans included) or at the cut (events with seq < cut)."""
        if cut is None:
            key = ("now", self._state_ver, day)
        elif cut > self.accept_seq:
            key = ("open", self._state_ver, day, cut)
        else:
            key = ("known", day, cut)
        found = self._views.get(key)
        if found is not None:
            self._views.move_to_end(key)
            return found
        rows = self._derive(day, cut)
        self._views[key] = rows
        while len(self._views) > VIEW_CACHE_SIZE:
            self._views.popitem(last=False)
        return rows

    def _derive(self, day: int, cut: int | None) -> list[dict]:
        revisions: dict[str, Revision] = {}
        accepted: dict[tuple, list] = {}
        for d, a, start, until, seq in self._acceptances():
            if cut is None or seq < cut:
                accepted.setdefault((d, a), []).append((start, until))
        rows = []
        for deployment_id in sorted(self._deployments):
            dep = self._deployments[deployment_id]
            scans = dep.scans_up_to(day, cut)
            base = dep.base if dep.base is not None and day >= dep.base.day else None
            if scans:
                current = scans[-1]
            elif base is not None:
                current = base
            else:
                continue
            if not current.running:
                continue
            via_map = current.via(self)
            changes = None if cut is None else {}
            for key, (text, vkey) in current.running.items():
                for advisory in self.advisories_for(key):
                    revision = revisions.get(advisory.advisory_id)
                    if revision is None:
                        revision = revisions[advisory.advisory_id] = advisory.at_day(day)
                    if revision is None or not revision.covering \
                            or not v.inside(vkey, revision.parsed):
                        continue
                    opened = self._opened_day(dep, advisory, key, day, scans, base, cut,
                                              changes)
                    if opened is None:
                        continue
                    fix_by = v.fix_by_day(opened, revision.severity)
                    exploited = advisory.exploited_day is not None and \
                        advisory.exploited_day <= day and \
                        (cut is None or advisory.flag_seq < cut)
                    until = None
                    for start, end in accepted.get((deployment_id, advisory.advisory_id), ()):
                        if start <= day <= end:
                            until = end if until is None else max(until, end)
                    rows.append({"deployment_id": deployment_id,
                                 "advisory_id": advisory.advisory_id,
                                 "ecosystem": key[0], "package": key[1], "version": text,
                                 "opened_day": opened, "fix_by": fix_by,
                                 "exploited": exploited,
                                 "overdue": day > fix_by and until is None,
                                 "via": via_map.get(key, []), "accepted_until": until})
        rows.sort(key=lambda r: (r["deployment_id"], r["advisory_id"]))
        return rows

    def live_rows(self, day: int | None = None) -> list:
        """The live view for the planner: rows open now, each with `accepted` on `day`.
        Acceptances are indexed by (deployment, advisory) so the pass is linear."""
        day = self.highest_day if day is None else day
        rows = self.rows_at(self.highest_day)
        covering: dict[tuple, bool] = {}
        for d, a, start, until, _ in self._acceptances():
            if start <= day <= until:
                covering[(d, a)] = True
        return [{"accepted": (r["deployment_id"], r["advisory_id"]) in covering, **r}
                for r in rows]

    # --- exposures list and summary -----------------------------------------------------------

    def list_exposures(self, caller: str, query: dict) -> dict:
        clean = v.exposures_query(query, self.highest_day, self.history_floor)
        team = self.team_of(caller)
        if "deployment_id" in clean:
            row = self.deployment_row(clean["deployment_id"])
            if row is None or (team is not None and row["team_id"] != team):
                raise not_found("deployment")
        as_of, known = clean.get("as_of"), clean.get("known")
        if known is not None:
            rows = self.rows_at(as_of, self.cut_for(known))
        elif as_of is not None and as_of < self.highest_day:
            rows = self.rows_at(as_of)
        else:
            rows = self.rows_at(self.highest_day)
        if team is not None:
            own = {d for d, dep in self._deployments.items() if dep.team_id == team}
            rows = [r for r in rows if r["deployment_id"] in own]
        if "deployment_id" in clean:
            rows = [r for r in rows if r["deployment_id"] == clean["deployment_id"]]
        if "ecosystem" in clean:
            rows = [r for r in rows if r["ecosystem"] == clean["ecosystem"]]
        if "after" in clean:
            rows = [r for r in rows if (r["deployment_id"], r["advisory_id"]) > clean["after"]]
        has_more = len(rows) > clean["limit"]
        return {"exposures": rows[:clean["limit"]], "has_more": has_more}

    def summary(self, query: dict | None = None) -> dict:
        clean = v.summary_query(query or {}, self.highest_day, self.history_floor)
        as_of, known = clean.get("as_of"), clean.get("known")
        live = as_of is None or (as_of == self.highest_day and known is None)
        if live:
            cache_key = (self._state_ver, self.highest_day)
            if self._summary_cache is not None and self._summary_cache[0] == cache_key:
                return self._summary_cache[1]
            day, rows = self.highest_day, self.rows_at(self.highest_day)
        elif known is not None:
            day, rows = as_of, self.rows_at(as_of, self.cut_for(known))
        else:
            day, rows = as_of, self.rows_at(as_of)
        risk = overdue = exploited_open = 0
        for row in rows:
            exploited_open += row["exploited"]
            overdue += row["overdue"]
            if row["accepted_until"] is not None:
                continue                     # accepted on the day read: weight 0
            criticality, _ = self._deployments[row["deployment_id"]].settings_at(day)
            severity = self._advisories[row["advisory_id"]].at_day(day).severity
            risk += criticality * severity * (10 if row["exploited"] else 1) * \
                (5 if day > row["fix_by"] else 1)
        result = {"day": day, "open_exposures": len(rows), "overdue": overdue,
                  "exploited_open": exploited_open, "risk": risk}
        if live:
            self._summary_cache = (cache_key, result)
        return result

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
        dep = self._deployments.get(clean["deployment_id"])
        if dep is None:
            raise not_found("deployment")
        team = self.team_of(caller)
        if team is not None and dep.team_id != team:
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
        self.db.execute("INSERT INTO token_events VALUES (?, ?, ?, ?)",
                        (self.pending_seq, caller, clean["token"], clean["day"]))
        answer = {"day": clean["day"]}
        if "team_id" in clean:
            answer["team_id"] = clean["team_id"]
        else:
            answer["role"] = clean["role"]
        return 200, {"token": answer}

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

    def _base_payload(self) -> tuple[list, list]:
        running = [[d, [dict(p) for p in dep.base.packages], dep.base.last_scan_day]
                   for d, dep in self._deployments.items() if dep.base is not None]
        opened = sorted([dep.deployment_id, a, o] for dep in self._deployments.values()
                        if dep.base is not None for (_, a), o in dep.base.open.items())
        return running, opened

    def export(self) -> str:
        """The full document as JSON text, serialized once; the checksum covers the exact
        payload text so an import can verify it by re-serializing deterministically."""
        db = self.db
        base_running, base_open = self._base_payload()
        payload = {
            "highest_day": self.highest_day,
            "history_floor": self.history_floor,
            "base_day": self.base_day,
            "accept_seq": self.accept_seq,
            "base_running": base_running,
            "base_open": base_open,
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
            "releases": [{"ecosystem": r[0], "package": r[1], "version": r[2], "day": r[3],
                          "requires": json.loads(r[4])}
                         for r in db.execute(
                             "SELECT ecosystem, package, version, day, requires FROM releases "
                             "ORDER BY ecosystem, package, version")],
            "advisories": [{**self._advisories[r[0]].record(),
                            "flag_day": self._advisories[r[0]].flag_day,
                            "flag_seq": self._advisories[r[0]].flag_seq,
                            "withdrawn_seq": self._advisories[r[0]].withdrawn_seq}
                           for r in db.execute(
                               "SELECT advisory_id FROM advisories ORDER BY advisory_id")],
            "revisions": [{"advisory_id": r[0], "seq": r[1], "day": r[2], "kind": r[3],
                           "ranges": json.loads(r[4]) if r[4] is not None else None,
                           "severity": r[5]} for r in db.execute(
                "SELECT advisory_id, seq, day, kind, ranges, severity FROM revisions "
                "ORDER BY advisory_id, seq")],
            "scans": [{"deployment_id": r[0], "seq": r[1], "day": r[2],
                       "packages": json.loads(r[3])} for r in db.execute(
                "SELECT deployment_id, seq, day, packages FROM scans "
                "ORDER BY deployment_id, seq")],
            "changes": [{"deployment_id": r[0], "seq": r[1], "day": r[2],
                         "criticality": r[3],
                         "windows": json.loads(r[4]) if r[4] is not None else None}
                        for r in db.execute("SELECT deployment_id, seq, day, criticality, "
                                            "windows FROM changes ORDER BY deployment_id, seq")],
            "settings": [{"deployment_id": r[0], "seq": r[1], "day": r[2],
                          "criticality": r[3], "windows": json.loads(r[4])}
                         for r in db.execute("SELECT deployment_id, seq, day, criticality, "
                                             "windows FROM settings "
                                             "ORDER BY deployment_id, seq")],
            "token_events": [{"seq": r[0], "caller": r[1], "token": r[2], "day": r[3]}
                             for r in db.execute("SELECT seq, caller, token, day "
                                                 "FROM token_events ORDER BY seq")],
            "acceptances": [{"seq": r[0], "day": r[1], "deployment_id": r[2],
                             "advisory_id": r[3], "until": r[4]} for r in db.execute(
                "SELECT seq, day, deployment_id, advisory_id, until_day FROM acceptances "
                "ORDER BY seq")],
            "plans": [{"day": r[0], "slots": r[1], "upgrades": json.loads(r[2])}
                      for r in db.execute("SELECT day, slots, upgrades FROM plans ORDER BY day")],
            "yanks": [{"ecosystem": r[0], "package": r[1], "version": r[2], "day": r[3]}
                      for r in db.execute("SELECT ecosystem, package, version, day FROM yanks "
                                          "ORDER BY ecosystem, package, version")],
            "freezes": [{"deployment_id": r[0], "from": r[1], "until": r[2], "day": r[3]}
                        for r in db.execute("SELECT deployment_id, from_day, until_day, day "
                                            "FROM freezes ORDER BY id")],
            "idempotency": [{"caller": r[0], "key": r[1], "path": r[2], "body": r[3],
                             "status": r[4], "response": r[5]}
                            for r in db.execute("SELECT caller, key, path, body, status, "
                                                "response FROM idem ORDER BY caller, key")],
            "events": [[r[0], r[1], r[2]] for r in db.execute(
                "SELECT seq, day, kind FROM events ORDER BY seq")],
        }
        payload_text = v.canonical(payload)
        checksum = hashlib.sha256(
            (payload_text + f"|{EXPORT_FORMAT}|{EXPORT_VERSION}").encode("utf-8")).hexdigest()
        return ('{"format":' + json.dumps(EXPORT_FORMAT) + ',"version":' +
                str(EXPORT_VERSION) + ',"payload":' + payload_text +
                ',"sha256":' + json.dumps(checksum) + '}')

    def import_document(self, document):
        payload = _validate_document(document)
        version = document["version"]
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
            for row in payload["releases"]:
                self.db.execute("INSERT INTO releases VALUES (?, ?, ?, ?, ?, ?)",
                                (row["ecosystem"], row["package"], row["version"],
                                 vs.key_text(row["ecosystem"], row["version"]), row["day"],
                                 json.dumps(row["requires"])))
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
                response = row["response"]
                self.db.execute("INSERT INTO idem VALUES (?, ?, ?, ?, ?, ?)",
                                (row["caller"], row["key"], row["path"], row["body"],
                                 row["status"], response if isinstance(response, str)
                                 else json.dumps(response)))
            self._set_meta("highest_day", str(payload["highest_day"]))
            if version < EXPORT_VERSION:
                self._import_foreign(payload, version)
            else:
                self._import_own(payload)
            self.commit()
            self._read_meta()
            self._reload()
        except BaseException:
            self.rollback()
            raise

    def _import_foreign(self, payload: dict, version: int):
        """A stage-1/2/3 document: its advisories were never revised, nothing was accepted,
        and the quarter continues from its highest day, which becomes the floor."""
        floor = payload["highest_day"]
        for row in payload["deployments"]:
            self.db.execute("INSERT INTO deployments VALUES (?, ?, ?, ?, ?, ?)",
                            (row["deployment_id"], row["team_id"], row["criticality"],
                             json.dumps(row["windows"]),
                             json.dumps(sorted(row["running"], key=_package_sort)),
                             row["last_scan_day"]))
        for row in payload["advisories"]:
            self.db.execute(
                "INSERT INTO advisories VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL)",
                (row["advisory_id"], row["ecosystem"], row["package"], row["likelihood"],
                 row["published_day"], row["exploited_day"], row["exploited_day"], BASE_SEQ))
            self.db.execute("INSERT INTO revisions VALUES (?, ?, ?, 'publish', ?, ?)",
                            (row["advisory_id"], BASE_SEQ, row["published_day"],
                             json.dumps(row["ranges"]), row["severity"]))
        # The document's own seqs (per deployment) become moments at or below BASE_SEQ,
        # below every seq the quarter will hand out next, keeping their order: s -> s - (max + 2).
        offset = 2 + max([row["seq"] for name in ("settings", "changes", "token_events")
                          for row in payload.get(name, [])], default=0)
        if version < 3:
            for row in payload["deployments"]:
                self.db.execute("INSERT INTO settings VALUES (?, ?, ?, ?, ?)",
                                (row["deployment_id"], BASE_SEQ, floor, row["criticality"],
                                 json.dumps(row["windows"])))
        else:
            for row in payload["settings"]:
                self.db.execute("INSERT INTO settings VALUES (?, ?, ?, ?, ?)",
                                (row["deployment_id"], row["seq"] - offset, row["day"],
                                 row["criticality"], json.dumps(row["windows"])))
            for row in payload["changes"]:
                self.db.execute("INSERT INTO changes VALUES (?, ?, ?, ?, ?)",
                                (row["deployment_id"], row["seq"] - offset, row["day"],
                                 row["criticality"],
                                 json.dumps(row["windows"]) if row["windows"] is not None
                                 else None))
        for row in payload["token_events"]:
            self.db.execute("INSERT INTO token_events VALUES (?, ?, ?, ?)",
                            (row["seq"] - offset, row["caller"], row["token"], row["day"]))
        running = [[row["deployment_id"], row["running"], row["last_scan_day"]]
                   for row in payload["deployments"]]
        opened = sorted([row["deployment_id"], row["advisory_id"], row["opened_day"]]
                        for row in payload["exposures"] if row["closed_day"] is None)
        self._set_meta("history_floor", str(floor))
        self._set_meta("base_day", str(floor))
        self._set_meta("accept_seq", "0")
        self._set_meta("base", json.dumps({"running": running, "open": opened}))

    def _import_own(self, payload: dict):
        for row in payload["deployments"]:
            self.db.execute("INSERT INTO deployments VALUES (?, ?, ?, ?, ?, ?)",
                            (row["deployment_id"], row["team_id"], row["criticality"],
                             json.dumps(row["windows"]), json.dumps(row["running"]),
                             row["last_scan_day"]))
        for row in payload["advisories"]:
            self.db.execute(
                "INSERT INTO advisories VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (row["advisory_id"], row["ecosystem"], row["package"], row["likelihood"],
                 row["published_day"], row["exploited_day"], row["flag_day"], row["flag_seq"],
                 row["amended_day"], row["withdrawn_day"], row["withdrawn_seq"]))
        for row in payload["revisions"]:
            self.db.execute("INSERT INTO revisions VALUES (?, ?, ?, ?, ?, ?)",
                            (row["advisory_id"], row["seq"], row["day"], row["kind"],
                             None if row["ranges"] is None else json.dumps(row["ranges"]),
                             row["severity"]))
        for row in payload["scans"]:
            self.db.execute("INSERT INTO scans VALUES (?, ?, ?, ?)",
                            (row["deployment_id"], row["seq"], row["day"],
                             json.dumps(row["packages"])))
        for row in payload["changes"]:
            self.db.execute("INSERT INTO changes VALUES (?, ?, ?, ?, ?)",
                            (row["deployment_id"], row["seq"], row["day"], row["criticality"],
                             json.dumps(row["windows"]) if row["windows"] is not None
                             else None))
        for row in payload["settings"]:
            self.db.execute("INSERT INTO settings VALUES (?, ?, ?, ?, ?)",
                            (row["deployment_id"], row["seq"], row["day"], row["criticality"],
                             json.dumps(row["windows"])))
        for row in payload["token_events"]:
            self.db.execute("INSERT INTO token_events VALUES (?, ?, ?, ?)",
                            (row["seq"], row["caller"], row["token"], row["day"]))
        for row in payload["acceptances"]:
            self.db.execute("INSERT INTO acceptances VALUES (?, ?, ?, ?, ?)",
                            (row["seq"], row["day"], row["deployment_id"], row["advisory_id"],
                             row["until"]))
        for row in payload["events"]:
            self.db.execute("INSERT INTO events VALUES (?, ?, ?)", tuple(row))
        self._set_meta("history_floor", str(payload["history_floor"]))
        self._set_meta("base_day", str(payload["base_day"]))
        self._set_meta("accept_seq", str(payload["accept_seq"]))
        self._set_meta("base", json.dumps({"running": payload["base_running"],
                                           "open": sorted(payload["base_open"])}))


# --- import validation -------------------------------------------------------------------------

def _check_seq(value):
    """A moment's seq: the acceptance counter (0 or more), or a base-state record's
    negative placeholder at or below BASE_SEQ."""
    if not v.is_int(value) or (value < 0 and value > BASE_SEQ):
        raise v.ValidationError(f"not a seq: {value!r}")
    return value


def _validate_document(document) -> dict:
    """Full schema validation of an import document; anything foreign is refused.
    Versions 1 (stage 1), 2 (stage 2), 3 (stage 3) and 4 (this stage) are accepted."""
    v.object_fields(document, {"format", "version", "payload", "sha256"}, what="document")
    version = document["version"]
    if document["format"] != EXPORT_FORMAT or version not in (1, 2, 3, EXPORT_VERSION) \
            or not isinstance(document["sha256"], str):
        raise v.ValidationError("not an exposure-state document")
    stage1 = version == 1
    own = version == EXPORT_VERSION
    payload = document["payload"]
    fields = {"highest_day", "callers", "token_history", "deployments", "releases",
              "advisories", "scans", "changes", "token_events", "exposures", "plans",
              "idempotency"}
    if not stage1:
        fields |= {"yanks", "freezes"}
    if version == 3:
        fields |= {"history_floor", "base_rows", "base_seq", "exposure_log", "settings"}
    if own:
        fields = {"highest_day", "history_floor", "base_day", "accept_seq", "base_running",
                  "base_open", "callers", "token_history", "deployments", "releases",
                  "advisories", "revisions", "scans", "changes", "settings", "token_events",
                  "acceptances", "plans", "yanks", "freezes", "idempotency", "events"}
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

    def package_entry(entry, what):
        v.object_fields(entry, {"package", "version"}, set() if stage1 else {"ecosystem"},
                        what=what)
        ecosystem = ecosystem_of(entry, what)
        v.check_name(entry["package"])
        v.check_version(entry["version"], ecosystem)
        entry["ecosystem"] = ecosystem
        return (ecosystem, entry["package"])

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
            pair = package_entry(entry, "running entry")
            if pair in seen:
                raise v.ValidationError("duplicate running package")
            seen.add(pair)
        if row["last_scan_day"] is not None:
            v.check_day(row["last_scan_day"])
        deployments[row["deployment_id"]] = row
    releases = set()
    for row in rows("releases"):
        optional = (set() if stage1 else {"ecosystem"}) | ({"requires"} if version >= 3 else set())
        v.object_fields(row, {"package", "version", "day"}, optional, what="release")
        ecosystem = ecosystem_of(row, "release")
        v.check_name(row["package"])
        v.check_version(row["version"], ecosystem)
        v.check_day(row["day"])
        row["ecosystem"] = ecosystem
        row["requires"] = v.check_requires(row.get("requires", []), ecosystem, row["package"])
        identity = (ecosystem, row["package"], vs.key_text(ecosystem, row["version"]))
        if identity in releases:
            raise v.ValidationError("duplicate release")
        releases.add(identity)
    advisories = {}
    for row in rows("advisories"):
        optional = set() if stage1 else {"ecosystem"}
        required = {"advisory_id", "package", "ranges", "severity", "likelihood",
                    "published_day", "exploited_day"}
        if own:
            required |= {"amended_day", "withdrawn_day", "flag_day", "flag_seq",
                         "withdrawn_seq"}
        v.object_fields(row, required, optional, what="advisory")
        ecosystem = ecosystem_of(row, "advisory")
        v.check_id(row["advisory_id"])
        v.check_name(row["package"])
        v.check_ranges(row["ranges"], ecosystem)
        v.check_int_range(row["severity"], 0, 100, "severity")
        v.check_int_range(row["likelihood"], 0, 1000, "likelihood")
        v.check_day(row["published_day"])
        for name in ("exploited_day", "amended_day", "withdrawn_day", "flag_day"):
            if row.get(name) is not None:
                v.check_day(row[name])
        for name in ("flag_seq", "withdrawn_seq"):
            if row.get(name) is not None:
                _check_seq(row[name])
        if own and (row["exploited_day"] is None) != (row.get("flag_day") is None):
            raise v.ValidationError("exploited_day and flag_day go together")
        if row["advisory_id"] in advisories:
            raise v.ValidationError("duplicate advisory")
        row["ecosystem"] = ecosystem
        advisories[row["advisory_id"]] = row
    if own:
        _validate_own(payload, deployments, advisories, rows)
    scan_seqs: dict[str, set] = {}
    for row in rows("scans"):
        v.object_fields(row, {"deployment_id", "seq", "day", "packages"}, what="scan")
        v.check_id(row["deployment_id"])
        _check_seq(row["seq"])                      # a moment: counter or base
        v.check_day(row["day"])
        if row["deployment_id"] not in deployments:
            raise v.ValidationError("scan of unknown deployment")
        seqs = scan_seqs.setdefault(row["deployment_id"], set())
        if row["seq"] in seqs:
            raise v.ValidationError("scan sequence broken")
        seqs.add(row["seq"])
        if not isinstance(row["packages"], list):
            raise v.ValidationError("scan packages must be a list")
        seen = set()
        for entry in row["packages"]:
            pair = package_entry(entry, "scan entry")
            if pair in seen:
                raise v.ValidationError("package listed twice in a scan")
            seen.add(pair)
    if not own:
        for deployment_id, seqs in scan_seqs.items():
            if seqs != set(range(len(seqs))):
                raise v.ValidationError("scan sequence broken")
    change_seqs: dict[str, set] = {}
    for row in rows("changes"):
        v.object_fields(row, {"deployment_id", "seq", "day", "criticality", "windows"},
                        what="change")
        v.check_id(row["deployment_id"])
        _check_seq(row["seq"])                      # a moment: counter or base
        v.check_day(row["day"])
        if row["deployment_id"] not in deployments:
            raise v.ValidationError("change of unknown deployment")
        seqs = change_seqs.setdefault(row["deployment_id"], set())
        if row["seq"] in seqs:
            raise v.ValidationError("change sequence broken")
        seqs.add(row["seq"])
        if row["criticality"] is not None:
            v.check_int_range(row["criticality"], 1, 5, "criticality")
        if row["windows"] is not None:
            v.check_windows(row["windows"])
        if row["criticality"] is None and row["windows"] is None:
            raise v.ValidationError("empty change")
    if not own:
        for seqs in change_seqs.values():
            if seqs != set(range(len(seqs))):
                raise v.ValidationError("change sequence broken")
    event_seqs = set()
    for row in rows("token_events"):
        v.object_fields(row, {"seq", "caller", "token", "day"}, what="token event")
        _check_seq(row["seq"])                      # a moment: counter or base
        v.check_day(row["day"])
        if row["seq"] in event_seqs or row["caller"] not in callers \
                or row["token"] not in history:
            raise v.ValidationError("bad token event")
        event_seqs.add(row["seq"])
    if not own and event_seqs != set(range(len(event_seqs))):
        raise v.ValidationError("token event sequence broken")
    open_pairs = set()
    for row in ([] if own else rows("exposures")):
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
            if upgrade["deployment_id"] not in deployments:
                raise v.ValidationError("upgrade of unknown deployment")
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
    if version == 3:
        _validate_history(payload)
    idem_keys = set()
    for row in rows("idempotency"):
        v.object_fields(row, {"caller", "key", "path", "body", "status", "response"},
                        what="idempotency record")
        v.check_token(row["caller"])
        v.check_token(row["key"])
        v.check_token(row["path"])
        v.check_token(row["body"])
        if not v.is_int(row["status"]) or not isinstance(row["response"], (dict, str)) \
                or (own and not isinstance(row["response"], str)):
            raise v.ValidationError("bad idempotency record")
        if (row["caller"], row["key"]) in idem_keys or row["caller"] not in callers:
            raise v.ValidationError("duplicate or foreign idempotency key")
        idem_keys.add((row["caller"], row["key"]))
    return payload


def _validate_history(payload):
    """The stage-3 history fields, checked for shape only: the quarter continues from the
    document's highest day and reads below it are refused, so the log is not replayed."""
    floor = v.check_day(payload["history_floor"])
    if floor > payload["highest_day"]:
        raise v.ValidationError("history floor above highest day")
    if not v.is_int(payload["base_seq"]) or payload["base_seq"] < 0:
        raise v.ValidationError("bad base_seq")
    if not isinstance(payload["base_rows"], list) or not isinstance(payload["exposure_log"], list):
        raise v.ValidationError("history must be lists")
    for row in payload["base_rows"]:
        v.object_fields(row, {"deployment_id", "advisory_id", "ecosystem", "package",
                              "version", "opened_day", "fix_by"}, what="base exposure")
        v.check_id(row["deployment_id"])
        v.check_id(row["advisory_id"])
    for row in payload["settings"]:
        v.object_fields(row, {"deployment_id", "seq", "day", "criticality", "windows"},
                        what="settings")
        v.check_id(row["deployment_id"])
        v.check_day(row["seq"])
        v.check_day(row["day"])
        v.check_int_range(row["criticality"], 1, 5, "criticality")
        v.check_windows(row["windows"])


def _validate_own(payload, deployments, advisories, rows):
    """The stage-4 fields: floor and base, revisions, acceptances, events."""
    floor = v.check_day(payload["history_floor"])
    if floor > payload["highest_day"]:
        raise v.ValidationError("history floor above highest day")
    base_day = payload["base_day"]
    if base_day != -1:
        v.check_day(base_day)
    if base_day >= 0 and base_day != floor:
        raise v.ValidationError("base day is not the floor")
    accept_seq = v.check_day(payload["accept_seq"])
    if not isinstance(payload["base_running"], list) or not isinstance(payload["base_open"], list):
        raise v.ValidationError("base must be lists")
    seen = set()
    for row in payload["base_running"]:
        if not (isinstance(row, list) and len(row) == 3):
            raise v.ValidationError("bad base running")
        v.check_id(row[0])
        if row[0] in seen or row[0] not in deployments:
            raise v.ValidationError("bad base running")
        seen.add(row[0])
        if not isinstance(row[1], list):
            raise v.ValidationError("base running must be a list")
        packages = set()
        for entry in row[1]:
            pair = (v.check_ecosystem(entry["ecosystem"]), v.check_name(entry["package"]))
            v.check_version(entry["version"], pair[0])
            if pair in packages:
                raise v.ValidationError("duplicate base running package")
            packages.add(pair)
        if row[2] is not None:
            v.check_day(row[2])
    for row in payload["base_open"]:
        if not (isinstance(row, list) and len(row) == 3):
            raise v.ValidationError("bad base open exposure")
        v.check_id(row[0])
        v.check_id(row[1])
        v.check_day(row[2])
        if row[0] not in seen or row[1] not in advisories:
            raise v.ValidationError("base open exposure references unknown record")
    revisions = set()
    for row in rows("revisions"):
        v.object_fields(row, {"advisory_id", "seq", "day", "kind", "ranges", "severity"},
                        what="revision")
        v.check_id(row["advisory_id"])
        _check_seq(row["seq"])
        v.check_day(row["day"])
        if row["advisory_id"] not in advisories or (row["advisory_id"], row["seq"]) in revisions:
            raise v.ValidationError("bad revision")
        revisions.add((row["advisory_id"], row["seq"]))
        advisory = advisories[row["advisory_id"]]
        if row["kind"] == "withdraw":
            if row["ranges"] is not None or row["severity"] is not None:
                raise v.ValidationError("a withdrawal carries neither ranges nor severity")
            if row["seq"] != advisory["withdrawn_seq"]:
                raise v.ValidationError("withdrawal seq does not match the advisory")
        elif row["kind"] in ("publish", "amend"):
            v.check_ranges(row["ranges"], advisory["ecosystem"])
            v.check_int_range(row["severity"], 0, 100, "severity")
        else:
            raise v.ValidationError(f"unknown revision kind: {row['kind']!r}")
    for advisory_id, advisory in advisories.items():
        kinds = [r["kind"] for r in payload["revisions"] if r["advisory_id"] == advisory_id]
        amendments = [r["day"] for r in payload["revisions"]
                      if r["advisory_id"] == advisory_id and r["kind"] == "amend"]
        if not kinds or kinds[0] != "publish" or "publish" in kinds[1:] \
                or ("withdraw" in kinds) != (advisory["withdrawn_day"] is not None) \
                or kinds.count("withdraw") > 1:
            raise v.ValidationError("revisions do not match the advisory")
        if advisory["amended_day"] != (max(amendments) if amendments else None):
            raise v.ValidationError("amended_day is not the day of the last amendment")
    pairs = set()
    for row in rows("acceptances"):
        v.object_fields(row, {"seq", "day", "deployment_id", "advisory_id", "until"},
                        what="acceptance")
        v.check_day(row["seq"])
        v.check_day(row["day"])
        v.check_id(row["deployment_id"])
        v.check_id(row["advisory_id"])
        v.check_day(row["until"])
        if row["until"] < row["day"] or row["seq"] in pairs \
                or row["deployment_id"] not in deployments \
                or row["advisory_id"] not in advisories:
            raise v.ValidationError("bad acceptance")
        pairs.add(row["seq"])
    seqs = set()
    event_days: dict[int, int] = {}
    for row in rows("events"):
        if not (isinstance(row, list) and len(row) == 3):
            raise v.ValidationError("bad event")
        v.check_day(row[0])
        v.check_day(row[1])
        v.check_token(row[2])
        if row[0] in seqs:
            raise v.ValidationError("duplicate event")
        seqs.add(row[0])
        event_days[row[0]] = row[1]
    if seqs and max(seqs) > accept_seq:
        raise v.ValidationError("event beyond the acceptance counter")

    def moment(seq, day, what):
        """A record's moment is the event of its acceptance: same seq, same day."""
        if seq < 0:
            return                                  # a base-state record: before the log
        if event_days.get(seq) != day:
            raise v.ValidationError(f"{what} without its event")

    for row in rows("scans"):
        moment(row["seq"], row["day"], "scan")
    for row in rows("changes") + rows("settings"):
        moment(row["seq"], row["day"], "change")
    for row in rows("token_events"):
        moment(row["seq"], row["day"], "token event")
    for row in rows("acceptances"):
        moment(row["seq"], row["day"], "acceptance")
    for row in payload["revisions"]:
        moment(row["seq"], row["day"], "revision")
    for advisory in advisories.values():
        if advisory["flag_seq"] is not None:
            moment(advisory["flag_seq"], advisory["flag_day"], "flag")
        if advisory["withdrawn_seq"] is not None:
            moment(advisory["withdrawn_seq"], advisory["withdrawn_day"], "withdrawal")
    setting_seqs: dict[str, set] = {}
    for row in rows("settings"):
        v.object_fields(row, {"deployment_id", "seq", "day", "criticality", "windows"},
                        what="settings")
        v.check_id(row["deployment_id"])
        v.check_day(row["day"])
        v.check_int_range(row["criticality"], 1, 5, "criticality")
        v.check_windows(row["windows"])
        if row["deployment_id"] not in deployments or not v.is_int(row["seq"]):
            raise v.ValidationError("bad settings")
        seqs_of = setting_seqs.setdefault(row["deployment_id"], set())
        if row["seq"] in seqs_of:
            raise v.ValidationError("settings sequence broken")
        seqs_of.add(row["seq"])
    if set(setting_seqs) != set(deployments):
        raise v.ValidationError("settings missing for a deployment")


