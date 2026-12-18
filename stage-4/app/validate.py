"""Strict parsing and validation for the Exposure stage-4 API (spec sections 3-9, 12,
stage 2: ecosystems, versions, yanks, freezes; stage 3: requires, as_of; stage 4:
amendments, `since`, acceptances, `known`)."""
from __future__ import annotations

import json
import re

from . import versions as vs

NAME_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")

BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))


class ValidationError(Exception):
    """A body, query or document failed validation: 422 validation_failed."""


def is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def check_ecosystem(value) -> str:
    if value not in vs.ECOSYSTEMS:
        raise ValidationError(f"not an ecosystem: {value!r}")
    return value


def ecosystem_of(body: dict) -> str:
    """The ecosystem a record names; absent means plain."""
    return check_ecosystem(body.get("ecosystem", "plain"))


def version_key(ecosystem: str, text) -> tuple:
    try:
        return vs.order(ecosystem, text)
    except ValueError as error:
        raise ValidationError(str(error)) from error


def check_version(text, ecosystem: str = "plain") -> str:
    version_key(ecosystem, text)
    return text


def check_name(text) -> str:
    if not isinstance(text, str) or not NAME_RE.fullmatch(text):
        raise ValidationError(f"not a package name: {text!r}")
    return text


def check_id(text) -> str:
    if not isinstance(text, str) or not ID_RE.fullmatch(text):
        raise ValidationError(f"not an id: {text!r}")
    return text


def check_token(text) -> str:
    if not isinstance(text, str) or not text:
        raise ValidationError("a token must be a non-empty string")
    return text


def check_day(value) -> int:
    if not is_int(value) or value < 0:
        raise ValidationError(f"not a day: {value!r}")
    return value


def check_int_range(value, low: int, high: int, what: str) -> int:
    if not is_int(value) or not low <= value <= high:
        raise ValidationError(f"{what} out of range: {value!r}")
    return value


def check_windows(value) -> list[int]:
    if not isinstance(value, list) or not value:
        raise ValidationError("windows must be a non-empty list")
    for one in value:
        if not is_int(one) or not 0 <= one <= 6:
            raise ValidationError(f"window out of range: {one!r}")
    if len(set(value)) != len(value):
        raise ValidationError("windows must be distinct")
    return list(value)


def _reject_constant(text):
    raise ValidationError(f"not JSON: {text}")


def _no_duplicates(pairs):
    seen = {}
    for key, value in pairs:
        if key in seen:
            raise ValidationError(f"duplicate key: {key!r}")
        seen[key] = value
    return seen


def parse_json(raw: bytes):
    """Strict JSON: duplicate keys anywhere and non-JSON constants are refused."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ValidationError("body is not UTF-8") from error
    try:
        return json.loads(text, object_pairs_hook=_no_duplicates,
                          parse_constant=_reject_constant)
    except (ValueError, RecursionError) as error:
        raise ValidationError(f"malformed JSON: {error}") from error


def canonical(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def object_fields(body, required: set[str], optional: set[str] = frozenset(),
                  what: str = "body") -> dict:
    if not isinstance(body, dict):
        raise ValidationError(f"{what} must be an object")
    allowed = required | set(optional)
    unknown = set(body) - allowed
    if unknown:
        raise ValidationError(f"unknown field in {what}: {sorted(unknown)[0]!r}")
    missing = required - set(body)
    if missing:
        raise ValidationError(f"missing field in {what}: {sorted(missing)[0]!r}")
    return body


def check_range_entry(entry, ecosystem: str | None) -> dict:
    """A range: both bounds may be null; with an ecosystem, both are its versions and
    `introduced` is older than `fixed`."""
    object_fields(entry, {"introduced", "fixed"}, what="range")
    introduced, fixed = entry["introduced"], entry["fixed"]
    if ecosystem is None:
        for bound in (introduced, fixed):
            if bound is not None and not isinstance(bound, str):
                raise ValidationError("a range bound is a version or null")
        return {"introduced": introduced, "fixed": fixed}
    if introduced is not None:
        check_version(introduced, ecosystem)
    if fixed is not None:
        check_version(fixed, ecosystem)
    if introduced is not None and fixed is not None:
        if version_key(ecosystem, introduced) >= version_key(ecosystem, fixed):
            raise ValidationError("introduced must be older than fixed")
    return {"introduced": introduced, "fixed": fixed}


def check_ranges(value, ecosystem: str = "plain") -> list[dict]:
    if not isinstance(value, list) or not 1 <= len(value) <= 10:
        raise ValidationError("ranges must hold 1 to 10 ranges")
    return [check_range_entry(entry, ecosystem) for entry in value]


def fix_by_day(opened_day: int, severity: int) -> int:
    return opened_day + next(days for floor, days in BANDS if severity >= floor)


def inside(at: tuple, ranges) -> bool:
    """Whether a parsed version lies inside parsed ranges [(introduced, fixed), ...]."""
    return any((introduced is None or at >= introduced)
               and (fixed is None or at < fixed)
               for introduced, fixed in ranges)


def parsed_ranges(ranges: list[dict], ecosystem: str = "plain") -> list[tuple]:
    return [(None if r["introduced"] is None else version_key(ecosystem, r["introduced"]),
             None if r["fixed"] is None else version_key(ecosystem, r["fixed"]))
            for r in ranges]


def package_entry(entry, what: str = "package entry") -> dict:
    """A {ecosystem?, package, version} record: a release, a scan entry, an upgrade."""
    object_fields(entry, {"package", "version"}, {"ecosystem"}, what=what)
    ecosystem = ecosystem_of(entry)
    return {"ecosystem": ecosystem, "package": check_name(entry["package"]),
            "version": check_version(entry["version"], ecosystem)}


# --- endpoint bodies ---------------------------------------------------------------------

def reset_body(body) -> dict:
    object_fields(body, {"teams", "deployments", "feed_token", "scanner_token", "ops_token"},
                  what="reset")
    teams, deployments = body["teams"], body["deployments"]
    if not isinstance(teams, list) or not isinstance(deployments, list):
        raise ValidationError("teams and deployments must be lists")
    seen_ids, seen_tokens, team_ids = set(), set(), set()
    clean_teams = []
    for team in teams:
        object_fields(team, {"team_id", "token"}, what="team")
        team_id = check_id(team["team_id"])
        token = check_token(team["token"])
        if team_id in seen_ids:
            raise ValidationError(f"duplicate team_id: {team_id!r}")
        if token in seen_tokens:
            raise ValidationError("tokens must be unique")
        seen_ids.add(team_id)
        seen_tokens.add(token)
        team_ids.add(team_id)
        clean_teams.append({"team_id": team_id, "token": token})
    for role in ("feed_token", "scanner_token", "ops_token"):
        token = check_token(body[role])
        if token in seen_tokens:
            raise ValidationError("tokens must be unique")
        seen_tokens.add(token)
    seen_deployments, clean_deployments = set(), []
    for deployment in deployments:
        object_fields(deployment, {"deployment_id", "team_id", "criticality", "windows"},
                      what="deployment")
        deployment_id = check_id(deployment["deployment_id"])
        team_id = check_id(deployment["team_id"])
        if deployment_id in seen_deployments:
            raise ValidationError(f"duplicate deployment_id: {deployment_id!r}")
        if team_id not in team_ids:
            raise ValidationError(f"unknown team: {team_id!r}")
        criticality = check_int_range(deployment["criticality"], 1, 5, "criticality")
        windows = check_windows(deployment["windows"])
        seen_deployments.add(deployment_id)
        clean_deployments.append({"deployment_id": deployment_id, "team_id": team_id,
                                  "criticality": criticality, "windows": windows})
    return {"teams": clean_teams, "deployments": clean_deployments,
            "feed_token": body["feed_token"], "scanner_token": body["scanner_token"],
            "ops_token": body["ops_token"]}


def check_requires(value, ecosystem: str, own_package: str) -> list[dict]:
    """Stage 3 Requirements: up to 10 entries naming another package of the same
    ecosystem, at most once per release; the named package need not have a release."""
    if not isinstance(value, list) or len(value) > 10:
        raise ValidationError("requires must be a list of at most 10 requirements")
    seen, clean = set(), []
    for entry in value:
        object_fields(entry, {"package", "range"}, what="requirement")
        package = check_name(entry["package"])
        if package == own_package:
            raise ValidationError("a requirement must name another package")
        if package in seen:
            raise ValidationError(f"package required twice: {package!r}")
        seen.add(package)
        clean.append({"package": package,
                      "range": check_range_entry(entry["range"], ecosystem)})
    return clean


def release_body(body) -> dict:
    object_fields(body, {"package", "version", "day"}, {"ecosystem", "requires"})
    ecosystem = ecosystem_of(body)
    package = check_name(body["package"])
    requires = check_requires(body.get("requires", []), ecosystem, package)
    return {"ecosystem": ecosystem, "package": package,
            "version": check_version(body["version"], ecosystem),
            "day": check_day(body["day"]), "requires": requires}


def advisory_body(body) -> dict:
    object_fields(body, {"advisory_id", "package", "ranges", "severity", "likelihood", "day"},
                  {"ecosystem"})
    ecosystem = ecosystem_of(body)
    return {"advisory_id": check_id(body["advisory_id"]), "ecosystem": ecosystem,
            "package": check_name(body["package"]),
            "ranges": check_ranges(body["ranges"], ecosystem),
            "severity": check_int_range(body["severity"], 0, 100, "severity"),
            "likelihood": check_int_range(body["likelihood"], 0, 1000, "likelihood"),
            "day": check_day(body["day"])}


def day_body(body) -> dict:
    object_fields(body, {"day"})
    return {"day": check_day(body["day"])}


def amendment_body(body) -> dict:
    """Stage 4 Amendments: `day` and at least one of `ranges` and `severity`, each as in
    section 7. The ranges are checked against the advisory's ecosystem by the store, once
    the path's advisory is known to exist."""
    object_fields(body, {"day"}, {"ranges", "severity"})
    if "ranges" not in body and "severity" not in body:
        raise ValidationError("an amendment carries ranges or severity")
    clean = {"day": check_day(body["day"])}
    if "ranges" in body:
        if not isinstance(body["ranges"], list) or not 1 <= len(body["ranges"]) <= 10:
            raise ValidationError("ranges must hold 1 to 10 ranges")
        clean["ranges"] = [check_range_entry(entry, None) for entry in body["ranges"]]
    if "severity" in body:
        clean["severity"] = check_int_range(body["severity"], 0, 100, "severity")
    return clean


def exploited_body(body) -> dict:
    """Stage 4 Exploits found late: `day`, and optionally `since`, an integer from 0 to
    the flag's day."""
    object_fields(body, {"day"}, {"since"})
    day = check_day(body["day"])
    clean = {"day": day}
    if "since" in body:
        since = body["since"]
        if not is_int(since) or not 0 <= since <= day:
            raise ValidationError(f"since must be an integer from 0 to {day}: {since!r}")
        clean["since"] = since
    return clean


def acceptance_body(body) -> dict:
    """Stage 4 Accepted risk: `until` is a day at least `day`."""
    object_fields(body, {"deployment_id", "advisory_id", "until", "day"})
    day = check_day(body["day"])
    until = check_day(body["until"])
    if until < day:
        raise ValidationError("until must be at least day")
    return {"deployment_id": check_id(body["deployment_id"]),
            "advisory_id": check_id(body["advisory_id"]), "until": until, "day": day}


def scan_body(body) -> dict:
    object_fields(body, {"day", "packages"})
    packages = body["packages"]
    if not isinstance(packages, list):
        raise ValidationError("packages must be a list")
    seen, clean = set(), []
    for entry in packages:
        clean_entry = package_entry(entry)
        pair = (clean_entry["ecosystem"], clean_entry["package"])
        if pair in seen:
            raise ValidationError(f"package listed twice: {pair!r}")
        seen.add(pair)
        clean.append(clean_entry)
    clean.sort(key=lambda p: (p["ecosystem"], p["package"]))
    return {"day": check_day(body["day"]), "packages": clean}


def change_body(body) -> dict:
    object_fields(body, {"day"}, {"criticality", "windows"})
    if "criticality" not in body and "windows" not in body:
        raise ValidationError("a change needs criticality or windows")
    clean = {"day": check_day(body["day"])}
    if "criticality" in body:
        clean["criticality"] = check_int_range(body["criticality"], 1, 5, "criticality")
    if "windows" in body:
        clean["windows"] = check_windows(body["windows"])
    return clean


def token_body(body) -> dict:
    object_fields(body, {"token", "day"}, {"role", "team_id"})
    if ("role" in body) == ("team_id" in body):
        raise ValidationError("name exactly one of role or team_id")
    clean = {"token": check_token(body["token"]), "day": check_day(body["day"])}
    if "role" in body:
        if body["role"] not in ("feed", "scanner"):
            raise ValidationError("role must be feed or scanner")
        clean["role"] = body["role"]
    else:
        clean["team_id"] = check_id(body["team_id"])
    return clean


def plan_body(body) -> dict:
    object_fields(body, {"day", "slots"})
    return {"day": check_day(body["day"]),
            "slots": check_int_range(body["slots"], 0, 1000, "slots")}


def yank_body(body) -> dict:
    object_fields(body, {"package", "version", "day"}, {"ecosystem"})
    ecosystem = ecosystem_of(body)
    return {"ecosystem": ecosystem, "package": check_name(body["package"]),
            "version": check_version(body["version"], ecosystem), "day": check_day(body["day"])}


def freeze_body(body) -> dict:
    object_fields(body, {"deployment_id", "from", "until", "day"})
    day = check_day(body["day"])
    start = check_day(body["from"])
    until = check_day(body["until"])
    if start < day:
        raise ValidationError("from must be at least day")
    if until < start:
        raise ValidationError("until must be at least from")
    return {"deployment_id": check_id(body["deployment_id"]), "from": start,
            "until": until, "day": day}


def as_of_value(params: dict, highest_day: int, history_floor: int) -> int | None:
    """Stage 3 Reading the past: as_of is a day from 0 to the highest accepted day, and
    after an import of an earlier stage's document at least the day that document
    recorded. Anything else is 422 validation_failed."""
    if "as_of" not in params:
        return None
    text = params["as_of"]
    if not re.fullmatch(r"[0-9]+", text):
        raise ValidationError(f"not an as_of day: {text!r}")
    day = int(text)
    if day > highest_day or day < history_floor:
        raise ValidationError(f"as_of out of range: {text!r}")
    return day


def known_value(params: dict, as_of: int | None, highest_day: int, history_floor: int) -> int | None:
    """Stage 4 Reading what was known: `known` comes with `as_of` and is a day from
    `as_of` up to the highest accepted day (and at least the import floor). Checked
    after `as_of`; anything else is 422 validation_failed."""
    if "known" not in params:
        return None
    if as_of is None:
        raise ValidationError("known is given only together with as_of")
    text = params["known"]
    if not re.fullmatch(r"[0-9]+", text):
        raise ValidationError(f"not a known day: {text!r}")
    known = int(text)
    if known > highest_day or known < history_floor:
        raise ValidationError(f"known out of range: {text!r}")
    if known < as_of:
        raise ValidationError(f"known is earlier than as_of: {text!r}")
    return known


def summary_query(params: dict, highest_day: int, history_floor: int) -> dict:
    """GET /summary: `as_of`, then `known` (stage 4)."""
    clean = {}
    as_of = as_of_value(params, highest_day, history_floor)
    if as_of is not None:
        clean["as_of"] = as_of
    known = known_value(params, as_of, highest_day, history_floor)
    if known is not None:
        clean["known"] = known
    return clean


def exposures_query(params: dict, highest_day: int = 0, history_floor: int = 0) -> dict:
    """Validate GET /exposures query parameters (spec section 9, stage 2 ecosystems,
    stage 3 as_of, stage 4 known: limit, after, as_of, known, in that order)."""
    unknown = set(params) - {"deployment_id", "limit", "after", "ecosystem", "as_of", "known"}
    if unknown:
        raise ValidationError(f"unknown query parameter: {sorted(unknown)[0]!r}")
    clean = {}
    if "limit" in params:
        text = params["limit"]
        if not re.fullmatch(r"[0-9]+", text):
            raise ValidationError(f"not a limit: {text!r}")
        limit = int(text)
        if not 1 <= limit <= 500:
            raise ValidationError("limit out of range")
        clean["limit"] = limit
    else:
        clean["limit"] = 100
    if "after" in params:
        parts = params["after"].split("/")
        if len(parts) != 2 or not all(ID_RE.fullmatch(part) for part in parts):
            raise ValidationError("after must be two ids joined by '/'")
        clean["after"] = (parts[0], parts[1])
    as_of = as_of_value(params, highest_day, history_floor)
    if as_of is not None:
        clean["as_of"] = as_of
    known = known_value(params, as_of, highest_day, history_floor)
    if known is not None:
        clean["known"] = known
    if "deployment_id" in params:
        clean["deployment_id"] = params["deployment_id"]
    if "ecosystem" in params:
        clean["ecosystem"] = check_ecosystem(params["ecosystem"])
    return clean
