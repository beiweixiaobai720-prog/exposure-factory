"""Upgrade planning (spec sections 1, 10, 11, 14).

`baseline` is the section-14 starting policy, kept for benchmarking. `smart` is the
service's policy: it scores each (deployment, package) upgrade by the expected future
weight of every exposure it closes minus any it would open, picks the target version that
maximizes that score (newest on ties, which also pre-empts future advisories), and spends
spare slots on safe pre-emptive upgrades. Both policies honour rules 3 and 4 of section 1:
only windowed deployments, only running packages, only released newer versions, at most
`slots` upgrades, at most one per deployment and package, and slots are always filled
while any allowed upgrade would still close an open exposure.
"""
from __future__ import annotations

import json
import math

from . import validate as v

HORIZON = 60          # days of future loss an upgrade is assumed to save
EXPLOIT_DECAY = 10.0  # mean days from publication to exploitation


def _gather(store, day: int):
    """Everything a planner needs, as plain Python with parsed versions."""
    deployments = {}
    for deployment_id, team_id, criticality, windows, running, _ in store.db.execute(
            "SELECT deployment_id, team_id, criticality, windows, running, last_scan_day "
            "FROM deployments"):
        if day % 7 in json.loads(windows):
            deployments[deployment_id] = {
                "criticality": criticality,
                "running": {p["package"]: v.version_tuple(p["version"])
                            for p in json.loads(running)}}
    advisories = {}
    by_package: dict[str, list] = {}
    for advisory_id, package, ranges, severity, likelihood, published, exploited in \
            store.db.execute("SELECT advisory_id, package, ranges, severity, likelihood, "
                             "published_day, exploited_day FROM advisories"):
        advisory = {"id": advisory_id, "package": package,
                    "ranges": v.parsed_ranges(json.loads(ranges)), "severity": severity,
                    "likelihood": likelihood, "published_day": published,
                    "exploited_day": exploited}
        advisories[advisory_id] = advisory
        by_package.setdefault(package, []).append(advisory)
    releases: dict[str, list] = {}
    release_text: dict[tuple, str] = {}
    for package, version in store.db.execute("SELECT package, version FROM releases"):
        parsed = v.version_tuple(version)
        releases.setdefault(package, []).append(parsed)
        release_text[(package, parsed)] = version
    for versions in releases.values():
        versions.sort()
    exposures = []
    for deployment_id, advisory_id, package, version, opened, fix_by in store.db.execute(
            "SELECT deployment_id, advisory_id, package, version, opened_day, fix_by "
            "FROM exposures WHERE closed_day IS NULL"):
        if deployment_id in deployments:
            exposures.append({"deployment_id": deployment_id, "advisory_id": advisory_id,
                              "package": package, "version": v.version_tuple(version),
                              "opened_day": opened, "fix_by": fix_by,
                              "advisory": advisories[advisory_id]})
    return deployments, advisories, by_package, releases, release_text, exposures


def _current_weight(criticality: int, advisory: dict, day: int, fix_by: int) -> int:
    exploited = advisory["exploited_day"] is not None and advisory["exploited_day"] <= day
    return criticality * advisory["severity"] * (10 if exploited else 1) \
        * (5 if day > fix_by else 1)


def _expected_weight(criticality: int, advisory: dict, day: int, fix_by: int) -> float:
    """Weight an open exposure is expected to carry on an average future day.

    Exploitation and overdue only ever raise the weight, so an upgrade that closes an
    exposure saves at least its current weight every remaining day; the factors below
    estimate the escalations still to come.
    """
    if advisory["exploited_day"] is not None and advisory["exploited_day"] <= day:
        exploit_factor = 10.0
    else:
        pending = (advisory["likelihood"] / 1000.0) * math.exp(
            -max(0, day - advisory["published_day"]) / EXPLOIT_DECAY)
        exploit_factor = 1.0 + 9.0 * pending
    if day > fix_by:
        overdue_factor = 5.0
    else:
        grace = fix_by - day
        overdue_factor = (min(HORIZON, grace) + 5.0 * max(0, HORIZON - grace)) / HORIZON
    return criticality * advisory["severity"] * exploit_factor * overdue_factor


def plan_upgrades(store, day: int, slots: int, policy: str) -> list[dict]:
    if slots <= 0:
        return []
    deployments, advisories, by_package, releases, release_text, exposures = \
        _gather(store, day)
    if policy == "baseline":
        return _baseline(deployments, by_package, releases, release_text, exposures, day, slots)
    return _smart(deployments, advisories, by_package, releases, release_text, exposures,
                  day, slots)


def _closing_targets(releases, package, running, advisory):
    return [t for t in releases.get(package, ())
            if t > running and not v.inside(t, advisory["ranges"])]


def _baseline(deployments, by_package, releases, release_text, exposures, day, slots):
    """The section-14 starting policy, verbatim."""
    ranked = []
    for exposure in exposures:
        deployment = deployments[exposure["deployment_id"]]
        running = deployment["running"].get(exposure["package"])
        if running is None:
            continue
        if _closing_targets(releases, exposure["package"], running, exposure["advisory"]):
            weight = _current_weight(deployment["criticality"], exposure["advisory"],
                                     day, exposure["fix_by"])
            ranked.append((-weight, exposure["deployment_id"], exposure["advisory_id"],
                           exposure))
    ranked.sort(key=lambda row: row[:3])
    done, upgrades = set(), []
    for _, deployment_id, _, exposure in ranked:
        package = exposure["package"]
        if (deployment_id, package) in done:
            continue
        running = deployments[deployment_id]["running"][package]
        target = _closing_targets(releases, package, running, exposure["advisory"])[0]
        upgrades.append({"deployment_id": deployment_id, "package": package,
                         "version": release_text[(package, target)]})
        done.add((deployment_id, package))
        if len(upgrades) >= slots:
            break
    return upgrades


def _smart(deployments, advisories, by_package, releases, release_text, exposures, day, slots):
    by_pair: dict[tuple, list] = {}
    open_ids: dict[str, set] = {}
    for exposure in exposures:
        by_pair.setdefault((exposure["deployment_id"], exposure["package"]), []).append(exposure)
        open_ids.setdefault(exposure["deployment_id"], set()).add(exposure["advisory_id"])

    candidates = []
    for (deployment_id, package), group in by_pair.items():
        deployment = deployments[deployment_id]
        running = deployment["running"].get(package)
        if running is None:
            continue
        criticality = deployment["criticality"]
        package_advisories = by_package.get(package, ())
        best = None
        for target in releases.get(package, ()):
            if target <= running:
                continue
            closed = [e for e in group if not v.inside(target, e["advisory"]["ranges"])]
            if not closed:
                continue
            gain = sum(_expected_weight(criticality, e["advisory"], day, e["fix_by"])
                       for e in closed)
            loss = 0.0
            for advisory in package_advisories:
                if advisory["id"] not in open_ids.get(deployment_id, ()) \
                        and v.inside(target, advisory["ranges"]) \
                        and not v.inside(running, advisory["ranges"]):
                    loss += _expected_weight(criticality, advisory, day,
                                             v.fix_by_day(day, advisory["severity"]))
            score = gain - loss
            if best is None or (score, target) > (best[0], best[1]):
                best = (score, target)
        if best is not None:
            candidates.append((-best[0], deployment_id, package, best[1]))
    candidates.sort()
    done, upgrades = set(), []
    for _, deployment_id, package, target in candidates:
        upgrades.append({"deployment_id": deployment_id, "package": package,
                         "version": release_text[(package, target)]})
        done.add((deployment_id, package))
        if len(upgrades) >= slots:
            return upgrades

    # Spare slots: safe pre-emptive upgrades to the newest release that opens no exposure.
    spare = []
    for deployment_id, deployment in deployments.items():
        for package, running in deployment["running"].items():
            if (deployment_id, package) in done:
                continue
            package_advisories = by_package.get(package, ())
            safe = [t for t in releases.get(package, ()) if t > running and not any(
                v.inside(t, a["ranges"]) and not v.inside(running, a["ranges"])
                for a in package_advisories)]
            if not safe:
                continue
            score = deployment["criticality"] * (1.0 + 0.25 * len(package_advisories))
            spare.append((-score, deployment_id, package, safe[-1]))
    spare.sort()
    for _, deployment_id, package, target in spare:
        upgrades.append({"deployment_id": deployment_id, "package": package,
                         "version": release_text[(package, target)]})
        if len(upgrades) >= slots:
            break
    return upgrades
