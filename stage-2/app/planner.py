"""Upgrade planning (spec sections 1, 10, 11, 14 and stage 2: shared slots, yanks, freezes).

`baseline` is the stage-2 starting policy, kept for benchmarking. `smart` is the service's
policy:

* Every (deployment, package) upgrade is scored by the expected future weight of the
  exposures it closes minus any it would open, per target version.
* Upgrades of one non-plain package to one version share a slot, so candidates for those
  packages are consolidated into (package, target) groups scored by the sum of their
  members' gains; a group costs one slot however many deployments join it.
* Groups and plain upgrades are taken greedily by gain. When a group is taken, every other
  deployment that gains from the same target joins it for free (the slot is already paid).
* Spare slots first satisfy rule 4 (any further upgrade that closes an open exposure, even
  a net-negative one, preferring targets whose slot is already paid), then go to safe
  pre-emptive upgrades that open no exposure.

Both policies honour rules 3 and 4 of section 1: only windowed, unfrozen deployments, only
running packages, only released newer non-yanked versions, at most `slots` slots, at most
one upgrade per deployment and package, and slots are always filled while any allowed
upgrade would still close an open exposure.
"""
from __future__ import annotations

import json
import math

from . import validate as v
from . import versions as vs

HORIZON = 60          # days of future loss an upgrade is assumed to save
EXPLOIT_DECAY = 10.0  # mean days from publication to exploitation


def _gather(store, day: int):
    """Everything a planner needs, as plain Python with parsed version keys."""
    frozen = {row[0] for row in store.db.execute(
        "SELECT DISTINCT deployment_id FROM freezes WHERE from_day<=? AND until_day>=?",
        (day, day))}
    deployments = {}
    for deployment_id, criticality, windows, running in store.db.execute(
            "SELECT deployment_id, criticality, windows, running FROM deployments"):
        if day % 7 in json.loads(windows) and deployment_id not in frozen:
            deployments[deployment_id] = {
                "criticality": criticality,
                "running": {(p["ecosystem"], p["package"]):
                            vs.order(p["ecosystem"], p["version"])
                            for p in json.loads(running)}}
    advisories = {}
    by_package: dict[tuple, list] = {}
    for advisory_id, ecosystem, package, ranges, severity, likelihood, published, exploited \
            in store.db.execute("SELECT advisory_id, ecosystem, package, ranges, severity, "
                                "likelihood, published_day, exploited_day FROM advisories"):
        advisory = {"id": advisory_id, "ecosystem": ecosystem, "package": package,
                    "ranges": v.parsed_ranges(json.loads(ranges), ecosystem),
                    "severity": severity, "likelihood": likelihood,
                    "published_day": published, "exploited_day": exploited}
        advisories[advisory_id] = advisory
        by_package.setdefault((ecosystem, package), []).append(advisory)
    yanked = {(eco, pkg, vs.order(eco, version)) for eco, pkg, version in store.db.execute(
        "SELECT ecosystem, package, version FROM yanks")}
    releases: dict[tuple, list] = {}
    release_text: dict[tuple, str] = {}
    for ecosystem, package, version in store.db.execute(
            "SELECT ecosystem, package, version FROM releases"):
        key = vs.order(ecosystem, version)
        if (ecosystem, package, key) in yanked:
            continue
        releases.setdefault((ecosystem, package), []).append(key)
        release_text[(ecosystem, package, key)] = version
    for versions in releases.values():
        versions.sort()
    groups: dict[tuple, list] = {}
    for deployment_id, advisory_id, ecosystem, package, version, fix_by in store.db.execute(
            "SELECT deployment_id, advisory_id, ecosystem, package, version, fix_by "
            "FROM exposures WHERE closed_day IS NULL"):
        if deployment_id in deployments:
            groups.setdefault((deployment_id, ecosystem, package), []).append(
                {"advisory": advisories[advisory_id], "fix_by": fix_by,
                 "version": vs.order(ecosystem, version)})
    return deployments, by_package, releases, release_text, groups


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


def _bits(mask: int):
    while mask:
        low = mask & -mask
        yield low.bit_length() - 1
        mask ^= low


class _PackageIndex:
    """Per-package advisory bitmasks: which advisories a version key lies inside."""

    def __init__(self, advisories: list):
        self.advisories = advisories
        self.index = {a["id"]: i for i, a in enumerate(advisories)}
        self.masks: dict[tuple, int] = {}

    def mask(self, key: tuple) -> int:
        found = self.masks.get(key)
        if found is None:
            found = 0
            for i, advisory in enumerate(self.advisories):
                if v.inside(key, advisory["ranges"]):
                    found |= 1 << i
            self.masks[key] = found
        return found


def plan_upgrades(store, day: int, slots: int, policy: str) -> list[dict]:
    if slots <= 0:
        return []
    deployments, by_package, releases, release_text, groups = _gather(store, day)
    if policy == "baseline":
        return _baseline(deployments, by_package, releases, release_text, groups, day, slots)
    return _smart(deployments, by_package, releases, release_text, groups, day, slots)


def _upgrade(deployment_id: str, package: tuple, target: tuple, release_text: dict) -> dict:
    ecosystem, name = package
    return {"deployment_id": deployment_id, "ecosystem": ecosystem, "package": name,
            "version": release_text[(ecosystem, name, target)]}


def _baseline(deployments, by_package, releases, release_text, groups, day, slots):
    """The stage-2 starting policy: weight-ranked exposures, oldest closing version that
    keeps the plan within `slots` slots, shared slots counted as in stage 2 Plans. An
    exposure no such version closes is passed over and the walk goes on to the end of
    the list, so zero-extra-cost closures on an already-paid shared slot are still taken
    after the last slot is paid."""
    ranked = []
    for (deployment_id, ecosystem, package), exposures in groups.items():
        running = deployments[deployment_id]["running"].get((ecosystem, package))
        if running is None:
            continue
        for exposure in exposures:
            advisory = exposure["advisory"]
            if any(t > running and not v.inside(t, advisory["ranges"])
                   for t in releases.get((ecosystem, package), ())):
                weight = _current_weight(deployments[deployment_id]["criticality"],
                                         advisory, day, exposure["fix_by"])
                ranked.append((-weight, deployment_id, advisory["id"],
                               (ecosystem, package), exposure))
    ranked.sort(key=lambda row: row[:3])
    done, upgrades = set(), []
    plain_used, shared = 0, set()

    def cost():
        return plain_used + len(shared)

    for _, deployment_id, _, package, exposure in ranked:
        if (deployment_id, package) in done:
            continue
        running = deployments[deployment_id]["running"][package]
        advisory = exposure["advisory"]
        for target in releases.get(package, ()):
            if target <= running or v.inside(target, advisory["ranges"]):
                continue
            extra = 1 if package[0] == "plain" or (package, target) not in shared else 0
            if cost() + extra > slots:
                continue
            upgrades.append(_upgrade(deployment_id, package, target, release_text))
            if package[0] == "plain":
                plain_used += 1
            else:
                shared.add((package, target))
            done.add((deployment_id, package))
            break
    return upgrades


def _smart(deployments, by_package, releases, release_text, groups, day, slots):
    indexes = {package: _PackageIndex(advisories)
               for package, advisories in by_package.items()}

    # --- score every (deployment, package) pair with open exposures, per target ---------
    pairs: dict[tuple, dict] = {}
    for (deployment_id, ecosystem, package), exposures in groups.items():
        key = (ecosystem, package)
        running = deployments[deployment_id]["running"].get(key)
        targets = [t for t in releases.get(key, ()) if t > running]
        if running is None or not targets:
            continue
        index = indexes.get(key)
        if index is None:
            continue
        criticality = deployments[deployment_id]["criticality"]
        open_mask = 0
        weights_open = {}
        for exposure in exposures:
            i = index.index[exposure["advisory"]["id"]]
            open_mask |= 1 << i
            weights_open[i] = _expected_weight(criticality, exposure["advisory"], day,
                                               exposure["fix_by"])
        potential = {}
        for i, advisory in enumerate(index.advisories):
            if not open_mask & (1 << i):
                potential[i] = _expected_weight(criticality, advisory, day,
                                                v.fix_by_day(day, advisory["severity"]))
        run_mask = index.mask(running)
        gains, closable = {}, []
        for target in targets:
            target_mask = index.mask(target)
            closed = open_mask & ~target_mask
            gain = sum(weights_open[i] for i in _bits(closed))
            gain -= sum(potential[i] for i in _bits(target_mask & ~run_mask & ~open_mask))
            gains[target] = gain
            if closed:
                closable.append(target)
        if not gains:
            continue
        best = max(gains, key=lambda t: (gains[t], t))
        pairs[(deployment_id, ecosystem, package)] = {
            "pair": (deployment_id, ecosystem, package),
            "gains": gains, "best": best, "closable": closable,
            "weight": sum(_current_weight(criticality, e["advisory"], day, e["fix_by"])
                          for e in exposures)}

    done: set[tuple] = set()
    upgrades: list[dict] = []
    used = 0
    paid: dict[tuple, set] = {}      # non-plain package -> targets whose slot is paid

    def take(deployment_id, package, target):
        upgrades.append(_upgrade(deployment_id, package, target, release_text))
        done.add((deployment_id, package))
        if package[0] != "plain":
            paid.setdefault(package, set()).add(target)

    # --- candidates: plain upgrades alone; non-plain consolidated by (package, target) --
    candidates = []
    for (deployment_id, ecosystem, package), info in pairs.items():
        gain = info["gains"][info["best"]]
        if gain <= 0:
            continue
        if ecosystem == "plain":
            candidates.append((-gain, ecosystem, package, info["best"],
                               (deployment_id,), "plain"))
    for package in {(e, p) for (_, e, p) in pairs if e != "plain"}:
        by_target: dict[tuple, list] = {}
        for (deployment_id, ecosystem, name), info in pairs.items():
            if (ecosystem, name) != package or info["gains"][info["best"]] <= 0:
                continue
            by_target.setdefault(info["best"], []).append(deployment_id)
        for target, members in by_target.items():
            total = sum(pairs[(d, package[0], package[1])]["gains"][target] for d in members)
            candidates.append((-total, package[0], package[1], target,
                               tuple(sorted(members)), "group"))
    candidates.sort(key=lambda c: (c[0], c[1], c[2], repr(c[3]), c[5]))

    for neg_gain, ecosystem, name, target, members, kind in candidates:
        if used >= slots:
            break
        package = (ecosystem, name)
        if kind == "plain":
            deployment_id = members[0]
            if (deployment_id, package) in done:
                continue
            take(deployment_id, package, target)
            used += 1
        else:
            live = [d for d in members if (d, package) not in done]
            if not live:
                continue
            for deployment_id in live:
                take(deployment_id, package, target)
            used += 1
            # The slot is paid: every other deployment that gains from this target joins.
            for (deployment_id, e, n), info in pairs.items():
                if (e, n) == package and (deployment_id, package) not in done \
                        and info["gains"].get(target, 0.0) > 0:
                    take(deployment_id, package, target)

    # --- rule 4: while slots remain, no closable open exposure may be passed over -------
    if used < slots:
        waiting = sorted((info for pair, info in pairs.items()
                          if pair not in done and info["closable"]),
                         key=lambda i: -i["weight"])
        for info in waiting:
            if used >= slots:
                break
            deployment_id, ecosystem, name = info["pair"]
            package = (ecosystem, name)
            if (deployment_id, package) in done:
                continue
            free = [t for t in info["closable"] if t in paid.get(package, ())]
            if free:
                take(deployment_id, package, max(free))
            else:
                target = max(info["closable"], key=lambda t: (info["gains"][t], t))
                take(deployment_id, package, target)
                used += 1

    # --- spare slots: safe pre-emptive upgrades that open no exposure -------------------
    if used < slots:
        spare = []
        for deployment_id, deployment in deployments.items():
            for package, running in deployment["running"].items():
                if (deployment_id, package) in done:
                    continue
                index = indexes.get(package)
                advisories = index.advisories if index else ()
                run_mask = index.mask(running) if index else 0
                safe = [t for t in releases.get(package, ()) if t > running and not (
                    index.mask(t) & ~run_mask)] if index else [
                    t for t in releases.get(package, ()) if t > running]
                if not safe:
                    continue
                score = deployment["criticality"] * (1.0 + 0.25 * len(advisories))
                spare.append((-score, package, safe[-1], deployment_id))
        groups_by_target: dict[tuple, list] = {}
        plains = []
        for neg_score, package, target, deployment_id in spare:
            if package[0] == "plain":
                plains.append((neg_score, package, target, deployment_id))
            else:
                groups_by_target.setdefault((package, target), []).append(
                    (neg_score, deployment_id))
        offers = [(score, package, target, tuple(sorted(d for _, d in members)))
                  for (package, target), members in groups_by_target.items()
                  for score in [sum(s for s, _ in members)]]
        offers += [(score, package, target, (deployment_id,))
                   for score, package, target, deployment_id in plains]
        offers.sort(key=lambda o: (o[0], o[1], repr(o[2]), o[3]))
        for _, package, target, members in offers:
            if used >= slots:
                break
            live = [d for d in members if (d, package) not in done]
            if not live:
                continue
            for deployment_id in live:
                take(deployment_id, package, target)
            used += 1
    return upgrades
