"""Upgrade planning (spec sections 1, 10, 11, 14; stage 2 shared slots, yanks, freezes;
stage 3 requirements, simultaneous upgrades and the replaced rule 4).

`baseline` is the stage-4 starting policy: the stage-3 policy (section 14 as amended) with
every open exposure accepted on the plan's day left off the list — a weight-ranked walk
that adds only rule-3-allowed upgrades to the oldest closing version, restarts after every
addition, and when a walk adds nothing takes the first exposure a rule-3-allowed set of
its deployment closes, adding such a set with the fewest upgrades.

`smart` is the service's policy:

* Phase A scores every (deployment, package) upgrade by the expected future weight of the
  exposures it closes minus any it would open, consolidates non-plain upgrades of one
  package to one version into shared-slot groups, and takes candidates greedily by gain.
  Every addition is gated by rule 3: after the deployment's upgrades are carried out
  together, every requirement of an upgraded package and on an upgraded package holds.
* Phase B closes what single upgrades cannot: for the heaviest remaining exposure it
  searches the sets rule 3 allows to join the plan (move the vulnerable package, mend
  broken requirements by moving the required package into its range or the requiring one
  to a newer release, each package at most once) and adds the first that fits the slots.
  Paid shared slots are then reused for free on every other deployment where the same
  moves are valid and close an exposure.
* Spare slots go to safe pre-emptive upgrades that open no exposure.

Rule 4 (stage 3): a plan takes fewer than `slots` slots only when no set of upgrades of
one deployment that rule 3 allows to join the plan would close an open exposure. Phase B
runs the exact closing-set search to exhaustion, so when slots remain, no such set exists.
"""
from __future__ import annotations

import bisect
import json
import math
import time

from . import validate as v
from . import versions as vs

HORIZON = 60          # days of future loss an upgrade is assumed to save
EXPLOIT_DECAY = 10.0  # mean days from publication to exploitation
TIME_BUDGET = 0.55    # seconds of search a plan request may spend (limit is 1 s)
NODE_CAP = 40_000     # search nodes per closing-set search
BASELINE_NODE_CAP = 25_000


def _gather(store, day: int):
    """Everything a planner needs, as plain Python with parsed version keys.

    Stage 4: the open exposures are the store's derived live view, with every exposure
    accepted on the plan's day left off the list (rule 4 and the starting policy both
    ignore them); each advisory is as it stands now, its fix-by day following its current
    severity. Withdrawn advisories expose nothing."""
    frozen = {row[0] for row in store.db.execute(
        "SELECT DISTINCT deployment_id FROM freezes WHERE from_day<=? AND until_day>=?",
        (day, day))}
    deployments = {}
    for deployment_id, dep in store._deployments.items():
        criticality, windows = dep.settings_at(day)
        if day % 7 in windows and deployment_id not in frozen:
            running = store.live_running(deployment_id)
            deployments[deployment_id] = {"criticality": criticality, "running": dict(running)}
    advisories = {}
    by_package: dict[tuple, list] = {}
    for advisory in store._advisories.values():
        if advisory.withdrawn_day is not None:
            continue
        record = {"id": advisory.advisory_id, "ecosystem": advisory.ecosystem,
                  "package": advisory.package, "ranges": advisory.parsed_ranges(),
                  "severity": advisory.severity(), "likelihood": advisory.likelihood,
                  "published_day": advisory.published_day, "exploited_day": advisory.exploited_day}
        advisories[record["id"]] = record
        by_package.setdefault((advisory.ecosystem, advisory.package), []).append(record)
    yanked = {(eco, pkg, vs.order(eco, version)) for eco, pkg, version in store.db.execute(
        "SELECT ecosystem, package, version FROM yanks")}
    releases: dict[tuple, list] = {}
    release_text: dict[tuple, str] = {}
    needs: dict[tuple, list] = {}
    for ecosystem, package, version in store.db.execute(
            "SELECT ecosystem, package, version FROM releases"):
        key = vs.order(ecosystem, version)
        needs[(ecosystem, package, key)] = store.requires_of(
            ecosystem, package, vs.key_text(ecosystem, version))
        if (ecosystem, package, key) in yanked:
            continue
        releases.setdefault((ecosystem, package), []).append(key)
        release_text[(ecosystem, package, key)] = version
    for versions in releases.values():
        versions.sort()
    groups: dict[tuple, list] = {}
    for row in store.live_rows(day):
        if row["accepted"] or row["deployment_id"] not in deployments:
            continue                       # accepted on the plan's day: left off the list
        ecosystem, package = row["ecosystem"], row["package"]
        groups.setdefault((row["deployment_id"], ecosystem, package), []).append(
            {"advisory": advisories[row["advisory_id"]], "fix_by": row["fix_by"],
             "version": vs.order(ecosystem, row["version"])})
    return deployments, by_package, releases, release_text, groups, needs


def _current_weight(criticality: int, advisory: dict, day: int, fix_by: int) -> int:
    exploited = advisory["exploited_day"] is not None and advisory["exploited_day"] <= day
    return criticality * advisory["severity"] * (10 if exploited else 1) \
        * (5 if day > fix_by else 1)


def _expected_weight(criticality: int, advisory: dict, day: int, fix_by: int) -> float:
    """Weight an open exposure is expected to carry on an average future day."""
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


def _holds(at: tuple, wanted: tuple) -> bool:
    lo, hi = wanted
    return (lo is None or at >= lo) and (hi is None or at < hi)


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


class _DepState:
    """One deployment's running set and the plan's moves of it so far. Rule 3's third
    sentence: after the moves are carried out together, every requirement of a moved
    package and on a moved package holds against the post-upgrade running set."""

    __slots__ = ("running", "moves", "post", "needs", "rev")

    def __init__(self, running: dict, needs: dict):
        self.running = running
        self.moves: dict[tuple, tuple] = {}
        self.post = dict(running)
        self.needs = needs
        self.rev: dict[tuple, list] = {}
        self._rebuild_rev()

    def _rebuild_rev(self):
        """Requirements on each package from packages the plan has not moved."""
        rev: dict[tuple, list] = {}
        for q in self.running:
            if q in self.moves:
                continue
            for dep, wanted in self.needs.get((q[0], q[1], self.post[q]), ()):
                rev.setdefault(dep, []).append((q, wanted))
        self.rev = rev

    def broken(self, extra: dict | None = None):
        """The first requirement left broken by the moves (plus `extra`), as
        (requiring package, required package, range), or None. Mirrors the world's
        check: only requirements on or of a moved package are examined."""
        if extra is not None and len(extra) == 1:
            package, target = next(iter(extra.items()))
            return self.broken_single(package, target)
        if not extra:
            return self.broken_post(self.post, frozenset(self.moves))
        post = {**self.post, **extra}
        return self.broken_post(post, frozenset(self.moves) | frozenset(extra))

    def broken_post(self, post: dict, moved):
        """broken() against an explicit post-upgrade set and moved-package set."""
        needs = self.needs
        affected_sorted = sorted(moved)
        for q in affected_sorted:             # requirements of every moved package
            version = post[q]
            for dep, wanted in needs.get((q[0], q[1], version), ()):
                there = post.get(dep)
                if there is None or not _holds(there, wanted):
                    return q, dep, wanted
        for p in affected_sorted:             # requirements on moved packages
            for q, wanted in self.rev.get(p, ()):
                if q in moved:
                    continue                    # checked above with its own requirements
                if not _holds(post[p], wanted):
                    return q, p, wanted
        return None

    def broken_single(self, p: tuple, t: tuple):
        """broken() for one extra move, given the plan state so far is valid: only
        requirements of p at t, on p, and of already-moved packages on p can break."""
        needs = self.needs
        post = self.post
        for dep, wanted in needs.get((p[0], p[1], t), ()):
            there = post.get(dep)
            if there is None or not _holds(there, wanted):
                return p, dep, wanted
        for q, wanted in self.rev.get(p, ()):
            if not _holds(t, wanted):
                return q, p, wanted
        for q, moved in self.moves.items():
            for dep, wanted in needs.get((q[0], q[1], moved), ()):
                if dep == p and not _holds(t, wanted):
                    return q, p, wanted
        return None

    def apply(self, moves: dict):
        self.moves.update(moves)
        self.post.update(moves)
        self._rebuild_rev()


class _Budget(Exception):
    pass


def _closing(dep: _DepState, key: tuple, targets: list, releases: dict,
             used: int, slots: int, paid: set, deadline: float,
             minimize: bool = False, node_cap: int = NODE_CAP):
    """The stage-3 rule-4 search, exactly as the world audits it: a set of upgrades of
    this deployment that rule 3 lets join the plan, moving `key` to one of `targets`.
    A broken requirement is mended by moving the required package into its range or the
    requiring one to any newer release, each package at most once. Returns
    (set or None, exhausted): `exhausted` means the node/time budget ran out, so None
    is not a proof that no set exists. With `minimize`, the set with the fewest upgrades
    is returned (the starting policy's set phase)."""
    done = set(dep.moves)
    running = dep.running
    newer_cache: dict[tuple, list] = {}

    def newer(package: tuple):
        found = newer_cache.get(package)
        if found is None:
            if package in done or package not in running:
                found = []
            else:
                found = [t for t in releases.get(package, ()) if t > running[package]]
            newer_cache[package] = found
        return found

    seen: set = set()
    best = None
    nodes = 0

    def search(chosen: dict, cost: int, post: dict, moved):
        nonlocal best, nodes
        mark = frozenset(chosen.items())
        if mark in seen:
            return None
        seen.add(mark)
        nodes += 1
        if nodes > node_cap:
            raise _Budget()
        if nodes % 16 == 0 and time.monotonic() > deadline:
            raise _Budget()
        if used + cost > slots:
            return None
        if minimize and best is not None and len(chosen) >= len(best):
            return None
        problem = dep.broken_post(post, moved)
        if problem is None:
            if not minimize:
                return dict(chosen)
            if best is None or len(chosen) < len(best):
                best = dict(chosen)
            return None
        holder, depkg, wanted = problem
        options = [(depkg, t) for t in newer(depkg)
                   if depkg not in chosen and _holds(t, wanted)]
        if holder not in chosen:
            options += [(holder, t) for t in newer(holder)]
        for package, t in options:
            extra = 1 if package[0] == "plain" or (package, t) not in paid else 0
            found = search({**chosen, package: t}, cost + extra,
                           {**post, package: t}, moved | {package})
            if found is not None and not minimize:
                return found
        return None

    base_post = dep.post
    base_moved = frozenset(dep.moves)
    try:
        for t in targets:
            extra = 1 if key[0] == "plain" or (key, t) not in paid else 0
            found = search({key: t}, extra, {**base_post, key: t}, base_moved | {key})
            if found is not None and not minimize:
                return found, False
    except _Budget:
        return (best if minimize else None), True
    return (best if minimize else None), False


def plan_upgrades(store, day: int, slots: int, policy: str) -> list[dict]:
    if slots <= 0:
        return []
    deadline = time.monotonic() + TIME_BUDGET
    deployments, by_package, releases, release_text, groups, needs = _gather(store, day)
    if policy == "baseline":
        return _baseline(deployments, releases, release_text, groups, needs, day, slots,
                         deadline)
    return _smart(deployments, by_package, releases, release_text, groups, needs, day, slots,
                  deadline)


def _upgrade(deployment_id: str, package: tuple, target: tuple, release_text: dict) -> dict:
    ecosystem, name = package
    return {"deployment_id": deployment_id, "ecosystem": ecosystem, "package": name,
            "version": release_text[(ecosystem, name, target)]}


class _Plan:
    """The plan under construction: upgrades, per-deployment states, slot accounting."""

    def __init__(self, deployments: dict, needs: dict, release_text: dict):
        self.deps = {d: _DepState(info["running"], needs)
                     for d, info in deployments.items()}
        self.release_text = release_text
        self.upgrades: list[dict] = []
        self.done: set[tuple] = set()
        self.plain_used = 0
        self.paid: set[tuple] = set()      # non-plain (package, target) slots paid

    @property
    def used(self) -> int:
        return self.plain_used + len(self.paid)

    def cost(self, moves: dict) -> int:
        return sum(1 for p, t in moves.items() if p[0] == "plain" or (p, t) not in self.paid)

    def take(self, deployment_id: str, moves: dict):
        dep = self.deps[deployment_id]
        for package, target in moves.items():
            self.upgrades.append(_upgrade(deployment_id, package, target, self.release_text))
            self.done.add((deployment_id, package))
            if package[0] == "plain":
                self.plain_used += 1
            else:
                self.paid.add((package, target))
        dep.apply(moves)


def _ranked_exposures(deployments, releases, groups, day):
    """Open exposures some released newer version would close, heaviest first; ties by
    deployment_id then advisory_id (the section 14 list).

    Coverage of a released version by an advisory depends only on (package, advisory,
    version), never on the deployment, so the safe (uncovered) released versions are
    computed once per (package, advisory) and the closing set of a running version is a
    bisect slice of that sorted list — instead of re-testing every closer for every
    deployment running the same package."""
    ranked = []
    safe_cache: dict[tuple, list] = {}
    for (deployment_id, ecosystem, package), exposures in groups.items():
        pkg = (ecosystem, package)
        running = deployments[deployment_id]["running"].get(pkg)
        if running is None:
            continue
        rel = releases.get(pkg, ())
        if bisect.bisect_right(rel, running) >= len(rel):
            continue                      # no released version newer than running
        for exposure in exposures:
            advisory = exposure["advisory"]
            ck = (pkg, advisory["id"])
            safe = safe_cache.get(ck)
            if safe is None:
                safe = [t for t in rel if not v.inside(t, advisory["ranges"])]
                safe_cache[ck] = safe
            closing = safe[bisect.bisect_right(safe, running):]
            if not closing:
                continue
            weight = _current_weight(deployments[deployment_id]["criticality"],
                                     advisory, day, exposure["fix_by"])
            ranked.append((-weight, deployment_id, advisory["id"],
                           pkg, closing, exposure))
    ranked.sort(key=lambda row: (row[0], row[1], row[2]))
    return ranked


def _close_singles(plan, ranked, slots, prefer_paid=False, dep_ver=None, cache=None,
                   allow_full=False):
    """Take every single upgrade that fits and closes an open exposure, heaviest first,
    restarting after each addition (free joins on a paid shared slot). Never budget-
    skipped: single closures are the common case of rule 4.

    The chosen target for an entry depends only on the deployment's own state and the
    slot price. Both are stamped cheaply — the deployment's move counter and a price
    epoch (plain slots used, paid shared slots), which only ever grow during a plan — so
    an unchanged entry is skipped in O(1) without rebuilding keys or re-running the
    requirement check, even across the many restarts of a large ranked list. With
    `allow_full`, zero-cost closures are still taken once the slots are full."""
    use_cache = cache is not None and dep_ver is not None
    while plan.used < slots or (allow_full and plan.used == slots):
        added = False
        used = plan.used
        epoch = (plan.plain_used, len(plan.paid))
        for i, (_, deployment_id, advisory_id, package, closing, _) in enumerate(ranked):
            if (deployment_id, package) in plan.done:
                continue
            if use_cache:
                ver = dep_ver[deployment_id]
                ent = cache.get(i)
                if ent is not None and ent[0] == epoch and ent[1] == ver:
                    chosen = ent[2]
                    if chosen is None:
                        continue
                    plan.take(deployment_id, {package: chosen})
                    dep_ver[deployment_id] += 1
                    added = True
                    break
            dep = plan.deps[deployment_id]
            plain = package[0] == "plain"
            if prefer_paid and not plain:
                closing = sorted(closing,
                                 key=lambda t: ((package, t) not in plan.paid, t))
            chosen = None
            for target in closing:
                extra = 1 if plain or (package, target) not in plan.paid else 0
                if used + extra > slots:
                    continue
                if dep.broken_single(package, target) is not None:
                    continue
                chosen = target
                break
            if use_cache:
                cache[i] = (epoch, ver, chosen)
            if chosen is not None:
                plan.take(deployment_id, {package: chosen})
                if dep_ver is not None:
                    dep_ver[deployment_id] += 1
                added = True
                break
        if not added:
            break


def _sweep_singles(plan, ranked, slots, deadline):
    """Last-resort rule-4 sweep when the search budget ran out with slots free: take
    any single upgrade that still fits and closes an open exposure."""
    used = plan.used
    for _, deployment_id, _, package, closing, _ in ranked:
        if used >= slots or time.monotonic() > deadline:
            break
        if (deployment_id, package) in plan.done:
            continue
        dep = plan.deps[deployment_id]
        plain = package[0] == "plain"
        for target in closing:
            extra = 1 if plain or (package, target) not in plan.paid else 0
            if used + extra > slots:
                continue
            if dep.broken_single(package, target) is not None:
                continue
            plan.take(deployment_id, {package: target})
            used += extra
            break


def _baseline(deployments, releases, release_text, groups, needs, day, slots, deadline):
    """The stage-4 starting policy (the stage-3 walk as amended; accepted exposures never
    reach `groups`). An upgrade is added
    only when rule 3 allows it, to the oldest closing version rule 3 allows; a walk that
    adds an upgrade is restarted; a walk that adds nothing takes the first exposure a
    rule-3-allowed set closes, adding such a set with the fewest upgrades."""
    plan = _Plan(deployments, needs, release_text)
    ranked = _ranked_exposures(deployments, releases, groups, day)
    # Bounded-search results cached by the exact state they were computed in: the
    # deployment's moves, and the slot prices (plain count and paid shared slots).
    cache: dict[tuple, dict | None] = {}
    single_cache: dict[tuple, tuple | None] = {}
    dep_ver = {d: 0 for d in plan.deps}

    def state_key(deployment_id, ck):
        return (ck, dep_ver[deployment_id], plan.plain_used, frozenset(plan.paid))

    exhausted = False
    while not exhausted:
        _close_singles(plan, ranked, slots, dep_ver=dep_ver, cache=single_cache,
                       allow_full=True)
        added = False
        for _, deployment_id, advisory_id, package, closing, _ in ranked:
            if time.monotonic() > deadline:
                exhausted = True
                break
            if (deployment_id, package) in plan.done:
                continue
            key = state_key(deployment_id, (deployment_id, package, advisory_id))
            if key in cache:
                found = cache[key]
            else:
                found, exhausted = _closing(plan.deps[deployment_id], package, closing,
                                            releases, plan.used, slots, plan.paid,
                                            deadline, minimize=True,
                                            node_cap=BASELINE_NODE_CAP)
                if exhausted:
                    # time pressure: fall back to any closing set that fits
                    found, exhausted = _closing(plan.deps[deployment_id], package, closing,
                                                releases, plan.used, slots, plan.paid,
                                                deadline)
                if exhausted:
                    break
                cache[key] = found
            if found:
                plan.take(deployment_id, found)
                dep_ver[deployment_id] += 1
                added = True
                break
        if not added:
            break
    if exhausted and plan.used < slots:
        _sweep_singles(plan, ranked, slots, deadline + 0.06)
    return plan.upgrades


def _smart(deployments, by_package, releases, release_text, groups, needs, day, slots,
           deadline):
    indexes = {package: _PackageIndex(advisories)
               for package, advisories in by_package.items()}
    plan = _Plan(deployments, needs, release_text)
    deps = plan.deps

    # --- phase A: score every (deployment, package) pair with open exposures -----------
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

    def feasible(deployment_id, package, target):
        return deps[deployment_id].broken_single(package, target) is None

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
        if plan.used >= slots:
            break
        package = (ecosystem, name)
        if kind == "plain":
            deployment_id = members[0]
            if (deployment_id, package) in plan.done:
                continue
            info = pairs[(deployment_id, ecosystem, name)]
            choices = sorted((t for t in info["gains"] if info["gains"][t] > 0),
                             key=lambda t: (-info["gains"][t], t))
            for choice in choices:
                if feasible(deployment_id, package, choice):
                    plan.take(deployment_id, {package: choice})
                    break
        else:
            live = [d for d in members if (d, package) not in plan.done
                    and feasible(d, package, target)]
            if not live:
                continue
            for deployment_id in live:
                plan.take(deployment_id, {package: target})
            # The slot is paid: every other deployment that gains from this target joins.
            for (deployment_id, e, n), info in pairs.items():
                if (e, n) == package and (deployment_id, package) not in plan.done \
                        and info["gains"].get(target, 0.0) > 0 \
                        and feasible(deployment_id, package, target):
                    plan.take(deployment_id, {package: target})

    # --- phase A2: every single-upgrade closure rule 4 demands, never budget-skipped --
    ranked = _ranked_exposures(deployments, releases, groups, day)
    dep_ver = {d: 0 for d in deps}
    single_cache: dict[tuple, tuple | None] = {}
    _close_singles(plan, ranked, slots, prefer_paid=True, dep_ver=dep_ver,
                   cache=single_cache)

    # --- phase B: rule 4 as stage 3 replaces it — closing sets of one deployment --------
    # Bounded-search results cached by the exact state they were computed in: the
    # deployment's moves, and the slot prices (plain count and paid shared slots).
    cache: dict[tuple, dict | None] = {}

    def state_key(deployment_id, ck, paid_key):
        return (ck, dep_ver[deployment_id], paid_key)

    def expand_free(deployment_id, moves):
        """The slots of these moves are paid: every other deployment where the same
        moves are rule-3-valid and close an exposure without opening one joins for free."""
        package_key = next(iter(moves))
        if package_key[0] == "plain":
            return
        for (other, ecosystem, name), exposures in groups.items():
            if (ecosystem, name) != package_key or other == deployment_id \
                    or (other, package_key) in plan.done:
                continue
            dep = deps[other]
            m2 = {p: t for p, t in moves.items()
                  if p in dep.running and p not in dep.moves and t > dep.running[p]}
            if package_key not in m2 or dep.broken(m2) is not None:
                continue
            closes = opens = 0
            for exposure in exposures:
                if not v.inside(m2[package_key], exposure["advisory"]["ranges"]):
                    closes += 1
            for p, t in m2.items():
                idx = indexes.get(p)
                if idx is not None:
                    opens += bin(idx.mask(t) & ~idx.mask(dep.running[p])).count("1")
            if closes and not opens:
                plan.take(other, m2)
                dep_ver[other] += 1

    exhausted = False
    while plan.used <= slots and not exhausted:
        progress = False
        paid_key = (plan.plain_used, frozenset(plan.paid))
        for _, deployment_id, advisory_id, package, closing, _ in ranked:
            if time.monotonic() > deadline:
                exhausted = True
                break
            if (deployment_id, package) in plan.done:
                continue
            key = state_key(deployment_id, (deployment_id, package, advisory_id), paid_key)
            if key in cache:
                found = cache[key]
            else:
                dep = deps[deployment_id]
                if package[0] == "plain":
                    targets = closing
                else:
                    targets = sorted(closing,
                                     key=lambda t: ((package, t) not in plan.paid, t))
                found, exhausted = _closing(dep, package, targets, releases, plan.used,
                                            slots, plan.paid, deadline)
                if exhausted:
                    break
                cache[key] = found
            if found is None:
                continue
            plan.take(deployment_id, found)
            dep_ver[deployment_id] += 1
            expand_free(deployment_id, found)
            progress = True
            break
        if not progress:
            break
    if exhausted and plan.used < slots:
        _sweep_singles(plan, ranked, slots, deadline + 0.06)

    # --- spare slots: safe pre-emptive upgrades that open no exposure -------------------
    if plan.used < slots and not exhausted:
        spare = []
        for deployment_id, deployment in deployments.items():
            for package, running in deployment["running"].items():
                if (deployment_id, package) in plan.done:
                    continue
                index = indexes.get(package)
                advisories = index.advisories if index else ()
                run_mask = index.mask(running) if index else 0
                safe = [t for t in releases.get(package, ()) if t > running and not (
                    index.mask(t) & ~run_mask)] if index else [
                    t for t in releases.get(package, ()) if t > running]
                safe = [t for t in safe if feasible(deployment_id, package, t)]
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
            if plan.used >= slots:
                break
            live = [d for d in members if (d, package) not in plan.done
                    and feasible(d, package, target)]
            if not live:
                continue
            for deployment_id in live:
                plan.take(deployment_id, {package: target})
    return plan.upgrades
