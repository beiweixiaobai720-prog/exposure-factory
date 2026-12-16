# Exposure — Stage 3

HTTP service tracking what deployments run, which advisories expose them, and which
upgrades to plan each day — across four version ecosystems (`plain`, `wren`, `heron`,
`crane`), with shared-slot upgrades, yanked releases, deployment freezes, and a
token-gated operations dashboard at `GET /dashboard`. Stage 3 adds: releases that
**require** versions of other packages, exposures that name the top-level packages
bringing the vulnerable one in (**`via`**), plans whose simultaneous upgrades must leave
every requirement on or of an upgraded package holding (rule 3) and must close every
exposure a rule-3-allowed set of one deployment can close (rule 4), and **reads of the
past** (`as_of`) for exposures, the summary and deployments. Python 3.12 standard library
only; SQLite (WAL, `synchronous=FULL`) for crash-safe persistence, including the event
history the past is read from. No third-party runtime dependencies; the dashboard loads
nothing from any other host.

## Build and start (no manual setup)

```sh
docker build -t exposure-stage3 stage-3/
docker run --rm -p 8080:8080 -e PORT=8080 exposure-stage3
```

The service listens on `PORT` (default 8080) and answers `GET /health` with 200 once
ready. All state lives in `/data/exposure.db` (a volume): it survives container restarts,
including hard kills — every acknowledged write is fsynced before its response is sent,
and the exposure history checkpoints are written in the same transaction as the write
that finalizes a day. The container needs no outbound network at run time.

Environment:

| Variable | Default | Meaning |
|---|---|---|
| `PORT` | `8080` | listen port |
| `EXPOSURE_DB` | `/data/exposure.db` | SQLite state file |
| `EXPOSURE_PLANNER` | `smart` | `smart` = the service's policy; `baseline` = the stage-3 starting policy (benchmarking only) |

## Run without Docker

```sh
cd stage-3
PORT=8080 EXPOSURE_DB=./state.db python -m app.server
```

## API

Callers authenticate with `Authorization: Bearer <token>` (except `/health`, `/dashboard`
and the `/_test/*` endpoints). Roles: `feed`, `scanner`, `ops`, and one token per team.

| Endpoint | Caller | Notes |
|---|---|---|
| `GET /health` | — | readiness |
| `GET /dashboard` | — | operations dashboard (inline HTML; reads the API with the ops token typed into it) |
| `POST /_test/reset` | — | replace all state; 204 |
| `GET /_test/export` | — | full-fidelity state document (format version 3, including the history) |
| `POST /_test/import` | — | restore a version-3 document, or a stage-1 (v1) / stage-2 (v2) export; 204 |
| `POST /tokens` | ops | rotate feed/scanner/team tokens |
| `POST /releases` | feed | publish a package version; optional `requires` (up to 10 requirements on other packages of the same ecosystem); the record always shows `requires` |
| `POST /advisories` | feed | publish an advisory; range bounds are in its ecosystem's order |
| `POST /advisories/{id}/exploited` | feed | flag exploitation |
| `GET /advisories/{id}` | ops | read an advisory |
| `GET /deployments/{id}` | ops, own team | deployment record; accepts `as_of` |
| `POST /deployments/{id}/scans` | scanner | replace what the deployment runs; may report yanked releases |
| `POST /deployments/{id}/changes` | ops | change criticality/windows |
| `GET /exposures` | ops, team (own) | open exposures with `via`; `deployment_id`, `limit` (1–500, default 100), `after=dep/adv`, `ecosystem`, `as_of` |
| `POST /plans` | ops | the day's upgrade plan (simultaneous per deployment, requirement-safe, closing-set maximal) |
| `POST /yanks` | feed | yank a released version; echoes the release as released |
| `POST /freezes` | ops, own team | freeze a deployment on days `from..until` (inclusive) |
| `GET /summary` | ops | fleet risk as of the highest accepted day; accepts `as_of` |

A package is its ecosystem and its name together. Version identity is order equality, not
text equality; records keep the version text as the request that gave it wrote them.

### Requirements and `via`

A release may require up to 10 other packages of its ecosystem, each with a version range
(`{"package": ..., "range": {"introduced": ..., "fixed": ...}}`); the named package need
not have a release yet. A requirement **holds** on a deployment when it runs the required
package inside the range. A running package is **top-level** when no other running package
requires it; each exposure's `via` lists the top-level packages that reach the exposure's
package through requirements between running packages (sorted names, no repeats, itself
when top-level, empty when unreachable).

### Plans (stage-3 rules 3 and 4)

A deployment's upgrades are carried out simultaneously: afterwards every requirement of
an upgraded package and every requirement on an upgraded package must hold. A plan takes
fewer than `slots` slots only when no set of upgrades of one deployment that rule 3 allows
to join the plan would close an open exposure — the service searches such closing sets
(move the vulnerable package, mend broken requirements by moving the required package
into its range or the requiring one to a newer release, each package at most once).
Frozen deployments, yanked releases and shared-slot accounting are as in stage 2.

### Reading the past

`GET /exposures`, `GET /summary` and `GET /deployments/{id}` accept `as_of`: an integer
day from 0 to the highest accepted day (checked after `limit` and `after`; anything else
is `422 validation_failed`). The response shows the fleet as it stood at the end of that
day: exposures with the `version` and `via` they had then, `exploited` when
`exploited_day ≤ as_of`, `overdue` when `as_of > fix_by`; the summary's `day` is `as_of`
with weights (criticality) of that day; the deployment shows its criticality, windows and
latest scan up to that day (`last_scan_day` null when none). After importing a stage-1/2
document, `as_of` must be at least the document's highest day (the document records no
usable past); earlier is `422 validation_failed`.

The nine mutating endpoints require an `Idempotency-Key` header (1–200 characters),
scoped to the caller identity; same key + body + path replays the first response verbatim
(including refusals) before the `stale_time` check; anything else with a used key is
`409 idempotency_key_reuse`. Repeats survive restarts and state transfer.

Errors are `{"error": {"code", "message"}}`. Check order: token, caller permission, path
ids, body/query (strict JSON, duplicate keys refused), idempotent repeat, `stale_time`,
state. Days never go backwards; the highest accepted day rises only on 200/201.

## Planning policy and benchmarks

`smart` scores upgrades by expected future weight saved, consolidates shared-slot groups,
gates every addition by the simultaneous requirement check, then closes what single
upgrades cannot with the exact closing-set search (reusing paid shared slots across
deployments for free), and spends spare slots on safe pre-emptive upgrades. `baseline`
implements the amended §14 starting policy (weight-ranked walk, restart after each
addition, fewest-upgrade closing sets).

Measured with `scripts/benchmark3.py` against `world_3.py` (full world audit including
reads of the past):

* All three profiles (`standard`, `shared`, `staggered`), seeds 1–5: smart beats the
  baseline loss on **every** quarter, by 10.3–34.4% (total 18.9%); slowest request 0.39 s
  (baseline planner 0.52 s).
* Largest spec-volume quarters (300 deployments, 100 packages, 600 advisories, 180 days),
  all profiles, seeds 1–2, run twice: smart beats baseline on **every** quarter by
  13.8–26.5% (total 22.7%); slowest request 0.55 s (baseline planner 0.54 s; limit 1 s;
  the evidence file holds the second run). Export ≈ 1.1 s (52 MB), import ≈ 3.0 s at
  that volume (limit 10 s).

Evidence: `bench-stage3-profiles.json`, `bench-stage3-largest.json`. Losses are
  deterministic per seed; request times vary run to run. Request latency also relies on
  the GC policy in `app/server.py`: collections stay enabled with raised thresholds, and
  every request ends with a collect-then-freeze so later collections scan only new
  objects — without ever freezing garbage (`tests/test_reject_fixes.py` guards both).

## Tests and benchmark

```sh
cd stage-3
python -m unittest discover -s tests -v
python scripts/benchmark3.py --world-dir <path-to-challenges/exposure/test> --seeds 1 2 3 4 5
python scripts/benchmark3.py --world-dir <path-to-challenges/exposure/test> --seeds 1 2 --largest
python scripts/container_check.py http://127.0.0.1:8080 setup    # before a hard restart
python scripts/container_check.py http://127.0.0.1:8080 verify   # after it
```

The benchmark needs `httpx` (the simulator's client); the service itself needs nothing
outside the standard library. `tests/test_dashboard_browser.py` additionally checks the
dashboard's real visibility contract with Playwright + Chromium and is skipped when
Playwright is not installed.
