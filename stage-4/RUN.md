# Exposure — Stage 4

HTTP service tracking what deployments run, which advisories expose them, and which
upgrades to plan each day — across four version ecosystems (`plain`, `wren`, `heron`,
`crane`), with shared-slot upgrades, yanked releases, deployment freezes, release
requirements and `via`, requirement-safe closing-set plans, reads of the past (`as_of`) and
a token-gated operations dashboard at `GET /dashboard`. Stage 4 adds: **amendments and
withdrawals** of advisories, exploit flags found late (**`since`**), exposures derived
**by moment** so that **late scans** rewrite the days they cover, **reading what was
known** (`known`), **accepted risk** (`POST /acceptances`), fix-by days that follow the
severity on the day read, and the stage-3 **import floor**. Python 3.12 standard library
only; SQLite (WAL, `synchronous=FULL`) for crash-safe persistence. The dashboard loads
nothing from any other host; the container needs no outbound network at run time.

## Build and start (no manual setup)

```sh
docker build -t exposure-stage4 stage-4/
docker run --rm -p 8080:8080 -e PORT=8080 exposure-stage4
```

The service listens on `PORT` (default 8080) and answers `GET /health` with 200 once
ready. All state lives in `/data/exposure.db` (a volume): it survives container restarts,
including hard kills — every acknowledged write is fsynced in the transaction that records
its moment, before its response is sent.

Environment:

| Variable | Default | Meaning |
|---|---|---|
| `PORT` | `8080` | listen port |
| `EXPOSURE_DB` | `/data/exposure.db` | SQLite state file |
| `EXPOSURE_PLANNER` | `smart` | `smart` = the service's policy; `baseline` = the stage-4 starting policy (the stage-3 policy with accepted exposures left off the list; benchmarking only) |

## Run without Docker

```sh
cd stage-4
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
| `GET /_test/export` | — | full-fidelity state document (format version 4: revisions, acceptances, per-event moments, completed responses) |
| `POST /_test/import` | — | restore a version-4 document, or a stage-1 (v1) / stage-2 (v2) / stage-3 (v3) export; 204 |
| `POST /tokens` | ops | rotate feed/scanner/team tokens |
| `POST /releases` | feed | publish a package version; optional `requires` |
| `POST /advisories` | feed | publish an advisory |
| `POST /advisories/{id}/amendments` | feed | new `ranges` and/or `severity` from the request's day on |
| `POST /advisories/{id}/withdrawal` | feed | the advisory exposes nothing from the request's day on |
| `POST /advisories/{id}/exploited` | feed | flag exploitation; optional `since` (the day exploitation began) |
| `GET /advisories/{id}` | ops | read an advisory (always with `amended_day` and `withdrawn_day`) |
| `GET /deployments/{id}` | ops, own team | deployment record; accepts `as_of` |
| `POST /deployments/{id}/scans` | scanner | replace what the deployment runs; may be dated up to 14 days below the highest accepted day |
| `POST /deployments/{id}/changes` | ops | change criticality/windows |
| `GET /exposures` | ops, team (own) | open exposures; `deployment_id`, `limit`, `after`, `ecosystem`, `as_of`, `known` |
| `GET /summary` | ops | fleet risk; accepts `as_of`, `known` |
| `POST /acceptances` | ops, own team | accept the risk of an open exposure until a day |
| `POST /plans` | ops | the day's upgrade plan |
| `POST /yanks` | feed | yank a released version |
| `POST /freezes` | ops, own team | freeze a deployment on days `from..until` |

A package is its ecosystem and its name together. Version identity is order equality, not
text equality; records keep the version text as the request that gave it wrote them.

### Moments

Every accepted state-changing request gets a moment `(day, seq)`: requests are ordered by
`day`, and requests with the same `day` by the order the service accepted them (`seq` is
a persisted acceptance counter, exported with the state and continued after a restart or
import). At a moment, a deployment runs what its last scan up to that moment reported, and
an advisory has the `ranges` and `severity` of its last revision (publication, amendment)
up to that moment; it covers nothing before its publication or from its withdrawal on. An
exposure of a deployment to an advisory is one contiguous hold of that rule; its
`opened_day` is the day of its first moment; a stop and a later restart make a new
exposure. Nothing is stored for an exposure: every view — live, `as_of` (as known now) and
`known` — is derived from the scan and revision timelines, so a late scan or an amendment
rewrites the days it covers by itself, and a late scan changes a deployment only until its
later scan. Same-day scans: the later accepted wins.

### Read-day fields

Every exposure record carries `deployment_id, advisory_id, ecosystem, package, version,
via, opened_day, fix_by, exploited, overdue, accepted_until`. On a read at day `d` (the
highest accepted day, or `as_of`): `fix_by = opened_day + §9 days(severity on day d)`, so an
amended severity moves fix-by days on the day it is read; `exploited` is whether
`exploited_day ≤ d`; `overdue` is `d > fix_by` unless the exposure is accepted on `d`;
`accepted_until` is the highest `until` among the acceptances of the pair with `from ≤ d ≤
until`, else `null`. On the summary, an accepted exposure weighs 0 and counts as open.

### Amendments, withdrawals and late flags

An amendment carries `day` and at least one of `ranges` (1–10, bounds in the advisory's
ecosystem) and `severity` (0–100); the other value stays. A withdrawal carries `day` only.
Both take an `Idempotency-Key`. Amending, withdrawing or flagging a withdrawn advisory is
`409 withdrawn`. The advisory record shows its current `ranges` and `severity` and always
carries `amended_day` (the day of its last amendment, or `null`) and `withdrawn_day` (or
`null`). A flag may carry `since`, an integer `0 ≤ since ≤ day` (anything else is
`422 validation_failed`); `exploited_day` becomes `since`, else the flag's `day`.

**Documented decision — the order of the flag's three refusals** (all after `stale_time`,
which §4 places before state): `withdrawn`, then `before_publication` (`since <
published_day`), then `already_exploited`. A withdrawn advisory refused before publication
is `409 withdrawn`; a flagged advisory refused before publication is
`409 before_publication`.

### Late scans

A scan's `day` may be up to 14 below the highest accepted day; any lower is
`409 stale_time`. Every other request keeps §3's rule (`day` at least the highest accepted
day). A late scan never lowers the highest day. The scan's response and
`GET /deployments/{id}` without `as_of` show what the latest `(day, seq)` scan reported;
`last_scan_day` is the highest `day` among the deployment's scans.

### Reading the past and what was known

`GET /exposures`, `GET /summary` and `GET /deployments/{id}` accept `as_of` (an integer
day from 0 to the highest accepted day, checked after `limit` and `after`). The response
shows the fleet as it stood at the end of that day *as it is known now*, late scans
included. `GET /exposures` and `GET /summary` also accept `known` together with `as_of`: an
integer from `as_of` up to the highest accepted day (anything else, or `known` without
`as_of`, is `422 validation_failed`, checked after `as_of`; then `deployment_id` 404, then
`ecosystem`). With `known`, the response shows day `as_of` as the service knew it at the
end of day `known`: built only from the requests it accepted before it first accepted a
request with a `day` greater than `known` — refusals (409/422) and idempotent replays do
not move that boundary; it works for `known` days that carry no request at all. `known =
highest` is the live view. Views are cached per boundary and derived in well under a
second. `GET /deployments/{id}` does not take `known` (`422`). After an import of an
earlier stage's document, `as_of` and `known` must be at least the document's highest day.

### Accepted risk

`POST /acceptances` (team for its own deployments, ops) carries `deployment_id`,
`advisory_id`, `until` (a day at least `day`) and `day`, and takes an `Idempotency-Key`.
An unknown deployment, or another team's to a team, is `404 not_found`; an advisory to
which the deployment has no open exposure at the request's day (including an unknown or a
withdrawn one) is `409 not_exposed`. 201 with `{"acceptance": {"deployment_id",
"advisory_id", "from": day, "until"}}`. Several acceptances may cover a pair; the highest
`until` covering the read day is shown. Rule 4 and both planning policies leave an exposure
accepted on the plan's day off the list.

### Plans

Stage-3 rules 3 and 4 as before (simultaneous, requirement-safe upgrades; a plan takes
fewer than `slots` slots only when no rule-3-allowed set of one deployment would close an
open exposure, accepted exposures not counted), with the advisory's ranges and severity as
they stand on the plan's day. A team may fail to carry out an upgrade: a plan changes
nothing a deployment runs, and a scan that reports no change changes nothing. Frozen
deployments, yanked releases and shared-slot accounting are as in stage 2.

### State transfer

`GET /_test/export` returns a version-4 document with everything: callers and token
history, deployments, releases, advisories with their revisions (publication, amendments,
withdrawals) and flags with `since`, scans and changes with their moments, acceptances,
plans, yanks, freezes, the event log with every `(seq, day)`, the completed §12 responses,
and the imported base state with its floor. `POST /_test/import` restores it exactly —
`known` views and idempotent replays included. It also accepts the stage-1, stage-2 and
stage-3 exports: their advisories were never amended or withdrawn, there are no
acceptances, the quarter continues from the document's highest day, and responses completed
before the export are repeated exactly as they were. After such an import, a scan dated
before that day is `409 stale_time`, and `as_of`/`known` below it is `422 validation_failed`.
A document the service did not produce (checksum, schema, moments without their event) is
`422 validation_failed` and changes nothing.

The mutating endpoints require an `Idempotency-Key` header (1–200 characters), scoped to
the caller identity; same key + body + path replays the first response verbatim (including
refusals) before the `stale_time` check; anything else with a used key is
`409 idempotency_key_reuse`. Repeats survive restarts and state transfer.

Errors are `{"error": {"code", "message"}}`. Check order: token, caller permission, path
ids, body/query (strict JSON, duplicate keys refused), idempotent repeat, `stale_time`,
state. Days never go backwards; the highest accepted day rises only on 200/201.

## Planning policy and benchmarks

`smart` scores upgrades by expected future weight saved, consolidates shared-slot groups,
gates every addition by the simultaneous requirement check, then closes what single
upgrades cannot with the exact closing-set search (reusing paid shared slots across
deployments for free), and spends spare slots on safe pre-emptive upgrades. `baseline`
implements the stage-4 starting policy (the stage-3 policy: weight-ranked walk, restart
after each addition, fewest-upgrade closing sets), both with accepted exposures left off
the list.

Measured with `scripts/benchmark4.py` against `world_4.py` (full world audit after every
quarter: records, the summary, reads of the past and of what was known; the simulator's
late scans, failed upgrades and acceptances included):

* All four profiles (`standard`, `shared`, `staggered`, `interrupted`), seeds 1–5, 200
  deployments, 90 days: smart beats the baseline loss on **every** quarter, by
  13.3–34.6% (total 20.5%); slowest request 0.49 s.
* Largest spec-volume quarters (300 deployments, 100 packages, 600 advisories, 180 days),
  all four profiles, seeds 1–2: smart beats baseline on **every** quarter by 16.3–22.9%
  (total 20.7%); slowest request 0.30 s (limit 1 s). Export at most 0.65 s, import at most
  3.0 s of a 41.5–51.2 MB document at that volume (limit 10 s).

Evidence: `bench-stage4-profiles.json`, `bench-stage4-largest.json` (every quarter's
losses, call counts and timings). Losses are deterministic per seed; request times vary
run to run. Request latency also relies on the GC policy in `app/server.py`: collections
stay enabled with raised thresholds, and every request ends with a collect-then-freeze so
later collections scan only new objects (`tests/test_reject_fixes.py` guards both).

## Tests, container check and benchmark

```sh
cd stage-4
python -m unittest discover -s tests -v
python scripts/benchmark4.py --world-dir <path-to-challenges/exposure/test> --seeds 1 2 3 4 5 --json bench-stage4-profiles.json
python scripts/benchmark4.py --world-dir <path-to-challenges/exposure/test> --seeds 1 2 --largest --json bench-stage4-largest.json
python scripts/container_check.py http://127.0.0.1:8080 setup    # before a hard restart
python scripts/container_check.py http://127.0.0.1:8080 verify   # after it
```

`tests/test_stage4.py` covers amendments, withdrawals, flags with `since` and their check
order, exposures over time, late scans, `known` (cut moved only by accepted requests, days
without requests, caching), acceptances, plans that ignore accepted exposures, the
stage-3 import floor against a real stage-3 export (the repo's `stage-3/app` started
in-process), the v4 round trip of every `known` view and replay, hard restarts and
concurrent reads of the past with writes; the stage-1/2/3 suites are carried forward
unchanged. The benchmark needs `httpx` (the simulator's client); the service itself needs
nothing outside the standard library. `tests/test_dashboard_browser.py` checks the
dashboard's real visibility contract with Playwright + Chromium and is skipped when
Playwright is not installed.
