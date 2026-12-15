# Exposure — Stage 2

HTTP service tracking what deployments run, which advisories expose them, and which
upgrades to plan each day — now across four version ecosystems (`plain`, `wren`, `heron`,
`crane`), with shared-slot upgrades, yanked releases, deployment freezes, stage-1 state
import, and a token-gated operations dashboard at `GET /dashboard`. Python 3.12 standard
library only; SQLite (WAL, `synchronous=FULL`) for crash-safe persistence. No third-party
runtime dependencies; the dashboard loads nothing from any other host.

## Build and start (no manual setup)

```sh
docker build -t exposure-stage2 stage-2/
docker run --rm -p 8080:8080 -e PORT=8080 exposure-stage2
```

The service listens on `PORT` (default 8080) and answers `GET /health` with 200 once
ready. All state lives in `/data/exposure.db` (a volume): it survives container restarts,
including hard kills — every acknowledged write is fsynced before its response is sent.
The container needs no outbound network at run time.

Environment:

| Variable | Default | Meaning |
|---|---|---|
| `PORT` | `8080` | listen port |
| `EXPOSURE_DB` | `/data/exposure.db` | SQLite state file |
| `EXPOSURE_PLANNER` | `smart` | `smart` = the service's policy; `baseline` = the stage-2 starting policy (benchmarking only) |

## Run without Docker

```sh
cd stage-2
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
| `GET /_test/export` | — | full-fidelity state document (format version 2) |
| `POST /_test/import` | — | restore a document this service produced, or a stage-1 (version 1) export; 204 |
| `POST /tokens` | ops | rotate feed/scanner/team tokens |
| `POST /releases` | feed | publish a package version (`ecosystem` optional, default `plain`) |
| `POST /advisories` | feed | publish an advisory; range bounds are in its ecosystem's order |
| `POST /advisories/{id}/exploited` | feed | flag exploitation |
| `GET /advisories/{id}` | ops | read an advisory |
| `GET /deployments/{id}` | ops, own team | deployment record; `packages` ordered by ecosystem then package |
| `POST /deployments/{id}/scans` | scanner | replace what the deployment runs; may report yanked releases |
| `POST /deployments/{id}/changes` | ops | change criticality/windows |
| `GET /exposures` | ops, team (own) | open exposures; `deployment_id`, `limit` (1–500, default 100), `after=dep/adv`, `ecosystem` |
| `POST /plans` | ops | the day's upgrade plan (shared slots, no frozen deployments, no yanked targets) |
| `POST /yanks` | feed | yank a released version; echoes the release as released |
| `POST /freezes` | ops, own team | freeze a deployment on days `from..until` (inclusive) |
| `GET /summary` | ops | fleet risk as of the highest accepted day |

A package is its ecosystem and its name together. Version identity is order equality, not
text equality: `2.0` and `2.0.0` in `heron` are one release, `1.2` and `0:1.2-0` in `crane`
are one release, and build metadata is ignored in `wren`. Records keep the version text as
the request that gave it wrote it.

The nine mutating endpoints require an `Idempotency-Key` header (1–200 characters).
Keys are scoped to the caller identity (they survive token rotation and restarts):
same key + same body + same path replays the first response verbatim, including
refusals; anything else with a used key is `409 idempotency_key_reuse`. Repeats are
recognized before the `stale_time` check.

Errors are `{"error": {"code", "message"}}`. Check order: token, caller permission,
path ids, body (strict JSON, duplicate keys refused), idempotent repeat, `stale_time`,
state. Days never go backwards; the highest accepted day rises only on 200/201.

## Planning policy

`smart` scores each (deployment, package) upgrade by the expected future weight of the
exposures it closes minus any it would open. Non-plain upgrades of one package to one
version share a slot, so candidates are consolidated into (package, target) groups taken
greedily by total gain; once a group's slot is paid, every other deployment that gains
from the same target joins for free. Spare slots first satisfy rule 4 (no closable open
exposure passed over while slots remain), then go to safe pre-emptive upgrades. Frozen
deployments and yanked releases are never planned.

On five seeded `world_2` quarters it cuts the quarter loss by 51–70% versus the stage-2
starting policy (`EXPOSURE_PLANNER=baseline`, whose weight-ranked walk goes on to the end
of the list, taking zero-extra-cost closures on already-paid shared slots); on the largest
spec-volume profile (300 deployments, 100 packages, 600 advisories, 180 days) by ~63–66%,
with the slowest request under 0.4 s (limit 1 s).

## Tests and benchmark

```sh
cd stage-2
python -m unittest discover -s tests -v
python scripts/benchmark.py --world-dir <path-to-challenges/exposure/test> --seeds 1 2 3 4 5
python scripts/benchmark.py --world-dir <path-to-challenges/exposure/test> --seeds 1 2 --largest
```

The benchmark needs `httpx` (the simulator's client); the service itself needs nothing
outside the standard library. `tests/test_dashboard_browser.py` additionally checks the
dashboard's real visibility contract with Playwright + Chromium and is skipped when
Playwright is not installed.
