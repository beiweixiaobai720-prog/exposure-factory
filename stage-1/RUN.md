# Exposure — Stage 1

HTTP service tracking what deployments run, which advisories expose them, and which
upgrades to plan each day. Python 3.12 standard library only; SQLite (WAL,
`synchronous=FULL`) for crash-safe persistence. No third-party runtime dependencies.

## Build and start (no manual setup)

```sh
docker build -t exposure-stage1 stage-1/
docker run --rm -p 8080:8080 -e PORT=8080 exposure-stage1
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
| `EXPOSURE_PLANNER` | `smart` | `smart` = the service's policy; `baseline` = the spec §14 starting policy (benchmarking only) |

## Run without Docker

```sh
cd stage-1
PORT=8080 EXPOSURE_DB=./state.db python -m app.server
```

## API

Callers authenticate with `Authorization: Bearer <token>` (except `/health` and
`/_test/*`). Roles: `feed`, `scanner`, `ops`, and one token per team.

| Endpoint | Caller | Notes |
|---|---|---|
| `GET /health` | — | readiness |
| `POST /_test/reset` | — | replace all state; 204 |
| `GET /_test/export` | — | full-fidelity state document |
| `POST /_test/import` | — | restore a document this service produced; 204 |
| `POST /tokens` | ops | rotate feed/scanner/team tokens |
| `POST /releases` | feed | publish a package version |
| `POST /advisories` | feed | publish an advisory |
| `POST /advisories/{id}/exploited` | feed | flag exploitation |
| `GET /advisories/{id}` | ops | read an advisory |
| `GET /deployments/{id}` | ops, own team | deployment record |
| `POST /deployments/{id}/scans` | scanner | replace what the deployment runs |
| `POST /deployments/{id}/changes` | ops | change criticality/windows |
| `GET /exposures` | ops, team (own) | open exposures; `deployment_id`, `limit` (1–500, default 100), `after=dep/adv` |
| `POST /plans` | ops | the day's upgrade plan |
| `GET /summary` | ops | fleet risk as of the highest accepted day |

The seven mutating endpoints require an `Idempotency-Key` header (1–200 characters).
Keys are scoped to the caller identity (they survive token rotation and restarts):
same key + same body + same path replays the first response verbatim, including
refusals; anything else with a used key is `409 idempotency_key_reuse`. Repeats are
recognized before the `stale_time` check.

Errors are `{"error": {"code", "message"}}`. Check order: token, caller permission,
path ids, body (strict JSON, duplicate keys refused), idempotent repeat, `stale_time`,
state. Days never go backwards; the highest accepted day rises only on 200/201.

## Planning policy

`smart` scores each (deployment, package) upgrade by the expected future weight of the
exposures it closes minus any it would open, chooses the target version maximizing that
score (newest on ties, which also pre-empts future advisories), and spends spare slots on
safe pre-emptive upgrades. It always fills `slots` while any allowed upgrade would close
an open exposure (spec §1 rules 3–4). On five seeded `world_1` quarters it cuts the
quarter loss by ~47% versus the §14 starting policy (`EXPOSURE_PLANNER=baseline`).

## Tests and benchmark

```sh
cd stage-1
python -m unittest discover -s tests -v
python scripts/benchmark.py --world-dir <path-to-challenges/exposure/test> --seeds 1 2 3 4 5
python scripts/benchmark.py --world-dir <path-to-challenges/exposure/test> --seeds 1 2 --largest
```

The benchmark needs `httpx` (the simulator's client); the service itself needs nothing
outside the standard library.
