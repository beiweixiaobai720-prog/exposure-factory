# Exposure Factory

**Dark Factory Hackathon 2026 · Exposure · solo entry by beiweixiaobai720-prog**

Which deployments were overdue on day eight? And what could an operator actually have known at the time? Exposure keeps the two answers distinct. It records releases, deployment scans and advisories, reconstructs past views and plans upgrades against limited capacity.

## Run the final service

From this repository's root, with Docker running:

```sh
docker build -t exposure-final stage-4/
docker run --rm -p 127.0.0.1:8080:8080 -e PORT=8080 exposure-final
```

Check [health](http://127.0.0.1:8080/health) and open the [operations dashboard](http://127.0.0.1:8080/dashboard). Follow [the stage 4 guide](stage-4/RUN.md) for the reset payload, test identities and API. This is a challenge service with fixture credentials. Keep it on a test machine. For the browser regression test, install Playwright and Chromium before running the suite.

## Follow the work

| Stage | Service | Last code commit | Room |
|---|---|---|---|
| 1 | [Release and exposure tracking](stage-1/RUN.md) | 11d8675 | [1](room-1.json) |
| 2 | [Operations dashboard and version ecosystems](stage-2/RUN.md) | 924026a | [2](room-2.json) |
| 3 | [Upgrade planning and historical reads](stage-3/RUN.md) | 95d4517 | [3](room-3.json) |
| 4 | [Late scans, revisions and accepted risk](stage-4/RUN.md) | a0396fb | [4](room-4.json) |

Read [FACTORY.md](FACTORY.md) for setup, cost accounting, interruptions and the rejection that changed the implementation. Room 4 includes the review of the repaired stage 3 baseline. Each folder builds independently. Its RUN.md gives the build and test instructions for that revision.

In a separate checkout of the [official harness](https://github.com/band-ai/starfield-buildathon-2026), run the following with the absolute path to this repository.

```sh
python -m harness check /path/to/exposure-factory --track exposure
python -m harness run --repo /path/to/exposure-factory --track exposure --all --mode isolated --out /path/to/new-check-directory
```

The stage 4 working tree passed 32 shipped checks in each of host and isolated modes and 117 repository tests. These are local results. Final scoring uses the organizer's run.
