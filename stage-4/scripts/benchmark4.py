"""Benchmark the service's planner against the stage-4 starting policy.

Plays seeded quarters of `world_4.py` (all four profiles, optionally the largest
spec-volume sizes) against two in-process instances of the service (EXPOSURE_PLANNER=smart
and =baseline) and compares the quarter loss (spec section 11). Every quarter ends with the
full `world_4` audit (records, summary, reads of the past and of what was known) green, and
the slowest request of each quarter is recorded against the 1 s limit. On the largest
quarters the export and import of the state are timed too (limit 10 s).

Usage:
  python scripts/benchmark4.py --world-dir <path-to-challenges/exposure/test> \
      [--seeds 1 2 3 4 5] [--profiles standard shared staggered interrupted] \
      [--largest] [--json out.json]
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import threading
import time

# Keep loopback traffic away from any system proxy configured on the dev machine.
os.environ["NO_PROXY"] = "127.0.0.1,localhost"
os.environ["no_proxy"] = "127.0.0.1,localhost"

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.server import serve  # noqa: E402

PROFILES = ("standard", "shared", "staggered", "interrupted")


def start(planner: str, directory: str):
    server = serve(0, os.path.join(directory, f"{planner}.db"), planner)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


def timed_transfer(http) -> dict:
    """Seconds taken by a full export and by importing it back (limit: 10 s each)."""
    started = time.monotonic()
    resp = http.client.get("/_test/export", timeout=60)
    export_seconds = round(time.monotonic() - started, 2)
    document = resp.json()
    size_mb = round(len(resp.content) / 1e6, 1)
    started = time.monotonic()
    resp = http.client.post("/_test/import", json=document, timeout=60)
    import_seconds = round(time.monotonic() - started, 2)
    if resp.status_code != 204:
        raise SystemExit(f"import answered {resp.status_code}: {resp.text[:200]}")
    return {"export_seconds": export_seconds, "import_seconds": import_seconds,
            "document_mb": size_mb}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--world-dir", required=True)
    parser.add_argument("--seeds", type=int, nargs="+", default=[1, 2, 3, 4, 5])
    parser.add_argument("--profiles", nargs="+", default=list(PROFILES))
    parser.add_argument("--largest", action="store_true",
                        help="use the largest spec-volume sizes (300 deployments, 180 days)")
    parser.add_argument("--json", help="write results to this file")
    args = parser.parse_args()
    sys.path.insert(0, args.world_dir)
    import world_4 as sim  # noqa: E402

    results = []
    transfers = []
    with tempfile.TemporaryDirectory() as directory:
        servers = {planner: start(planner, directory) for planner in ("smart", "baseline")}
        try:
            for profile in args.profiles:
                sizes = sim.largest(profile) if args.largest else {}
                for seed in args.seeds:
                    quarter = sim.make_quarter(seed, profile=profile, **sizes)
                    row = {"profile": profile, "seed": seed, "largest": args.largest,
                           "deployments": sizes.get("deployments", 200),
                           "days": sizes.get("days", 90)}
                    for planner, (_, url) in servers.items():
                        http = sim.Http(url)
                        started = time.monotonic()
                        played = sim.World(quarter, http, 4)
                        played.play()
                        sim.audit(played)                       # raises on any difference
                        row[planner] = {"loss": played.result.loss, "calls": http.calls,
                                        "slowest": round(http.slowest, 3),
                                        "seconds": round(time.monotonic() - started, 1)}
                        if args.largest and planner == "smart" and seed == args.seeds[0]:
                            transfer = timed_transfer(http)
                            http.reset(quarter["reset"])
                            transfers.append({"profile": profile, "seed": seed, **transfer})
                        http.close()
                    smart, base = row["smart"]["loss"], row["baseline"]["loss"]
                    row["improvement_pct"] = round(100 * (base - smart) / base, 2) if base else 0.0
                    results.append(row)
                    print(f"{profile} seed {seed}{' largest' if args.largest else ''}: "
                          f"smart={smart} baseline={base} improvement={row['improvement_pct']}% "
                          f"slowest={max(row['smart']['slowest'], row['baseline']['slowest'])}s",
                          flush=True)
        finally:
            for server, _ in servers.values():
                server.shutdown()
                server.server_close()
                server.RequestHandlerClass.store.close()
    total_smart = sum(r["smart"]["loss"] for r in results)
    total_base = sum(r["baseline"]["loss"] for r in results)
    summary = {
        "quarters": results, "total_smart": total_smart, "total_baseline": total_base,
        "total_improvement_pct": round(100 * (total_base - total_smart) / total_base, 2)
        if total_base else 0.0,
        "every_quarter_improved": all(r["smart"]["loss"] < r["baseline"]["loss"] for r in results),
        "improvement_min_pct": min(r["improvement_pct"] for r in results),
        "improvement_max_pct": max(r["improvement_pct"] for r in results),
        "slowest_request_seconds": max(max(r["smart"]["slowest"], r["baseline"]["slowest"])
                                       for r in results),
        "transfers": transfers,
        "audit": "world_4.audit green after every quarter",
    }
    print(f"TOTAL: smart={total_smart} baseline={total_base} "
          f"improvement={summary['total_improvement_pct']}% "
          f"(every quarter improved: {summary['every_quarter_improved']}, "
          f"{summary['improvement_min_pct']}-{summary['improvement_max_pct']}%), "
          f"slowest request {summary['slowest_request_seconds']} s")
    for transfer in transfers:
        print(f"transfer {transfer['profile']} seed {transfer['seed']}: export "
              f"{transfer['export_seconds']} s, import {transfer['import_seconds']} s "
              f"({transfer['document_mb']} MB)")
    if args.json:
        with open(args.json, "w", encoding="utf-8", newline="\n") as handle:
            json.dump(summary, handle, indent=2)
            handle.write("\n")


if __name__ == "__main__":
    main()
