"""Benchmark the service's planner against the stage-3 starting policy.

Plays seeded quarters of `world_3.py` (all profiles, optionally the largest spec-volume
sizes) against two in-process instances of the service (EXPOSURE_PLANNER=smart and
=baseline) and compares the quarter loss (spec section 11). The world audit includes the
stage-3 reads of the past.

Usage:
  python scripts/benchmark3.py --world-dir <path-to-challenges/exposure/test> \
      [--seeds 1 2 3 4 5] [--profiles standard shared staggered] [--largest] [--json out.json]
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


def start(planner: str, directory: str):
    server = serve(0, os.path.join(directory, f"{planner}.db"), planner)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--world-dir", required=True)
    parser.add_argument("--seeds", type=int, nargs="+", default=[1, 2, 3, 4, 5])
    parser.add_argument("--profiles", nargs="+", default=["standard", "shared", "staggered"])
    parser.add_argument("--largest", action="store_true",
                        help="use the largest spec-volume profile (300 deployments, 180 days)")
    parser.add_argument("--json", help="write results to this file")
    args = parser.parse_args()
    sys.path.insert(0, args.world_dir)
    import world_3 as sim  # noqa: E402

    results = []
    with tempfile.TemporaryDirectory() as directory:
        servers = {}
        for planner in ("smart", "baseline"):
            servers[planner] = start(planner, directory)
        try:
            for profile in args.profiles:
                sizes = sim.largest(profile) if args.largest else {}
                for seed in args.seeds:
                    quarter = sim.make_quarter(seed, profile=profile, **sizes)
                    row = {"profile": profile, "seed": seed, "largest": args.largest}
                    for planner, (_, url) in servers.items():
                        http = sim.Http(url)
                        started = time.monotonic()
                        played = sim.World(quarter, http, 3)
                        played.play()
                        sim.audit(played)
                        row[planner] = {"loss": played.result.loss, "calls": http.calls,
                                        "slowest": round(http.slowest, 3),
                                        "seconds": round(time.monotonic() - started, 1)}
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
    summary = {"quarters": results, "total_smart": total_smart, "total_baseline": total_base,
               "total_improvement_pct": round(100 * (total_base - total_smart) / total_base, 2)
               if total_base else 0.0}
    print(f"TOTAL: smart={total_smart} baseline={total_base} "
          f"improvement={summary['total_improvement_pct']}%")
    if args.json:
        with open(args.json, "w", encoding="utf-8", newline="\n") as handle:
            json.dump(summary, handle, indent=2)


if __name__ == "__main__":
    main()
