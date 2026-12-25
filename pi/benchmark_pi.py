"""Mode B, Raspberry Pi side: runs the agent against the host's ports.

Run from the repository root on the Pi:
    MAC_IP=<host ip> python pi/benchmark_pi.py

Environment (all optional except MAC_IP):
  PROFILES  must match the host, default: ideal,cell_edge,congested,ntn_leo,ntn_geo
  VARIANTS  default: none,oauth_per_session,oauth_cached,sacva
  CALLS     default: 2,20
  RUNS      default: 20
  SLICES    default: urllc. In this testbed the slice does not change the
            network conditions, so extra slices only add repetitions.
  SEED      seed of the variant order, default: 0
  WARMUP    discarded sessions per variant before each profile, default: 1
  OUT       default: results/pi_results.csv

Variants run interleaved, in a fresh random order in every repetition
(see core.bench.run_matrix).
"""
import os
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from core import profiles  # noqa: E402
from core.keys import load_agent_identity  # noqa: E402
from core.bench import VARIANT_MODE, env_list, run_matrix  # noqa: E402


def main() -> None:
    mac_ip = os.environ["MAC_IP"]
    profile_names = profiles.from_env()
    pmap = profiles.port_map(profile_names, int(os.getenv("BASE_PORT", "9000")))
    port_of = {pair: port for port, pair in pmap.items()}
    variants = env_list("VARIANTS", ",".join(VARIANT_MODE))
    calls_list = [int(c) for c in env_list("CALLS", "2,20")]
    runs = int(os.getenv("RUNS", "20"))
    slices = env_list("SLICES", "urllc")
    out_path = Path(os.getenv("OUT", REPO / "results" / "pi_results.csv"))
    out_path.parent.mkdir(parents=True, exist_ok=True)

    identity = load_agent_identity() if any(VARIANT_MODE[v] != "none" for v in variants) else None
    total = len(profile_names) * len(variants) * len(slices) * len(calls_list) * runs
    print(f"Mode B benchmark: {len(profile_names)} profiles x {len(variants)} variants x "
          f"{len(slices)} slices x calls {calls_list} x {runs} runs = {total} sessions, variants interleaved\n")

    run_matrix(profile_names=profile_names, variants=variants, slices=slices,
               calls_list=calls_list, runs=runs, out_path=out_path, identity=identity,
               url_for=lambda v, prof: f"http://{mac_ip}:{port_of[(VARIANT_MODE[v], prof)]}",
               seed=int(os.getenv("SEED", "0")), warmup=int(os.getenv("WARMUP", "1")))

    print(f"\nDone. Raw results: {out_path}")


if __name__ == "__main__":
    main()
