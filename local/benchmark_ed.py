"""Mode A: single-machine benchmark.

Agent and servers run in one container and talk over the loopback link,
which tc/netem shapes with the selected 6G profile (needs NET_ADMIN).
One server per auth mode runs for the whole benchmark (none :8000,
oauth :8001, sacva :8002), so the variants can be interleaved: within each
repetition they run in a fresh random order (see core.bench.run_matrix).

Variants:
  none               no authentication
  oauth_per_session  the agent requests a new token inside every timed run
                     (measures token acquisition, the cold-start case)
  oauth_cached       the token is fetched once outside the timed run and
                     reused until it is about to expire (normal OAuth use)
  sacva              every request signed (Ed25519)

Environment (all optional):
  PROFILES  comma list, default: ideal,cell_edge,congested,ntn_leo,ntn_geo
  VARIANTS  comma list, default: all four
  CALLS     tool calls per session, comma list, default: 2,20
  RUNS      repetitions per cell, default: 20
  SLICE     default: urllc
  SEED      seed of the variant order, default: 0
  WARMUP    discarded sessions per variant before each profile, default: 1
  OUT       default: results/local_docker.csv
  NETEM     set to 0 to skip tc/netem (no shaping, for debugging only)
"""
import os
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from core import netem, profiles  # noqa: E402
from core.bench import VARIANT_MODE, env_list, run_matrix, wait_for_port  # noqa: E402
from core.keys import load_agent_identity  # noqa: E402

BASE_PORT = 8000


def main() -> None:
    profile_names = profiles.from_env()
    variants = env_list("VARIANTS", ",".join(VARIANT_MODE))
    for v in variants:
        if v not in VARIANT_MODE:
            raise SystemExit(f"unknown variant {v!r}; choose from {', '.join(VARIANT_MODE)}")
    calls_list = [int(c) for c in env_list("CALLS", "2,20")]
    runs = int(os.getenv("RUNS", "20"))
    slice_name = os.getenv("SLICE", "urllc")
    use_netem = os.getenv("NETEM", "1") != "0"
    out_path = Path(os.getenv("OUT", REPO / "results" / "local_docker.csv"))
    out_path.parent.mkdir(parents=True, exist_ok=True)

    identity = load_agent_identity() if any(VARIANT_MODE[v] != "none" for v in variants) else None
    modes = [m for m in profiles.AUTH_MODES if any(VARIANT_MODE[v] == m for v in variants)]
    port_of = {mode: BASE_PORT + i for i, mode in enumerate(profiles.AUTH_MODES)}
    total = len(profile_names) * len(variants) * len(calls_list) * runs
    print(f"Mode A benchmark: {len(profile_names)} profiles x {len(variants)} variants x "
          f"calls {calls_list} x {runs} runs = {total} sessions, variants interleaved | "
          f"netem={'on' if use_netem else 'OFF'}\n")

    servers = []
    try:
        for mode in modes:
            servers.append(subprocess.Popen(
                [sys.executable, "-m", "core.server"], cwd=REPO,
                env={**os.environ, "AUTH_MODE": mode, "HOST": "127.0.0.1",
                     "PORT": str(port_of[mode])}))
        for mode in modes:
            wait_for_port(port_of[mode])

        def on_profile(prof: str) -> None:
            if use_netem:
                netem.shape_loopback([port_of[m] for m in modes], prof)

        run_matrix(profile_names=profile_names, variants=variants, slices=[slice_name],
                   calls_list=calls_list, runs=runs, out_path=out_path, identity=identity,
                   url_for=lambda v, _prof: f"http://127.0.0.1:{port_of[VARIANT_MODE[v]]}",
                   on_profile=on_profile, seed=int(os.getenv("SEED", "0")),
                   warmup=int(os.getenv("WARMUP", "1")))
    finally:
        if use_netem:
            netem.clear("lo")
        for server in servers:
            server.terminate()
        for server in servers:
            try:
                server.wait(timeout=10)
            except subprocess.TimeoutExpired:  # open keep-alive connections
                server.kill()
                server.wait()

    print(f"\nDone. Raw results: {out_path}")
    rel = out_path.relative_to(REPO) if out_path.is_relative_to(REPO) else out_path
    print(f"Summary with 95% CIs: python analysis/summarize.py {rel}")


if __name__ == "__main__":
    main()
