"""Mode B, host side: one MCP server per (auth mode, profile) pair.

Ports start at BASE_PORT (default 9000), auth modes outer, profiles inner:
with the default 5 profiles, 9000-9004 = none, 9005-9009 = oauth,
9010-9014 = sacva. Each port is shaped with its profile by tc/netem on the
container's interface (downlink on egress, uplink on ingress via IFB), so
the Raspberry Pi sees real kernel-level delay, jitter, loss and rate limits.

Environment: PROFILES (must match the Pi), BASE_PORT, NETEM_IFACE
(default eth0), NETEM=0 to disable shaping.
"""
import os
import signal
import sys
import threading
from pathlib import Path

import uvicorn

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from core import netem, profiles  # noqa: E402
from core.auth import new_nonce_cache  # noqa: E402
from core.keys import load_server_keystore  # noqa: E402
from core.server import KEEP_ALIVE_S, build_app  # noqa: E402


def main() -> None:
    keystore = load_server_keystore()
    pmap = profiles.port_map(profiles.from_env(), int(os.getenv("BASE_PORT", "9000")))

    # One app per port (an MCP session manager cannot be shared between
    # servers), but one replay cache per auth mode, so a request captured on
    # one port cannot be replayed on another.
    nonce_caches = {"sacva": new_nonce_cache()}
    for port, (mode, _) in pmap.items():
        app = build_app(mode, keystore, nonce_cache=nonce_caches.get(mode))
        threading.Thread(target=uvicorn.run, daemon=True,
                         kwargs=dict(app=app, host="0.0.0.0", port=port, log_level="warning",
                                     timeout_keep_alive=KEEP_ALIVE_S)).start()

    iface = os.getenv("NETEM_IFACE", "eth0")
    if os.getenv("NETEM", "1") != "0":
        both = netem.shape_ports(iface, {port: prof for port, (_, prof) in pmap.items()})
        shaping = (f"tc/netem on {iface} (downlink egress, uplink ingress via ifb0)" if both else
                   f"WARNING: tc/netem on {iface} downlink ONLY (no IFB); RTTs are about half "
                   "of the profile values, do not use these results as-is")
    else:
        shaping = "DISABLED (NETEM=0)"

    for port, (mode, prof) in pmap.items():
        p = profiles.get(prof)
        print(f"Ready: {port} -> {mode:6s} | {prof:9s} ({p['source']}, {p['downlink']['delay_ms']} ms one-way)")
    print(f"\nShaping: {shaping}")
    print(f"All servers up ({min(pmap)}-{max(pmap)}). Start the benchmark on the Raspberry Pi.", flush=True)

    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    try:
        stop.wait()
    except KeyboardInterrupt:
        pass
    finally:
        if os.getenv("NETEM", "1") != "0":
            netem.clear(iface, "ifb0")


if __name__ == "__main__":
    main()
