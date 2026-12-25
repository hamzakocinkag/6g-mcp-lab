"""Emulated 6G network profiles.

Values are copied from the 5G-MAG 6G-Testbed profile catalog
(aitestbed/configs/profiles.yaml), which follows 3GPP SA4 contribution
S4-260848, Table C.Z-1: https://github.com/5G-MAG/6G-Testbed

delay_ms is a ONE-WAY delay applied separately to each direction, so the
emulated round-trip time is roughly 2 x delay_ms.
  downlink = server -> agent
  uplink   = agent  -> server
Profiles without an "uplink" block are symmetric. For asymmetric profiles
the uplink fields override the base (downlink) fields, as in 5G-MAG.
"""
import os

_CATALOG = {
    "ideal": {
        "source": "6g_itu_hrllc",
        "base": dict(delay_ms=1, jitter_ms=0.2, delay_distribution="normal",
                     loss_pct=0.001, loss_correlation_pct=10,
                     reorder_pct=0.0, reorder_correlation_pct=0, duplicate_pct=0.0,
                     limit_packets=2000, rate_mbit=300),
    },
    "cell_edge": {
        "source": "cell_edge",
        "base": dict(delay_ms=120, jitter_ms=30, delay_distribution="paretonormal",
                     loss_model="gemodel", loss_pct=1.0, loss_correlation_pct=35,
                     reorder_pct=0.1, reorder_correlation_pct=50, duplicate_pct=0.05,
                     limit_packets=400, rate_mbit=5),
    },
    "congested": {
        "source": "congested",
        "base": dict(delay_ms=200, jitter_ms=50, delay_distribution="pareto",
                     loss_model="gemodel", loss_pct=3.0, loss_correlation_pct=40,
                     reorder_pct=0.2, reorder_correlation_pct=50, duplicate_pct=0.05,
                     limit_packets=200, rate_mbit=1),
    },
    "ntn_leo": {
        "source": "satellite_leo",
        "base": dict(delay_ms=22, jitter_ms=7, delay_distribution="normal",
                     loss_pct=0.5, loss_correlation_pct=40,
                     reorder_pct=0.1, reorder_correlation_pct=15, duplicate_pct=0.0,
                     limit_packets=10000, rate_mbit=100),
        "uplink": dict(jitter_ms=8, loss_pct=0.8, loss_correlation_pct=45,
                       reorder_pct=0.05, reorder_correlation_pct=10,
                       limit_packets=5000, rate_mbit=15),
    },
    "ntn_geo": {
        "source": "satellite_geo",
        "base": dict(delay_ms=340, jitter_ms=15, delay_distribution="normal",
                     loss_pct=0.1, loss_correlation_pct=20,
                     reorder_pct=0.0, reorder_correlation_pct=0, duplicate_pct=0.0,
                     limit_packets=20000, rate_mbit=50),
        "uplink": dict(jitter_ms=18, loss_pct=0.2, loss_correlation_pct=25,
                       limit_packets=10000, rate_mbit=3),
    },
}

DEFAULT_PROFILES = list(_CATALOG)
AUTH_MODES = ["none", "oauth", "sacva"]


def get(name: str) -> dict:
    if name not in _CATALOG:
        raise ValueError(f"unknown profile {name!r}; choose from {', '.join(_CATALOG)}")
    entry = _CATALOG[name]
    downlink = dict(entry["base"])
    uplink = {**downlink, **entry.get("uplink", {})}
    return {"name": name, "source": entry["source"], "downlink": downlink, "uplink": uplink}


def from_env(var: str = "PROFILES") -> list[str]:
    """Comma-separated profile list from an env var, or all profiles."""
    raw = os.getenv(var, "").strip()
    names = [p.strip() for p in raw.split(",") if p.strip()] if raw else DEFAULT_PROFILES
    for name in names:
        get(name)  # validate early
    return names


def port_map(profile_names: list[str], base_port: int = 9000) -> dict[int, tuple[str, str]]:
    """Port -> (auth mode, profile) for the two-device setup.

    The host and the Raspberry Pi must use the same profile list so that
    both sides agree on which port is which.
    """
    pairs = [(mode, prof) for mode in AUTH_MODES for prof in profile_names]
    return {base_port + i: pair for i, pair in enumerate(pairs)}
