"""Kernel-level network emulation with Linux tc/netem.

netem arguments are built the same way as in 5G-MAG's netemu
(netemu/src/netemu/emulator.py, _build_netem_params). Unlike netemu, traffic
is classified by TCP port, so several profiles can be active side by side
(one per port), and uplink and downlink are shaped separately.

Layout per shaped device:
  root htb 1:  (unmatched traffic -> class 1:999, unshaped)
    class 1:<n> htb rate <profile rate>  ->  netem <profile impairments>
    u32 filter: ip sport|dport <port>   ->  class 1:<n>

Requires root or CAP_NET_ADMIN (docker: cap_add NET_ADMIN).

Deviation from 5G-MAG: recent kernels refuse a duplicating netem when
another netem sits in the same tree ("cannot mix duplicating netems with
other netems in tree"). Our trees always hold several netems (one per
direction or per port), so the profiles' packet duplication (0.05 % in
cell_edge and congested, 0 elsewhere) is not applied.
"""
import subprocess
import sys

from core import profiles

UNSHAPED_RATE = "10gbit"


class NetemError(RuntimeError):
    pass


def _run(cmd: list[str], check: bool = True) -> subprocess.CompletedProcess:
    try:
        result = subprocess.run(cmd, capture_output=True, text=True)
    except FileNotFoundError as exc:
        raise NetemError(f"{cmd[0]} not found; install iproute2") from exc
    if check and result.returncode != 0:
        hint = ""
        if "Operation not permitted" in result.stderr:
            hint = "\ntc/netem needs root or CAP_NET_ADMIN (docker: cap_add NET_ADMIN)."
        raise NetemError(f"`{' '.join(cmd)}` failed: {result.stderr.strip()}{hint}")
    return result


def _num(value) -> str:
    return f"{value:g}"


def netem_args(p: dict, allow_duplicate: bool = True) -> list[str]:
    """netem parameters for one direction of a profile (mirrors netemu)."""
    args: list[str] = []
    if p.get("limit_packets"):
        args += ["limit", str(p["limit_packets"])]

    delay, jitter = p.get("delay_ms", 0), p.get("jitter_ms", 0)
    if delay > 0:
        args += ["delay", f"{_num(delay)}ms"]
        if jitter > 0:
            args.append(f"{_num(jitter)}ms")
            if p.get("delay_correlation_pct") is not None:
                args.append(f"{_num(p['delay_correlation_pct'])}%")
            dist = p.get("delay_distribution")
            if dist and dist.lower() not in ("fixed", "none"):
                args += ["distribution", dist]

    loss, corr = p.get("loss_pct", 0.0), p.get("loss_correlation_pct")
    model = (p.get("loss_model") or "").lower()
    if loss > 0:
        args += ["loss", model, f"{_num(loss)}%"] if model in ("gemodel", "state") else ["loss", f"{_num(loss)}%"]
        if corr is not None:
            args.append(f"{_num(corr)}%")

    if allow_duplicate and p.get("duplicate_pct", 0) > 0:
        args += ["duplicate", f"{_num(p['duplicate_pct'])}%"]
        if p.get("duplicate_correlation_pct") is not None:
            args.append(f"{_num(p['duplicate_correlation_pct'])}%")

    if p.get("reorder_pct", 0) > 0:
        rc = p.get("reorder_correlation_pct")
        args += ["reorder", f"{_num(p['reorder_pct'])}%", f"{_num(25 if rc is None else rc)}%"]
    return args


def _disable_offloads(dev: str) -> None:
    # Without this the kernel hands netem 64 KB super-packets, so loss and
    # rate limiting act on far fewer, larger "packets" than a real link.
    _run(["ethtool", "-K", dev, "tso", "off", "gso", "off", "gro", "off"], check=False)


_warned_duplicate = False


def _build_tree(dev: str, rules: list[tuple[str, int, dict]]) -> None:
    """rules: (match, port, params) with match = 'sport' or 'dport'."""
    global _warned_duplicate
    allow_duplicate = len(rules) == 1
    if not allow_duplicate and not _warned_duplicate and any(r[2].get("duplicate_pct") for r in rules):
        print("netem: packet duplication skipped (kernel forbids it with several netems "
              "in one tree; see core/netem.py)", file=sys.stderr)
        _warned_duplicate = True
    _run(["tc", "qdisc", "add", "dev", dev, "root", "handle", "1:", "htb", "default", "999"])
    _run(["tc", "class", "add", "dev", dev, "parent", "1:", "classid", "1:999",
          "htb", "rate", UNSHAPED_RATE])
    for i, (match, port, params) in enumerate(rules):
        minor = format(0x10 + i, "x")
        classid = f"1:{minor}"
        rate = f"{params['rate_mbit']}mbit" if params.get("rate_mbit") else UNSHAPED_RATE
        _run(["tc", "class", "add", "dev", dev, "parent", "1:", "classid", classid,
              "htb", "rate", rate, "ceil", rate])
        args = netem_args(params, allow_duplicate)
        if args:
            _run(["tc", "qdisc", "add", "dev", dev, "parent", classid,
                  "handle", f"{minor}:", "netem", *args])
        _run(["tc", "filter", "add", "dev", dev, "parent", "1:", "protocol", "ip",
              "prio", "1", "u32", "match", "ip", match, str(port), "0xffff",
              "flowid", classid])


def clear(dev: str, ifb: str | None = None) -> None:
    _run(["tc", "qdisc", "del", "dev", dev, "root"], check=False)
    _run(["tc", "qdisc", "del", "dev", dev, "ingress"], check=False)
    if ifb:
        _run(["tc", "qdisc", "del", "dev", ifb, "root"], check=False)


def shape_loopback(ports: int | list[int], profile_name: str, mtu: int = 1500) -> dict:
    """Single machine: agent and server(s) talk over lo on `ports`.

    Every packet crosses lo's egress exactly once, so one tree on lo shapes
    both directions: dport == port is uplink, sport == port is downlink.
    Each port gets its own classes, so the servers never share a rate limit.
    """
    prof = profiles.get(profile_name)
    clear("lo")
    _run(["ip", "link", "set", "lo", "mtu", str(mtu)])
    _disable_offloads("lo")
    rules = []
    for port in [ports] if isinstance(ports, int) else ports:
        rules += [("dport", port, prof["uplink"]), ("sport", port, prof["downlink"])]
    _build_tree("lo", rules)
    return prof


def shape_ports(iface: str, port_profiles: dict[int, str], ifb: str = "ifb0") -> bool:
    """Two devices: the server host shapes each listening port.

    Downlink (server -> agent) on the interface's egress, matched by source
    port; uplink (agent -> server) on its ingress, redirected to an IFB
    device and matched by destination port.

    Returns False if the kernel has no IFB support: then only the downlink
    is shaped and the caller must say so, because RTTs are about halved.
    """
    clear(iface, ifb)
    _disable_offloads(iface)
    _build_tree(iface, [("sport", port, profiles.get(name)["downlink"])
                        for port, name in port_profiles.items()])
    try:
        _run(["ip", "link", "add", ifb, "type", "ifb"], check=False)
        _run(["ip", "link", "set", ifb, "up"])
        _run(["tc", "qdisc", "add", "dev", iface, "handle", "ffff:", "ingress"])
        _run(["tc", "filter", "add", "dev", iface, "parent", "ffff:", "protocol", "ip",
              "u32", "match", "u32", "0", "0", "action", "mirred", "egress", "redirect",
              "dev", ifb])
        _build_tree(ifb, [("dport", port, profiles.get(name)["uplink"])
                          for port, name in port_profiles.items()])
    except NetemError as exc:
        _run(["tc", "qdisc", "del", "dev", iface, "ingress"], check=False)
        print(f"netem: uplink NOT shaped (no IFB support?): {exc}", file=sys.stderr)
        return False
    return True


def describe(dev: str) -> str:
    return _run(["tc", "-s", "qdisc", "show", "dev", dev], check=False).stdout
