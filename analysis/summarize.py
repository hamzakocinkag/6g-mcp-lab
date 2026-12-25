"""Summarize a benchmark CSV with bootstrap 95% confidence intervals.

    python analysis/summarize.py results/local_docker.csv [--metric wall_ms] [--ref none]
                                 [--stat mean|median]

For every (profile, slice, calls) group it prints each variant's mean (or
median) with a 95% CI, and the difference to the reference variant with a
95% CI. A difference whose CI contains 0 is not distinguishable from noise
at this sample size. On lossy profiles session times are heavy-tailed (a
few TCP retransmission stalls dominate the mean), so report the median as
well. Uses only the standard library.
"""
import argparse
import csv
import random
import statistics
from collections import defaultdict

RESAMPLES = 5000


STATS = {"mean": statistics.fmean, "median": statistics.median}


def bootstrap_ci(values, rng, stat=statistics.fmean):
    est = sorted(stat(rng.choices(values, k=len(values))) for _ in range(RESAMPLES))
    return est[int(0.025 * RESAMPLES)], est[int(0.975 * RESAMPLES) - 1]


def bootstrap_diff_ci(a, b, rng, stat=statistics.fmean):
    diffs = sorted(stat(rng.choices(a, k=len(a))) - stat(rng.choices(b, k=len(b)))
                   for _ in range(RESAMPLES))
    return diffs[int(0.025 * RESAMPLES)], diffs[int(0.975 * RESAMPLES) - 1]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("csv")
    parser.add_argument("--metric", default="wall_ms")
    parser.add_argument("--ref", default="none", help="reference variant for differences")
    parser.add_argument("--stat", default="mean", choices=list(STATS))
    args = parser.parse_args()
    stat = STATS[args.stat]

    groups = defaultdict(lambda: defaultdict(list))
    failed = defaultdict(int)
    order = []
    with open(args.csv, encoding="utf-8") as f:
        for row in csv.DictReader(f):
            key = (row["profile"], row.get("slice", ""), int(row["calls"]))
            if key not in groups:
                order.append(key)
            if row.get("ok", "True") != "True":
                failed[(key, row["variant"])] += 1
                continue
            groups[key][row["variant"]].append(float(row[args.metric]))

    rng = random.Random(0)
    print(f"| profile | slice | calls | variant | n | {args.metric} {args.stat} [95% CI] | diff vs {args.ref} [95% CI] |")
    print("|---|---|---|---|---|---|---|")
    for key in order:
        profile, slice_name, calls = key
        ref = groups[key].get(args.ref)
        for variant, values in groups[key].items():
            lo, hi = bootstrap_ci(values, rng, stat)
            cell = f"{stat(values):.1f} [{lo:.1f}, {hi:.1f}]"
            if ref and variant != args.ref:
                dlo, dhi = bootstrap_diff_ci(values, ref, rng, stat)
                diff = f"{stat(values) - stat(ref):+.1f} [{dlo:+.1f}, {dhi:+.1f}]"
                if dlo <= 0 <= dhi:
                    diff += " (n.s.)"
            else:
                diff = "-"
            n = f"{len(values)}" + (f" ({failed[(key, variant)]} failed)" if failed[(key, variant)] else "")
            print(f"| {profile} | {slice_name} | {calls} | {variant} | {n} | {cell} | {diff} |")


if __name__ == "__main__":
    main()
