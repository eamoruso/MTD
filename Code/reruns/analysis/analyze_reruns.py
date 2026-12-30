#!/usr/bin/env python3
"""Summarise a reruns results folder (macOS or Windows) with intervals.

DRAFT of 2026-12-17. Standard library only (no scipy), Python 3.8+.

    python3 analyze_reruns.py <results-folder> [<results-folder> ...]

For every exp*.csv in each folder it writes, next to the CSVs:
  summary.md   one table per experiment, per condition
  summary.csv  the same numbers, one row per (file, group, column)

What is computed (the review asked for variability everywhere):
  * numeric columns: n, mean, SD, 95% CI of the mean (Student t), median,
    95th percentile, min, max. Empty cells are skipped, and counted.
  * 0/1 columns (detected, relaunched, pass, ...): k/n with a 95% Wilson
    interval, which behaves well at 30/30 (it gives about 88.6-100%).
  * Exp 8: Welch 95% CI of the difference protected - baseline and
    mutate_only - baseline for each overhead metric, and an equivalence
    verdict against margins that are DEFAULTS FOR EDWARD TO CHECK:
      CPU (percent of one core): +-2 percentage points
      memory (MB): +-5 % of the baseline mean
    "equivalent" means the whole 90% CI of the difference (two one-sided
    tests at 5%) lies inside the margin.
"""
import csv
import glob
import math
import os
import sys

GROUP_COLS = ("condition", "mode", "strategy")
SKIP_COLS = {"trial", "killed_pid", "new_pid", "mutant", "sha256", "seed"}
# Exp 8 columns that are overhead metrics (macOS and Windows names)
EXP8_CPU = ("tree_cpu_core_pct", "tree_cpu_core_pct_steady", "tree_core_pct", "tree_pcpu_mean", "root_core_pct", "root_pcpu_mean")
EXP8_MEM = ("tree_rss_mean_mb", "tree_rss_steady_mb", "tree_rss_peak_mb", "tree_ws_mean_mb", "tree_ws_peak_mb", "tree_private_peak_mb", "root_rss_mean_mb", "root_ws_mean_mb")
CPU_MARGIN_PP = 2.0      # DEFAULT, check
MEM_MARGIN_FRAC = 0.05   # DEFAULT, check


# ----------------------------- distributions --------------------------------
def _betacf(a, b, x):
    tiny = 1e-300
    qab, qap, qam = a + b, a + 1.0, a - 1.0
    c, d = 1.0, 1.0 - qab * x / qap
    d = 1.0 / (d if abs(d) > tiny else tiny)
    h = d
    for m in range(1, 300):
        m2 = 2 * m
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1.0 + aa * d; d = 1.0 / (d if abs(d) > tiny else tiny)
        c = 1.0 + aa / c if abs(c) > tiny else 1.0 + aa / tiny
        h *= d * c
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1.0 + aa * d; d = 1.0 / (d if abs(d) > tiny else tiny)
        c = 1.0 + aa / c if abs(c) > tiny else 1.0 + aa / tiny
        de = d * c; h *= de
        if abs(de - 1.0) < 1e-12:
            break
    return h


def _ibeta(a, b, x):
    if x <= 0: return 0.0
    if x >= 1: return 1.0
    lb = math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b) + a * math.log(x) + b * math.log(1 - x)
    if x < (a + 1) / (a + b + 2):
        return math.exp(lb) * _betacf(a, b, x) / a
    return 1.0 - math.exp(lb) * _betacf(b, a, 1 - x) / b


def t_cdf(t, df):
    x = df / (df + t * t)
    p = 0.5 * _ibeta(df / 2.0, 0.5, x)
    return 1 - p if t > 0 else p


def t_quantile(p, df):
    lo, hi = -1000.0, 1000.0
    for _ in range(200):
        mid = (lo + hi) / 2
        if t_cdf(mid, df) < p: lo = mid
        else: hi = mid
    return (lo + hi) / 2


def wilson(k, n, z=1.959963984540054):
    if n == 0: return (float("nan"), float("nan"))
    p = k / n; den = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / den
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    lo = 0.0 if k == 0 else max(0.0, centre - half)
    hi = 1.0 if k == n else min(1.0, centre + half)
    return (lo, hi)


def percentile(xs, q):   # linear interpolation, like numpy's default
    s = sorted(xs)
    if not s: return float("nan")
    pos = (len(s) - 1) * q; lo = int(math.floor(pos)); hi = min(lo + 1, len(s) - 1)
    return s[lo] + (s[hi] - s[lo]) * (pos - lo)


def describe(xs):
    n = len(xs)
    m = sum(xs) / n
    sd = math.sqrt(sum((x - m) ** 2 for x in xs) / (n - 1)) if n > 1 else float("nan")
    if n > 1:
        h = t_quantile(0.975, n - 1) * sd / math.sqrt(n); ci = (m - h, m + h)
    else:
        ci = (float("nan"), float("nan"))
    return dict(n=n, mean=m, sd=sd, ci_lo=ci[0], ci_hi=ci[1], median=percentile(xs, .5),
                p95=percentile(xs, .95), min=min(xs), max=max(xs))


def welch(a, b, level=0.95):
    """CI of mean(a) - mean(b)."""
    na, nb = len(a), len(b)
    if na < 2 or nb < 2: return None
    ma, mb = sum(a) / na, sum(b) / nb
    va = sum((x - ma) ** 2 for x in a) / (na - 1); vb = sum((x - mb) ** 2 for x in b) / (nb - 1)
    se2 = va / na + vb / nb
    d = ma - mb
    if se2 == 0: return dict(diff=d, lo=d, hi=d, df=float("inf"))
    df = se2 ** 2 / ((va / na) ** 2 / (na - 1) + (vb / nb) ** 2 / (nb - 1))
    h = t_quantile(1 - (1 - level) / 2, df) * math.sqrt(se2)
    return dict(diff=d, lo=d - h, hi=d + h, df=df)


# ------------------------------- helpers -------------------------------------
def num(v):
    try:
        f = float(v)
        return f if math.isfinite(f) else None
    except (TypeError, ValueError):
        return None


def fmt(x, nd=1):
    if x is None or (isinstance(x, float) and math.isnan(x)): return "-"
    if isinstance(x, float) and abs(x) >= 1000: nd = 0
    return f"{x:.{nd}f}"


def group_of(row, cols):
    g = [row[c] for c in GROUP_COLS if c in cols and row.get(c)]
    if "generation" in cols and row.get("generation"): g.append("gen" + row["generation"])
    return " / ".join(g) or "all"


def analyse_file(path, out_rows, md):
    with open(path, newline="") as f:
        rd = csv.DictReader(f); cols = rd.fieldnames or []; rows = list(rd)
    name = os.path.basename(path)
    md.append(f"\n## {name}  ({len(rows)} rows)\n")
    if not rows: md.append("No rows.\n"); return {}
    groups = {}
    for r in rows: groups.setdefault(group_of(r, cols), []).append(r)
    md.append("| group | column | n | mean | SD | 95% CI | median | p95 | min-max | k/n (Wilson 95%) | blank |")
    md.append("|---|---|---|---|---|---|---|---|---|---|---|")
    vals_by = {}
    for g, rs in groups.items():
        for c in cols:
            if c in SKIP_COLS or c in GROUP_COLS or c == "generation": continue
            raw = [r.get(c, "") for r in rs]
            xs = [num(v) for v in raw]; nums = [x for x in xs if x is not None]
            text = [v for v in raw if v not in ("", None) and num(v) is None]
            blank = sum(1 for v in raw if v in ("", None))
            if text and not nums:   # e.g. critical_ms "present", TIMEOUT
                vc = {}
                for v in text: vc[v] = vc.get(v, 0) + 1
                md.append(f"| {g} | {c} | {len(raw)} | | | | | | | {', '.join(f'{k}: {v}' for k, v in sorted(vc.items()))} | {blank} |")
                out_rows.append(dict(file=name, group=g, column=c, n=len(raw), note=str(vc), blank=blank)); continue
            if not nums:
                if blank: md.append(f"| {g} | {c} | 0 | | | | | | | | {blank} |")
                continue
            vals_by[(g, c)] = nums
            d = describe(nums)
            binary = all(x in (0.0, 1.0) for x in nums)
            kn = ""
            if binary:
                k = int(sum(nums)); lo, hi = wilson(k, len(nums))
                kn = f"{k}/{len(nums)} ({100*lo:.1f}-{100*hi:.1f}%)"
            ci = f"{fmt(d['ci_lo'])} to {fmt(d['ci_hi'])}"
            md.append(f"| {g} | {c} | {d['n']} | {fmt(d['mean'], 2)} | {fmt(d['sd'], 2)} | {ci} | {fmt(d['median'])} | {fmt(d['p95'])} | {fmt(d['min'])}-{fmt(d['max'])} | {kn} | {blank} |")
            row = dict(file=name, group=g, column=c, blank=blank, **d)
            if binary: row.update(k=int(sum(nums)), wilson_lo=lo, wilson_hi=hi)
            if text: row["note"] = f"{len(text)} non-numeric cells ignored"
            out_rows.append(row)
    return vals_by


def exp8_compare(vals_by, md, out_rows, fname):
    md.append("\n### Exp 8: difference from baseline (Welch)\n")
    md.append(f"Margins are defaults to check: CPU +-{CPU_MARGIN_PP} percentage points of one core; memory +-{int(MEM_MARGIN_FRAC*100)}% of the baseline mean.\n")
    md.append("| comparison | metric | diff | 95% CI | 90% CI | margin | equivalent? |")
    md.append("|---|---|---|---|---|---|---|")
    for cond in ("protected", "mutate_only"):
        for metric in EXP8_CPU + EXP8_MEM:
            a, b = vals_by.get((cond, metric)), vals_by.get(("baseline", metric))
            if not a or not b: continue
            w95, w90 = welch(a, b, .95), welch(a, b, .90)
            if not w95: continue
            mb = sum(b) / len(b)
            margin = CPU_MARGIN_PP if metric in EXP8_CPU else MEM_MARGIN_FRAC * mb
            eq = "yes" if (-margin < w90["lo"] and w90["hi"] < margin) else "no"
            md.append(f"| {cond} - baseline | {metric} | {fmt(w95['diff'], 2)} | {fmt(w95['lo'], 2)} to {fmt(w95['hi'], 2)} | {fmt(w90['lo'], 2)} to {fmt(w90['hi'], 2)} | +-{fmt(margin, 2)} | {eq} |")
            out_rows.append(dict(file=fname, group=f"{cond}-baseline", column=metric, mean=w95["diff"], ci_lo=w95["lo"], ci_hi=w95["hi"],
                                 note=f"welch df={w95['df']:.1f}; 90% CI {w90['lo']:.3f}..{w90['hi']:.3f}; margin {margin:.3f}; equivalent={eq}"))


def analyse_folder(folder):
    files = sorted(glob.glob(os.path.join(folder, "exp*.csv")))
    if not files: print(f"{folder}: no exp*.csv files"); return
    md = [f"# Reruns summary: {os.path.basename(os.path.normpath(folder))}\n",
          "Generated by analyze_reruns.py. CIs: Student t for means, Wilson for proportions."]
    for meta in ("meta.txt", "meta.json"):
        p = os.path.join(folder, meta)
        if os.path.exists(p):
            md.append(f"\n<details><summary>{meta}</summary>\n\n```\n{open(p).read().strip()}\n```\n</details>")
    out_rows = []
    for f in files:
        vals = analyse_file(f, out_rows, md)
        if os.path.basename(f).startswith("exp8"): exp8_compare(vals, md, out_rows, os.path.basename(f))
    with open(os.path.join(folder, "summary.md"), "w") as f: f.write("\n".join(md) + "\n")
    keys = ["file", "group", "column", "n", "mean", "sd", "ci_lo", "ci_hi", "median", "p95", "min", "max", "k", "wilson_lo", "wilson_hi", "blank", "note"]
    with open(os.path.join(folder, "summary.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=keys, extrasaction="ignore"); w.writeheader(); w.writerows(out_rows)
    print(f"{folder}: wrote summary.md and summary.csv ({len(files)} experiment files)")


def _selftest():
    assert abs(t_quantile(0.975, 29) - 2.0452) < 1e-3
    assert abs(t_quantile(0.975, 1e6) - 1.95996) < 1e-3
    lo, hi = wilson(30, 30); assert abs(lo - 0.8865) < 1e-3 and hi == 1.0
    lo, hi = wilson(0, 30); assert lo == 0.0 and abs(hi - 0.1135) < 1e-3


if __name__ == "__main__":
    _selftest()
    if len(sys.argv) < 2:
        print(__doc__); sys.exit(1)
    for d in sys.argv[1:]: analyse_folder(d)
