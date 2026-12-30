#!/usr/bin/env python3
"""Timing helper for run_reruns.sh (macOS / Linux). Standard library only.

Doing the act and the wait in one process gives ~5 ms resolution, where the
old harness paid ~30 ms per `python3 -c` clock read.

  rr.py now
      Print wall-clock milliseconds.

  rr.py watch --log FILE [--action ACT] [--event NAME:NEED:REGEX ...]
              [--gone PID[,PID...]] [--timeout MS] [--stop NAME[,NAME...]]
      Take t0, perform ACT, then poll FILE until every event has fired, a
      --stop event fired, or --timeout passed. An event fires when REGEX has
      matched NEED more lines than it did at t0. --gone fires when none of the
      PIDs is alive. Prints one "name=ms" per event ("name=" if it never fired).
      ACT is one of  none | kill:PID | append:PATH | mkdir:PATH | spawn
      spawn: start the command given after "--" in --spawn-cwd with stdout and
      stderr to FILE (extra environment from --spawn-env K=V) and print its
      "pid=N" first, so t0 is the launch itself.

  rr.py sample --root PID --seconds N --out FILE [--log FILE]
      Exp 8. Once a second, read every process once with ps, take the tree
      under PID, and record CPU and memory. Prints summary "name=value" lines.

  rr.py persist --log FILE --target PATH [--timeout MS]
      Exp 5 "persistent" condition. Append to TARGET, then each time the
      program logs "[REPAIR] replacement: <path>", append to that new path at
      once, until "[CRITICAL]" appears or the timeout passes. Prints
      critical=ms tampers=N repairs=N max_consecutive=N first_warn=ms.

Only touches the files and PIDs it is given.
"""
import argparse
import json
import os
import re
import signal
import subprocess
import sys
import time

POLL_S = 0.005
TAMPER = b"TAMPER"


def now_ms():
    return int(time.time() * 1000)


def read(path):
    try:
        with open(path, "r", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def append(path):
    with open(path, "ab") as f:
        f.write(TAMPER)


def act(spec, a=None):
    if spec in (None, "", "none"):
        return
    kind, _, arg = spec.partition(":")
    if kind == "spawn":
        env = dict(os.environ)
        for kv in a.spawn_env or []:
            k, _, v = kv.partition("=")
            env[k] = v
        cmd = [c for c in a.command if c != "--"]
        out = open(a.log, "ab")
        proc = subprocess.Popen(cmd, cwd=a.spawn_cwd, stdout=out, stderr=subprocess.STDOUT,
                                stdin=subprocess.DEVNULL, env=env)
        print("pid=%d" % proc.pid, flush=True)
        return
    if kind == "kill":
        os.kill(int(arg), signal.SIGKILL)
    elif kind == "append":
        append(arg)
    elif kind == "mkdir":
        os.makedirs(arg, exist_ok=True)
    else:
        sys.exit("unknown action " + spec)


def watch(a):
    events = []
    text = read(a.log)
    for spec in a.event or []:
        name, need, rx = spec.split(":", 2)
        r = re.compile(rx, re.M)
        events.append([name, int(need), r, len(r.findall(text)), None])
    gone_pids = [int(p) for p in a.gone.split(",") if p] if a.gone else []
    stop = set(a.stop.split(",")) if a.stop else set()
    t0 = time.monotonic()
    act(a.action, a)
    gone_ms = None
    while True:
        el = int((time.monotonic() - t0) * 1000)
        text = read(a.log)
        for e in events:
            if e[4] is None and len(e[2].findall(text)) >= e[3] + e[1]:
                e[4] = el
        if gone_pids and gone_ms is None and not any(alive(p) for p in gone_pids):
            gone_ms = el
        done = all(e[4] is not None for e in events) and (not gone_pids or gone_ms is not None)
        stopped = any(e[0] in stop and e[4] is not None for e in events)
        if done or stopped or el >= a.timeout:
            break
        time.sleep(POLL_S)
    for e in events:
        print("%s=%s" % (e[0], "" if e[4] is None else e[4]))
    if gone_pids:
        print("gone=%s" % ("" if gone_ms is None else gone_ms))


def persist(a):
    rep = re.compile(r"\[REPAIR\] replacement: (\S+)")
    warn = re.compile(r"integrity check failed \((\d+) consecutive\)")
    crit = re.compile(r"\[CRITICAL\]")
    text = read(a.log)
    base_rep = len(rep.findall(text))
    base_warn = len(warn.findall(text))
    logdir = os.path.dirname(os.path.abspath(a.log))
    t0 = time.monotonic()
    append(a.target)
    tampers, seen, crit_ms, first_warn = 1, base_rep, None, None
    while True:
        el = int((time.monotonic() - t0) * 1000)
        text = read(a.log)
        reps = rep.findall(text)
        while len(reps) > seen:  # tamper every new replacement right away
            p = reps[seen]
            seen += 1
            if not os.path.isabs(p):
                p = os.path.join(a.workdir or logdir, p)
            try:
                append(p)
                tampers += 1
            except OSError:
                pass
        ws = warn.findall(text)
        if first_warn is None and len(ws) > base_warn:
            first_warn = el
        if crit.search(text):
            crit_ms = el
            break
        if el >= a.timeout:
            break
        time.sleep(POLL_S)
    ws = [int(x) for x in warn.findall(read(a.log))[base_warn:]]
    print("critical=%s" % ("" if crit_ms is None else crit_ms))
    print("tampers=%d" % tampers)
    print("repairs=%d" % (seen - base_rep))
    print("max_consecutive=%d" % (max(ws) if ws else 0))
    print("first_warn=%s" % ("" if first_warn is None else first_warn))


def ps_table():
    """pid -> (ppid, pcpu, rss_kb, cputime_s) from one ps call."""
    out = subprocess.run(["ps", "-axo", "pid=,ppid=,pcpu=,rss=,time="],
                         capture_output=True, text=True).stdout
    t = {}
    for line in out.splitlines():
        f = line.split()
        if len(f) < 5:
            continue
        try:
            t[int(f[0])] = (int(f[1]), float(f[2]), int(f[3]), cputime(f[4]))
        except ValueError:
            continue
    return t


def cputime(s):
    """ps time: [dd-][hh:]mm:ss[.ss] -> seconds."""
    days = 0
    if "-" in s:
        d, s = s.split("-", 1)
        days = int(d)
    parts = [float(x) for x in s.split(":")]
    sec = 0.0
    for x in parts:
        sec = sec * 60 + x
    return days * 86400 + sec


def tree(t, root):
    kids, todo = [], [root]
    while todo:
        p = todo.pop()
        if p in t:
            kids.append(p)
        todo.extend(c for c, v in t.items() if v[0] == p)
    return kids


def sample(a):
    ready_rx = re.compile(r"engine ready")
    t0 = time.monotonic()
    ready_s = None
    rows = []
    prev = {}
    with open(a.out, "w") as f:
        for i in range(a.seconds):
            el = time.monotonic() - t0
            if a.log and ready_s is None and ready_rx.search(read(a.log)):
                ready_s = el
            t = ps_table()
            pids = tree(t, a.root)
            pcpu = sum(t[p][1] for p in pids)
            rss = sum(t[p][2] for p in pids) / 1024.0
            ct = {p: t[p][3] for p in pids}
            # CPU from cumulative time: only processes seen in both samples
            dcpu = sum(ct[p] - prev[p] for p in ct if p in prev and ct[p] >= prev[p])
            row = {"t_s": round(el, 3), "pids": len(pids), "pcpu_sum": round(pcpu, 2),
                   "rss_mb": round(rss, 2), "cpu_s_delta": round(dcpu, 4),
                   "root_pcpu": t.get(a.root, (0, 0, 0, 0))[1],
                   "root_rss_mb": round(t.get(a.root, (0, 0, 0, 0))[2] / 1024.0, 2)}
            f.write(json.dumps(row) + "\n")
            rows.append(row)
            prev = ct
            time.sleep(max(0.0, (i + 1) - (time.monotonic() - t0)))
    def mean(xs):
        return round(sum(xs) / len(xs), 3) if xs else ""
    steady = [r for r in rows if ready_s is not None and r["t_s"] >= ready_s + 5]
    print("samples=%d" % len(rows))
    print("ready_s=%s" % ("" if ready_s is None else round(ready_s, 3)))
    print("tree_pcpu_mean=%s" % mean([r["pcpu_sum"] for r in rows]))
    print("tree_cpu_core_pct=%s" % mean([100.0 * r["cpu_s_delta"] for r in rows[1:]]))
    print("tree_cpu_core_pct_steady=%s" % mean([100.0 * r["cpu_s_delta"] for r in steady]))
    print("tree_rss_mean_mb=%s" % mean([r["rss_mb"] for r in rows]))
    print("tree_rss_peak_mb=%s" % (max(r["rss_mb"] for r in rows) if rows else ""))
    print("tree_rss_steady_mb=%s" % mean([r["rss_mb"] for r in steady]))
    print("root_pcpu_mean=%s" % mean([r["root_pcpu"] for r in rows]))
    print("root_rss_mean_mb=%s" % mean([r["root_rss_mb"] for r in rows]))


def main():
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="sub", required=True)
    sub.add_parser("now")
    w = sub.add_parser("watch")
    w.add_argument("--log", required=True)
    w.add_argument("--action")
    w.add_argument("--event", action="append")
    w.add_argument("--gone")
    w.add_argument("--stop")
    w.add_argument("--timeout", type=int, default=15000)
    w.add_argument("--spawn-cwd")
    w.add_argument("--spawn-env", action="append")
    w.add_argument("command", nargs=argparse.REMAINDER)
    s = sub.add_parser("persist")
    s.add_argument("--log", required=True)
    s.add_argument("--target", required=True)
    s.add_argument("--workdir")
    s.add_argument("--timeout", type=int, default=60000)
    m = sub.add_parser("sample")
    m.add_argument("--root", type=int, required=True)
    m.add_argument("--seconds", type=int, default=60)
    m.add_argument("--out", required=True)
    m.add_argument("--log")
    a = p.parse_args()
    if a.sub == "now":
        print(now_ms())
    elif a.sub == "watch":
        watch(a)
    elif a.sub == "sample":
        sample(a)
    else:
        persist(a)


if __name__ == "__main__":
    main()
