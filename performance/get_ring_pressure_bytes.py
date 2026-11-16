#!/usr/bin/env python3
"""Build the single time-series CSV behind the revised Fig. 12 (ring
occupancy and byte rate under attack, replacing the old syscalls/sec
argument) from an eauditd daemon log produced by performance/get_throttling_data.

Both line shapes below are gated solely by EPROV_DEBUG_RING=1 (see
eauditd.C's set_quota() and its RING-sample print) -- get_throttling_data
already sets this unconditionally via --setenv, so no extra environment
variables are needed to reproduce this data. Both are already
wall-clock-timestamped by get_throttling_data's ts_filter:

  RING t=<rel_ms>ms used=<used>/<capacity> (<pct>%) produce=<Bps> drain=<Bps>
       fill=<Bps> ...
    emitted every controller tick (~4 ms); gives ring_pct/produce/drain/fill
    (bytes per wall-clock second) and the calibrated T_P/T_G.

  BYTE_GROUP t=<ns> dt=<ns> epoch=<n> cg=<id> bytes=<n> rate=<B/CPU-s>
       cpu_ns=<ns> wall=<B/s>
    emitted per cgroup per controller tick while detailed accounting is
    enabled (ring at or above the 20% accounting watermark), gated by
    EPROV_DEBUG_WINDOWS=1 (also set by get_throttling_data). The attacker
    cgroup's bytes/cpu_ns gives its serialized bytes per CPU-second, the
    quantities the controller compares against T_P and T_G.

  SETQUOTA unit=<path> t=<rel_ms>ms quota=<quota_us_per_s> restore=<0|1>
       start|done
    emitted on each enforcement/restoration write; only "done" lines mark an
    applied change. quota_us_per_s is microseconds of CPU granted per
    wall-clock second (cgroup v2 cpu.max converted to a per-second rate), so
    quota_cpus = quota_us_per_s / 1e6; the sentinel UINT64_MAX means
    "restored to unconstrained" and is reported as ncores.

  QUOTA target=<unit>[/pid-<pid>] quota_us=<us_per_s>
  QUOTA target=<unit>[/pid-<pid>] restore=1
    emitted (EPROV_DEBUG_RING=1) on every applied constraint and on every
    release, for both the per-process stage (target .../pid-N, confined under
    eprov.restricted) and the cgroup stage (target = unit). These replace
    SETQUOTA, which only the cgroup stage prints. The attacker's CPU
    allowance at any instant is the sum of its active per-process caps,
    bounded by an active cgroup cap.

Output columns: elapsed_s, ring_pct, produce_Bps, drain_Bps, fill_Bps,
quota_cpus, quota_pct_of_Ncores, throttled, attack_Bpcs, process_threshold,
cgroup_threshold. attack_Bpcs is the attacker cgroup's bytes per CPU-second
(sum of bytes / sum of cpu_ns over the row's BYTE_GROUP samples); it is empty
for rows with no accounting sample or under 1 ms of CPU, since the rate is
undefined there. quota_cpus/quota_pct are
forward-filled onto every RING sample (starting from ncores/100%, i.e.
unconstrained, before the first SETQUOTA line) so a single row lets you plot
ring occupancy, byte rate, and enforcement state on one time axis.
"""

import argparse
import bisect
import csv
import re

RING_RE = re.compile(
    r"^(?P<ts>[0-9]+\.[0-9]+)\s+RING\s+t=[0-9.]+ms\s+"
    r"used=(?P<used>\d+)/(?P<capacity>\d+)\s+\((?P<pct>[0-9.]+)%\)\s+"
    r"produce=(?P<produce>-?\d+)\s+drain=(?P<drain>-?\d+)\s+"
    r"fill=(?P<fill>-?\d+)\s.*?\bT_P=(?P<TP>[0-9.]+)\s+"
    r"B_MAX\*=[0-9.]+\s+T_G=(?P<TG>[0-9.]+)")
BYTE_GROUP_RE = re.compile(
    r"^(?P<ts>[0-9]+\.[0-9]+)\s+BYTE_GROUP\s.*\bcg=(?P<cg>\d+)\s+"
    r"bytes=(?P<bytes>\d+)\s+rate=\S+\s+cpu_ns=(?P<cpu>\d+)")
TRIGGER_RE = re.compile(
    r"^(?P<ts>[0-9]+\.[0-9]+)\s+BYTE_TRIGGER\s+stage=(?P<stage>\w+)\s+"
    r"(?:pid=(?P<pid>\d+)|cg=(?P<cg>\d+))\s+rate=(?P<rate>[0-9.]+)")
ACCOUNTING_RE = re.compile(
    r"^(?P<ts>[0-9]+\.[0-9]+)\s+Throttle byte accounting:\s+(?P<state>enabled|disabled)")
PID_TARGET_RE = re.compile(r"/pid-(\d+)$")
ACCOUNTING_ID_RE = re.compile(r"^[0-9.]+\s+Throttled .*accounting-id=(?P<cg>\d+)")
SETQUOTA_RE = re.compile(
    r"^(?P<ts>[0-9]+\.[0-9]+)\s+SETQUOTA\s+unit=\S+\s+t=[0-9.]+ms\s+"
    r"quota=(?P<quota>\d+)\s+restore=(?P<restore>[01])\s+done$")

QUOTA_RE = re.compile(
    r"^(?P<ts>[0-9]+\.[0-9]+)\s+QUOTA\s+target=(?P<target>\S+)\s+"
    r"(?:quota_us=(?P<quota>\d+)|restore=1)$")

UNLIMITED = 18446744073709551615


TS_RE = re.compile(r"^(?P<ts>[0-9]+\.[0-9]+)\s")


def parse(daemon_log, ncores):
    ring_rows = []
    quota_events = []
    groups = {}  # cg id -> [(ts, bytes, cpu_ns)]
    accounting_ids = {}
    thresholds = None
    caps = {}  # active QUOTA target -> CPUs
    quota_lines = []
    # Processes the controller has named (trigger or cap) and not seen exit.
    # Until every one of them holds a cap, the uncapped ones can still use
    # any CPU, so the allowance is reported as ncores rather than the sum of
    # the caps applied so far.
    known_pids = set()
    events = []  # (ts, event, detail)
    t0 = None
    with open(daemon_log, "r", errors="replace") as handle:
        for line in handle:
            if t0 is None:
                # Match get_throttling_data's own t0 (the timestamp on the
                # daemon log's first line, via `awk 'NR==1{print $1}'`) so
                # elapsed_s here lines up with its .ring.csv/.quota.csv,
                # rather than starting a few ms later at the first RING or
                # SETQUOTA line.
                head = TS_RE.match(line)
                if head:
                    t0 = float(head.group("ts"))
            m = RING_RE.match(line)
            if m:
                ring_rows.append((
                    float(m.group("ts")),
                    float(m.group("pct")),
                    int(m.group("produce")),
                    int(m.group("drain")),
                    int(m.group("fill")),
                ))
                if thresholds is None:
                    thresholds = (float(m.group("TP")), float(m.group("TG")))
                continue
            m = BYTE_GROUP_RE.match(line)
            if m:
                groups.setdefault(int(m.group("cg")), []).append((
                    float(m.group("ts")), int(m.group("bytes")),
                    int(m.group("cpu"))))
                continue
            m = TRIGGER_RE.match(line)
            if m:
                ts = float(m.group("ts"))
                if m.group("pid"):
                    known_pids.add(m.group("pid"))
                    events.append((ts, "trigger-process",
                                   f"pid={m.group('pid')} rate={m.group('rate')}"))
                else:
                    events.append((ts, "trigger-cgroup",
                                   f"cg={m.group('cg')} rate={m.group('rate')}"))
                continue
            m = ACCOUNTING_RE.match(line)
            if m:
                events.append((float(m.group("ts")),
                               "accounting-" + m.group("state"), ""))
                continue
            m = ACCOUNTING_ID_RE.match(line)
            if m:
                cg = int(m.group("cg"))
                accounting_ids[cg] = accounting_ids.get(cg, 0) + 1
                continue
            m = QUOTA_RE.match(line)
            if m:
                ts = float(m.group("ts"))
                target = m.group("target")
                pid = PID_TARGET_RE.search(target)
                pid = pid.group(1) if pid else None
                restore = False
                if m.group("quota") is not None:
                    caps[target] = int(m.group("quota")) / 1e6
                    if pid:
                        known_pids.add(pid)
                    events.append((ts, "cap", f"target={target} "
                                   f"cpus={caps[target]:.6f}"))
                else:
                    caps.pop(target, None)
                    restore = not caps
                    events.append((ts, "release", f"target={target}"))
                capped = {PID_TARGET_RE.search(t).group(1): c
                          for t, c in caps.items() if PID_TARGET_RE.search(t)}
                group_caps = [c for t, c in caps.items()
                              if not PID_TARGET_RE.search(t)]
                cpus = float(ncores)
                if capped and known_pids <= set(capped):
                    cpus = min(cpus, sum(capped.values()))
                if group_caps:
                    cpus = min([cpus] + group_caps)
                # throttled (any cap active) is tracked separately from the
                # allowance so shading starts at the first applied cap.
                quota_lines.append((ts, cpus, restore, bool(caps)))
                continue
            m = SETQUOTA_RE.match(line)
            if m:
                quota = int(m.group("quota"))
                cpus = float(ncores) if quota == UNLIMITED else quota / 1e6
                restore = m.group("restore") == "1"
                quota_events.append((float(m.group("ts")), cpus, restore,
                                     cpus < ncores))

    if t0 is None or not ring_rows:
        raise SystemExit("no timestamped RING lines found in daemon log "
                          "(was the logger run with EPROV_DEBUG_RING=1?)")
    if quota_lines:  # QUOTA covers both stages; SETQUOTA only the cgroup one
        quota_events = quota_lines
    quota_events.sort(key=lambda row: row[0])
    events.sort(key=lambda row: row[0])
    return (t0, ring_rows, quota_events, groups, accounting_ids, thresholds,
            events)


def pick_attack_cgroup(groups, accounting_ids):
    """The cgroup the controller throttled (accounting-id= on Throttled lines);
    without enforcement, the cgroup that produced the most bytes."""
    if accounting_ids:
        return max(accounting_ids, key=accounting_ids.get)
    if groups:
        return max(groups, key=lambda cg: sum(b for _, b, _ in groups[cg]))
    return None


def attach_cpu_samples(ring_rows, samples):
    """Give each ring row the attacker bytes and CPU of the BYTE_GROUP samples
    logged at or after it and before the next ring row. eauditd prints a
    tick's RING line first and that tick's BYTE_GROUP lines right after it.
    Samples with no measured CPU time have an undefined CPU-normalized rate."""
    rows = sorted(ring_rows)
    totals = [[0, 0] for _ in rows]
    stamps = [row[0] for row in rows]
    for ts, nbytes, cpu in samples:
        if not cpu:
            continue
        i = bisect.bisect_right(stamps, ts) - 1
        if i < 0:
            continue
        totals[i][0] += nbytes
        totals[i][1] += cpu
    return [row + tuple(total) for row, total in zip(rows, totals)]


def cpu_rate(nbytes, cpu_ns):
    return nbytes * 1e9 / cpu_ns if cpu_ns else None


def resolve_quota(ts, quota_events, idx, current):
    """current is (cpus, throttled); returns the state in force at ts."""
    while idx < len(quota_events) and quota_events[idx][0] <= ts:
        current = (quota_events[idx][1], quota_events[idx][3])
        idx += 1
    return current, idx


def first_restore_ts(quota_events):
    """Timestamp of the first event that leaves no process or group cap active."""
    for ts, _cpus, restore, _throttled in quota_events:
        if restore:
            return ts
    return None


def bin_rows(t0, ring_rows, quota_events, ncores, bin_ms):
    """Aggregate raw ~4ms controller-tick samples into fixed-width bins.

    The raw log has one row per controller tick, which is far denser than a
    figure needs and bloats both the CSV and the LaTeX compile log (pgfplots
    warns once per out-of-range/degenerate point). Bin to bin_ms and reduce
    each bin with the aggregate that keeps the plot honest: max for ring_pct
    (so watermark peaks aren't averaged away) and throttled (so no
    enforcement window is lost to rounding), mean for the byte rates (so the
    line reads as a rate curve instead of tick-level noise).
    """
    bin_s = bin_ms / 1000.0
    idx = 0
    current = (float(ncores), False)
    bins = {}  # bin index -> accumulated lists
    for ts, pct, produce, drain, fill, nbytes, cpu in sorted(ring_rows):
        current, idx = resolve_quota(ts, quota_events, idx, current)
        elapsed = ts - t0
        key = int(elapsed // bin_s)
        bucket = bins.setdefault(key, {
            "elapsed": [], "pct": [], "produce": [], "drain": [],
            "fill": [], "cpus": [], "throttled": [], "bytes": 0, "cpu": 0,
        })
        bucket["throttled"].append(current[1])
        bucket["bytes"] += nbytes
        bucket["cpu"] += cpu
        bucket["elapsed"].append(elapsed)
        bucket["pct"].append(pct)
        bucket["produce"].append(produce)
        bucket["drain"].append(drain)
        bucket["fill"].append(fill)
        bucket["cpus"].append(current[0])

    out_rows = []
    for key in sorted(bins):
        b = bins[key]
        n = len(b["elapsed"])
        elapsed_s = sum(b["elapsed"]) / n
        ring_pct = max(b["pct"])
        produce_bps = sum(b["produce"]) / n
        drain_bps = sum(b["drain"]) / n
        fill_bps = sum(b["fill"]) / n
        quota_cpus = b["cpus"][-1]
        quota_pct = min(b["cpus"]) / ncores * 100
        throttled = any(b["throttled"])
        out_rows.append((elapsed_s, ring_pct, produce_bps, drain_bps,
                          fill_bps, quota_cpus, quota_pct, throttled,
                          cpu_rate(b["bytes"], b["cpu"])))
    return out_rows


def shape_downsample(rows, max_points, lead_in_points=2):
    """Cut an already-resolved row list down to at most max_points rows,
    keeping the visual story a reader needs -- rise, peak, sharp
    post-throttle drop, then the noisy suppressed plateau -- instead of
    losing it to uniform decimation or averaging it away. Every output row
    is a real row from the input, so the plateau still reads as genuinely
    oscillating rather than smoothed flat.

    Four regions, in order:
      lead-in : a couple of points before the attack starts (flat baseline)
      rise    : from first-activity to the produce_Bps peak (forced included)
      drop    : peak to where produce_Bps falls below 15% of peak and stays
                there for ~50ms -- the sharp post-throttle collapse
      plateau : everything after, sampled at even spacing so real noise
                (the suppressed-but-not-zero oscillation) stays visible
    Point budget: lead_in_points fixed, the rest split ~35% rise / 15% drop
    / 50% plateau (rise gets more than drop because the drop is usually
    only a handful of raw samples wide already).
    """
    if len(rows) <= max_points:
        return rows
    produce = [r[2] for r in rows]
    peak_idx = max(range(len(rows)), key=lambda i: produce[i])
    peak_val = produce[peak_idx]

    rise_threshold = 0.02 * peak_val
    rise_start_idx = 0
    for i in range(peak_idx, -1, -1):
        if produce[i] < rise_threshold:
            rise_start_idx = i
            break

    drop_threshold = 0.15 * peak_val
    span = rows[-1][0] - rows[0][0]
    avg_dt = span / (len(rows) - 1) if len(rows) > 1 else 1.0
    required_run = max(1, round(0.05 / avg_dt))  # ~50ms sustained-below-threshold
    settle_idx = len(rows) - 1
    run = 0
    for i in range(peak_idx, len(rows)):
        if produce[i] < drop_threshold:
            run += 1
            if run >= required_run:
                settle_idx = i
                break
        else:
            run = 0

    lead_in = rows[:rise_start_idx]
    rise = rows[rise_start_idx:peak_idx + 1]
    drop = rows[peak_idx + 1:settle_idx + 1]
    plateau = rows[settle_idx + 1:]

    def pick_evenly(seq, n, force_first=False, force_last=False):
        if n <= 0 or not seq:
            return []
        if n >= len(seq):
            return list(seq)
        if n == 1:
            return [seq[0 if force_first else len(seq) - 1]]
        idxs = sorted({round(i * (len(seq) - 1) / (n - 1)) for i in range(n)})
        if force_first:
            idxs[0] = 0
        if force_last:
            idxs[-1] = len(seq) - 1
        return [seq[i] for i in sorted(set(idxs))]

    n_lead = min(len(lead_in), lead_in_points)
    remaining = max_points - n_lead
    n_rise = max(1, min(len(rise), round(remaining * 0.35)))
    n_drop = max(1, min(len(drop), round(remaining * 0.15))) if drop else 0
    n_plateau = max(0, min(len(plateau), remaining - n_rise - n_drop))
    # Rebalance any leftover/shortfall (short regions can't absorb their
    # nominal share) onto whichever region still has unused real rows.
    leftover = remaining - n_rise - n_drop - n_plateau
    for seq, cur in ((plateau, n_plateau), (rise, n_rise), (drop, n_drop)):
        if leftover <= 0:
            break
        extra = min(leftover, len(seq) - cur)
        if extra > 0:
            if seq is plateau:
                n_plateau += extra
            elif seq is rise:
                n_rise += extra
            else:
                n_drop += extra
            leftover -= extra

    return (pick_evenly(lead_in, n_lead)
            + pick_evenly(rise, n_rise, force_last=True)  # always show the peak
            + pick_evenly(drop, n_drop)
            + pick_evenly(plateau, n_plateau, force_first=True, force_last=True))


def print_timeline(t0, ring_rows, events, restore_ts):
    """Key instants of the first episode, all from raw ticks and log lines."""
    rows = sorted(ring_rows)

    def first(kind):
        return next((ts for ts, event, _ in events if event == kind), None)

    def fmt(ts):
        return "n/a" if ts is None else f"{ts - t0:.3f}s"

    peak_produce = max(rows, key=lambda r: r[2])
    peak_ring = max(rows, key=lambda r: r[1])
    trigger = first("trigger-process") or first("trigger-cgroup")
    cap = first("cap")
    caps_before_release = [ts for ts, event, _ in events if event == "cap"
                           and (restore_ts is None or ts < restore_ts)]
    print(f"peak producer rate {peak_produce[2] / 1e6:.1f} MB/s at "
          f"{fmt(peak_produce[0])}; peak ring {peak_ring[1]:.1f}% at "
          f"{fmt(peak_ring[0])}")
    print(f"accounting on {fmt(first('accounting-enabled'))}; first trigger "
          f"{fmt(trigger)}; first cap {fmt(cap)}"
          + (f" (+{(cap - trigger) * 1000:.1f} ms)" if cap and trigger else "")
          + f"; last cap before release {fmt(max(caps_before_release, default=None))}"
          f"; all caps released {fmt(restore_ts)}"
          f"; first individual release {fmt(first('release'))}")


def write_csv(path, rows, thresholds):
    t, tprime = thresholds or ("", "")
    with open(path, "w", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow([
            "elapsed_s", "ring_pct", "produce_Bps", "drain_Bps", "fill_Bps",
            "quota_cpus", "quota_pct_of_ncores", "throttled", "attack_Bpcs",
            "process_threshold", "cgroup_threshold",
        ])
        for elapsed_s, pct, produce, drain, fill, cpus, quota_pct, throttled, \
                bpcs in rows:
            writer.writerow([
                f"{elapsed_s:.3f}", f"{pct:.4f}", f"{produce:.1f}",
                f"{drain:.1f}", f"{fill:.1f}", f"{cpus:.4f}",
                f"{quota_pct:.4f}", "1" if throttled else "0",
                "" if bpcs is None else f"{bpcs:.1f}", t, tprime,
            ])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--daemon-log", required=True)
    parser.add_argument("--ncores", type=int, required=True)
    parser.add_argument("--out-csv", required=True)
    parser.add_argument(
        "--bin-ms", type=float, default=40.0,
        help="aggregation interval in ms for the output CSV (default: 40); "
             "raw controller ticks land every ~4ms, so this collapses "
             "~10 ticks per output row -- enough to cut file size and "
             "compile time without smoothing away the sharp post-throttle "
             "drop or the in-band noise in the enforcing valleys. Pass 0 "
             "to emit every raw tick unaggregated.")
    parser.add_argument(
        "--stop-at-first-restore", action="store_true",
        help="truncate the output at the first SETQUOTA restore=1 event "
             "(i.e. keep the ramp-up, throttle, and cooldown, but stop "
             "before the cgroup gets its quota back and -- if the attacker "
             "is still running -- ramps up again). Without this flag, a "
             "sustained attack shows every restore/re-throttle cycle out "
             "to the end of the log.")
    parser.add_argument(
        "--max-points", type=int, default=None,
        help="cap the output at this many rows, shape-preserving (see "
             "shape_downsample): keeps the rise, peak, and post-throttle "
             "drop, then samples the suppressed plateau at even spacing so "
             "it still reads as oscillating rather than flat. Applied "
             "after --bin-ms; every emitted row is a genuine row from the "
             "input, never an average of several.")
    parser.add_argument(
        "--cgroup-id", type=int, default=None,
        help="cgroup id (BYTE_GROUP cg=) whose bytes/CPU-s to report; "
             "default: the cgroup named by the controller's accounting-id=, "
             "else the cgroup with the most accounted bytes")
    parser.add_argument(
        "--window", default=None, metavar="START:END",
        help="keep only output rows with START <= elapsed_s <= END "
             "(applied before --max-points)")
    parser.add_argument(
        "--events-csv", default=None,
        help="also write elapsed_s,event,detail for accounting on/off, "
             "triggers, caps, releases and exits")
    args = parser.parse_args()

    t0, ring_rows, quota_events, groups, accounting_ids, thresholds, events = \
        parse(args.daemon_log, args.ncores)
    attack_cg = args.cgroup_id or pick_attack_cgroup(groups, accounting_ids)
    ring_rows = attach_cpu_samples(ring_rows, groups.get(attack_cg, []))
    all_quota_events = quota_events
    if args.stop_at_first_restore:
        cutoff = first_restore_ts(quota_events)
        if cutoff is not None:
            ring_rows = [row for row in ring_rows if row[0] < cutoff]
            quota_events = [e for e in quota_events if e[0] < cutoff]
            # Keep the whole release batch (one write per capped process).
            events = [e for e in events if e[0] <= cutoff + 0.010]
    if args.bin_ms > 0:
        rows = bin_rows(t0, ring_rows, quota_events, args.ncores,
                         args.bin_ms)
    else:
        idx = 0
        current = (float(args.ncores), False)
        rows = []
        for ts, pct, produce, drain, fill, nbytes, cpu in sorted(ring_rows):
            current, idx = resolve_quota(ts, quota_events, idx, current)
            quota_pct = current[0] / args.ncores * 100
            rows.append((ts - t0, pct, produce, drain, fill, current[0],
                         quota_pct, current[1], cpu_rate(nbytes, cpu)))
    if args.window:
        start, end = (float(v) for v in args.window.split(":"))
        rows = [r for r in rows if start <= r[0] <= end]
    if args.max_points is not None:
        rows = shape_downsample(rows, args.max_points)
    write_csv(args.out_csv, rows, thresholds)
    if args.events_csv:
        with open(args.events_csv, "w", newline="") as handle:
            writer = csv.writer(handle)
            writer.writerow(["elapsed_s", "event", "detail"])
            for ts, event, detail in events:
                writer.writerow([f"{ts - t0:.3f}", event, detail])
    print_timeline(t0, ring_rows, events, first_restore_ts(all_quota_events))
    peak_pct = max((row[1] for row in ring_rows), default=0.0)
    throttle_windows = sum(1 for throttled in (e[3] for e in quota_events)
                            if throttled)
    print(f"ring samples: {len(ring_rows)} raw -> {len(rows)} output rows; "
          f"quota events: {len(quota_events)} ({throttle_windows} "
          f"enforcing); peak ring occupancy: {peak_pct:.2f}%")
    rated = [r[8] for r in rows if r[8] is not None]
    print(f"attacker cgroup: {attack_cg}; rows with bytes/CPU-s: "
          f"{len(rated)}/{len(rows)}"
          + (f"; max {max(rated):.0f} B/CPU-s" if rated else ""))


if __name__ == "__main__":
    main()
