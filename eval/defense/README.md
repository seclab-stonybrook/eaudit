# Defense evaluation

Checks that eLevee's two defenses hold under attack — **invalid-syscall
filtering** and **adaptive cgroup throttling** — and that benign load is not
penalized.

Every runner **validates its own output** and exits non-zero if the expected
invariant fails, so a clean exit means the property held — not merely that the
script finished. `run_all` runs every step even after a failure and exits
non-zero if any step failed.

## Run

```sh
make && sudo -v
./eval/defense/run_all [OUTDIR]
```

Default `OUTDIR` is `eval/defense/results/<timestamp>/`. `run_all` stops before
any step if `/tmp` has under 8 GB free (the throttling profile keeps its event
stream there) and records date, host, kernel, CPU count, calibration file and
ring size in `OUTDIR/provenance.txt`. Individual runners:

| Runner | Produces |
|---|---|
| `./eval/defense/run_benign_workloads OUTDIR` | `benign-elevee.csv` |
| `./eval/defense/run_invalid_syscalls OUTDIR` | `invalid-eaudit.csv`, `invalid-elevee.csv` |
| `./eval/defense/run_valid_syscalls OUTDIR` | `valid-adaptive.csv` |
| `./eval/defense/run_throttling_profile OUTDIR/throttling-profile.csv` | `throttling-profile.csv` |

`httperf` requires a web server on port 81. Throttling requires a host
calibration at `/etc/eprov-ring-v4.calibration` (`./install.sh --calibrate`;
the top-level `run_all` and `run_sample` install one, or the bundled fallback,
first) or `EPROV_RING_CALIBRATION=<file>`. The ring is 256 MiB for the
valid-flood and throttling-profile steps and 128 MiB for the invalid-call and
benign steps (`EPROV_RING_MIB` sets all four). The throttling steps run the
logger and the workload in separate transient systemd units
(`eval/run_throttle_case`), so the controller has an isolated, CPU-enabled
cgroup to throttle. `eval/THROTTLING.md` describes the controller's behavior.

## Invalid-syscall filtering

```sh
./eval/defense/run_invalid_syscalls OUTDIR
# Subsets: --benchmarks rename,execve   --systems elevee
```

Runs `rename`, `kill`, `execve`, and `clone` floods twice — unprotected eAudit
(`eval/data_loss/dataloss_run`), then eLevee with `--filter-invalid`
(`elevee_run`) — at 12–384 tasks (`MIN_CORES`, `MAX_CORES`) with
`EPROV_TARGET_CALLS` calls per row (default 80 M).

**Result:** compare `loss_pct` by `bmark` and `cores` between the two CSVs.
eAudit loses heavily; **eLevee's `lost` is 0 everywhere**. Columns are the same
as `data_loss/` (`sent`, `lost`, `loss_pct`, `sc`, `bm_wall`, …).

*Validated:* both CSVs parseable; eLevee `lost == 0` (`elevee_run` fails the
run on a lossy row or on missing logger counters). eAudit rows are checked for
parseability only — loss there is the expected result. A row whose workload
fails leaves no partial line and fails the run, so a sweep with a hole is never
reported as a result. The captured stream is discarded (the results are
counters); `EPROV_EVENT_SINK=<file>` keeps it, at tens of GB per unprotected
`execve` row.

## Adaptive throttling, valid floods

```sh
./eval/defense/run_valid_syscalls OUTDIR
# Subsets: --benchmarks mprotect   --tasks 12,24,48
```

Runs `mprotect` and `chmod` floods at 12–384 tasks (`EPROV_TARGET_CALLS` calls
per case, default 80 M), each in its own transient systemd unit so the
controller has a separate cgroup to throttle.

**Result** — `valid-adaptive.csv`:

| Column | Expected |
|---|---|
| `loss_pct` | `0.00` at every task count |
| `defense_status` | `enforced` when `ring_peak_pct` reached the 30% control watermark; `not-triggered` when the flood never filled the ring that far (small hosts) |
| `captured_calls` | at least `expected_calls` (the counter is system-wide) |
| `ring_peak_pct` | peak ring occupancy reached |
| `active_constraints` | `0` |
| `sent`, `lost`, `bm_wall` | bytes produced / dropped, workload wall time |

*Validated* from the daemon telemetry: `lost` is 0, `defense_recovery` is
`clear`, `defense_integrity` is `pass`, `defense_ring_failures` is 0,
`defense_active_constraints` is 0, `captured_calls >= expected_calls`, and
`defense_status`, `defense_triggered`, `defense_enforced` match the ring peak
as in the table. Any miss prints the offending values, names
`OUTDIR/<case>.daemon`, and fails the run; the row is still appended.

The multi-GiB raw event stream is **off by default**
(`EPROV_EVENT_SINK=/dev/null`); set it to a directory to keep one
`<case>.events` file per case there.

## Benign bursts

```sh
./eval/defense/run_benign_workloads OUTDIR
# Subset: --benchmarks find,tar
# Postmark is opt-in (builds eval/postmark, writes under /tmp): --benchmarks pm
```

Runs `httperf`, `find`, and `tar` under eLevee with reduction and the
throttling defense enabled (`--throttle`) at 12–384 tasks (`MIN_CORES`,
`MAX_CORES`). The logger runs from the caller's shell here, so it shares the
workload's cgroup; only the controller's process stage could act on a benign
process.

**Result:** `loss_pct` in `benign-elevee.csv` is **0.00** throughout — throttling
targets attackers, not legitimate load. Compare against the unprotected curve
from `eval/data_loss/`.

*Validated:* every appended row parseable with `lost == 0` (fails the run
otherwise); a failed workload row fails the run. A benign workload that
triggers the throttle is reported as a warning naming the run's logger output.
The captured stream is discarded unless `EPROV_EVENT_SINK=<file>` is set.

## Controller behavior

```sh
./eval/defense/run_throttling_profile OUTDIR/throttling-profile.csv
```

Records one 12-task `mprotect` flood (`EPROV_PROFILE_CALLS`, default 20 M
calls) as a time series through `performance/get_throttling_data`, which
timestamps every line of the logger's output and records the workload's start.
`run_sample` does not include this step; `run_all` does. If a run fails, its
diagnostics are preserved next to the output CSV as `<csv>-failure/` — read the
`.daemon` file there.

**Result** — `throttling-profile.csv`, sampled against `elapsed_s`:

| Column | Shows |
|---|---|
| `bytes_per_wall_second` | byte production rate |
| `syscall_rate` | calls/s reaching the pipeline |
| `attacker_quota_ratio` | CPU quota left to the attacker, divided by `nproc` — **`1.0` is unrestricted** |

The quota drops sharply once the flood starts and is restored afterwards, while
the pipeline stays under its drain capacity. Rows are clipped to 0–100 s from
workload start.
