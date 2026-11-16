# Adaptive throttling

Active throttling requires unified cgroup v2 and a root-owned version-4
calibration generated on the deployment machine. The controller uses a 4 ms
window by default, serialized audit bytes, 20% accounting activation, and 30%
enforcement activation.

Generate and install calibration:

```sh
sudo -v
./eval/calibrate_ring \
  --output ./eprov-ring-v4.calibration
sudo install -o root -g root -m 0644 ./eprov-ring-v4.calibration \
  /etc/eprov-ring-v4.calibration
```

Unless explicit `--benign-log` or `--benign-command` inputs are supplied, the
calibrator runs the deployment benign envelope three times (Postmark and
httperf with 8 and 12 tasks), requiring the largest benign ring peak to stay
below 10%: at least 2x occupancy headroom before the 20% accounting
watermark. It then runs an open-loop mprotect ramp up to full (and if needed
oversubscribed) CPU concurrency, which measures A_MAX. C is measured where
the defense operates: with the controller enforcing a provisional profile,
from the drain while the held attack lets a 10-90% backlog shrink. An
unthrottled attack on every logical CPU slows the consumer far below that on
small machines, so C measured there fails `B_MAX* < C`. The resulting profile
is validated on an oversubscribed enforced attack and C is lowered until the
ring is held. B_MAX* is floored at 1.01 x B_MAX (one busy benign CPU), since
on 1 core + SMT the benign suite does not fill one CPU and its measured
aggregate would otherwise fail `B_MAX < B_MAX*`. Each run records its
measurements in `summary.json` under `--results` (a fresh temporary directory
by default); `./eval/calibrate_ring --help` lists the options.

When measurement fails, install.sh --calibrate never installs the partial
output. It keeps an already valid profile or installs
eval/eprov-ring-v4.fallback.calibration, emits a warning, and continues;
run_all and run_sample do the same when no valid profile is active. Retry
calibration before treating throttling measurements as host-specific.

Run one defended workload (logger and workload in separate systemd units):

```sh
EPROV_RESULT_DIR=/tmp/eprov-results \
  ./eval/run_throttle_case attack-mprotect-48 256 \
  ./eval/run_mprotect 48 75000 ok
```

The final `Defense summary` and `two_level:defense_*` fields are authoritative.
A successful attack run has zero loss, zero ring-output failures, and zero
active constraints after restoration. A benign run must not trigger.
`EPROV_DEBUG_RING=1` logs one `RING` line per window and every quota write;
`EPROV_DEBUG_WINDOWS=1` logs the per-group byte samples, and
`EPROV_DEBUG_TASK_WINDOWS=1` the per-process ones.

## How the released controller behaves

The implementation follows the paper's two-stage design (throttle the
offending process first, then its group) and differs from the paper's
description in these points:

- **Rates are bytes, not calls.** Every audit record is charged, in BPF, to the
  task that produced it (`byte_accounting.h`). The controller compares a
  process's serialized bytes per CPU-second against T_P, and a group's bytes
  per wall-second against T_G, both from the calibration profile.
- **Watermarks, windows, epochs.** Per-task accounting runs only while the
  ring is at least 20% full, and thresholds are enforced only at 30% or more.
  Every crossing of the 20% mark starts a new accounting epoch. The controller
  runs every 4 ms (`--throttle-window-us`), not every 100 ms.
- **Evidence gate.** A process is rated only in windows where it used at least
  a quarter of the window of CPU; shorter samples count toward its group but
  cannot trigger the process stage by themselves. Short-lived children are
  counted in full from first sight.
- **Process stage.** An offending process is moved into
  `<policy cgroup>/eprov.process-<pid>-<start time>` whose `cpu.max` is its
  allowance times f_P = min(1, alpha * T_P / rate); alpha is
  `--throttle-alpha` (default 0.5, in (0, 1]). The policy cgroup's own
  processes are moved to `<policy cgroup>/eprov.members`, since cgroup v2
  cannot hold processes next to child cgroups with controllers. Processes are
  never stopped (no SIGSTOP/SIGCONT).
- **Group stage.** When the policy cgroup as a whole logs more than T_G bytes
  per wall-second, its `cpu.max` is capped at alpha * T_G * U / L CPUs (U the
  CPU time it used in the window, L the bytes it logged). The policy cgroup is
  the nearest enclosing systemd `.service`, else the `user-<uid>.slice`, else
  the process's own cgroup.
- **Logger protection.** A policy cgroup that contains the logger is never
  capped as a group (one warning is printed); offending processes in it are
  still confined individually. Run the logger in its own unit, as
  `eval/run_throttle_case` does, to exercise both stages.
- **Root processes** are exempt from the process stage, and a group is exempt
  while its root members produce most of its bytes, unless `--throttle-root`
  is given.
- **Release.** A constraint is kept for ten times the duration of the
  exceedance that caused it, then released: processes return to their
  original cgroup, the `eprov.*` cgroups and any cpu controller the controller
  enabled are removed, and `Restored ...` is logged. Everything is released at
  shutdown.
- **Crash recovery.** Active constraints are recorded in
  `/run/eprov-throttle.state`; a logger started with `--throttle` first
  releases whatever a crashed predecessor left behind.
- **Ring size.** The heaviest attack records (execve, about 15 KB each) fill
  about 80% of a 256 MiB ring before the controller contains them.
  `run_valid_syscalls` and `run_throttling_profile` pass `-r 256` rather than
  the paper's 128 MiB; the invalid-call and benign steps of `eval/defense/`
  use 128 MiB. Without `-r`, `--throttle` sizes the ring from
  A_MAX x `ring_buffer_seconds`, rounded up to a power of two.
- **Observe mode.** `--throttle-observe` runs the accounting and reports
  detections (`defense_status detected-not-enforced`) without touching any
  cgroup. `--throttle` takes precedence when both are given.
- **Tamper detection** (`-H`, an optional build with `-DTAMPER_DETECT`)
  cannot be combined with `--filter-invalid`. With `-H` and throttling,
  records emitted inside a record group (a probe that logs several records,
  such as execve) are not signed individually.
- **PID namespaces.** The BPF side reports host PIDs; the process stage does
  not work for a logger running in a private PID namespace (for example
  Docker with `--cgroupns=private`).

## Invalid-call filter

`--filter-invalid` drops the record of every system call that returned an
error: a failed call changes nothing in the provenance graph (paper Sec. 3.2).
To know the result before logging, `kill`, `tkill` and `tgkill` are logged at
exit rather than at entry, `fork`, `vfork`, `clone` and `clone3` are logged
from the scheduler's fork tracepoint (only successful ones exist there), and
`execve`'s arguments are staged until the exec commits. Successful calls are
logged exactly as without the flag.
