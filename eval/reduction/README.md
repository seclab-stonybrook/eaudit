# Reduction evaluation

Measures how much of the audit stream eLevee's reduction algorithms remove.
Two public modes: **`fddlw` (Srw)** and **`fodlw` (Srow)**; `base` is
unreduced eAudit.

## Benchmark reduction

```sh
make && sudo -v
./eval/reduction/reduction_all out.csv
# Subset:
./eval/reduction/reduction_all sample.csv --benchmarks find,httperf
```

Four benchmarks — `httperf`, `find`, `pm`, `tar` — each run in all three modes
at **8 parallel tasks**. `base` runs first; its syscall count is the
denominator for the others.


### Result

Three rows per benchmark (one per mode) in `out.csv`:

| Column | Meaning |
|---|---|
| `bmark`, `mode` | workload and `base` / `fddlw` / `fodlw` |
| `sc` | syscalls this mode logged |
| `base_sc` | syscalls the `base` run logged |
| **`reduction_factor`** | **`base_sc / sc`** — the result |
| `tot_rdwr`, `rec_rdwr` | read/write events seen vs recorded |
| `tot_open`, `rec_open` | open events seen vs recorded |
| `sent`, `lost`, `loss_pct` | bytes produced / dropped |
| `bm_wall`, `ag_usr`, `ag_sys` | workload wall time, logger CPU time |

`reduction_factor` is 1.00 for `base` by definition. The `tot_*`/`rec_*`
columns are empty on `base` rows — the counters are only emitted in reduction
modes — and show which event classes reduction removed.

## Live-system reduction

Runs all three modes side by side on a real machine over a long capture.

```sh
sudo ./eval/reduction/ered-run
# Use the machine normally for the collection period.
sudo ./eval/reduction/ered-stop
```

Repeat on each machine class you want to characterize.

### Result

| File | Contents |
|---|---|
| `/var/log/eaudit/base.out` | unreduced eAudit counters |
| `/var/log/eaudit/fddlw.out` | Srw counters |
| `/var/log/eaudit/fodlw.out` | Srow counters |

Cumulative `Calls` in each file gives log growth over time;
`base Calls / reduced Calls` gives the reduction factor. Final
`user + system` time compares agent CPU cost between `base` and `fodlw`.

`ered-run` refuses to start if any of these files already exist, or if a logger
is already running. The matching `.log` files hold the captured streams and
**grow without bound** — provision storage before a long collection.
