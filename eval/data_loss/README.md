# Baseline data loss

Measures how much log data **unprotected eAudit** drops as concurrency rises.
This is the baseline the eLevee defenses are compared against.

## Run

```sh
make && sudo -v
./eval/data_loss/dataloss_all out.csv
# Subset:
./eval/data_loss/dataloss_all sample.csv --benchmarks httperf,mprotect,execve
```

Seven workloads, each swept at **12, 24, 48, 96, 192, and 384 tasks**:

| Group | Benchmarks | Loops |
|---|---|---|
| Benign | `httperf`, `find`, `tar` | 8000 / 288 / 144 |
| Valid floods | `chmod`, `mprotect` | 80,000,000 |
| Invalid floods | `rename`, `execve` | 80,000,000 |

`httperf` needs a web server on port 81. `MIN_CORES`/`MAX_CORES` narrow the
sweep; `EPROV_FIND_LOOPS` overrides the `find` loop count. Each `mprotect`
loop makes two calls. `--benchmarks` also accepts `pm`, but `dataloss_all`
does not run it.

## Result

One row per benchmark per task count in `out.csv`:

| Column | Meaning |
|---|---|
| `bmark`, `cores` | workload and parallel task count |
| `sent`, `lost` | bytes the logger produced / dropped |
| **`loss_pct`** | **`100 * lost / sent`** — the result |
| `sc` | syscalls logged |
| `bm_wall`, `bm_usr`, `bm_sys` | workload wall / user / system time |
| `ag_usr`, `ag_sys` | logger CPU time |
| `scsize`, `cachesize`, `p`, `w` | average record size and cache diagnostics |

Loss rises with `cores`. Benign workloads lose a large fraction at high task
counts; the syscall floods lose far more.

## One workload at a time

```sh
./eval/data_loss/dataloss_run out.csv run_execve 80000000
```

Raw logger and benchmark output land in `/tmp/<out>.ag` and `/tmp/<out>.bm`.
The results are counters, so the captured stream is discarded; set
`EPROV_EVENT_SINK=<file>` to keep it. An unprotected `execve` flood writes
tens of GB per row, so give that file a disk to match. A row whose workload
fails leaves no partial line and makes the run exit non-zero.
