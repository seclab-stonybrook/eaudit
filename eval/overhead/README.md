# Runtime overhead

Measures what the logger costs: workload slowdown with logging on versus off,
and the syscall rate each mode produces.

## Run

```sh
make && sudo -v
./eval/overhead/bmrunall out.csv
# Subset:
./eval/overhead/bmrunall sample.csv --benchmarks find --modes base,fodlw
```

Two benchmarks — `find` and `httperf` — each run in `base`, `fddlw`, and
`fodlw`, swept at **8, 16, and 24 tasks** (`MIN_CORES`/`MAX_CORES` override).
`--benchmarks` also accepts `tar` and `pm`, but `bmrunall` does not run them.

For every case `bmrun` makes **three runs**: the workload with no logger (the
baseline), the logger with no workload, then both together.

## Result

One row per benchmark per mode per task count in `out.csv`:

| Column | Meaning |
|---|---|
| `bmark`, `mode`, `cores` | workload, logger mode, parallel task count |
| `base_bm_wall` | workload wall time with **no logger** |
| `bm_wall` | workload wall time **with the logger** |
| **`overhead_pct`** | **`(bm_wall / base_bm_wall - 1) * 100`** — the slowdown |
| `sc` | syscalls logged |
| `sent`, `lost` | bytes produced / dropped |
| `base_bm_usr`, `base_bm_sys`, `bm_usr`, `bm_sys` | CPU time, without and with the logger |
| `base_ag_usr`, `base_ag_sys`, `ag_usr`, `ag_sys` | logger CPU time |
| `scsize`, `cachesize`, `p`, `w` | average record size and cache diagnostics |

`overhead_pct` is the slowdown a given mode imposes. **`sc / bm_wall`** gives
the syscall rate, which is what shows reduction lowering the rate the pipeline
must absorb — compare `base` against `fodlw`.


## One workload at a time

```sh
./eval/overhead/bmrun out.csv elevee/run_find 288
```

Raw output lands in `/tmp/<out>.ag` and `/tmp/<out>.bm`; the capture is
`/tmp/<out>.log` and can reach several GB — delete it between runs.
