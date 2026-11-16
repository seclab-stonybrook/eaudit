# Test adaptive throttling

Local checks do not require root:

```sh
make all
make test          # C++ unit tests of the controller helpers, Python tests
python3 -m py_compile eauditd.py byte_calibration.py eval/calibrate_ring
bash -n eval/run_throttle_case eval/defense/run_all \
  eval/defense/run_invalid_syscalls eval/defense/run_valid_syscalls \
  eval/defense/run_benign_workloads eval/defense/run_throttling_profile
```

The controller's cgroup actuation can be exercised on the real cgroup tree
without a logger or a workload (requires root, systemd, unified cgroup v2):

```sh
make selftest      # confines, caps and restores a pausing child process
```

Active validation runs the defense experiments (root, systemd, cgroup v2):

```sh
sudo -v
./eval/defense/run_all
```

Acceptance criteria are in `eval/defense/README.md`. Valid floods must be
recorded completely with zero loss and restored throttles; invalid floods must
be filtered with zero loss; benign workloads must not be throttled. A single
case can be run and inspected with `eval/run_throttle_case` (see
`eval/THROTTLING.md`).
