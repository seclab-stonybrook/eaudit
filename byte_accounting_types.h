#pragma once
// u32/u64 are supplied by BPF or the host test harness.
struct throttle_task_key {
  u32 tgid;
  u32 tid;
  u64 start_ns;
};
struct throttle_task_value {
  u64 bytes;
  u64 leader_start_ns;
  u64 epoch;
  u64 cgroup_id;
  // Cumulative on-CPU time of this thread, sampled when its last record was
  // finalized. Userspace uses deltas, so the absolute origin is irrelevant.
  u64 cpu_ns;
};
// Per-thread scheduler runtime, maintained by the sched_switch probe for
// threads that have produced at least one accounted record.
struct throttle_sched_value {
  u64 runtime_ns;
  u64 run_start_ns;
  u64 epoch;
};
