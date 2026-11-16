// Included by eauditk.c after the BPF maps and task helpers.

// Runtime of the current thread up to now: completed slices plus the
// in-progress slice. The first lookup starts timing at the current record.
static __attribute__((always_inline)) inline u64
throttle_runtime(u32 tid, u64 now, u64 epoch) {
  struct throttle_sched_value zero = {};
  struct throttle_sched_value *s = throttle_sched.lookup_or_try_init(&tid, &zero);
  if (!s) {
    mystat.atomic_increment(THROTTLE_SCHED_MAP_FAIL);
    return 0;
  }
  if (s->epoch != epoch) {
    s->runtime_ns = 0;
    s->run_start_ns = now;
    s->epoch = epoch;
  }
  if (!s->run_start_ns)
    s->run_start_ns = now;
  return s->runtime_ns + now - s->run_start_ns;
}

// Charges bytes to the current thread under the epoch userspace selected.
// The epoch is stored with the value, so the controller can tell an entry
// written by an earlier activation from one of the current epoch.
static __attribute__((always_inline)) inline void
throttle_account(u64 bytes) {
  int z = 0;
  u32 *control = throttle_detail.lookup(&z);
  u64 epoch = control ? *control : 0;
  if (!epoch || !bytes)
    return;
  int tid, tgid;
  gettidpid(&tid, &tgid);
  if (tgid == EAUDIT_PID) // The logger's own records are never charged.
    return;
  u64 now = bpf_ktime_get_ns();
  u64 cgroup_id = bpf_get_current_cgroup_id();
  struct task_struct *task = (struct task_struct *)bpf_get_current_task();
  struct task_struct *leader = 0;
  u64 start_ns = 0;
  u64 leader_start_ns = 0;
  bpf_probe_read_kernel(&leader, sizeof(leader), &task->group_leader);
  bpf_probe_read_kernel(&start_ns, sizeof(start_ns), &task->start_boottime);
  if (leader)
    bpf_probe_read_kernel(&leader_start_ns, sizeof(leader_start_ns),
                          &leader->start_boottime);
  // start_ns is part of the key so a recycled tid cannot inherit the bytes of
  // the thread that held it before. leader_start_ns identifies the thread
  // group, which is what the controller confines -- it throttles a process,
  // not one of its threads.
  struct throttle_task_key key = {};
  key.tgid = tgid;
  key.tid = tid;
  key.start_ns = start_ns;
  struct throttle_task_value zero = {};
  struct throttle_task_value *v = throttle_tasks.lookup_or_try_init(&key, &zero);
  if (v) {
    if (v->epoch != epoch) {
      v->bytes = 0;
      v->epoch = epoch;
    }
    v->bytes += bytes;
    v->leader_start_ns = leader_start_ns;
    v->cgroup_id = cgroup_id;
    v->cpu_ns = throttle_runtime(tid, now, epoch);
  } else {
    mystat.atomic_increment(THROTTLE_TASK_MAP_FAIL);
  }
}
