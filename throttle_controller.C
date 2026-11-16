/*
 * Adaptive CPU throttling of audit-record producers (eLevee, paper Sec. 5).
 *
 * The BPF programs charge every record's bytes to the thread that produced it
 * while accounting is on (byte_accounting.h). This controller samples the
 * record ring every window:
 *   - at accounting_occupancy_percent it turns accounting on, under a new
 *     epoch, and promotes the ring consumer to real-time priority;
 *   - at pressure_occupancy_percent it compares producer rates with the
 *     calibrated thresholds and, in enforce mode, acts in two stages:
 *     process stage: a process logging more than T_P bytes per CPU-second is
 *       moved to a cgroup leaf below its policy cgroup whose cpu.max is its
 *       current allowance scaled by f_P = min(1, alpha * T_P / rate);
 *     group stage: a policy cgroup logging more than T_G bytes per wall-second
 *       has its cpu.max capped at alpha * T_G * U / L CPUs (U: CPU time, L:
 *       bytes of the window).
 * A constraint is retained for retention_factor times the exceedance it
 * answered, then released; everything the controller changed (quotas, leaves,
 * the eprov.members cgroup, controllers it enabled) is undone at stop, and a
 * state file lets the next start undo what a crashed run left behind.
 *
 * The policy cgroup of a process is its nearest systemd service, else its user
 * slice, else its own cgroup. The logger's own records are never charged, and
 * a policy cgroup that contains the logger is never capped (its processes can
 * still be confined individually).
 *
 * Threads: the sampler (run) owns accounting and detection; the enforcer
 * (enforce) owns the cgroup state. They share the command queue, the
 * policy-path table and the summary counters.
 */
#include "throttle_controller.h"
#include "eauditd.h"
#include "eauditk.h" // mystat indices
#include "cgroup_v2.h"
#include "byte_throttle.h"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <climits>
#include <cmath>
#include <condition_variable>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include <fcntl.h>
#include <linux/bpf.h>
#include <pthread.h>
#include <sched.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

using u32 = uint32_t;
using u64 = uint64_t;
#include "byte_accounting_types.h" // map layouts shared with the BPF programs

using namespace std;

namespace eprov {

atomic<uint64_t> consumed_record_bytes{0};

static bool is_controller_cgroup(const string& name) {
   return name == "eprov.members" || name.starts_with("eprov.process-");
}

string policy_cgroup_path(const string& mount_point, const string& cgroup) {
   vector<string> parts;
   if (cgroup.size() > mount_point.size()) {
      istringstream in(cgroup.substr(mount_point.size() + 1));
      string part;
      while (getline(in, part, '/'))
         if (!part.empty() && !is_controller_cgroup(part))
            parts.push_back(part);
   }
   size_t keep = parts.size(), user_slice = 0;
   bool service = false;
   for (size_t i = parts.size(); i-- > 0 && !service;) {
      if (parts[i].ends_with(".service")) {
         keep = i + 1;
         service = true;
      } else if (!user_slice && parts[i].starts_with("user-") &&
                 parts[i].ends_with(".slice")) {
         user_slice = i + 1;
      }
   }
   if (!service && user_slice)
      keep = user_slice;
   string path = mount_point;
   for (size_t i = 0; i < keep; i++)
      path += "/" + parts[i];
   return path;
}

string cpu_max_text(uint64_t capacity_us, uint64_t original_capacity_us,
                    uint64_t period_us, const string& original) {
   if (capacity_us == original_capacity_us)
      return original;
   uint64_t per_period;
   if (quota_per_period(capacity_us, period_us, per_period) < 0 ||
       per_period == UINT64_MAX)
      return "max " + to_string(period_us);
   return to_string(per_period) + " " + to_string(period_us);
}

vector<string> split_state_line(const string& line) {
   vector<string> fields;
   istringstream in(line);
   string field;
   while (getline(in, field, '\t'))
      fields.push_back(field);
   return fields;
}

namespace {

// Linux 5.15 has ring-buffer maps and batch lookups; older UAPI headers lack
// their declarations, so the stable numbers and layout are used directly.
constexpr uint32_t BPF_MAP_TYPE_RINGBUF_UAPI = 27;
constexpr int BPF_MAP_LOOKUP_BATCH_UAPI = 24;
struct BpfMapBatchAttr {
   alignas(8) uint64_t in_batch;
   alignas(8) uint64_t out_batch;
   alignas(8) uint64_t keys;
   alignas(8) uint64_t values;
   uint32_t count;
   uint32_t map_fd;
   uint64_t elem_flags;
   uint64_t flags;
};
static_assert(offsetof(BpfMapBatchAttr, count) == 32);
static_assert(offsetof(BpfMapBatchAttr, map_fd) == 36);
static_assert(sizeof(BpfMapBatchAttr) == 56);

const char *const state_file = "/run/eprov-throttle.state";
constexpr unsigned retention_factor = 10;
// A process rate is trusted only with at least this fraction of a window of
// CPU time behind it; a few microseconds of CPU make any byte count a burst.
constexpr unsigned evidence_divisor = 4;
// Windows end on a timer; one measured slightly short still counts.
constexpr unsigned window_tolerance_num = 3, window_tolerance_den = 4;

uint64_t monotonic_ns() {
   struct timespec now;
   clock_gettime(CLOCK_MONOTONIC, &now);
   return uint64_t(now.tv_sec) * 1000000000ULL + now.tv_nsec;
}

int map_update(int fd, const void *key, const void *value) {
   union bpf_attr attr = {};
   attr.map_fd = fd;
   attr.key = (uint64_t)key;
   attr.value = (uint64_t)value;
   attr.flags = BPF_ANY;
   return syscall(__NR_bpf, BPF_MAP_UPDATE_ELEM, &attr, sizeof(attr)) < 0 ?
          -errno : 0;
}

int map_delete(int fd, const void *key) {
   union bpf_attr attr = {};
   attr.map_fd = fd;
   attr.key = (uint64_t)key;
   return syscall(__NR_bpf, BPF_MAP_DELETE_ELEM, &attr, sizeof(attr)) < 0 ?
          -errno : 0;
}

int map_lookup(int fd, const void *key, void *value) {
   union bpf_attr attr = {};
   attr.map_fd = fd;
   attr.key = (uint64_t)key;
   attr.value = (uint64_t)value;
   return syscall(__NR_bpf, BPF_MAP_LOOKUP_ELEM, &attr, sizeof(attr)) < 0 ?
          -errno : 0;
}

int map_info(int fd, struct bpf_map_info& info) {
   info = {};
   union bpf_attr attr = {};
   attr.info.bpf_fd = fd;
   attr.info.info_len = sizeof(info);
   attr.info.info = (uint64_t)&info;
   return syscall(__NR_bpf, BPF_OBJ_GET_INFO_BY_FD, &attr, sizeof(attr)) < 0 ?
          -errno : 0;
}

// ---- processes and the cgroup filesystem ----

bool effective_uid_is_root(uint32_t pid) {
   ifstream status("/proc/" + to_string(pid) + "/status");
   string line;
   while (getline(status, line)) {
      if (!line.starts_with("Uid:"))
         continue;
      istringstream fields(line.substr(4));
      uint64_t real = UINT64_MAX, effective = UINT64_MAX;
      return (fields >> real >> effective) && effective == 0;
   }
   return false;
}

// Microseconds of CPU per second the process's threads can use at most.
uint64_t thread_capacity_us(uint32_t pid, unsigned ncpu) {
   ifstream status("/proc/" + to_string(pid) + "/status");
   string line;
   while (getline(status, line))
      if (line.starts_with("Threads:")) {
         uint64_t threads = strtoull(line.c_str() + 8, nullptr, 10);
         return min<uint64_t>(threads, ncpu) * 1000000;
      }
   return 0;
}

int cgroup_of(const CgroupMount& mount, uint32_t pid, string& path) {
   CgroupMembership membership;
   string error;
   int rv = read_cgroup_membership(pid, membership, error);
   return rv < 0 ? rv : resolve_cgroup_path(mount, membership.path, path);
}

string parent_path(const string& path) {
   size_t slash = path.rfind('/');
   return slash == string::npos || slash == 0 ? "/" : path.substr(0, slash);
}

bool directory_exists(const string& path) {
   struct stat st = {};
   return stat(path.c_str(), &st) == 0 && S_ISDIR(st.st_mode);
}

int read_first_line(const string& path, string& line) {
   errno = 0;
   ifstream in(path);
   if (!getline(in, line))
      return errno ? -errno : -ENOENT;
   return 0;
}

int write_file(const string& path, const string& text) {
   int fd = open(path.c_str(), O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
   if (fd < 0)
      return -errno;
   ssize_t written = write(fd, text.data(), text.size());
   int rv = written == (ssize_t)text.size() ? 0 : -(errno ? errno : EIO);
   close(fd);
   return rv;
}

int read_cgroup_procs(const string& cgroup, vector<uint32_t>& pids) {
   pids.clear();
   int fd = open((cgroup + "/cgroup.procs").c_str(),
                 O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
   if (fd < 0)
      return -errno;
   string text;
   char buffer[4096];
   ssize_t n;
   while ((n = read(fd, buffer, sizeof(buffer))) > 0)
      text.append(buffer, n);
   int rv = n < 0 ? -errno : 0;
   close(fd);
   if (rv < 0)
      return rv;
   istringstream in(text);
   uint64_t pid;
   while (in >> pid)
      if (pid && pid <= UINT32_MAX)
         pids.push_back((uint32_t)pid);
   return 0;
}

// Processes that fork meanwhile may need another pass.
int move_cgroup_procs(const string& from, const string& to) {
   vector<uint32_t> pids;
   for (unsigned pass = 0; pass < 8; pass++) {
      int rv = read_cgroup_procs(from, pids);
      if (rv < 0)
         return rv;
      if (pids.empty())
         return 0;
      for (uint32_t pid : pids) {
         rv = write_file(to + "/cgroup.procs", to_string(pid) + "\n");
         if (rv < 0 && rv != -ESRCH)
            return rv;
      }
   }
   return -EBUSY;
}

// 1 if created, 0 if it existed.
int make_cgroup(const string& path) {
   if (mkdir(path.c_str(), 0755) == 0)
      return 1;
   if (errno != EEXIST)
      return -errno;
   return directory_exists(path) ? 0 : -ENOTDIR;
}

bool controller_enabled(const string& cgroup, const string& controller) {
   string line;
   if (read_first_line(cgroup + "/cgroup.subtree_control", line) < 0)
      return false;
   istringstream in(line);
   string name;
   while (in >> name)
      if (name == controller)
         return true;
   return false;
}

int set_controller(const string& cgroup, const string& controller,
                   bool enable) {
   return write_file(cgroup + "/cgroup.subtree_control",
                     (enable ? "+" : "-") + controller + "\n");
}

int read_cpu_max(const string& cgroup, string& text, uint64_t& period_us,
                 uint64_t& capacity_us) {
   int rv = read_first_line(cgroup + "/cpu.max", text);
   if (rv < 0)
      return rv;
   CpuQuotaValue quota;
   if ((rv = parse_v2_cpu_max(text, quota)) < 0)
      return rv;
   period_us = quota.period_us;
   return quota_capacity_per_second(quota, capacity_us);
}

// ---- controller state ----

struct ProcessKey {
   uint32_t tgid;
   uint64_t start_ns;
   bool operator==(const ProcessKey& o) const {
      return tgid == o.tgid && start_ns == o.start_ns;
   }
};
struct ProcessKeyHash {
   size_t operator()(const ProcessKey& k) const {
      return (size_t)k.start_ns ^ ((size_t)k.tgid << 17);
   }
};
struct TaskKeyHash {
   size_t operator()(const throttle_task_key& k) const {
      return (size_t)k.start_ns ^ ((size_t)k.tgid << 17) ^ k.tid;
   }
};
struct TaskKeyEqual {
   bool operator()(const throttle_task_key& a,
                   const throttle_task_key& b) const {
      return a.tgid == b.tgid && a.tid == b.tid && a.start_ns == b.start_ns;
   }
};

struct TaskSample { uint64_t bytes, cpu_ns; };
struct ProcessAggregate { uint64_t bytes = 0, cpu_ns = 0, cgroup_id = 0; };
struct GroupAggregate {
   uint64_t bytes = 0, cpu_ns = 0, root_bytes = 0;
   uint32_t representative = 0;
};

// A confined process: its leaf cgroup below the policy cgroup.
struct Leaf {
   ProcessKey process;
   string path;
   string origin; // cgroup the process came from
   uint64_t quota_us;
   uint64_t retain_until_ns;
};

// A policy cgroup the controller has touched.
struct Unit {
   uint64_t id = 0; // cgroup inode, as BPF reports it
   string path;
   string original_cpu_max;
   uint64_t period_us = 0;
   uint64_t capacity_us = UINT64_MAX; // original, microseconds per second
   uint64_t applied_us = UINT64_MAX;  // cpu.max as last written
   uint64_t budget_us = UINT64_MAX;   // group-stage cap, UINT64_MAX when none
   uint64_t retain_until_ns = 0;
   bool contains_logger = false;
   bool enabled_cpu = false;        // +cpu written to its subtree_control
   bool created_members = false;    // eprov.members created
   bool enabled_parent_cpu = false; // +cpu written to its parent
   unordered_map<ProcessKey, Leaf, ProcessKeyHash> leaves;

   string members() const { return path + "/eprov.members"; }
   bool constrained() const { return budget_us != UINT64_MAX || !leaves.empty(); }
};

enum class Stage { process, group };
struct Command {
   Stage stage;
   uint64_t policy_id;
   ProcessKey process; // the offender, or a member of the offending group
   double control;     // process: f_P; group: allowed CPUs
   uint64_t retain_until_ns;
   uint64_t enqueued_ns;
   uint64_t epoch;
};
struct CommandKey {
   Stage stage;
   uint64_t policy_id;
   ProcessKey process;
   bool operator==(const CommandKey& o) const {
      return stage == o.stage && policy_id == o.policy_id && process == o.process;
   }
};
struct CommandKeyHash {
   size_t operator()(const CommandKey& k) const {
      return ((size_t)k.stage << 1) ^ k.policy_id ^ ProcessKeyHash{}(k.process);
   }
};

class ThrottleController {
 public:
   ~ThrottleController() { stop(); }
   int start(const throttle_config& cfg, const throttle_map_fds& fds);
   int configure_poll_thread();
   int stop();
   long windows() const { return windows_.load(); }
   void summary(throttle_defense_summary& out);
   int self_test(uint32_t pid);

 private:
   // sampler
   void run();
   void sample();
   int set_accounting(bool on);
   int read_tasks(vector<throttle_task_key>& keys,
                  vector<throttle_task_value>& values);
   uint64_t policy_for(uint32_t tgid, uint64_t observed_id);
   void enqueue(Stage stage, uint64_t policy_id, const ProcessKey& process,
                double control, uint64_t retain_until_ns);
   int map_ring();
   void unmap_ring();
   int set_consumer_realtime(bool on, bool report = true);
   // enforcer
   void enforce();
   Unit *unit_for(const Command& command);
   int apply(const Command& command);
   int apply_process(Unit& unit, const Command& command);
   int apply_group(Unit& unit, const Command& command);
   int confine(Unit& unit, const Command& command, const string& origin,
               uint64_t quota_us);
   int tighten(Unit& unit, Leaf& leaf, const Command& command);
   int set_unit_quota(Unit& unit, uint64_t capacity_us, uint64_t enqueued_ns);
   int release_leaf(Unit& unit, Leaf& leaf);
   void release_unit(Unit& unit);
   bool expire(uint64_t now);
   void restore_all();
   void publish_constraints();
   void save_state();
   void recover_state();
   void warn_once(const string& message);
   // summary
   void note_trigger(const char *reason);
   void note_enforcement(const string& target, uint64_t quota_us,
                         uint64_t enqueued_ns);
   void note_restoration(const string& target);
   void debug_quota(const string& target, uint64_t quota_us, bool restore);

   throttle_config cfg_{};
   throttle_map_fds fds_{};
   CgroupLayout layout_;
   string logger_cgroup_;
   bool detecting_ = false; // thresholds are available
   bool started_ = false;
   atomic<bool> running_{false};
   thread sampler_, enforcer_;
   atomic<long> windows_{0};

   // ring positions
   uint64_t *ring_consumer_pos_ = nullptr;
   uint64_t *ring_producer_pos_ = nullptr;
   void *ring_map_ = MAP_FAILED;
   size_t ring_map_size_ = 0;
   uint64_t ring_capacity_ = 0;

   // sampler state
   uint64_t last_sample_ns_ = 0, last_producer_pos_ = 0, last_consumer_pos_ = 0;
   uint64_t last_serialized_bytes_ = 0, last_ring_failures_ = 0;
   atomic<uint64_t> peak_ring_bytes_{0};
   atomic<double> peak_fill_rate_{0};
   bool accounting_ = false;
   uint32_t epoch_ = 0;
   uint64_t window_start_ns_ = 0;
   uint32_t task_map_entries_ = 0;
   unordered_map<throttle_task_key, TaskSample, TaskKeyHash, TaskKeyEqual> previous_;
   unordered_map<uint64_t, uint64_t> policy_cache_; // observed cgroup -> policy
   unordered_map<ProcessKey, uint64_t, ProcessKeyHash> process_exceeded_since_;
   unordered_map<uint64_t, uint64_t> group_exceeded_since_;
   uint64_t control_epoch_ = 0;
   atomic<uint64_t> active_epoch_{0}; // nonzero while under pressure

   // shared between the threads
   mutex policy_mutex_;
   unordered_map<uint64_t, string> policy_paths_;
   mutex queue_mutex_;
   condition_variable queue_cv_;
   unordered_map<CommandKey, Command, CommandKeyHash> pending_;
   bool enforcing_ = false;
   uint64_t completed_control_ns_ = 0;
   atomic<uint64_t> active_constraints_{0};

   // enforcer state
   unordered_map<uint64_t, Unit> units_;
   unordered_set<string> warned_;

   // ring consumer priority
   mutex consumer_mutex_;
   pid_t consumer_tid_ = 0;
   int consumer_policy_ = SCHED_OTHER;
   struct sched_param consumer_param_ = {};
   bool consumer_realtime_ = false;

   // summary
   atomic<uint64_t> first_pressure_ns_{0}, first_trigger_ns_{0};
   atomic<uint64_t> first_enforce_ns_{0}, first_loss_ns_{0};
   atomic<uint64_t> max_latency_ns_{0};
   atomic<uint64_t> enforcement_events_{0}, restoration_events_{0};
   mutex summary_mutex_;
   string first_reason_, first_target_;
   double min_quota_cpus_ = -1;
};

ThrottleController controller;

// ---- lifecycle ----

int
ThrottleController::start(const throttle_config& cfg,
                          const throttle_map_fds& fds) {
   if (started_)
      return -EALREADY;
   cfg_ = cfg;
   fds_ = fds;
   if (!cfg_.mode)
      return 0;
   detecting_ = byte_thresholds_valid(cfg_.benign_max_rate,
      cfg_.benign_wall_max_rate, cfg_.process_threshold,
      cfg_.cgroup_threshold, cfg_.consumer_drain_rate,
      cfg_.adversarial_max_rate);
   string error;
   int rv = discover_cgroup_layout(getpid(), layout_, error);
   if (rv < 0) {
      fprintf(stderr, "Unable to discover throttle cgroup backend: %s (%s)\n",
              error.c_str(), strerror(-rv));
      return rv;
   }
   if (cfg_.mode == 2) {
      fprintf(stderr,
              "Throttle byte calibration: B_MAX=%.0f T_P=%.0f "
              "B_MAX*=%.0f T_G=%.0f C=%.0f A_MAX=%.0f; "
              "accounting>=%u%% throttle>=%u%% window=%uus alpha=%.3f\n",
              cfg_.benign_max_rate, cfg_.process_threshold,
              cfg_.benign_wall_max_rate, cfg_.cgroup_threshold,
              cfg_.consumer_drain_rate, cfg_.adversarial_max_rate,
              accounting_occupancy_percent, pressure_occupancy_percent,
              cfg_.window_us, cfg_.alpha);
      rv = validate_active_cgroup_layout(layout_, error);
      if (rv < 0) {
         fprintf(stderr, "Unsafe throttle cgroup backend: %s (%s)\n",
                 error.c_str(), strerror(-rv));
         return rv;
      }
      rv = cgroup_of(layout_.mount, getpid(), logger_cgroup_);
      if (rv < 0) {
         fprintf(stderr, "Unable to read the logger's cgroup: %s\n",
                 strerror(-rv));
         return rv;
      }
   }
   fprintf(stderr, "Throttle cgroup backend: v2:%s\n",
           layout_.mount.mount_point.c_str());
   if (fds_.tasks < 0 || fds_.detail < 0 || fds_.stats < 0 || fds_.events < 0)
      return -EBADF;
   struct bpf_map_info info;
   if ((rv = map_info(fds_.tasks, info)) < 0)
      return rv;
   if ((info.type != BPF_MAP_TYPE_HASH && info.type != BPF_MAP_TYPE_LRU_HASH) ||
       info.key_size != sizeof(throttle_task_key) ||
       info.value_size != sizeof(throttle_task_value) || !info.max_entries)
      return -EINVAL;
   task_map_entries_ = info.max_entries;
   fprintf(stderr, "Throttle task map: max_entries=%u\n", task_map_entries_);
   if ((rv = map_info(fds_.detail, info)) < 0)
      return rv;
   if (info.type != BPF_MAP_TYPE_ARRAY || info.key_size != sizeof(uint32_t) ||
       info.value_size != sizeof(uint32_t) || info.max_entries != 1)
      return -EINVAL;
   if ((rv = map_ring()) < 0) {
      fprintf(stderr, "Unable to map ring positions: %s\n", strerror(-rv));
      return rv;
   }
   if (cfg_.mode == 2 &&
       (long double)ring_capacity_ <
          (long double)cfg_.adversarial_max_rate * cfg_.ring_buffer_seconds)
      fprintf(stderr,
              "Warning: explicitly selected ring provides %.3Lf seconds at "
              "A_MAX, below calibrated %.3f seconds (have=%lu need=%.0Lf bytes)\n",
              (long double)ring_capacity_ / cfg_.adversarial_max_rate,
              cfg_.ring_buffer_seconds, ring_capacity_,
              (long double)cfg_.adversarial_max_rate * cfg_.ring_buffer_seconds);

   windows_ = 0;
   first_pressure_ns_ = first_trigger_ns_ = first_enforce_ns_ = 0;
   first_loss_ns_ = max_latency_ns_ = 0;
   enforcement_events_ = restoration_events_ = 0;
   peak_ring_bytes_ = 0;
   peak_fill_rate_ = 0;
   last_sample_ns_ = last_producer_pos_ = last_consumer_pos_ = 0;
   last_ring_failures_ = 0;
   last_serialized_bytes_ = consumed_record_bytes.load();
   accounting_ = false;
   active_epoch_ = 0;
   active_constraints_ = 0;
   completed_control_ns_ = 0;
   previous_.clear();
   policy_cache_.clear();
   policy_paths_.clear();
   pending_.clear();
   units_.clear();
   warned_.clear();
   process_exceeded_since_.clear();
   group_exceeded_since_.clear();
   {
      lock_guard<mutex> lock(consumer_mutex_);
      consumer_tid_ = 0;
      consumer_realtime_ = false;
   }
   {
      lock_guard<mutex> lock(summary_mutex_);
      first_reason_.clear();
      first_target_.clear();
      min_quota_cpus_ = -1;
   }
   if (cfg_.mode == 1 && (rv = set_accounting(true)) < 0) {
      unmap_ring();
      return rv;
   }
   if (cfg_.mode == 2)
      recover_state();

   started_ = true;
   running_ = true;
   sampler_ = thread(&ThrottleController::run, this);
   if (cfg_.mode == 2)
      enforcer_ = thread(&ThrottleController::enforce, this);
   if (cfg_.controller_prio) {
      struct sched_param param = {};
      param.sched_priority = cfg_.controller_prio;
      rv = pthread_setschedparam(sampler_.native_handle(), SCHED_RR, &param);
      if (rv == 0 && enforcer_.joinable()) {
         param.sched_priority = min<int>(cfg_.controller_prio + 1,
                                         sched_get_priority_max(SCHED_RR));
         rv = pthread_setschedparam(enforcer_.native_handle(), SCHED_RR, &param);
      }
      if (rv) {
         fprintf(stderr, "Unable to set throttle controller priority: %s\n",
                 strerror(rv));
         if (cfg_.mode == 2) {
            stop();
            return -rv;
         }
      }
   }
   return 0;
}

int
ThrottleController::stop() {
   if (!started_)
      return 0;
   active_epoch_ = 0;
   running_ = false;
   queue_cv_.notify_all();
   sampler_.join();
   set_accounting(false);
   if (enforcer_.joinable())
      enforcer_.join(); // restores every constraint on its way out
   int rv = set_consumer_realtime(false);
   if (rv < 0 && rv != -EAGAIN)
      fprintf(stderr, "Unable to restore ring consumer priority: %s\n",
              strerror(-rv));
   uint64_t pressure = first_pressure_ns_.load();
   if (pressure) {
      auto ms = [pressure](uint64_t t) { return t ? (t - pressure) / 1e6 : -1.0; };
      fprintf(stderr,
              "Throttle timing: trigger=%.3fms quota=%.3fms loss=%.3fms "
              "from first activity\n",
              ms(first_trigger_ns_.load()), ms(first_enforce_ns_.load()),
              ms(first_loss_ns_.load()));
   }
   fprintf(stderr,
           "Throttle ring peak: %lu/%lu bytes (%.1f%%), fill-rate=%.0f bytes/s\n",
           peak_ring_bytes_.load(), ring_capacity_,
           100.0 * peak_ring_bytes_.load() / ring_capacity_,
           peak_fill_rate_.load());
   unmap_ring();
   started_ = false;
   return (int)min<uint64_t>(active_constraints_.load(), INT_MAX);
}

void
ThrottleController::summary(throttle_defense_summary& out) {
   memset(&out, 0, sizeof(out));
   out.mode = cfg_.mode;
   uint64_t pressure = first_pressure_ns_.load();
   uint64_t trigger = first_trigger_ns_.load();
   uint64_t enforced = first_enforce_ns_.load();
   out.triggered = trigger != 0;
   out.enforced = enforced != 0;
   out.enforcement_events = enforcement_events_.load();
   out.restoration_events = restoration_events_.load();
   out.trigger_ms = pressure && trigger ? (trigger - pressure) / 1e6 : -1.0;
   out.enforce_ms = pressure && enforced ? (enforced - pressure) / 1e6 : -1.0;
   uint64_t latency = max_latency_ns_.load();
   out.convergence_ms = latency ? latency / 1e6 : -1.0;
   out.ring_peak_bytes = peak_ring_bytes_.load();
   out.ring_capacity_bytes = ring_capacity_;
   out.ring_peak_fill_rate = peak_fill_rate_.load();
   out.active_constraints = active_constraints_.load();
   lock_guard<mutex> lock(summary_mutex_);
   out.min_quota_cpus = min_quota_cpus_;
   snprintf(out.reason, sizeof(out.reason), "%s",
            first_reason_.empty() ? "none" : first_reason_.c_str());
   snprintf(out.target, sizeof(out.target), "%s",
            first_target_.empty() ? "none" : first_target_.c_str());
}

// ---- ring and BPF maps ----

int
ThrottleController::map_ring() {
   struct bpf_map_info info;
   int rv = map_info(fds_.events, info);
   if (rv < 0)
      return rv;
   if (info.type != BPF_MAP_TYPE_RINGBUF_UAPI || !info.max_entries)
      return -EINVAL;
   long page_size = sysconf(_SC_PAGESIZE);
   if (page_size <= 0)
      return -EINVAL;
   void *consumer = mmap(NULL, page_size, PROT_READ | PROT_WRITE, MAP_SHARED,
                         fds_.events, 0);
   if (consumer == MAP_FAILED)
      return -errno;
   size_t producer_size = (size_t)page_size + 2ULL * info.max_entries;
   void *producer = mmap(NULL, producer_size, PROT_READ, MAP_SHARED,
                         fds_.events, page_size);
   if (producer == MAP_FAILED) {
      rv = -errno;
      munmap(consumer, page_size);
      return rv;
   }
   ring_consumer_pos_ = static_cast<uint64_t *>(consumer);
   ring_producer_pos_ = static_cast<uint64_t *>(producer);
   ring_map_ = producer;
   ring_map_size_ = producer_size;
   ring_capacity_ = info.max_entries;
   return 0;
}

void
ThrottleController::unmap_ring() {
   long page_size = sysconf(_SC_PAGESIZE);
   if (ring_consumer_pos_ && page_size > 0)
      munmap(ring_consumer_pos_, page_size);
   if (ring_map_ != MAP_FAILED)
      munmap(ring_map_, ring_map_size_);
   ring_consumer_pos_ = ring_producer_pos_ = nullptr;
   ring_map_ = MAP_FAILED;
   ring_map_size_ = 0;
}

int
ThrottleController::read_tasks(vector<throttle_task_key>& keys,
                               vector<throttle_task_value>& values) {
   const uint32_t batch_size = 1024;
   throttle_task_key batch_keys[batch_size];
   throttle_task_value batch_values[batch_size];
   uint32_t in_batch = 0, out_batch = 0;
   bool first = true;
   keys.clear();
   values.clear();
   unordered_set<uint32_t> cursors;
   while (true) {
      BpfMapBatchAttr attr = {};
      attr.map_fd = fds_.tasks;
      attr.in_batch = first ? 0 : (uint64_t)&in_batch;
      attr.out_batch = (uint64_t)&out_batch;
      attr.keys = (uint64_t)batch_keys;
      attr.values = (uint64_t)batch_values;
      attr.count = batch_size;
      int rv = syscall(__NR_bpf, BPF_MAP_LOOKUP_BATCH_UAPI, &attr, sizeof(attr));
      int error = errno;
      uint32_t count = attr.count;
      if (count > batch_size || keys.size() + count > task_map_entries_)
         return -EOVERFLOW;
      if (rv == 0 && !cursors.insert(out_batch).second)
         return -ELOOP;
      keys.insert(keys.end(), batch_keys, batch_keys + count);
      values.insert(values.end(), batch_values, batch_values + count);
      if (rv == 0) {
         in_batch = out_batch;
         first = false;
         continue;
      }
      return error == ENOENT ? 0 : -error;
   }
}

// Turning accounting on starts a new epoch: entries of earlier epochs are
// dropped, so every total read afterwards is a total since this activation.
int
ThrottleController::set_accounting(bool on) {
   if (accounting_ == on)
      return 0;
   if (on) {
      if (epoch_ == UINT32_MAX)
         return -EOVERFLOW;
      vector<throttle_task_key> keys;
      vector<throttle_task_value> values;
      if (read_tasks(keys, values) < 0)
         return -EIO;
      for (const auto& key : keys)
         map_delete(fds_.tasks, &key);
      epoch_++;
   }
   uint32_t key = 0, value = on ? epoch_ : 0;
   int rv = map_update(fds_.detail, &key, &value);
   if (rv < 0)
      return rv;
   accounting_ = on;
   window_start_ns_ = monotonic_ns();
   previous_.clear();
   policy_cache_.clear();
   fprintf(stderr, "Throttle byte accounting: %s epoch=%u\n",
           on ? "enabled" : "disabled", value);
   return 0;
}

// ---- ring consumer priority ----

int
ThrottleController::configure_poll_thread() {
   if (!cfg_.mode)
      return 0;
   pid_t tid = (pid_t)syscall(SYS_gettid);
   int policy = sched_getscheduler(tid);
   if (policy < 0)
      return -errno;
   struct sched_param original = {};
   if (sched_getparam(tid, &original) < 0)
      return -errno;
   {
      lock_guard<mutex> lock(consumer_mutex_);
      if (consumer_tid_ && consumer_tid_ != tid)
         return -EALREADY;
      consumer_tid_ = tid;
      consumer_policy_ = policy;
      consumer_param_ = original;
      consumer_realtime_ = false;
   }
   if (cfg_.mode == 1)
      return set_consumer_realtime(true);
   // Enforce mode promotes the consumer under pressure; verify it can.
   int rv = set_consumer_realtime(true, false);
   if (rv >= 0)
      rv = set_consumer_realtime(false, false);
   if (rv < 0) {
      fprintf(stderr, "Unable to verify dynamic ring consumer priority: %s\n",
              strerror(-rv));
      return rv;
   }
   fprintf(stderr, "Throttle ring consumer: normal priority while quiet "
           "(real-time promotion verified)\n");
   return 0;
}

int
ThrottleController::set_consumer_realtime(bool on, bool report) {
   lock_guard<mutex> lock(consumer_mutex_);
   if (!consumer_tid_)
      return on ? -EAGAIN : 0;
   if (consumer_realtime_ == on)
      return 0;
   int policy = consumer_policy_;
   struct sched_param param = consumer_param_;
   if (on) {
      if (!cfg_.poll_prio)
         return 0;
      policy = SCHED_RR;
      param = {};
      param.sched_priority = cfg_.poll_prio;
   }
   if (sched_setscheduler(consumer_tid_, policy, &param) < 0)
      return -errno;
   consumer_realtime_ = on;
   if (report)
      fprintf(stderr, "Throttle ring consumer: %s priority\n",
              on ? "real-time" : "normal");
   return 0;
}

// ---- sampler ----

void
ThrottleController::run() {
   struct timespec deadline;
   clock_gettime(CLOCK_MONOTONIC, &deadline);
   uint64_t step = (uint64_t)cfg_.window_us * 1000;
   while (running_) {
      uint64_t ns = (uint64_t)deadline.tv_nsec + step;
      deadline.tv_sec += ns / 1000000000ULL;
      deadline.tv_nsec = ns % 1000000000ULL;
      clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &deadline, NULL);
      if (!running_)
         break;
      sample();
      windows_++;
      struct timespec now;
      clock_gettime(CLOCK_MONOTONIC, &now);
      uint64_t now_ns = (uint64_t)now.tv_sec * 1000000000ULL + now.tv_nsec;
      uint64_t deadline_ns = (uint64_t)deadline.tv_sec * 1000000000ULL +
                             deadline.tv_nsec;
      if (now_ns > deadline_ns + step) // fell behind: do not burst to catch up
         deadline = now;
   }
}

uint64_t
ThrottleController::policy_for(uint32_t tgid, uint64_t observed_id) {
   auto cached = policy_cache_.find(observed_id);
   if (cached != policy_cache_.end())
      return cached->second;
   string cgroup;
   if (cgroup_of(layout_.mount, tgid, cgroup) < 0)
      return observed_id; // exited: no cgroup to resolve, no caching
   string policy = policy_cgroup_path(layout_.mount.mount_point, cgroup);
   struct stat st = {};
   if (stat(policy.c_str(), &st) < 0)
      return observed_id;
   uint64_t id = (uint64_t)st.st_ino;
   policy_cache_[observed_id] = id;
   lock_guard<mutex> lock(policy_mutex_);
   policy_paths_[id] = policy;
   return id;
}

void
ThrottleController::enqueue(Stage stage, uint64_t policy_id,
                            const ProcessKey& process, double control,
                            uint64_t retain_until_ns) {
   lock_guard<mutex> lock(queue_mutex_);
   pending_[{stage, policy_id, process}] = {stage, policy_id, process, control,
      retain_until_ns, monotonic_ns(), active_epoch_.load()};
   queue_cv_.notify_one();
}

void
ThrottleController::sample() {
   static const bool debug_ring = getenv("EPROV_DEBUG_RING") != nullptr;
   static const bool debug_tasks = getenv("EPROV_DEBUG_TASK_WINDOWS") != nullptr;
   static const bool debug_groups = getenv("EPROV_DEBUG_WINDOWS") != nullptr;
   uint64_t window_ns = (uint64_t)cfg_.window_us * 1000;
   uint64_t min_window_ns = window_ns * window_tolerance_num / window_tolerance_den;

   uint64_t now = monotonic_ns();
   uint64_t consumer = __atomic_load_n(ring_consumer_pos_, __ATOMIC_ACQUIRE);
   uint64_t producer = __atomic_load_n(ring_producer_pos_, __ATOMIC_ACQUIRE);
   uint64_t used = producer >= consumer ? min(producer - consumer, ring_capacity_) : 0;
   uint64_t elapsed = last_sample_ns_ ? now - last_sample_ns_ : 0;
   double production = elapsed && producer >= last_producer_pos_ ?
      byte_rate(producer - last_producer_pos_, elapsed) : 0;
   double drain = elapsed && consumer >= last_consumer_pos_ ?
      byte_rate(consumer - last_consumer_pos_, elapsed) : 0;
   uint64_t serialized = consumed_record_bytes.load(memory_order_relaxed);
   double serialized_drain = elapsed ?
      byte_rate(serialized - last_serialized_bytes_, elapsed) : 0;
   last_sample_ns_ = now;
   last_producer_pos_ = producer;
   last_consumer_pos_ = consumer;
   last_serialized_bytes_ = serialized;
   peak_ring_bytes_ = max(peak_ring_bytes_.load(), used);
   peak_fill_rate_ = max(peak_fill_rate_.load(), production - drain);

   bool accounting = cfg_.mode == 1 ||
      at_least_occupancy(used, ring_capacity_, accounting_occupancy_percent);
   bool pressure = at_least_occupancy(used, ring_capacity_,
                                      pressure_occupancy_percent);
   if (debug_ring)
      fprintf(stderr, "RING t=%lums used=%lu/%lu (%.1f%%) produce=%.0f "
              "drain=%.0f fill=%.0f B/s serialized-drain=%.0f "
              "B_MAX=%.0f T_P=%.0f B_MAX*=%.0f T_G=%.0f C=%.0f "
              "A_MAX=%.0f epoch=%u\n",
              now / 1000000, used, ring_capacity_,
              100.0 * used / ring_capacity_, production, drain,
              production - drain, serialized_drain, cfg_.benign_max_rate,
              cfg_.process_threshold, cfg_.benign_wall_max_rate,
              cfg_.cgroup_threshold, cfg_.consumer_drain_rate,
              cfg_.adversarial_max_rate, accounting_ ? epoch_ : 0);
   uint32_t fail_key = RB_FAIL;
   uint64_t failures = 0;
   if (map_lookup(fds_.stats, &fail_key, &failures) >= 0) {
      if (failures > last_ring_failures_ && !first_loss_ns_)
         first_loss_ns_ = now;
      last_ring_failures_ = failures;
   }
   if (!pressure) {
      active_epoch_ = 0;
      process_exceeded_since_.clear();
      group_exceeded_since_.clear();
   } else {
      if (!active_epoch_)
         active_epoch_ = ++control_epoch_;
      if (!first_pressure_ns_)
         first_pressure_ns_ = now;
   }
   int rv = set_consumer_realtime(accounting);
   if (rv < 0 && rv != -EAGAIN) // EAGAIN: the consumer has not registered yet
      fprintf(stderr, "Unable to update consumer priority: %s\n", strerror(-rv));
   if (!accounting) {
      if (set_accounting(false) < 0) {
         fprintf(stderr, "Unable to disable byte accounting\n");
         running_ = false;
      }
      return;
   }
   if (!accounting_) {
      if (set_accounting(true) < 0) {
         fprintf(stderr, "Unable to enable byte accounting\n");
         running_ = false;
      }
      return;
   }
   uint64_t window_start = window_start_ns_;
   if (now - window_start < min_window_ns)
      return;
   vector<throttle_task_key> keys;
   vector<throttle_task_value> values;
   if (read_tasks(keys, values) < 0) {
      fprintf(stderr, "Unable to read byte accounting maps\n");
      active_epoch_ = 0;
      running_ = false;
      return;
   }
   // Totals are per thread since the epoch began, so a thread's first sample
   // counts in full: short-lived processes are not invisible.
   unordered_map<ProcessKey, ProcessAggregate, ProcessKeyHash> processes;
   unordered_map<uint64_t, GroupAggregate> groups;
   unordered_map<uint32_t, bool> root_cache;
   auto is_root = [&](uint32_t tgid) {
      auto found = root_cache.find(tgid);
      if (found == root_cache.end())
         found = root_cache.emplace(tgid, effective_uid_is_root(tgid)).first;
      return found->second;
   };
   decltype(previous_) current;
   for (size_t i = 0; i < keys.size(); ++i) {
      const auto& key = keys[i];
      const auto& value = values[i];
      if (value.epoch != epoch_) {
         map_delete(fds_.tasks, &key);
         continue;
      }
      uint64_t bytes = value.bytes, cpu = value.cpu_ns;
      auto old = previous_.find(key);
      if (old != previous_.end()) {
         bytes = value.bytes >= old->second.bytes ? value.bytes - old->second.bytes : value.bytes;
         cpu = value.cpu_ns >= old->second.cpu_ns ? value.cpu_ns - old->second.cpu_ns : value.cpu_ns;
      }
      current[key] = {value.bytes, value.cpu_ns};
      if (!bytes && !cpu)
         continue;
      auto& process = processes[{key.tgid, value.leader_start_ns}];
      process.bytes += bytes;
      process.cpu_ns += cpu;
      if (!process.cgroup_id)
         process.cgroup_id = policy_for(key.tgid, value.cgroup_id);
      auto& group = groups[process.cgroup_id];
      group.bytes += bytes;
      group.cpu_ns += cpu;
      group.representative = key.tgid;
      // Bytes logged by members with effective uid 0: an idle root member
      // must not exempt the rest of its group.
      if (!cfg_.throttle_root && bytes && is_root(key.tgid))
         group.root_bytes += bytes;
   }
   previous_.swap(current);
   uint64_t dt = now - window_start;
   window_start_ns_ = now;
   // rate: bytes per CPU-second; wall: bytes per wall-second of the window.
   // Every tracked process is printed, including windows in which it logged
   // nothing: the calibrator builds sustained rates from contiguous windows.
   if (cfg_.mode == 1 || debug_tasks)
      for (const auto& [process, a] : processes)
         fprintf(stderr, "BYTE_PROCESS t=%lu dt=%lu epoch=%u pid=%u start=%lu "
                 "cg=%lu bytes=%lu rate=%.3f cpu_ns=%lu wall=%.3f\n", now, dt,
                 epoch_, process.tgid, process.start_ns, a.cgroup_id, a.bytes,
                 byte_rate(a.bytes, a.cpu_ns), a.cpu_ns, byte_rate(a.bytes, dt));
   if (debug_groups)
      for (const auto& [id, g] : groups)
         if (g.bytes)
            fprintf(stderr, "BYTE_GROUP t=%lu dt=%lu epoch=%u cg=%lu bytes=%lu "
                    "rate=%.3f cpu_ns=%lu wall=%.3f\n", now, dt, epoch_, id,
                    g.bytes, byte_rate(g.bytes, g.cpu_ns), g.cpu_ns,
                    byte_rate(g.bytes, dt));
   if (!pressure || !detecting_)
      return;
   bool busy;
   uint64_t completed;
   {
      lock_guard<mutex> lock(queue_mutex_);
      busy = enforcing_ || !pending_.empty();
      completed = completed_control_ns_;
   }
   // Feedback waits for a full window after the previous actuation completed.
   if (!complete_control_window(window_start, now, completed, busy, min_window_ns))
      return;
   auto retention = [&](uint64_t& since) {
      if (!since)
         since = window_start;
      uint64_t duration = max(now - since, dt);
      return duration > (UINT64_MAX - now) / retention_factor ?
             UINT64_MAX : now + retention_factor * duration;
   };
   for (const auto& [process, a] : processes) {
      if ((!cfg_.throttle_root && is_root(process.tgid)) ||
          a.cpu_ns < window_ns / evidence_divisor) {
         process_exceeded_since_.erase(process);
         continue;
      }
      double rate = byte_rate(a.bytes, a.cpu_ns);
      if (rate <= cfg_.process_threshold) {
         process_exceeded_since_.erase(process);
         continue;
      }
      note_trigger("process-byte-threshold");
      fprintf(stderr, "BYTE_TRIGGER stage=process pid=%u rate=%.0f threshold=%.0f\n",
              process.tgid, rate, cfg_.process_threshold);
      uint64_t retain = retention(process_exceeded_since_[process]);
      if (cfg_.mode == 2)
         enqueue(Stage::process, a.cgroup_id, process,
                 byte_feedback(rate, cfg_.process_threshold, cfg_.alpha), retain);
   }
   for (const auto& [id, g] : groups) {
      // A group is exempt only while its root members log most of its bytes.
      // Without CPU time there is no quota to derive.
      double rate = byte_rate(g.bytes, dt);
      if ((!cfg_.throttle_root && 2 * g.root_bytes > g.bytes) || !g.cpu_ns ||
          rate <= cfg_.cgroup_threshold) {
         group_exceeded_since_.erase(id);
         continue;
      }
      note_trigger("cgroup-byte-threshold");
      fprintf(stderr, "BYTE_TRIGGER stage=cgroup cg=%lu rate=%.0f threshold=%.0f\n",
              id, rate, cfg_.cgroup_threshold);
      uint64_t retain = retention(group_exceeded_since_[id]);
      if (cfg_.mode == 2)
         enqueue(Stage::group, id, {g.representative, 0},
                 paper_cpu_fraction(g.bytes, g.cpu_ns, cfg_.cgroup_threshold,
                                    cfg_.alpha), retain);
   }
}

// ---- enforcer ----

void
ThrottleController::enforce() {
   while (running_) {
      vector<Command> work;
      {
         unique_lock<mutex> lock(queue_mutex_);
         queue_cv_.wait_for(lock, chrono::microseconds(cfg_.window_us),
                            [&] { return !running_ || !pending_.empty(); });
         for (const auto& item : pending_)
            work.push_back(item.second);
         pending_.clear();
         enforcing_ = !work.empty();
      }
      // Process constraints first: they decide how much of a group cap the
      // offender itself absorbs.
      stable_sort(work.begin(), work.end(), [](const Command& a, const Command& b) {
         return a.stage == Stage::process && b.stage != Stage::process;
      });
      bool changed = false;
      for (const Command& command : work) {
         if (!running_ || command.epoch != active_epoch_.load())
            continue; // pressure ended, or a new episode superseded it
         if (apply(command) > 0)
            changed = true;
      }
      if (expire(monotonic_ns()))
         changed = true;
      publish_constraints();
      lock_guard<mutex> lock(queue_mutex_);
      if (changed)
         completed_control_ns_ = monotonic_ns();
      enforcing_ = false;
   }
   restore_all();
}

void
ThrottleController::warn_once(const string& message) {
   if (warned_.insert(message).second)
      fprintf(stderr, "%s\n", message.c_str());
}

Unit *
ThrottleController::unit_for(const Command& command) {
   auto found = units_.find(command.policy_id);
   if (found != units_.end())
      return &found->second;
   string path;
   {
      lock_guard<mutex> lock(policy_mutex_);
      auto known = policy_paths_.find(command.policy_id);
      if (known != policy_paths_.end())
         path = known->second;
   }
   if (path.empty()) {
      string cgroup;
      if (cgroup_of(layout_.mount, command.process.tgid, cgroup) < 0)
         return nullptr;
      path = policy_cgroup_path(layout_.mount.mount_point, cgroup);
   }
   struct stat st = {};
   if (stat(path.c_str(), &st) < 0 || (uint64_t)st.st_ino != command.policy_id)
      return nullptr; // removed or replaced since it was observed
   if (path == layout_.mount.mount_point) {
      warn_once("Refusing to throttle the root cgroup");
      return nullptr;
   }
   Unit unit;
   unit.id = command.policy_id;
   unit.path = path;
   int rv = read_cpu_max(path, unit.original_cpu_max, unit.period_us,
                         unit.capacity_us);
   if (rv == -ENOENT) { // the parent has not enabled the cpu controller
      rv = set_controller(parent_path(path), "cpu", true);
      if (rv >= 0) {
         unit.enabled_parent_cpu = true;
         rv = read_cpu_max(path, unit.original_cpu_max, unit.period_us,
                           unit.capacity_us);
      }
   }
   if (rv < 0) {
      warn_once("Unable to throttle " + path + ": cpu.max: " + strerror(-rv));
      return nullptr;
   }
   unit.applied_us = unit.capacity_us;
   unit.contains_logger = logger_cgroup_ == path ||
                          logger_cgroup_.starts_with(path + "/");
   return &units_.emplace(unit.id, std::move(unit)).first->second;
}

// Returns 1 if a constraint was added or tightened, 0 if nothing changed.
int
ThrottleController::apply(const Command& command) {
   Unit *unit = unit_for(command);
   if (!unit)
      return 0;
   int rv = command.stage == Stage::process ? apply_process(*unit, command) :
                                              apply_group(*unit, command);
   if (rv < 0 && rv != -ESRCH)
      fprintf(stderr, "Throttle enforcement error: %s pid=%u: %s\n",
              unit->path.c_str(), command.process.tgid, strerror(-rv));
   return rv;
}

int
ThrottleController::apply_process(Unit& unit, const Command& command) {
   uint32_t pid = command.process.tgid;
   if (!process_identity_matches(pid, command.process.start_ns))
      return -ESRCH;
   string cgroup;
   int rv = cgroup_of(layout_.mount, pid, cgroup);
   if (rv < 0)
      return -ESRCH;
   // Already confined, or a child of a confined process: share the leaf.
   for (auto& [key, leaf] : unit.leaves)
      if (leaf.path == cgroup)
         return tighten(unit, leaf, command);
   uint64_t allowance = thread_capacity_us(pid, cfg_.ncpu);
   if (!allowance)
      return -ESRCH;
   allowance = min(allowance, unit.applied_us);
   string text;
   uint64_t period, capacity;
   if (read_cpu_max(cgroup, text, period, capacity) == 0)
      allowance = min(allowance, capacity);
   uint64_t quota = feedback_capacity(allowance, command.control, unit.period_us);
   if (quota >= allowance)
      return 0;
   return confine(unit, command, cgroup, quota);
}

int
ThrottleController::tighten(Unit& unit, Leaf& leaf, const Command& command) {
   leaf.retain_until_ns = max(leaf.retain_until_ns, command.retain_until_ns);
   uint64_t quota = feedback_capacity(leaf.quota_us, command.control, unit.period_us);
   if (quota >= leaf.quota_us)
      return 0;
   int rv = write_file(leaf.path + "/cpu.max",
                       cpu_max_text(quota, UINT64_MAX, unit.period_us, "") + "\n");
   if (rv < 0)
      return rv;
   leaf.quota_us = quota;
   save_state();
   note_enforcement(unit.path + "/pid-" + to_string(leaf.process.tgid), quota,
                    command.enqueued_ns);
   fprintf(stderr, "Throttled process %u in %s to %.3f CPUs; accounting-id=%lu\n",
           command.process.tgid, unit.path.c_str(), quota / 1e6, unit.id);
   return 1;
}

// Moves the process into its own leaf below the policy cgroup. The policy
// cgroup's direct members move to eprov.members first: a cgroup with the cpu
// controller enabled for its children cannot hold processes itself.
int
ThrottleController::confine(Unit& unit, const Command& command,
                            const string& origin, uint64_t quota_us) {
   uint32_t pid = command.process.tgid;
   string members = unit.members();
   string leaf = unit.path + "/eprov.process-" + to_string(pid) + "-" +
                 to_string(command.process.start_ns);
   int rv = make_cgroup(members);
   if (rv < 0)
      return rv;
   if (rv > 0)
      unit.created_members = true;
   if ((rv = make_cgroup(leaf)) < 0)
      return rv;
   auto undo = [&](int error) {
      if (write_file(origin + "/cgroup.procs", to_string(pid) + "\n") < 0)
         write_file(members + "/cgroup.procs", to_string(pid) + "\n");
      rmdir(leaf.c_str());
      save_state();
      return error;
   };
   if ((rv = write_file(leaf + "/cgroup.procs", to_string(pid) + "\n")) < 0) {
      rmdir(leaf.c_str());
      return rv == -ENOENT ? -ESRCH : rv;
   }
   if (!controller_enabled(unit.path, "cpu")) {
      if ((rv = move_cgroup_procs(unit.path, members)) < 0)
         return undo(rv);
      if ((rv = set_controller(unit.path, "cpu", true)) < 0)
         return undo(rv);
      unit.enabled_cpu = true;
   }
   if ((rv = write_file(leaf + "/cpu.max",
                        cpu_max_text(quota_us, UINT64_MAX, unit.period_us, "") +
                        "\n")) < 0)
      return undo(rv);
   string now_in;
   if (cgroup_of(layout_.mount, pid, now_in) < 0)
      return undo(-ESRCH);
   if (now_in != leaf)
      return undo(-EXDEV);
   unit.leaves[command.process] = {command.process, leaf, origin, quota_us,
                                   command.retain_until_ns};
   save_state();
   note_enforcement(unit.path + "/pid-" + to_string(pid), quota_us,
                    command.enqueued_ns);
   fprintf(stderr, "Throttled process %u in %s to %.3f CPUs; accounting-id=%lu\n",
           pid, unit.path.c_str(), quota_us / 1e6, unit.id);
   return 1;
}

int
ThrottleController::apply_group(Unit& unit, const Command& command) {
   if (unit.contains_logger) {
      warn_once("Refusing to cap " + unit.path + ": it contains the logger");
      return 0;
   }
   uint64_t requested = command.control >= (double)UINT64_MAX / 1e6 ?
      UINT64_MAX : (uint64_t)(command.control * 1e6);
   uint64_t allowance = unit.budget_us != UINT64_MAX ? unit.budget_us :
      min<uint64_t>((uint64_t)cfg_.ncpu * 1000000, unit.capacity_us);
   uint64_t budget = max(minimum_capacity(unit.period_us),
                         min(allowance, requested));
   if (budget >= allowance)
      return 0;
   unit.retain_until_ns = max(unit.retain_until_ns, command.retain_until_ns);
   int rv = set_unit_quota(unit, min(budget, unit.capacity_us),
                           command.enqueued_ns);
   if (rv < 0)
      return rv;
   unit.budget_us = budget;
   save_state();
   fprintf(stderr, "Throttled unit %s to %.3f CPUs\n", unit.path.c_str(),
           budget / 1e6);
   return 1;
}

// Writes cpu.max of the policy cgroup, verifying it is still the same cgroup.
int
ThrottleController::set_unit_quota(Unit& unit, uint64_t capacity_us,
                                   uint64_t enqueued_ns) {
   static const bool debug_ring = getenv("EPROV_DEBUG_RING") != nullptr;
   bool restore = capacity_us == unit.capacity_us;
   int dir = open(unit.path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
   if (dir < 0)
      return -errno;
   struct stat st = {};
   int rv = fstat(dir, &st) < 0 ? -errno :
            (uint64_t)st.st_ino != unit.id ? -ESTALE : 0;
   int fd = rv < 0 ? -1 : openat(dir, "cpu.max", O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
   if (rv == 0 && fd < 0)
      rv = -errno;
   close(dir);
   if (rv < 0)
      return rv;
   string text = cpu_max_text(capacity_us, unit.capacity_us, unit.period_us,
                              unit.original_cpu_max) + "\n";
   rv = write(fd, text.data(), text.size()) == (ssize_t)text.size() ?
        0 : -(errno ? errno : EIO);
   close(fd);
   if (rv < 0)
      return rv;
   unit.applied_us = capacity_us;
   if (debug_ring) {
      uint64_t pressure = first_pressure_ns_.load(), now = monotonic_ns();
      fprintf(stderr, "SETQUOTA unit=%s t=%.3fms quota=%lu restore=%d done\n",
              unit.path.c_str(),
              pressure && now >= pressure ? (now - pressure) / 1e6 : -1.0,
              capacity_us, restore);
   }
   if (restore)
      note_restoration(unit.path);
   else
      note_enforcement(unit.path, capacity_us, enqueued_ns);
   return 0;
}

// Returns the process to where it came from; eprov.members stands in for a
// cgroup that no longer exists or that cannot hold processes any more.
int
ThrottleController::release_leaf(Unit& unit, Leaf& leaf) {
   string destination = leaf.origin;
   if (destination == unit.path || !directory_exists(destination))
      destination = directory_exists(unit.members()) ? unit.members() : unit.path;
   int rv = move_cgroup_procs(leaf.path, destination);
   if (rv < 0 && rv != -ENOENT)
      return rv;
   if (rmdir(leaf.path.c_str()) < 0 && errno != ENOENT)
      return -errno;
   note_restoration(unit.path + "/pid-" + to_string(leaf.process.tgid));
   fprintf(stderr, "Restored process %u in %s\n", leaf.process.tgid,
           unit.path.c_str());
   return 0;
}

// Undoes the topology changes of a unit that has no constraint left.
void
ThrottleController::release_unit(Unit& unit) {
   string members = unit.members();
   if (unit.enabled_cpu && set_controller(unit.path, "cpu", false) >= 0) {
      unit.enabled_cpu = false;
      move_cgroup_procs(members, unit.path);
   }
   if (unit.created_members && rmdir(members.c_str()) == 0)
      unit.created_members = false;
   if (unit.enabled_parent_cpu && set_controller(parent_path(unit.path), "cpu", false) >= 0)
      unit.enabled_parent_cpu = false;
   if (unit.enabled_cpu || unit.created_members || unit.enabled_parent_cpu)
      fprintf(stderr, "Unable to fully restore %s\n", unit.path.c_str());
}

// Releases constraints whose retention ended or whose process is gone, and
// drops units that are back to their original state. Returns whether a
// constraint changed.
bool
ThrottleController::expire(uint64_t now) {
   bool changed = false;
   for (auto it = units_.begin(); it != units_.end();) {
      Unit& unit = it->second;
      struct stat st = {};
      if (stat(unit.path.c_str(), &st) < 0 || (uint64_t)st.st_ino != unit.id) {
         // The policy cgroup is gone, and its constraints with it.
         for (const auto& [key, leaf] : unit.leaves)
            note_restoration(unit.path + "/pid-" + to_string(key.tgid));
         if (unit.budget_us != UINT64_MAX)
            note_restoration(unit.path);
         changed = changed || unit.constrained();
         it = units_.erase(it);
         save_state();
         continue;
      }
      for (auto leaf = unit.leaves.begin(); leaf != unit.leaves.end();) {
         vector<uint32_t> pids;
         int rv = read_cgroup_procs(leaf->second.path, pids);
         bool empty = rv == -ENOENT || (rv == 0 && pids.empty());
         bool done = leaf->second.retain_until_ns &&
                     now >= leaf->second.retain_until_ns;
         if ((empty || done) && release_leaf(unit, leaf->second) >= 0) {
            leaf = unit.leaves.erase(leaf);
            save_state();
            changed = true;
         } else {
            ++leaf;
         }
      }
      if (unit.budget_us != UINT64_MAX && unit.retain_until_ns &&
          now >= unit.retain_until_ns &&
          set_unit_quota(unit, unit.capacity_us, 0) >= 0) {
         unit.budget_us = UINT64_MAX;
         unit.retain_until_ns = 0;
         save_state();
         changed = true;
         fprintf(stderr, "Restored %s\n", unit.path.c_str());
      }
      if (!unit.constrained() && unit.applied_us == unit.capacity_us) {
         release_unit(unit);
         it = units_.erase(it);
         save_state();
      } else {
         ++it;
      }
   }
   return changed;
}

void
ThrottleController::restore_all() {
   for (auto it = units_.begin(); it != units_.end();) {
      Unit& unit = it->second;
      for (auto leaf = unit.leaves.begin(); leaf != unit.leaves.end();)
         if (release_leaf(unit, leaf->second) >= 0)
            leaf = unit.leaves.erase(leaf);
         else
            ++leaf;
      if (unit.applied_us != unit.capacity_us &&
          set_unit_quota(unit, unit.capacity_us, 0) >= 0) {
         unit.budget_us = UINT64_MAX;
         fprintf(stderr, "Restored %s\n", unit.path.c_str());
      }
      release_unit(unit);
      bool clean = unit.leaves.empty() && unit.applied_us == unit.capacity_us &&
                   !unit.enabled_cpu && !unit.created_members &&
                   !unit.enabled_parent_cpu;
      if (clean)
         it = units_.erase(it);
      else
         ++it;
   }
   if (!units_.empty())
      fprintf(stderr, "Throttle constraints left in place: %zu unit(s); see %s\n",
              units_.size(), state_file);
   publish_constraints();
   save_state();
}

void
ThrottleController::publish_constraints() {
   uint64_t count = 0;
   for (const auto& [id, unit] : units_)
      count += unit.leaves.size() + (unit.budget_us != UINT64_MAX);
   active_constraints_ = count;
}

// ---- recovery state ----

// The file lists what this run changed, so a later start can undo it if this
// one does not get to. Rewritten whole on every change; removed when nothing
// is left to undo.
void
ThrottleController::save_state() {
   if (units_.empty()) {
      unlink(state_file);
      return;
   }
   string text;
   for (const auto& [id, unit] : units_) {
      text += "unit\t" + to_string(unit.id) + "\t" + unit.path + "\t" +
              unit.original_cpu_max + "\t" + to_string(unit.enabled_cpu) + "\t" +
              to_string(unit.created_members) + "\t" +
              to_string(unit.enabled_parent_cpu) + "\n";
      for (const auto& [key, leaf] : unit.leaves)
         text += "leaf\t" + unit.path + "\t" + leaf.path + "\t" + leaf.origin + "\n";
   }
   string temporary = string(state_file) + ".tmp";
   int fd = open(temporary.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
   if (fd < 0)
      return;
   bool ok = write(fd, text.data(), text.size()) == (ssize_t)text.size();
   close(fd);
   if (!ok || rename(temporary.c_str(), state_file) < 0)
      unlink(temporary.c_str());
}

void
ThrottleController::recover_state() {
   ifstream in(state_file);
   if (!in)
      return;
   vector<vector<string>> units, leaves;
   string line;
   while (getline(in, line)) {
      vector<string> fields = split_state_line(line);
      if (fields.size() == 4 && fields[0] == "leaf")
         leaves.push_back(fields);
      else if (fields.size() == 7 && fields[0] == "unit")
         units.push_back(fields);
   }
   unsigned restored_leaves = 0, restored_units = 0;
   for (const auto& f : leaves) {
      const string& unit = f[1], & leaf = f[2], & origin = f[3];
      if (!directory_exists(leaf))
         continue;
      string destination = origin;
      if (destination == unit || !directory_exists(destination))
         destination = directory_exists(unit + "/eprov.members") ?
                       unit + "/eprov.members" : unit;
      move_cgroup_procs(leaf, destination);
      if (rmdir(leaf.c_str()) == 0)
         restored_leaves++;
   }
   for (const auto& f : units) {
      const string& path = f[2], & cpu_max = f[3];
      if (!directory_exists(path))
         continue;
      if (f[4] == "1" && set_controller(path, "cpu", false) >= 0)
         move_cgroup_procs(path + "/eprov.members", path);
      if (f[5] == "1")
         rmdir((path + "/eprov.members").c_str());
      write_file(path + "/cpu.max", cpu_max + "\n");
      if (f[6] == "1")
         set_controller(parent_path(path), "cpu", false);
      restored_units++;
   }
   unlink(state_file);
   if (restored_units || restored_leaves)
      fprintf(stderr, "Throttle recovery: restored %u cgroup(s) and %u confined "
              "process cgroup(s) left by an earlier run\n", restored_units,
              restored_leaves);
}

// ---- summary bookkeeping ----

void
ThrottleController::note_trigger(const char *reason) {
   uint64_t expected = 0;
   if (first_trigger_ns_.compare_exchange_strong(expected, monotonic_ns())) {
      lock_guard<mutex> lock(summary_mutex_);
      first_reason_ = reason;
   }
}

void
ThrottleController::debug_quota(const string& target, uint64_t quota_us,
                                bool restore) {
   static const bool debug_ring = getenv("EPROV_DEBUG_RING") != nullptr;
   if (!debug_ring)
      return;
   if (restore)
      fprintf(stderr, "QUOTA target=%s restore=1\n", target.c_str());
   else
      fprintf(stderr, "QUOTA target=%s quota_us=%lu\n", target.c_str(), quota_us);
}

void
ThrottleController::note_enforcement(const string& target, uint64_t quota_us,
                                     uint64_t enqueued_ns) {
   uint64_t now = monotonic_ns();
   uint64_t expected = 0;
   first_enforce_ns_.compare_exchange_strong(expected, now);
   if (enqueued_ns && now >= enqueued_ns) {
      uint64_t latency = now - enqueued_ns, previous = max_latency_ns_.load();
      while (latency > previous &&
             !max_latency_ns_.compare_exchange_weak(previous, latency)) {}
   }
   enforcement_events_++;
   debug_quota(target, quota_us, false);
   lock_guard<mutex> lock(summary_mutex_);
   if (first_target_.empty())
      first_target_ = target;
   double cpus = quota_us / 1e6;
   if (min_quota_cpus_ < 0 || cpus < min_quota_cpus_)
      min_quota_cpus_ = cpus;
}

void
ThrottleController::note_restoration(const string& target) {
   restoration_events_++;
   debug_quota(target, 0, true);
}

// ---- self test (tests/throttle_selftest) ----

// Confines `pid` to a tenth of a CPU, caps its policy cgroup, then restores
// both; verifies each step through the cgroup filesystem. Needs root.
int
ThrottleController::self_test(uint32_t pid) {
   string error;
   int rv = discover_cgroup_layout(getpid(), layout_, error);
   if (rv >= 0)
      rv = validate_active_cgroup_layout(layout_, error);
   if (rv < 0) {
      fprintf(stderr, "self-test: %s\n", error.c_str());
      return rv;
   }
   cfg_.ncpu = max(1L, sysconf(_SC_NPROCESSORS_ONLN));
   cfg_.mode = 2;
   auto fail = [&](const char *what, int code) {
      fprintf(stderr, "self-test: %s: %s\n", what, strerror(-code));
      restore_all();
      return code;
   };
   string cgroup;
   if ((rv = cgroup_of(layout_.mount, pid, cgroup)) < 0)
      return fail("process cgroup", rv);
   string policy = policy_cgroup_path(layout_.mount.mount_point, cgroup);
   struct stat st = {};
   if (stat(policy.c_str(), &st) < 0)
      return fail("policy cgroup", -errno);
   uint64_t start_ns = 0;
   if ((rv = read_process_start_ns(pid, start_ns)) < 0)
      return fail("process start", rv);
   Command command = {Stage::process, (uint64_t)st.st_ino, {pid, start_ns},
                      0.1, UINT64_MAX, monotonic_ns(), 1};
   {
      lock_guard<mutex> lock(policy_mutex_);
      policy_paths_[command.policy_id] = policy;
   }
   Unit *unit = unit_for(command);
   if (!unit)
      return fail("unit", -ENOENT);
   unit->contains_logger = false;
   uint64_t allowance = min(thread_capacity_us(pid, cfg_.ncpu), unit->capacity_us);
   if ((rv = confine(*unit, command, cgroup, allowance / 10)) <= 0)
      return fail("confine", rv ? rv : -EEXIST);
   string leaf = unit->leaves.at(command.process).path, now_in, text;
   uint64_t period, capacity;
   if (cgroup_of(layout_.mount, pid, now_in) < 0 || now_in != leaf)
      return fail("process not in its leaf", -EXDEV);
   if (read_cpu_max(leaf, text, period, capacity) < 0 || capacity != allowance / 10)
      return fail("leaf cpu.max", -EINVAL);
   if (!controller_enabled(unit->path, "cpu"))
      return fail("cpu controller not enabled in the policy cgroup", -EINVAL);
   command.stage = Stage::group;
   command.control = 0.5;
   if ((rv = apply_group(*unit, command)) <= 0)
      return fail("group cap", rv ? rv : -EEXIST);
   if (read_cpu_max(unit->path, text, period, capacity) < 0 || capacity != 500000)
      return fail("policy cgroup cpu.max", -EINVAL);
   if (access(state_file, F_OK) < 0)
      return fail("state file", -ENOENT);
   string original = unit->original_cpu_max, path = unit->path;
   bool created_members = unit->created_members, enabled_cpu = unit->enabled_cpu;
   restore_all();
   if (!units_.empty())
      return fail("restore", -EBUSY);
   if (cgroup_of(layout_.mount, pid, now_in) < 0 || now_in != cgroup)
      return fail("process not back in its cgroup", -EXDEV);
   if (read_first_line(path + "/cpu.max", text) < 0 || text != original)
      return fail("policy cgroup cpu.max not restored", -EINVAL);
   if (directory_exists(leaf) || (created_members && directory_exists(path + "/eprov.members")))
      return fail("controller cgroups not removed", -EEXIST);
   if (enabled_cpu && controller_enabled(path, "cpu"))
      return fail("cpu controller still enabled", -EINVAL);
   if (access(state_file, F_OK) == 0)
      return fail("state file not removed", -EEXIST);
   return 0;
}

} // namespace
} // namespace eprov

// ---- C API (eauditd.h) ----

extern "C" int
throttle_start(const struct throttle_config *cfg,
               const struct throttle_map_fds *fds) {
   if (!cfg || !fds)
      return -EINVAL;
   if (cfg->mode < 0 || cfg->mode > 2 || cfg->ncpu <= 0 ||
       cfg->window_us < 1000 || cfg->window_us > 1000000 ||
       !std::isfinite(cfg->alpha) || cfg->alpha <= 0 || cfg->alpha > 1 ||
       !std::isfinite(cfg->ring_buffer_seconds) || cfg->ring_buffer_seconds <= 0 ||
       (cfg->mode == 2 &&
        !eprov::byte_thresholds_valid(cfg->benign_max_rate,
           cfg->benign_wall_max_rate, cfg->process_threshold,
           cfg->cgroup_threshold, cfg->consumer_drain_rate,
           cfg->adversarial_max_rate)) ||
       fds->stats < 0 || fds->events < 0)
      return -EINVAL;
   return eprov::controller.start(*cfg, *fds);
}

extern "C" int
throttle_configure_poll_thread(void) {
   return eprov::controller.configure_poll_thread();
}

extern "C" int
throttle_stop(void) {
   return eprov::controller.stop();
}

extern "C" long
throttle_windows(void) {
   return eprov::controller.windows();
}

extern "C" int
throttle_get_defense_summary(struct throttle_defense_summary *summary) {
   if (!summary)
      return -EINVAL;
   eprov::controller.summary(*summary);
   return 0;
}

extern "C" unsigned long
throttle_config_size(void) {
   return sizeof(struct throttle_config);
}

extern "C" unsigned long
throttle_map_fds_size(void) {
   return sizeof(struct throttle_map_fds);
}

extern "C" unsigned long
throttle_defense_summary_size(void) {
   return sizeof(struct throttle_defense_summary);
}

extern "C" int
throttle_self_test(unsigned pid) {
   eprov::ThrottleController tester;
   return tester.self_test(pid);
}
