// Unit tests of the throttling defense's pure helpers; no root needed.
// Build and run with: make test
#include "../byte_throttle.h"
#include "../cgroup_v2.h"
#include "../throttle_controller.h"

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

using namespace eprov;
using std::string;
using std::vector;

static int failures = 0;
#define CHECK(condition) \
   do { \
      if (!(condition)) { \
         failures++; \
         fprintf(stderr, "%s:%d: FAILED: %s\n", __FILE__, __LINE__, #condition); \
      } \
   } while (0)

static void test_policy_cgroup_path() {
   const string root = "/sys/fs/cgroup";
   // Nearest systemd service wins.
   CHECK(policy_cgroup_path(root, root + "/system.slice/nginx.service") ==
         root + "/system.slice/nginx.service");
   CHECK(policy_cgroup_path(root, root + "/user.slice/user-1000.slice/"
         "user@1000.service/app.slice/app-foo.service") ==
         root + "/user.slice/user-1000.slice/user@1000.service/app.slice/"
                "app-foo.service");
   // Without a service the user slice is the policy cgroup.
   CHECK(policy_cgroup_path(root, root + "/user.slice/user-1000.slice/"
         "session-3.scope") == root + "/user.slice/user-1000.slice");
   // Otherwise the process's own cgroup.
   CHECK(policy_cgroup_path(root, root + "/machine.slice/vm1.scope") ==
         root + "/machine.slice/vm1.scope");
   CHECK(policy_cgroup_path(root, root) == root);
   // Cgroups the controller created do not change the policy cgroup.
   CHECK(policy_cgroup_path(root, root + "/system.slice/nginx.service/"
         "eprov.process-123-456") == root + "/system.slice/nginx.service");
   CHECK(policy_cgroup_path(root, root + "/user.slice/user-1000.slice/"
         "eprov.members") == root + "/user.slice/user-1000.slice");
   CHECK(policy_cgroup_path(root, root + "/machine.slice/vm1.scope/"
         "eprov.process-1-2") == root + "/machine.slice/vm1.scope");
}

static void test_cpu_max_text() {
   // The original content comes back for the original capacity.
   CHECK(cpu_max_text(UINT64_MAX, UINT64_MAX, 100000, "max 100000") ==
         "max 100000");
   CHECK(cpu_max_text(2000000, 2000000, 100000, "200000 100000") ==
         "200000 100000");
   // Half a CPU over a 100 ms period.
   CHECK(cpu_max_text(500000, UINT64_MAX, 100000, "max 100000") ==
         "50000 100000");
   // Floor of 1 ms per period.
   CHECK(cpu_max_text(100, UINT64_MAX, 100000, "max 100000") == "1000 100000");
   // Unlimited for another capacity reads as max.
   CHECK(cpu_max_text(UINT64_MAX, 500000, 100000, "50000 100000") ==
         "max 100000");
}

static void test_state_line() {
   vector<string> fields = split_state_line("leaf\t/a b\t/a b/eprov.process-1-2\t/a b/c");
   CHECK(fields.size() == 4);
   CHECK(fields[0] == "leaf" && fields[1] == "/a b" && fields[3] == "/a b/c");
   CHECK(split_state_line("").empty());
}

static void test_byte_throttle() {
   CHECK(at_least_occupancy(20, 100, 20));
   CHECK(!at_least_occupancy(19, 100, 20));
   CHECK(!at_least_occupancy(1, 0, 20));
   CHECK(byte_rate(1000, 1000000000ULL) == 1000.0);
   CHECK(byte_rate(1000, 0) == 0.0);
   // f_P = min(1, alpha * T / rate)
   CHECK(byte_feedback(100, 200, 0.5) == 1.0);
   CHECK(std::fabs(byte_feedback(400, 200, 0.5) - 0.25) < 1e-12);
   // alpha * T_G * U / L CPUs
   // 0.5 * 100000 B/s * 0.5 s / 1000000 B = 0.025 CPUs
   CHECK(std::fabs(paper_cpu_fraction(1000000, 500000000ULL, 100000, 0.5) -
                   0.025) < 1e-12);
   CHECK(paper_cpu_fraction(0, 1, 1, 1) == 0.0);
   CHECK(paper_cpu_fraction(1, 0, 1, 1) == 0.0);
   CHECK(minimum_capacity(100000) == 10000);
   CHECK(feedback_capacity(1000000, 0.5, 100000) == 500000);
   CHECK(feedback_capacity(1000000, 0.000001, 100000) == 10000);
   CHECK(complete_control_window(1000, 5000, 900, false, 4000));
   CHECK(!complete_control_window(1000, 5000, 900, true, 4000));
   CHECK(!complete_control_window(1000, 5000, 1500, false, 4000));
   CHECK(!complete_control_window(1000, 4000, 900, false, 4000));
   CHECK(byte_thresholds_valid(1e6, 2e6, std::sqrt(1e6 * 4e6),
                               std::sqrt(2e6 * 4e6), 4e6, 8e6));
   CHECK(!byte_thresholds_valid(1e6, 2e6, 1.0, std::sqrt(2e6 * 4e6), 4e6, 8e6));
   CHECK(!byte_thresholds_valid(3e6, 2e6, std::sqrt(3e6 * 4e6),
                                std::sqrt(2e6 * 4e6), 4e6, 8e6));
}

static void test_cgroup_v2_parsers() {
   vector<CgroupMount> mounts;
   string error;
   CHECK(parse_mountinfo(
      "35 24 0:30 / /sys/fs/cgroup rw,nosuid - cgroup2 cgroup2 rw,nsdelegate\n"
      "36 24 0:31 / /proc rw - proc proc rw\n", mounts, error) == 0);
   CHECK(mounts.size() == 1 && mounts[0].mount_point == "/sys/fs/cgroup" &&
         mounts[0].root == "/");
   CHECK(parse_mountinfo("garbage\n", mounts, error) < 0);
   CHECK(parse_mountinfo("35 24 0:30 /a\\040b /mnt/c\\040g rw - cgroup2 c rw\n",
                         mounts, error) == 0 && mounts[0].root == "/a b");

   CgroupMembership membership;
   CHECK(parse_cgroup_membership("0::/user.slice/user-1000.slice\n",
                                 membership, error) == 0);
   CHECK(membership.path == "/user.slice/user-1000.slice");
   CHECK(parse_cgroup_membership("12:cpu:/foo\n0::/bar\n", membership, error)
         == -ENOTSUP);
   CHECK(parse_cgroup_membership("0::/../x\n", membership, error) < 0);

   CgroupLayout layout;
   CHECK(parse_cgroup_membership("0::/system.slice/a.service\n", membership,
                                 error) == 0);
   CHECK(parse_mountinfo(
      "35 24 0:30 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n", mounts, error) == 0);
   CHECK(select_cgroup_layout(mounts, membership, layout, error) == 0);
   string resolved;
   CHECK(resolve_cgroup_path(layout.mount, membership.path, resolved) == 0 &&
         resolved == "/sys/fs/cgroup/system.slice/a.service");
   CHECK(resolve_cgroup_path(layout.mount, "/", resolved) == 0 &&
         resolved == "/sys/fs/cgroup");

   CpuQuotaValue quota;
   CHECK(parse_v2_cpu_max("max 100000", quota) == 0 &&
         quota.quota_per_period == UINT64_MAX && quota.period_us == 100000);
   CHECK(parse_v2_cpu_max("50000 100000", quota) == 0 &&
         quota.quota_per_period == 50000);
   CHECK(parse_v2_cpu_max("50000", quota) < 0);
   CHECK(parse_v2_cpu_max("0 100000", quota) < 0);
   uint64_t capacity = 0;
   CHECK(parse_v2_cpu_max("50000 100000", quota) == 0);
   CHECK(quota_capacity_per_second(quota, capacity) == 0 && capacity == 500000);
   quota.quota_per_period = UINT64_MAX;
   CHECK(quota_capacity_per_second(quota, capacity) == 0 && capacity == UINT64_MAX);
   uint64_t per_period = 0;
   CHECK(quota_per_period(500000, 100000, per_period) == 0 && per_period == 50000);
   CHECK(quota_per_period(1, 100000, per_period) == 0 && per_period == 1000);
   CHECK(quota_per_period(UINT64_MAX, 100000, per_period) == 0 &&
         per_period == UINT64_MAX);
   CHECK(quota_per_period(1, 0, per_period) < 0);
}

int main() {
   test_policy_cgroup_path();
   test_cpu_max_text();
   test_state_line();
   test_byte_throttle();
   test_cgroup_v2_parsers();
   if (failures) {
      fprintf(stderr, "%d check(s) failed\n", failures);
      return 1;
   }
   printf("throttle_controller_test: all checks passed\n");
   return 0;
}
