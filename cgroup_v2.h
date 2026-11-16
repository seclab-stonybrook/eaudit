#ifndef EPROV_CGROUP_V2_H
#define EPROV_CGROUP_V2_H

// Unified-cgroup (v2) filesystem access for the throttling defense: find the
// hierarchy, turn a process's membership into a path, and convert cpu.max
// between its on-disk form and microseconds of CPU per second.
//
// The int-returning functions return 0 on success and a negative errno on
// failure (-EINVAL for unparseable input, -ENOTSUP for a hierarchy we cannot
// use, -EROFS for one we cannot write); they fill `error` with a message where
// they take one. The bool-returning ones are plain predicates.

#include <cstdint>
#include <string>
#include <vector>

namespace eprov {

// One cgroup2 mount as /proc/self/mountinfo reports it. `root` is the part of
// the hierarchy this mount exposes and `mount_point` is where it appears in our
// namespace; the two differ inside a container. /proc/<pid>/cgroup gives paths
// relative to `root`, so reaching a file means stripping `root` and prefixing
// `mount_point` -- see resolve_cgroup_path().
struct CgroupMount {
   std::string root;
   std::string mount_point;
};

struct CgroupMembership {
   std::string path;
};

struct CgroupLayout {
   CgroupMount mount;
};

struct CpuQuotaValue {
   uint64_t period_us = 0;
   uint64_t quota_per_period = UINT64_MAX;
};

int parse_mountinfo(const std::string& text, std::vector<CgroupMount>& mounts,
                    std::string& error);
int parse_cgroup_membership(const std::string& text,
                            CgroupMembership& membership,
                            std::string& error);
int select_cgroup_layout(const std::vector<CgroupMount>& mounts,
                         const CgroupMembership& membership,
                         CgroupLayout& layout, std::string& error);
int discover_cgroup_layout(uint32_t pid, CgroupLayout& layout,
                           std::string& error);
int validate_active_cgroup_layout(const CgroupLayout& layout,
                                  std::string& error);
int read_cgroup_membership(uint32_t pid, CgroupMembership& membership,
                           std::string& error);
int resolve_cgroup_path(const CgroupMount& mount,
                        const std::string& membership,
                        std::string& resolved);
int parse_v2_cpu_max(const std::string& text, CpuQuotaValue& quota);
// The two conversions between cpu.max and the controller's unit. Capacity is
// microseconds of CPU per wall-clock second; a quota is per cpu.max period.
int quota_capacity_per_second(const CpuQuotaValue& quota,
                              uint64_t& capacity_us);
int quota_per_period(uint64_t capacity_us, uint64_t period_us,
                     uint64_t& quota_us);
int read_process_start_ns(uint32_t pid, uint64_t& start_ns);
// Still the same process, and not a new one that reused the pid. Every write
// that targets a pid is guarded by this: between sampling a process and
// capping it the pid can be freed and handed to something innocent.
bool process_identity_matches(uint32_t pid, uint64_t start_ns);
} // namespace eprov

#endif
