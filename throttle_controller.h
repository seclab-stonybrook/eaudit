#pragma once
// Userspace side of the byte-rate throttling defense (see throttle_controller.C).
// The C entry points used by eauditd.py are declared in eauditd.h.
#include <atomic>
#include <cstdint>
#include <string>
#include <vector>

namespace eprov {

// Bytes of audit records the consumer has serialized so far. The ring
// consumer adds to it; the controller samples it for the drain rate.
extern std::atomic<uint64_t> consumed_record_bytes;

// Policy cgroup of a process in `cgroup` (an absolute path below
// `mount_point`): the nearest enclosing systemd service, else the user slice,
// else the process's own cgroup. Cgroups the controller creates (eprov.*) are
// skipped, so a confined process keeps the policy cgroup it was confined in.
std::string policy_cgroup_path(const std::string& mount_point,
                               const std::string& cgroup);

// cpu.max content for `capacity_us` microseconds of CPU per second, or the
// cgroup's original content when the capacity is the original one.
std::string cpu_max_text(uint64_t capacity_us, uint64_t original_capacity_us,
                         uint64_t period_us, const std::string& original);

// One line of the recovery state file; fields are tab-separated.
std::vector<std::string> split_state_line(const std::string& line);

} // namespace eprov
