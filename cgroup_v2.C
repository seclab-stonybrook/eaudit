#include "cgroup_v2.h"

#include <algorithm>
#include <cerrno>
#include <cctype>
#include <fstream>
#include <fcntl.h>
#include <sstream>
#include <sys/statvfs.h>
#include <unistd.h>

using std::string;
using std::vector;

namespace eprov {
namespace {

bool valid_absolute_path(const string& path) {
   if (path.empty() || path[0] != '/')
      return false;
   size_t start = 1;
   while (start < path.size()) {
      size_t end = path.find('/', start);
      string component = path.substr(start, end - start);
      if (component.empty() || component == "." || component == "..")
         return false;
      if (end == string::npos)
         break;
      start = end + 1;
   }
   return path.size() == 1 || path.back() != '/';
}

bool decode_mount_path(const string& encoded, string& decoded) {
   decoded.clear();
   for (size_t i = 0; i < encoded.size(); i++) {
      if (encoded[i] != '\\') {
         decoded.push_back(encoded[i]);
         continue;
      }
      if (i + 3 >= encoded.size() || encoded[i + 1] < '0' ||
          encoded[i + 1] > '7' || encoded[i + 2] < '0' ||
          encoded[i + 2] > '7' || encoded[i + 3] < '0' ||
          encoded[i + 3] > '7')
         return false;
      unsigned value = (encoded[i + 1] - '0') * 64 +
                       (encoded[i + 2] - '0') * 8 +
                       encoded[i + 3] - '0';
      if (!value)
         return false;
      decoded.push_back((char)value);
      i += 3;
   }
   return valid_absolute_path(decoded);
}

bool maps_membership(const CgroupMount& mount, const string& membership,
                     string& resolved) {
   if (mount.root != "/" && membership != mount.root &&
       !membership.starts_with(mount.root + "/"))
      return false;
   string suffix = mount.root == "/" ? membership :
                   membership.substr(mount.root.size());
   if (suffix.empty() || suffix == "/")
      resolved = mount.mount_point;
   else
      resolved = mount.mount_point + suffix;
   return valid_absolute_path(resolved);
}

bool parse_u64(const string& text, uint64_t& value) {
   if (text.empty() || text[0] == '-')
      return false;
   try {
      size_t consumed = 0;
      value = std::stoull(text, &consumed);
      return consumed == text.size();
   } catch (...) {
      return false;
   }
}

int read_text(const string& path, string& text) {
   std::ifstream input(path);
   if (!input)
      return -errno;
   std::ostringstream contents;
   contents << input.rdbuf();
   if (input.bad())
      return -(errno ? errno : EIO);
   text = contents.str();
   return 0;
}

} // namespace

int parse_mountinfo(const string& text, vector<CgroupMount>& mounts,
                    string& error) {
   mounts.clear();
   error.clear();
   std::istringstream input(text);
   string line;
   unsigned line_number = 0;
   while (std::getline(input, line)) {
      line_number++;
      size_t separator = line.find(" - ");
      if (separator == string::npos) {
         error = "mountinfo line " + std::to_string(line_number) +
                 " has no field separator";
         return -EINVAL;
      }
      std::istringstream left(line.substr(0, separator));
      vector<string> fields;
      string field;
      while (left >> field)
         fields.push_back(field);
      std::istringstream right(line.substr(separator + 3));
      string fs_type, source, super_options, extra;
      if (fields.size() < 6 || !(right >> fs_type >> source >> super_options) ||
          (right >> extra)) {
         error = "malformed mountinfo line " + std::to_string(line_number);
         return -EINVAL;
      }
      if (fs_type != "cgroup2")
         continue;
      CgroupMount mount;
      if (!decode_mount_path(fields[3], mount.root) ||
          !decode_mount_path(fields[4], mount.mount_point)) {
         error = "unsafe or malformed cgroup path on mountinfo line " +
                 std::to_string(line_number);
         return -EINVAL;
      }
      mounts.push_back(std::move(mount));
   }
   return 0;
}

int parse_cgroup_membership(const string& text,
                            CgroupMembership& membership, string& error) {
   membership = {};
   error.clear();
   std::istringstream input(text);
   string line;
   unsigned line_number = 0;
   while (std::getline(input, line)) {
      line_number++;
      size_t first = line.find(':');
      size_t second = first == string::npos ? string::npos :
                      line.find(':', first + 1);
      if (first == string::npos || second == string::npos) {
         error = "malformed cgroup membership line " +
                 std::to_string(line_number);
         return -EINVAL;
      }
      string hierarchy = line.substr(0, first);
      string controllers = line.substr(first + 1, second - first - 1);
      string path = line.substr(second + 1);
      if (hierarchy.empty() ||
          !std::all_of(hierarchy.begin(), hierarchy.end(),
                       [](unsigned char c) { return std::isdigit(c); }) ||
          !valid_absolute_path(path)) {
         error = "unsafe or malformed cgroup membership line " +
                 std::to_string(line_number);
         return -EINVAL;
      }
      if (hierarchy == "0" && controllers.empty()) {
         if (!membership.path.empty()) {
            error = "multiple cgroup-v2 memberships";
            return -EINVAL;
         }
         membership.path = path;
      } else {
         error = "cgroup v1 and hybrid layouts are unsupported";
         return -ENOTSUP;
      }
   }
   if (membership.path.empty()) {
      error = "unified cgroup-v2 membership is missing";
      return -ENOTSUP;
   }
   return 0;
}

int select_cgroup_layout(const vector<CgroupMount>& mounts,
                         const CgroupMembership& membership,
                         CgroupLayout& layout, string& error) {
   layout = {};
   error.clear();
   if (membership.path.empty()) {
      error = "active throttling requires unified cgroup v2";
      return -ENOTSUP;
   }

   unsigned matches = 0;
   for (const CgroupMount& mount : mounts) {
      string resolved;
      if (maps_membership(mount, membership.path, resolved)) {
         layout.mount = mount;
         matches++;
      }
   }
   if (matches != 1) {
      error = matches ? "ambiguous cgroup-v2 mounts" :
                        "no cgroup-v2 mount maps 0:: membership";
      return -EINVAL;
   }
   return 0;
}

int discover_cgroup_layout(uint32_t pid, CgroupLayout& layout, string& error) {
   string mountinfo, membership_text;
   int rv = read_text("/proc/self/mountinfo", mountinfo);
   if (rv < 0) {
      error = "unable to read /proc/self/mountinfo";
      return rv;
   }
   vector<CgroupMount> mounts;
   CgroupMembership membership;
   if ((rv = parse_mountinfo(mountinfo, mounts, error)) < 0 ||
       (rv = read_cgroup_membership(pid, membership, error)) < 0)
      return rv;
   return select_cgroup_layout(mounts, membership, layout, error);
}

int validate_active_cgroup_layout(const CgroupLayout& layout, string& error) {
   error.clear();
   struct statvfs filesystem = {};
   if (statvfs(layout.mount.mount_point.c_str(), &filesystem) < 0) {
      error = "unable to inspect CPU cgroup mount: " +
              layout.mount.mount_point;
      return -errno;
   }
   if (filesystem.f_flag & ST_RDONLY) {
      error = "CPU cgroup mount is not writable: " +
              layout.mount.mount_point;
      return -EROFS;
   }
   if (access(layout.mount.mount_point.c_str(), W_OK) < 0) {
      error = "CPU cgroup mount is not writable: " +
              layout.mount.mount_point;
      return -errno;
   }
   string controllers;
   int rv = read_text(layout.mount.mount_point + "/cgroup.controllers",
                      controllers);
   if (rv < 0) {
      error = "unable to read cgroup-v2 controllers";
      return rv;
   }
   std::istringstream input(controllers);
   string controller;
   bool has_cpu = false;
   while (input >> controller)
      if (controller == "cpu") {
         has_cpu = true;
         break;
      }
   if (!has_cpu) {
      error = "cgroup-v2 CPU controller is unavailable";
      return -ENOTSUP;
   }
   // The v2 root cgroup never has cpu.max: the root is exempt from CPU
   // bandwidth control, so enforcement creates an enforceable child. This
   // requires the CPU controller to be delegated by the root.
   string subtree;
   rv = read_text(layout.mount.mount_point + "/cgroup.subtree_control",
                  subtree);
   if (rv < 0) {
      error = "unable to read cgroup-v2 subtree control";
      return rv;
   }
   std::istringstream delegated(subtree);
   bool cpu_delegated = false;
   while (delegated >> controller)
      if (controller == "cpu") {
         cpu_delegated = true;
         break;
      }
   if (!cpu_delegated) {
      error = "cgroup-v2 CPU controller is not enabled in " +
              layout.mount.mount_point + "/cgroup.subtree_control";
      return -ENOTSUP;
   }
   int fd = open((layout.mount.mount_point +
                  "/cgroup.subtree_control").c_str(),
                 O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
   if (fd < 0) {
      error = "cgroup-v2 subtree control is not writable at " +
              layout.mount.mount_point;
      return -errno;
   }
   close(fd);
   return 0;
}

int read_cgroup_membership(uint32_t pid, CgroupMembership& membership,
                           string& error) {
   string path = "/proc/" + std::to_string(pid) + "/cgroup";
   string text;
   int rv = read_text(path, text);
   if (rv < 0) {
      error = "unable to read " + path;
      return rv;
   }
   return parse_cgroup_membership(text, membership, error);
}

int resolve_cgroup_path(const CgroupMount& mount, const string& membership,
                        string& resolved) {
   if (!valid_absolute_path(membership))
      return -EINVAL;
   return maps_membership(mount, membership, resolved) ? 0 : -EXDEV;
}

int parse_v2_cpu_max(const string& text, CpuQuotaValue& quota) {
   std::istringstream input(text);
   string quota_text, period_text, extra;
   if (!(input >> quota_text >> period_text) || (input >> extra) ||
       !parse_u64(period_text, quota.period_us) || !quota.period_us)
      return -EINVAL;
   if (quota_text == "max") {
      quota.quota_per_period = UINT64_MAX;
      return 0;
   }
   return parse_u64(quota_text, quota.quota_per_period) &&
          quota.quota_per_period ? 0 : -EINVAL;
}

int quota_capacity_per_second(const CpuQuotaValue& quota,
                              uint64_t& capacity_us) {
   if (!quota.period_us)
      return -EINVAL;
   if (quota.quota_per_period == UINT64_MAX) {
      capacity_us = UINT64_MAX;
      return 0;
   }
   __uint128_t capacity = (__uint128_t)quota.quota_per_period * 1000000ULL /
                          quota.period_us;
   if (capacity > UINT64_MAX)
      return -EOVERFLOW;
   capacity_us = (uint64_t)capacity;
   return 0;
}

int quota_per_period(uint64_t capacity_us, uint64_t period_us,
                     uint64_t& quota_us) {
   if (!period_us)
      return -EINVAL;
   if (capacity_us == UINT64_MAX) {
      quota_us = UINT64_MAX;
      return 0;
   }
   __uint128_t converted = (__uint128_t)capacity_us * period_us / 1000000ULL;
   if (converted < 1000)
      converted = 1000;
   if (converted > UINT64_MAX)
      return -EOVERFLOW;
   quota_us = (uint64_t)converted;
   return 0;
}

int read_process_start_ns(uint32_t pid, uint64_t& start_ns) {
   string line;
   int rv = read_text("/proc/" + std::to_string(pid) + "/stat", line);
   if (rv < 0)
      return rv;
   size_t close = line.rfind(')');
   if (close == string::npos || close + 2 >= line.size())
      return -EINVAL;
   std::istringstream fields(line.substr(close + 2));
   string value;
   uint64_t start_ticks = 0;
   for (unsigned field = 3; field <= 22; field++) {
      if (!(fields >> value))
         return -EINVAL;
      if (field == 22 && !parse_u64(value, start_ticks))
         return -EINVAL;
   }
   long hz = sysconf(_SC_CLK_TCK);
   if (hz <= 0 || start_ticks > UINT64_MAX / 1000000000ULL)
      return -EOVERFLOW;
   start_ns = start_ticks * 1000000000ULL / hz;
   return 0;
}

bool process_identity_matches(uint32_t pid, uint64_t start_ns) {
   uint64_t proc_ns;
   if (read_process_start_ns(pid, proc_ns) < 0)
      return false;
   long hz = sysconf(_SC_CLK_TCK);
   if (hz <= 0)
      return false;
   uint64_t tolerance = 1000000000ULL / hz + 1;
   uint64_t delta = proc_ns > start_ns ? proc_ns - start_ns :
                                         start_ns - proc_ns;
   return delta <= tolerance;
}

} // namespace eprov
