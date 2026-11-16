#pragma once
// Thresholds and the quota arithmetic of the throttling defense. Used by
// throttle_controller.C; byte_calibration.py checks the same profile invariants
// in Python, so a profile is validated once where it is written and again where
// it is loaded.
//
// Four rates come from the calibration profile (byte_calibration.py):
//   B_MAX  benign_max_bytes_per_cpu_sec    busiest benign process, per CPU-second
//   B_MAX* benign_max_bytes_per_wall_sec   whole benign workload, per wall-second
//   C      consumer_drain_bytes_per_wall_sec  what the consumer sustains
//   A_MAX  adversarial_max_bytes_per_wall_sec what an unthrottled flood produces
// and the two thresholds the controller compares against are their geometric
// means with C: T_P = sqrt(B_MAX * C) per process, T_G = sqrt(B_MAX* * C) per
// cgroup. Sitting between the benign rate and the drain rate is the point: a
// benign producer stays under the threshold, and a flood crosses it before the
// consumer is overrun.
#include <algorithm>
#include <cmath>
#include <cstdint>

namespace eprov {
// Default controller decision interval, 4 ms; --throttle-window-us overrides it.
// Unrelated to the profile's window_us, which is only the span the calibrator
// averaged its samples over.
constexpr uint64_t byte_window_ns = 4000000;
// Start keyed accounting well before enforcement so the first complete byte
// window is available while the ring still has ample burst headroom.
constexpr unsigned accounting_occupancy_percent = 20;
constexpr unsigned pressure_occupancy_percent = 30;
static_assert(accounting_occupancy_percent < pressure_occupancy_percent);
inline bool at_least_occupancy(uint64_t used, uint64_t capacity,
                               unsigned percent) {
   return capacity && static_cast<long double>(used) * 100 >=
                      static_cast<long double>(capacity) * percent;
}
// Rejects a profile that is not self-consistent: the four rates must be
// strictly ordered, and the two thresholds must really be the geometric means
// the paper defines. Enforcing it here means a hand-edited or stale profile
// cannot quietly move the thresholds the defense acts on.
inline bool byte_thresholds_valid(double benign_cpu, double benign_wall,
                                  double process, double group,
                                  double consumer_wall,
                                  double adversarial_wall) {
   return std::isfinite(benign_cpu) && std::isfinite(benign_wall) &&
          std::isfinite(process) && std::isfinite(group) &&
          std::isfinite(consumer_wall) && std::isfinite(adversarial_wall) &&
          0 < benign_cpu && benign_cpu < benign_wall &&
          benign_wall < consumer_wall && consumer_wall < adversarial_wall &&
          std::abs(process / (std::sqrt(benign_cpu) *
                              std::sqrt(consumer_wall)) - 1) < 1e-6 &&
          std::abs(group / (std::sqrt(benign_wall) *
                            std::sqrt(consumer_wall)) - 1) < 1e-6;
}
inline double byte_rate(uint64_t bytes, uint64_t elapsed_ns) {
   return elapsed_ns ? static_cast<double>(bytes) * 1e9 / elapsed_ns : 0;
}
// How much of its current allowance a producer keeps: 1.0 while it is under the
// threshold, else alpha * threshold / rate, so the cut is proportional to how
// far over it is. alpha below 1 aims under the threshold rather than at it,
// which stops the quota oscillating around it.
inline double byte_feedback(double rate, double threshold, double alpha) {
   return rate > threshold ? std::min(1.0, alpha * threshold / rate) : 1.0;
}
// Both paper quota equations simplify to alpha * threshold * U/L CPUs.
inline double paper_cpu_fraction(uint64_t bytes, uint64_t cpu_ns,
                                 double threshold, double alpha) {
   return bytes && cpu_ns ? alpha * threshold *
      (static_cast<double>(cpu_ns) / 1e9) / static_cast<double>(bytes) : 0;
}
// Quotas throughout userspace are microseconds of CPU per wall-clock second.
// The kernel will not accept a cpu.max quota below 1000 us per period, so the
// smallest capacity that survives the conversion is 1000 us times the number of
// periods in a second. Feedback clamps to it instead of writing a quota the
// kernel would round up behind our back.
inline uint64_t minimum_capacity(uint64_t period_us) {
   return period_us ? (1000000000ULL + period_us - 1) / period_us : 1000000;
}
inline uint64_t feedback_capacity(uint64_t current, double factor,
                                  uint64_t period_us) {
   return std::max(minimum_capacity(period_us),
                   static_cast<uint64_t>(current * factor));
}
// Completion time, not queue time, defines the next eligible feedback window.
inline bool complete_control_window(uint64_t window_start, uint64_t window_end,
                                     uint64_t completed_ns, bool busy,
                                     uint64_t window_ns = byte_window_ns) {
   return !busy && window_start >= completed_ns && window_end > window_start &&
          window_end - window_start >= window_ns;
}
} // namespace eprov
