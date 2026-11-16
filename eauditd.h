#pragma once
#ifdef __cplusplus
    #include <cstdint>
#else
    #include <stdint.h>
    #include <stdbool.h>
#endif

#ifdef _WIN32
    #ifdef BUILD_CBMP
        #define EXPORT_SYMBOL __declspec(dllexport)
    #else
        #define EXPORT_SYMBOL __declspec(dllimport)
    #endif
#else
     #define EXPORT_SYMBOL
#endif

#ifdef __cplusplus
extern "C" {
#endif
EXPORT_SYMBOL long init_consumer(int argc, const char* argv[]);
EXPORT_SYMBOL long logprinter(void* _x, void *log_buf, int sz);
EXPORT_SYMBOL long dowrite(); // Same return value as ncalls
EXPORT_SYMBOL long end_op();

EXPORT_SYMBOL long calls();   // Returns the number of calls to logprinter
EXPORT_SYMBOL long nread();
EXPORT_SYMBOL long nwritten();

struct throttle_map_fds {
   int tasks;  // throttle_tasks: per-thread byte and CPU totals
   int detail; // throttle_detail: accounting epoch, 0 when off
   int stats;  // mystat
   int events; // the record ring buffer
};

struct throttle_config {
   int mode;                 // 0: off, 1: observe, 2: enforce
   int ncpu;
   unsigned window_us;
   unsigned controller_prio;
   unsigned poll_prio;
   unsigned throttle_root;     // nonzero permits throttling effective uid 0
   double consumer_drain_rate; // C, serialized bytes / wall-clock second
   double adversarial_max_rate; // A_MAX, serialized bytes / wall-clock second
   double ring_buffer_seconds; // burst duration buffered at A_MAX
   double alpha;             // aggressiveness in alpha * threshold / rate
   double benign_max_rate;   // B_MAX, serialized bytes / producer CPU-second
   double benign_wall_max_rate; // B_MAX*, serialized bytes / wall-clock second
   double process_threshold; // T_P = sqrt(B_MAX * C)
   double cgroup_threshold;  // T_G = sqrt(B_MAX* * C)
};

#define THROTTLE_REASON_MAX 32
#define THROTTLE_TARGET_MAX 256

struct throttle_defense_summary {
   int mode;
   int triggered;
   int enforced;
   uint64_t enforcement_events;
   uint64_t restoration_events;
   uint64_t active_constraints;
   double trigger_ms;
   double enforce_ms;
   double convergence_ms; // worst enqueue-to-completed-actuation latency
   double min_quota_cpus;
   uint64_t ring_peak_bytes;
   uint64_t ring_capacity_bytes;
   double ring_peak_fill_rate;
   char reason[THROTTLE_REASON_MAX];
   char target[THROTTLE_TARGET_MAX];
};

EXPORT_SYMBOL int throttle_start(const struct throttle_config *cfg,
                                 const struct throttle_map_fds *fds);
EXPORT_SYMBOL int throttle_configure_poll_thread();
EXPORT_SYMBOL int throttle_stop();
EXPORT_SYMBOL long throttle_windows();
EXPORT_SYMBOL int throttle_get_defense_summary(
   struct throttle_defense_summary *summary);
// Struct sizes, so that an FFI caller can check its mirrors of the structs
// above before passing them: ctypes does not check layouts.
EXPORT_SYMBOL unsigned long throttle_config_size(void);
EXPORT_SYMBOL unsigned long throttle_map_fds_size(void);
EXPORT_SYMBOL unsigned long throttle_defense_summary_size(void);
// Confines and releases the given process on the real cgroup tree (root).
EXPORT_SYMBOL int throttle_self_test(unsigned pid);
#ifdef __cplusplus
}
#endif
