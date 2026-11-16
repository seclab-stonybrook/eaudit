/*******************************************************************************
 *  Copyright 2022-23 R. Sekar and Secure Systems Lab, Stony Brook University
 *******************************************************************************
 * THIS IS PROPRIETARY SOFTWARE. ALL RIGHTS RESERVED.
 ******************************************************************************/

//%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
// @@@@ When a process is ptraced, or there are similar operations with the
// @@@@ potential to compromise a subject, its versio should be incremented
// @@@@ so that subsequent outflows are not suppressed by dependence tracking.

//%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
// TODO: Except for special cases where there is too much data (e.g., execve,
//    mmap) or the risk of delaying a critical event (e.g., ptrace, kill), we
//    should match up entry and exits here. Matching them at the user level
//    isn't 100% reliable, as events are buffered and may be delivered out of
//    order. In particular, user level cannot guarantee that the entry and exits
//    of two instances of the same system call are matched up correctly.
//%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
// The bpfcc toolchain does not seem to envision larger C programs, so the tools
// seem to break any time you try to divide up the source code into multiple
// files and include them. The magic rewrites they do on the C programs seem
// prone to breaking when there are inclusions or macros.
//%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
// There is also a major fragility in the verifier that causes it to fail
// on inconsequential code changes. This seems related to our extensive use of
// variable size records. Often, our only option is trial and error, involving
// some reordering of unrelated statements. Fortunately, these failures seem
// mostly consistent across Linux kernel versions, so we have to do this just
// once, and not have to maintain different versions for different kernels.

#include <uapi/asm-generic/mman.h>
#include <uapi/asm-generic/siginfo.h>
#include <uapi/asm-generic/statfs.h>
#include <uapi/linux/capability.h>
#include <uapi/linux/fs.h>
#include <uapi/linux/mman.h>
#include <uapi/linux/ptrace.h>

#include <uapi/linux/bpf.h>

// BCC compiles against its own copy of the UAPI bpf.h, which can be older
// than the kernel headers included below. Backfill what those headers use
// (Linux 6.10 to 7.0). The structs get private tags so that they cannot clash
// with a BCC copy that already defines them; the enumerators take the kernel
// values, which a copy that has them agrees with.
struct eprov_bpf_wq { __u64 __opaque[2]; } __attribute__((aligned(8)));
struct eprov_bpf_task_work { __u64 __opaque; } __attribute__((aligned(8)));
#define bpf_wq eprov_bpf_wq
#define bpf_task_work eprov_bpf_task_work
#ifndef BPF_LOAD_ACQ
#define BPF_LOAD_ACQ 0x100
#define BPF_STORE_REL 0x110
#endif
#define BPF_TRACE_UPROBE_SESSION 57
#define BPF_TRACE_FSESSION 58
#define BPF_F_CPU 8
#define BPF_F_ALL_CPUS 16

#include <linux/fcntl.h>
#include <linux/fdtable.h>
#include <linux/ipv6.h>
#include <linux/sched.h>
#include <linux/socket.h>

#include <net/af_unix.h>
#include <net/inet_sock.h>
#include <net/sock.h>

#include "eauditk.h"

#define LOCK_CACHE
#ifdef PERCPU_CACHE
#undef LOCK_CACHE
#undef FLUSH_CACHE_1
#undef FLUSH_CACHE_2
#endif

#ifdef TAMPER_DETECT
/*
 * Tamper detection signs records through tail calls. The producer must keep
 * ownership of the cache until signing finishes, so enabling tamper detection
 * must also enable cache locking. This comes after the PERCPU_CACHE block
 * above on purpose: a per-CPU cache otherwise turns locking off, and signing
 * still needs it.
 */
#define LOCK_CACHE
#endif

#define cached_toolong(len, tso, tsc)  (len && tsc >= tso + MAXCACHETIME)
#define cached_far_toolong(len, tso, tsc)  (len && tsc > tso + (3*MAXCACHETIME)/2)

#ifdef ID_NOT_FD
#undef LOG_DUP
#undef LOG_PIPE
#endif

#ifdef FILTER_REP_RDWR
#undef LOG_MMAPALL
#ifdef FILTER_REP_OPEN
#undef LOG_CLOSE
#endif
#endif

#define mymin(x, y) ((x) < (y) ? (x) : (y))
#define TAILCALL_ADD_ARGV 0
#define TAILCALL_ADD_ENVP 1
#define TAILCALL_UMAC3 2
#define TAILCALL_SIGN_RECORD 3
#define TAILCALL_THROTTLE_FINALIZE 4
#define TAILCALL_STAGE_EXEC_ARGV 5
#define TAILCALL_STAGE_EXEC_ENVP 6
#define TAILCALL_COMMIT_EXEC 7
// We use pid and tid as they are used in userland. (Kernel's tgid becomes
// our pid, while kernel's pid becomes our tid.)
static inline int 
gettid() {
  // Lower 32 bits encode task/thread id
  return bpf_get_current_pid_tgid() & 0xffffffff;
}

static inline int 
getpid() {
   return (bpf_get_current_pid_tgid() >> 32) & 0xffffffff;;
}

static inline u64
gettidpid(int *tid, int *pid) {
  u64 pid_tgid = bpf_get_current_pid_tgid();
  *tid = pid_tgid & 0xffffffff;
  *pid = (pid_tgid >> 32) & 0xffffffff;
  return pid_tgid;
}

#ifdef THROTTLE
#include "byte_accounting.h"

static inline int
throttle_accounting_enabled() {
  int z = 0;
  u32 *control = throttle_detail.lookup(&z);
  return control && *control;
}

/*
 * Byte accounting charges each record to the task that produced it, in the
 * tail program tailcall_throttle_finalize, which also submits the record.
 * A tail call never returns, so a probe that logs more than one record, or
 * that works after logging, must open a record group first: its records are
 * then submitted directly with their bytes accumulated in acct_bytes, and
 * close_record_group(), the probe's last statement, runs the finalizer once.
 */
static inline struct buf *
record_cache() {
  int z = 0;
#ifndef PERCPU_CACHE
  z = bpf_get_smp_processor_id();
#endif
  return buf.lookup(&z);
}

static inline void
open_record_group() {
  struct buf *b = record_cache();
  if (b)
    b->record_group = 1;
}

static inline void
close_record_group(void *ctx) {
  struct buf *b = record_cache();
  if (!b)
    return;
  b->record_group = 0;
  if (b->acct_bytes && throttle_accounting_enabled()) {
    b->pending_record = 0;
    tailcall.call(ctx, TAILCALL_THROTTLE_FINALIZE);
    mystat.atomic_increment(THROTTLE_FINALIZE_TAILCALL_FAIL);
  }
  b->acct_bytes = 0;
}
#else
#define open_record_group()
#define close_record_group(ctx)
#endif

// With --filter-invalid, a call that failed without changing anything adds no
// provenance edge (paper Sec. 3.2), so its record is not logged.
//
// Most syscalls need nothing more than this: the entry probe writes no record,
// so the exit probe can check the return value and stay silent. Three families
// cannot, each for its own reason, and they save the call on entry and emit the
// entry and exit records together once the outcome is known:
//   kill/tkill/tgkill  the exit tracepoint carries only the return value, so
//                      the target and signal have to come from entry;
//   fork/vfork/clone*  the pair is logged from sched_process_fork, which runs
//                      once the child exists and before it can run, so the
//                      child's records follow the parent's pair as eConsumer
//                      requires;
//   execve/execveat    a successful exec has replaced the caller's memory by
//                      the time the exit probe runs, so argv and envp are
//                      unreadable there.
// Emitting a pair from one program is also why the filter cannot be combined
// with record signing, which ends a program per record (see eauditk.h).
static inline int
should_log_result(long ret) {
#ifdef FILTER_INVALID_SYSCALLS
  return !is_err(ret);
#else
  return 1;
#endif
}

/******************************************************************************
 * Start with some helper functions for accessing status/error counters.      *
 *****************************************************************************/
static inline void incr_sc_entry(int sc) { count.atomic_increment(sc); }

static inline void rdwr_recorded() { mystat.atomic_increment(RDWR_RECORDED); }
static inline void rdwr_suppressed() { mystat.atomic_increment(RDWR_SUPPRESSED); }
static inline void fcntl_err() { mystat.atomic_increment(FCNTL_ERR); }
static inline void pipe_err() { mystat.atomic_increment(PIPE_ERR); }
static inline void saddr_err() { mystat.atomic_increment(SADDR_ERR); }
static inline void mmap_err() { mystat.atomic_increment(MMAP_ERR); }
static inline void string_err() { mystat.atomic_increment(FN_ERR); }
static inline void data_read_ok() { mystat.atomic_increment(DATA_READ_OK); }
static inline void string_trunc_err() { mystat.atomic_increment(FN_TRUNC_ERR); }
static inline void data_trunc_err() { mystat.atomic_increment(DATA_TRUNC_ERR); }
static inline void argv_err() { mystat.atomic_increment(ARGV_ERR); }

static inline void open_data_err() { mystat.atomic_increment(OPEN_DATA_ERR); }
static inline void pipe_read_data_err() 
  { mystat.atomic_increment(PIPE_READ_DATA_ERR); }
static inline void saddr_read_data_err() 
  { mystat.atomic_increment(SADDR_READ_DATA_ERR); }
static inline void saddr_data_err() { mystat.atomic_increment(SADDR_DATA_ERR); }
static inline void conn_data_err() { mystat.atomic_increment(CONN_DATA_ERR); }
static inline void sendto_data_err()  { mystat.atomic_increment(SENDTO_DATA_ERR);}
static inline void bind_data_err()  { mystat.atomic_increment(BIND_DATA_ERR);}
static inline void fd_unfound_err(){mystat.atomic_increment(FD_UNFOUND_ERR);}
static inline void file_unfound_err(){mystat.atomic_increment(FILE_UNFOUND_ERR);}
static inline void pipe_unfound_err(){mystat.atomic_increment(PIPE_UNFOUND_ERR);}
static inline void sock_unfound_err(){mystat.atomic_increment(SOCK_UNFOUND_ERR);}
static inline void inode_unfound_err()  
  { mystat.atomic_increment(INODE_UNFOUND_ERR);}

static inline void subjinfo_hard_fail(){mystat.atomic_increment(SUBJINFO_ERR); }
static inline void undeleted_subjinfo(){mystat.atomic_increment(SUBJINFO_UNDELETED);}
static inline void deleted_subjinfo(){mystat.atomic_increment(SUBJINFO_DELETED);}
static inline void subjinfo_overflow(){mystat.atomic_increment(SUBJINFO_OVERFLOW);}
static inline void inc_subj(){mystat.atomic_increment(NUM_SUBJ_CREATED);}
//static inline void inc_obj(){mystat.atomic_increment(NUM_OBJ_CREATED);}

static inline void objinfo_hard_fail(){mystat.atomic_increment(OBJINFO_ERR); }
static inline void deleted_objinfo(){mystat.atomic_increment(OBJINFO_DELETED);}
static inline void objinfo_overflow(){mystat.atomic_increment(OBJINFO_OVERFLOW); }

static inline void fi_hard_fail(){mystat.atomic_increment(FILEINFO_ERR); }
static inline void deleted_fi(){mystat.atomic_increment(FILEINFO_DELETED); }
static inline void deleted_fdinfo(){mystat.atomic_increment(FDINFO_DELETED); }

static inline void fdtoid_calls(){mystat.atomic_increment(FDTOID_CALLS);}
static inline void fdtoid_errs(){mystat.atomic_increment(FDTOID_ERRS);}
// indicates that the id became zero. Document why (if?) this matters.

static inline void sidoid_collision(){mystat.atomic_increment(SIDOID_COLLISION);}
static inline void file_reuse_succ(){mystat.atomic_increment(FILE_REUSE_SUCC);}
static inline void file_reuse_fail(){mystat.atomic_increment(FILE_REUSE_FAIL);}
static inline void file_reuse_stale(){mystat.atomic_increment(FILE_REUSE_STALE);}
static inline void missed_file_reuse(){mystat.atomic_increment(FILE_REUSE_MISSED);}
static inline void per_thr_fi_subj(){mystat.atomic_increment(PER_THR_FI_SUBJ);}
static inline void deleted_oi_tmp_cache()
   {mystat.atomic_increment(DELETED_OI_IN_TMP_CACHE);}
static inline void sc_dropped_lock_contention()
   {mystat.atomic_increment(LOCK_FAIL_LOST_SYSCALLS);}
static inline void unexp_map_lookup_err()
   {mystat.atomic_increment(UNEXP_MAP_LOOKUP_FAIL);}

BPF_HISTOGRAM(cache_flush_lag);
BPF_HISTOGRAM(msg_delivery_lag);

// BPF_HISTOGRAM(fduse);
// BPF_HISTOGRAM(fduset);
static inline void
profile_fd(int fd, int f) {
#ifndef NO_INSTRUMENT
   //if (f == 1)
   //   fduse.increment(bpf_log2l(fd));
   //else fduset.increment(bpf_log2l(fd));
#endif
}

#ifdef NO_INSTRUMENT
#define incr_sc_entry(sc)
#define rdwr_recorded()
#define rdwr_suppressed()
#endif

/******************************************************************************
 ******************************************************************************
 * Helper functions for marshalling data, i.e., copy data into the per-CPU    *
 * buffer and update the relevant header fields.                              *
 *****************************************************************************/
static inline u8 addLong(u8* buf, long v) {
  char v0 = v & 0xff;
  if (v0 == v) {
    *buf = v0;
    return 0;
  }
  short v1 = v & 0xffff;
  if (v1 == v) {
      *(u16*)buf = v1;
    return 1;
  }
  int v2 = v & 0xffffffff;
  if (v2 == v) {
      *(u32*)buf = v2;
    return 2;
  }
   *(u64*)buf = v;
  return 3;
}

/*
 * Helpers for fixed-width integer packing. Higher-level syscall marshalling
 * code uses these to keep records compact while still encoding length
 * information for variable-width arguments.
 */
static inline void add_long_full(u8* buf, long v) {
   *(u64*)buf = v;
}

static inline void 
add_long_ex(struct buf* b, long a1, u16* idx) {
  add_long_full(&b->d[*idx], a1);
  *idx += 8;
}

static inline void 
add_long2_ex(struct buf* b, long a1, long a2, u16* idx) {
  add_long_ex(b, a1, idx);
  add_long_ex(b, a2, idx);
}

/******************************************************************************
 * The following three functions, in addition to adding long arguments to the *
 * buffer, additionally set header fields to indicate their lengths. There    *
 * enough bits to support this variable length encoding for up to 3 long args.*
 *****************************************************************************/
static inline void 
add_long1(struct buf* b, long a1, u16* idx, u16 hdr) {
  u8 sz1 = addLong(&b->d[*idx], a1);
   *idx += (1<<sz1);
   b->d[hdr] |= (sz1<<4);
}

static inline void 
add_long2(struct buf* b, long a1, long a2, u16* idx, u16 hdr) {
  u8 sz1 = addLong(&b->d[*idx], a1);
   *idx += (1<<sz1);
  u8 sz2 = addLong(&b->d[*idx], a2);
   *idx += (1<<sz2);
   b->d[hdr] |= (sz1<<4) | (sz2<<2);
}

static inline void 
add_long3(struct buf* b, long a1, long a2, long a3, u16* idx, u16 hdr) {
  u8 sz1 = addLong(&b->d[*idx], a1);
   *idx += (1<<sz1);
  u8 sz2 = addLong(&b->d[*idx], a2);
   *idx += (1<<sz2);
  u8 sz3 = addLong(&b->d[*idx], a3);
  *idx += (1 << sz3);
  b->d[hdr] |= (sz1 << 4) | (sz2 << 2) | sz3;
}

static inline void 
write_u16_le(struct buf* b, u16 pos, u16 v) {
  if (pos < BUFSIZE - 200) {
    b->d[pos] = (char)(v & 0xff);
    b->d[pos + 1] = (char)((v >> 8) & 0xff);
  }
}

/******************************************************************************
 * More helper functions for adding strings, adding multiple strings, and     *
 * length-prefixed binary data.                                               *
 *****************************************************************************/
static inline void
add_string(struct buf* b, const char* fn, u16 *idx) {
  *idx += 1; // Space for the length byte.
  if(*idx < BUFSIZE-200){
    int n = bpf_probe_read_str(&b->d[*idx], mymin(MAX_SLEN, BUFSIZE-(*idx)-3),fn);
    // n = max(n, 1);

    if (n < 0) {
      string_err();
      n = 0;
    }
    // Invariant: n >= 0

   if(*idx < BUFSIZE- 200) b->d[*idx-1] = n; // Set str len, incl trailing null
   *idx += n;        // Advance index by string length.
  }
}

static inline u16
add_str_array0_16(struct buf* b, const char* const *argv, u16 *idx) {

  u8 rv = 0;
   const char* argarray[16];
   const char** arga = argarray;

  if (bpf_probe_read_user(argarray, sizeof(argarray), argv)) {
    argv_err();
    return 0;
  }

   if (!*arga) return rv;
   add_string(b, *arga, idx); arga++; rv++; // arg #1
   if (!*arga) return rv;
   add_string(b, *arga, idx); arga++; rv++; // arg #2
   if (!*arga) return rv;
   add_string(b, *arga, idx); arga++; rv++; // arg #3
   if (!*arga) return rv;
   add_string(b, *arga, idx); arga++; rv++; // arg #4
   if (!*arga) return rv;
   add_string(b, *arga, idx); arga++; rv++; // arg #5
   if (!*arga) return rv;
   add_string(b, *arga, idx); arga++; rv++; // arg #6
   if (!*arga) return rv;
   add_string(b, *arga, idx); arga++; rv++; // arg #7
   if (!*arga) return rv;
   add_string(b, *arga, idx); arga++; rv++; // arg #8
   if (!*arga) return rv;
   add_string(b, *arga, idx); arga++; rv++; // arg #9
   if (!*arga) return rv;
   add_string(b, *arga, idx); arga++; rv++; // arg #10
   if (!*arga) return rv;
   add_string(b, *arga, idx); arga++; rv++; // arg #11
   if (!*arga) return rv;
   add_string(b, *arga, idx); arga++; rv++; // arg #12
   if (!*arga) return rv;
   add_string(b, *arga, idx); arga++; rv++; // arg #13
   if (!*arga) return rv;
   add_string(b, *arga, idx); arga++; rv++; // arg #14
   if (!*arga) return rv;
   add_string(b, *arga, idx); arga++; rv++; // arg #15
   if (!*arga) return rv;
   add_string(b, *arga, idx); arga++; rv++; // arg #16
  return rv;
}

static inline u16
add_str_array0_32(struct buf* b, const char* const *argv, u16 *idx) {

  u8 rv = 0;
   const char* argarray[32];
   const char** arga = argarray;

  if (bpf_probe_read_user(argarray, sizeof(argarray), argv)) {
    argv_err();
    return 0;
  }

   if (!*arga) return rv;
   add_string(b, *arga, idx); arga++; rv++; // arg #1
   if (!*arga) return rv;
   add_string(b, *arga, idx); arga++; rv++; // arg #2
   if (!*arga) return rv;
   add_string(b, *arga, idx); arga++; rv++; // arg #3
   if (!*arga) return rv;
   add_string(b, *arga, idx); arga++; rv++; // arg #4
   if (!*arga) return rv;
   add_string(b, *arga, idx); arga++; rv++; // arg #5
   if (!*arga) return rv;
   add_string(b, *arga, idx); arga++; rv++; // arg #6
   if (!*arga) return rv;
   add_string(b, *arga, idx); arga++; rv++; // arg #7
   if (!*arga) return rv;
   add_string(b, *arga, idx); arga++; rv++; // arg #8
   if (!*arga) return rv;
   add_string(b, *arga, idx); arga++; rv++; // arg #9
   if (!*arga) return rv;
   add_string(b, *arga, idx); arga++; rv++; // arg #10
   if (!*arga) return rv;
   add_string(b, *arga, idx); arga++; rv++; // arg #11
   if (!*arga) return rv;
   add_string(b, *arga, idx); arga++; rv++; // arg #12
   if (!*arga) return rv;
   add_string(b, *arga, idx); arga++; rv++; // arg #13
   if (!*arga) return rv;
   add_string(b, *arga, idx); arga++; rv++; // arg #14
   if (!*arga) return rv;
   add_string(b, *arga, idx); arga++; rv++; // arg #15
   if (!*arga) return rv;
   add_string(b, *arga, idx); arga++; rv++; // arg #16
   if (!*arga) return rv;
   add_string(b, *arga, idx); arga++; rv++; // arg #17
   if (!*arga) return rv;
   add_string(b, *arga, idx); arga++; rv++; // arg #18
   if (!*arga) return rv;
   add_string(b, *arga, idx); arga++; rv++; // arg #19
   if (!*arga) return rv;
   add_string(b, *arga, idx); arga++; rv++; // arg #20
   if (!*arga) return rv;
   add_string(b, *arga, idx); arga++; rv++; // arg #21
   if (!*arga) return rv;
   add_string(b, *arga, idx); arga++; rv++; // arg #22
   if (!*arga) return rv;
   add_string(b, *arga, idx); arga++; rv++; // arg #23
   if (!*arga) return rv;
   add_string(b, *arga, idx); arga++; rv++; // arg #24
   if (!*arga) return rv;
   add_string(b, *arga, idx); arga++; rv++; // arg #25
   if (!*arga) return rv;
   add_string(b, *arga, idx); arga++; rv++; // arg #26
   if (!*arga) return rv;
   add_string(b, *arga, idx); arga++; rv++; // arg #27
   if (!*arga) return rv;
   add_string(b, *arga, idx); arga++; rv++; // arg #28
   if (!*arga) return rv;
   add_string(b, *arga, idx); arga++; rv++; // arg #29
   if (!*arga) return rv;
   add_string(b, *arga, idx); arga++; rv++; // arg #30
   if (!*arga) return rv;
   add_string(b, *arga, idx); arga++; rv++; // arg #31
   if (!*arga) return rv;
   add_string(b, *arga, idx); arga++; rv++; // arg #32
  return rv;
}

static inline int
add_data(struct buf* b, u8* data, int dlen, u16 *idx) {
   int fail=0;
  u8 len = mymin(MAX_DLEN, dlen);
   if (0 < len && len <= BUFSIZE-(*idx)-3) {
      fail = bpf_probe_read(&b->d[1+*idx], len, data);
    if (fail) {
         //data_err();
      len = 0;
    }
    if (len == MAX_DLEN)
      data_trunc_err();
      else data_read_ok();
   }
   else len = 0;
   if(*idx < BUFSIZE-200) b->d[*idx] = len;
   *idx += len+1; // Advance index by length plus space for len field.
  return fail;
}

static inline void 
add_signing_key_seed(struct buf* b, const uint64_t seed[2], u16 *idx) {
  *idx += 1;
   if(*idx < BUFSIZE-200){
    int n = bpf_probe_read(&b->d[*idx], sizeof(seed[0]), (const void *)&seed[0]);
    if (n < 0) {
      string_err();
         n = 0;
    }
      n = bpf_probe_read(&b->d[*idx + sizeof(seed[0])], sizeof(seed[1]), (const void *)&seed[1]);
    if (n < 0) {
         string_err();
         n = 0;
    }
      if(*idx < BUFSIZE-200) b->d[*idx - 1] = SIGNING_KEY_SIZE;
      *idx += SIGNING_KEY_SIZE;
   }
}

/******************************************************************************
 ******************************************************************************
 * check_xmit1 and check_xmit2 are the only two functions that copy data from
 * the message caches to ring buffer. Both are called by check_xmit, which is in
 * turn called by finish(), the sole function that is called at the end of
 * producing each record. check_xmit1() checks if the cache of the current CPU
 * should be emptied after finishing the record. check_xmit2() is called to
 * empty the cache of another CPU, if that data has been sitting around on that
 * (idle) CPU's cache for too long. It is called by check_xmit(), and the CPU
 * checked is determined by the current sequence number.
 ******************************************************************************/

enum xmit_reason {
  XMIT_WEIGHT = 0,
  XMIT_BYTES = 1,
  XMIT_TIME = 2,
};

static inline void check_xmit1(struct buf* b, u16 *i, u64 ts,
                               int force_tx, int force_wake, int reason) {
  if (force_tx || cached_toolong(b->idx, b->start_ts, ts)) {
    u32 rnd = bpf_get_prandom_u32();
      int err=1, flag;
      if (force_wake || (rnd < (((u32)-1)/RINGBUF_PUSH_INTERVAL)))
      flag = BPF_RB_FORCE_WAKEUP;
      else flag = BPF_RB_NO_WAKEUP;

    mystat.atomic_increment(RB_MSGS);
    if (reason == XMIT_WEIGHT)
      mystat.atomic_increment(RB_MSGS_WEIGHT);
    else if (reason == XMIT_BYTES)
      mystat.atomic_increment(RB_MSGS_BYTES);
    else
      mystat.atomic_increment(RB_MSGS_TIME);
    if (flag == BPF_RB_FORCE_WAKEUP)
      mystat.atomic_increment(RB_WAKEUPS);
    b->tsrec = TS_RECORD(MS_BITS(b->start_ts));
    // NOTE: we cannot use the reserve/commit API because the verifier
    // requires the size to be a compile-time constant.

    // The verifier is really finicky on ringbuf access. Unfortunately, the
    // nature of this finickiness changes with the kernel versions. We don't
    // know the exact kernel version to use in the following ifdef
#if LINUX_VERSION_CODE <= KERNEL_VERSION(6,12,0)
      // The transmitted region starts at tsrec, 128 bytes into the map value.
      // Bound the exact scalar passed to ringbuf_output right before the
      // call: some verifier versions lose a bound once clang copies the value
      // to the helper argument register or spills it across a helper call.
      u64 send_sz = *i;
      barrier_var(send_sz);
      if (send_sz > BUFSIZE - 137)
        send_sz = BUFSIZE - 137;
      send_sz += 8;
      err = events.ringbuf_output(&b->tsrec, send_sz, flag);
      // Account the size handed to the ring, not the earlier frozen one: a
      // nonlocal idle-cache flush can reset the cache index in between, and
      // the difference would be reported as lost bytes.
      mystat.atomic_increment(RB_BYTES, send_sz); // bytes attempted
#else
      u64 send_sz = *i;
      barrier_var(send_sz);
      if (send_sz > BUFSIZE - 73)
        send_sz = BUFSIZE - 73;
      send_sz += 8;
      err = events.ringbuf_output(&b->tsrec, send_sz, flag);
      // Account the size handed to the ring, not the earlier frozen one: a
      // nonlocal idle-cache flush can reset the cache index in between, and
      // the difference would be reported as lost bytes.
      mystat.atomic_increment(RB_BYTES, send_sz); // bytes attempted
#endif

    b->idx = 0;
    b->weight = 0;
    *i = 0;

    if (err)
      mystat.atomic_increment(RB_FAIL);
  }
}

// @@@@ The verifier is very poor at handling copies. When a copy is made,
// @@@@ it does not propagate the known constraints on the values across
// @@@@ copies. This leads to bounds verification failure. Current solution
// @@@@ is trial-and-error to get the compiler and verifier to use the same
// @@@@ register for the bounds checked value and the index. The copy of
// @@@@ check_xmit1 was made to enable this. In the process, we took the
// @@@@ liberty of simplifying away the logic unneeded in the context of xmit2.

static inline void check_xmit2(struct buf* b) {
   int err=1, flag = BPF_RB_FORCE_WAKEUP;
   int sz = mymin(BUFSIZE-1, b->idx+8);
  mystat.atomic_increment(RB_MSGS);
  mystat.atomic_increment(RB_MSGS_TIME);
  mystat.atomic_increment(NONLOCAL_CACHE_FLUSHES);
  mystat.atomic_increment(RB_WAKEUPS);

  if (sz < (u16)BUFSIZE) { // Always true, but verifier may need help.
    // NOTE: we cannot use the reserve/commit API because the verifier
    // requires the size to be a compile-time constant.
    b->tsrec = TS_RECORD(MS_BITS(b->start_ts));
    mystat.atomic_increment(RB_BYTES, sz); // bytes attempted
    err = events.ringbuf_output(&b->tsrec, sz, flag);
  }

  b->idx = 0;
  b->weight = 0;

  if (err)
    mystat.atomic_increment(RB_FAIL);
}

static inline void check_xmit3(struct buf* b, u16 *i, u64 ts) {
  if (cached_toolong(b->idx, b->start_ts, ts)
#ifndef FULL_TIME
      || (MS_BITS(b->start_ts) != MS_BITS(ts))
#endif
  )
    check_xmit1(b, i, ts, 1, 0, XMIT_TIME);
}


// Need to define a couple of helpers before check_xmit can be defined

// Cache selection: We need to avoid contention at the cache. The only way
// to do this is by selecting the cache from the CPU id. Other options, such
// as the use of sequence number or thread id's, don't work: two distinct
// sequence numbers (or tids) can hash to the same cache, and hence will
// cause contention.

static inline int lock_cache_if_needed(struct buf* b, u64 ts) { 
/* returns 1 if lock unnecessary or successfully acquired */
#ifdef LOCK_CACHE
#ifdef TAMPER_DETECT
  /*
   * Signing may continue through UMAC tail calls, so the producer must own the
   * cache lock for the full record. Otherwise a nonlocal cache flush can copy
   * a partially signed record, or this producer can clear a flusher-owned lock
   * in unlock_cache().
   */
  if (!__sync_fetch_and_add(&b->lock, 1))
    return 1;
  return 0;
#else
  // Lock needed only if tsmsb is too long in the past. Note that the lock is
  // to guard against contention with another core that is cleaning up this
  // core's cache. That cleanup won't be attempted until 1.5*MAXCACHETIME, so
  // it is safe to skip the lock until MAXCACHETIME.
  // ALSO NOTE: cached_toolong returns true only when buf nonempty (i.e.
  // idx > 0) and cache age > MAXCACHETIME. It is possible that core j
  // flushes core i and sets idx=0, and right at that time core i starts
  // to use the cache. Note that core i won't lock the cache in this case.
  // But this OK because the update of idx is the last step core j does
  // on i's cache. Thus, core i is the only entity accessing cache i, so
  // nothing bad happened although it may have seemed that it incorrectly
  // accessed the cache without locking.

  if (!cached_toolong(b->idx, b->start_ts, ts)) // i.e., lock unnecessary
    return 1;
  if (!__sync_fetch_and_add(&b->lock, 1)) // lock acquired
    return 1;
  else if (b->nargvl > 0) // to avoid lock failure due to tail call getcache
    return 1;
  return 0;
#endif
#else
  return 1;
#endif
}

// MUST NOT BE CALLED IF YOU DON'T HOLD THE LOCK
static inline void unlock_cache(struct buf* b) {
#ifdef LOCK_CACHE
  b->lock = 0;
#endif
}

// Need to flush the cache of idle cores if the flushing criteria is matched.
static void flush_cache(int cpu2check, u64 ts) {
   struct buf* bb = buf.lookup(&cpu2check);
  if (bb && cached_far_toolong(bb->idx, bb->start_ts, ts)) {
    // if (ts - bb->start_ts < 100000000000000ul) // 100K seconds
         cache_flush_lag.increment(bpf_log2l((ts - bb->start_ts)/1000));

    // Note: No need to check that cpu2check isn't this CPU: in that case,
    // cached_far_toolong won't hold because we just called check_xmit1.
    // Triggered only when cpu2check has been idle for a long time, and
    // hence is unlikely to wake simultaneously. So, it is OK to handle
    // lock contention by dropping the syscall. Actually, this happens
    // only for lock fails by cpu2check; and not lock fails of this CPU.
    if (lock_cache_if_needed(bb, ts)) {
      check_xmit2(bb);
      unlock_cache(bb);
    }
    // If we don't get the lock, it must be the case that the core woke
    // up, the concerned core will empty its own cache.
  }
}

static inline void check_xmit(struct buf* b, u16 *i, int force_tx, int wake,
                              int reason) {
  u64 ts = b->current_ts;
  check_xmit1(b, i, ts, force_tx, wake, reason);

  // Check if there is data that is stuck for too long on another core's cache.
  // Such a check is possible only if we are using a shared cache.
#ifdef FLUSH_CACHE_1
  int cpu2check = b->current_sn % NUMCPU;
  flush_cache(cpu2check, ts);
#endif
}

#define LOCKED_INCREMENT
BPF_ARRAY(seqn, u64, 1);
static inline 
u64 getSeqNum() {
      u64 sn=0;
      int z=0;
      u64* snp = seqn.lookup(&z);
  if (snp) {
#ifdef LOCKED_INCREMENT
    sn = __sync_fetch_and_add(snp, 1);
#else
    // A read before AND after seems to reduce the range of possible values,
    // i.e., reduces duplicate sequence numbers.
    sn = *snp;
    lock_xadd(snp, 1);
    u64 sn1 = *snp;
    if (sn == sn1) // Never true, but the compiler can't figure this out, so
      sn = 0;      // it can't optimize away the second read of *snp.
#endif
      }
      else unexp_map_lookup_err();
  return sn;
}

static inline struct buf*
get_cache(u64 ts) {
   struct buf* b;
  int z = 0;
#ifndef PERCPU_CACHE
  z = bpf_get_smp_processor_id();
#endif

  b = buf.lookup(&z);
  if (!b) {
    unexp_map_lookup_err();
    return b;
  }

#ifndef PERCPU_CACHE
  if (!lock_cache_if_needed(b, ts)) {
    sc_dropped_lock_contention();
    b = NULL;
  }
#endif
  return b;
}

/******************************************************************************
 * A3 combines A1 (community flushing) and A2 (daemon flushing) but          *
 * suppresses A2 when A1 is already sufficient. This avoids the contention    *
 * caused by running both algorithms on every system call.
 *
 * Idea: Let n be the number of syscalls observed since the last A2 decision. *
 * If n > NUMCPU, then A1 has likely already inspected every CPU within the   *
 * last f milliseconds, so the daemon flush would be redundant. We skip A2    *
 * in that case and advance the checkpoint so the next daemon wake-up starts   *
 * from a fresh window.
 *
 * record_syscall_for_flush_window() increments the global syscall counter.
 * should_skip_daemon_flush() returns 1 when the daemon flush should be skipped
 * because other syscalls have already covered all CPUs; otherwise it returns 0.
 ******************************************************************************/
#ifdef FLUSH_CACHE_2
enum {
  FLUSH_WINDOW_SYSCALL_TOTAL = 0,
  FLUSH_WINDOW_LAST_DAEMON_CHECKPOINT = 1,
};

BPF_ARRAY(syscall_count, u64, 2);

static inline void 
record_syscall_for_flush_window() {
  int idx = FLUSH_WINDOW_SYSCALL_TOTAL;
  u64 *ct = syscall_count.lookup(&idx);
  if (ct)
    __sync_fetch_and_add(ct, 1);
  else
    unexp_map_lookup_err();
}

static inline int 
should_skip_daemon_flush() {
#if defined(FLUSH_CACHE_1) && defined(FLUSH_CACHE_2)
  int total_idx = FLUSH_WINDOW_SYSCALL_TOTAL;
  int last_idx = FLUSH_WINDOW_LAST_DAEMON_CHECKPOINT;
  u64 *total = syscall_count.lookup(&total_idx);
  u64 *last = syscall_count.lookup(&last_idx);
  if (total && last) {
    u64 since = *total - *last;
    *last = *total;
    if (since > NUMCPU)
      return 1;

  } 
  else
    unexp_map_lookup_err();
#endif
  return 0;
}
#endif

/******************************************************************************
 ******************************************************************************
 * Functions for initializing a new event record.                             *
 * init is used to initialize an _entry_ record. It updates the total         *
 * weight of the message (b->weight) but the other helpers don't.             *
 * It calls xmit to copy the per-CPU buffer b into the ring buffer when       *
 * it is too full (idx >= TX_THRESH) or if the MS bits of the timestamp       *
 * has changed from the one in the header of this message.                    *
 ******************************************************************************
 * NOTE: init() copies b->idx into a variable called i or idx, and this       *
 * variable is updated as more params are added to the buffer. Finally,       *
 * finish() copies i back into b->idx.                                        *
 ******************************************************************************/

static inline struct buf*
init(int sc, char scnm, int scwt, u16 *idx, u16 *hdr) {
  u64 ts = bpf_ktime_get_ns();
   struct buf* b = get_cache(ts);
  if (sc < 500)
    incr_sc_entry(sc);

#ifdef FLUSH_CACHE_2
  record_syscall_for_flush_window();
#endif

  if (b) {
    b->current_ts = ts;
    *idx = b->idx;
    u64 sn = getSeqNum();
#ifdef TAMPER_DETECT
    b->current_sn = sn;
#else
    b->current_sn = (u16)sn;
#endif
    if (*idx == 0)
      b->start_ts = ts;
    else if ((*idx > BUFSIZE - 4096)
#ifdef FILTER_INVALID_SYSCALLS
             || ((scnm == EXECVE_EN || scnm == EXECVEE_EN) && *idx != 0)
#endif
    // Transmit immediately to ensure (a) enough remaining space in buf,
    // and  (b) TS records are accurate.
#ifndef FULL_TIME
             || (MS_BITS(b->start_ts) != MS_BITS(b->current_ts))
#endif
    ) {
      int reason = *idx > BUFSIZE - 4096 ? XMIT_BYTES : XMIT_TIME;
      check_xmit(b, idx, 1, 0, reason);
      b->start_ts = ts;
    }
    b->current_record_start = *idx;
    b->d[*idx] = scnm; (*idx)++;

#ifdef SHORT_SEQNUM
    *(u16*)(&b->d[*idx]) = (u16)sn; *idx += 2;
#else
#ifdef TAMPER_DETECT
      *(u32*)(&b->d[*idx]) = (u32)(sn & 0x3FFFF);  *idx += 4;   
#else
      *(u32*)(&b->d[*idx]) = (u32)sn; *idx += 4;
#endif
#endif
#ifdef INCL_PROCID
      b->d[*idx] = bpf_get_smp_processor_id() & 0xff; *idx += 1;
#endif

#ifdef FULL_TIME
      *(u64*)(&b->d[*idx]) = ts; *idx += 8;
#else
    // Store just the LS bits. MS bits are stored in the header.
    // @@@@ The following line likely works only for little endian
      *(u32*)(&b->d[*idx]) = (u32)(LS_BITS(ts)); *idx += MS_BIT_SHIFT/8;
#endif

    *hdr = *idx;
    (*idx)++;

    int tid, pid;
    u64 pidtid = gettidpid(&tid, &pid);
    if (pid == tid)
      pidtid = pid;
    u8 sz = addLong(&b->d[*idx], pidtid);
      *idx += (1<<sz);
      b->d[*hdr] = (sz<<6);
    b->weight += scwt;
    return b;
  }
  return 0;
}

/******************************************************************************
 * Tamper detection: UMAC3 polynomial-hash MAC with one-time pad.             *
 * MAC(M) = M(poly_key) XOR pad_key, where M(x) is polynomial evaluation.     *
 * Two 32-bit fingerprints (mod P1=2^32-5, mod P2=2^32-17) → 64-bit MAC.      *
 *                                                                            *
 * tailcall_umac3 processes UMAC3_WORDS_PER_TAIL_CALL words per invocation,   *
 * recursing via BPF tail call for messages longer than 40 bytes.             *
 * On tail-call failure, falls back to finish_unsigned() so the buffer lock   *
 * is always released.                                                        *
 ******************************************************************************/
static inline void emit_record(struct buf *b, u16 *i);
static inline void finish_unsigned(struct buf *b, u16 i, void *ctx);

static inline void
submit_finalized_record(struct buf *b, u16 *idx) {
  int force_wake = (b->weight >= TX_WT_THRESH);
  int force_tx = force_wake || (*idx >= TX_THRESH);
  int reason = force_wake ? XMIT_WEIGHT :
               (force_tx ? XMIT_BYTES : XMIT_TIME);
  check_xmit(b, idx, force_tx, force_wake, reason);
  b->idx = *idx;
  unlock_cache(b);
}

#ifdef TAMPER_DETECT
#define UMAC3_P1 ((1UL << 32) - 5)
#define UMAC3_P2 ((1UL << 32) - 17)
#define UMAC3_WORDS_PER_TAIL_CALL 10

#define UMAC3_FINALIZE_MAC(pad, sp1, sp2)                                      \
  (((pad) ^ (sp1)) ^ (((uint64_t)(sp2)) << 32))

/*
 * Advance the UMAC3 polynomial accumulator by one payload word.
 * Each step reads the next 32-bit chunk, uses the trailing byte count for the
 * final partial word, updates both modular states, and advances the cursor.
 */
#define UMAC3_STEP()                                                           \
  if (remaining >= 1) {                                                        \
    uint32_t _m = read_umac_word((uint8_t *)msg_ptr,                           \
                                 (remaining == 1) ? final_bytes : 0);          \
    uint64_t _x = (uint64_t)sp1 * kp1 + _m;                                    \
    uint64_t _y = (uint64_t)sp2 * kp2 + _m;                                    \
    sp1 = _x % UMAC3_P1;                                                       \
    sp2 = _y % UMAC3_P2;                                                       \
    remaining--;                                                               \
    msg_ptr++;                                                                 \
  }

/*
 * Read a (possibly partial) 32-bit word from the record buffer.
 * bytes_in_word is 0 or 4 for a full word, or 1..3 for the trailing partial
 * word in the final chunk.
 */
static inline uint32_t 
read_umac_word(const uint8_t *src, u16 bytes_in_word) {
  uint32_t m = 0;

  if (bytes_in_word == 0 || bytes_in_word == 4) {
    bpf_probe_read(&m, sizeof(m), src);
    return m;
  }

  uint8_t b0 = 0;
  bpf_probe_read(&b0, sizeof(b0), src);
  // m |= b0;
  m = b0;

  if (bytes_in_word >= 2) {
    uint8_t b1 = 0;
    bpf_probe_read(&b1, sizeof(b1), src + 1);
    m |= ((uint32_t)b1) << 8;
  }

  if (bytes_in_word >= 3) {
    uint8_t b2 = 0;
    bpf_probe_read(&b2, sizeof(b2), src + 2);
    m |= ((uint32_t)b2) << 16;
  }

  return m;
}
/* Clear the one-time UMAC keys from the per-record buffer state. */
static inline void umac3_wipe_keys(struct buf *b) {
  b->umac_poly_key = 0;
  b->umac_pad_key = 0;
  b->umac_final_word_bytes = 0;
}

/*
 * Append the signed-record trailer:
 *   - record marker,
 *   - trailer length,
 *   - signed payload length,
 *   - 64-bit MAC.
 */
static inline void 
append_mac_trailer(struct buf *b, u16 *idx, uint64_t mac) {
  u16 i = *idx;
  if (i < BUFSIZE - 200 - SIGNED_RECORD_TRAILER_SIZE - 2) {
    b->d[i] = SIGNED_RECORD_MAC_REC;
    b->d[i + 1] = SIGNED_RECORD_TRAILER_SIZE;
    *(u16 *)(&b->d[i + 2]) = b->umac_signed_bytes;
    *(u64 *)(&b->d[i + 2 + SIGNED_RECORD_LEN_SIZE]) = mac;
    *idx = i + 2 + SIGNED_RECORD_LEN_SIZE + SIGNED_RECORD_MAC_SIZE;
  }
}

/*
 * Emit a signed record by appending the MAC trailer, terminating the line,
 * checking transmit thresholds, and releasing the cache lock.
 */
static inline void
emit_signed_record(struct buf *b, u16 *idx, uint64_t mac, void *ctx) {
  append_mac_trailer(b, idx, mac);

  if (*idx < BUFSIZE) {
    b->d[*idx] = '\n';
    *idx = *idx + 1;
  }

#ifdef THROTTLE
  if (throttle_accounting_enabled()) {
    b->idx = *idx;
    b->pending_record = 1;
    tailcall.call(ctx, TAILCALL_THROTTLE_FINALIZE);
    mystat.atomic_increment(THROTTLE_FINALIZE_TAILCALL_FAIL);
    b->pending_record = 0;
  }
#endif
  submit_finalized_record(b, idx);
}

/*
 * tailcall_umac3 resumes UMAC3 signing for a partially built record.
 * It reloads the buffer state, processes up to
 * UMAC3_WORDS_PER_TAIL_CALL payload words in this invocation, and then either
 * tail-calls itself again or finalizes the MAC once the payload has been
 * fully consumed. The bounded batch keeps verifier complexity predictable.
 */
u8 
tailcall_umac3(void *ctx) {
  // Same key as get_cache(): with PERCPU_CACHE, buf has one per-CPU slot (key 0).
  int z = 0;
#ifndef PERCPU_CACHE
  z = bpf_get_smp_processor_id();
#endif
  struct buf *b = buf.lookup(&z);
  if (!b)
    return 0;

  uint32_t sp1 = b->umac_state_p1;
  uint32_t sp2 = b->umac_state_p2;
  int remaining = b->umac_remaining_words;
  uint32_t *msg_ptr = b->umac_msg_words;
  uint64_t kp1 = b->umac_poly_key & 0xffffffff;
  uint64_t kp2 = b->umac_poly_key >> 32;
  u16 final_bytes = b->umac_final_word_bytes;
  u16 *idx = &b->idx;

  /*
   * Expand ten UMAC3_STEP() instances. Each step consumes one payload word and
   * updates both modular accumulators, which keeps the verifier-friendly
   * control flow bounded while still avoiding per-word tail calls.
   */
  UMAC3_STEP()
  UMAC3_STEP()
  UMAC3_STEP()
  UMAC3_STEP()
  UMAC3_STEP()
  UMAC3_STEP()
  UMAC3_STEP()
  UMAC3_STEP() UMAC3_STEP() UMAC3_STEP()

  /* Persist the updated accumulator state back into the per-CPU buffer. */
  b->umac_state_p1 = sp1;
  b->umac_state_p2 = sp2;
  b->umac_remaining_words = remaining;
  b->umac_msg_words = msg_ptr;

  if (remaining > 0) {
    tailcall.call(ctx, TAILCALL_UMAC3);
    /* Tail call failed — record unsigned fallback. */
    mystat.atomic_increment(SIGN_FAIL_TAILCALL_UMAC_CONT);
    finish_unsigned(b, *idx, ctx);
    return 0;
  }

  /* All words processed — finalize MAC, wipe keys, emit signed record. */
  uint64_t mac = UMAC3_FINALIZE_MAC(b->umac_pad_key, sp1, sp2);
  umac3_wipe_keys(b);
  emit_signed_record(b, idx, mac, ctx);
  return 0;
}

/*******************************************************************************
 * UMAC3: Universal MAC using polynomial fingerprint with one-time pad.
 * MAC(M) = M(umac_poly_key) XOR umac_pad_key, where M(x) = polynomial
 * evaluation mod p. Two 32-bit fingerprints (mod p1=2^32-5, mod p2=2^32-17)
 * concatenated to 64b. umac3_sign seeds the accumulator with the first word,
 * stores the one-time keys in the per-record buffer, and then either finishes
 * immediately for a single-word payload or hands the remaining words to
 * tailcall_umac3. If the tail-call chain cannot continue, the record is
 * emitted unsigned so the cache lock is still released.
 *******************************************************************************/
static inline void 
umac3_sign(struct buf *b, void *ctx, int offset,
                              int byte_count, u64 poly_key, u64 pad_key) {
  int word_count = (byte_count + 3) / 4;
  u16 final_bytes = byte_count & 3;

  /* Process first word to seed hash state. */
  uint32_t m = read_umac_word((uint8_t *)(b->d + offset),
                              (word_count == 1) ? final_bytes : 0);
  uint32_t sp1 = m;
  if (sp1 >= UMAC3_P1)
    sp1 -= UMAC3_P1;
  uint32_t sp2 = m;
  if (sp2 >= UMAC3_P2)
    sp2 -= UMAC3_P2;

  b->umac_poly_key = poly_key;
  b->umac_pad_key = pad_key;
  b->umac_final_word_bytes = final_bytes;

  int remaining = word_count - 1;
  if (remaining > 0) {
    /* Delegate remaining words to tail-call chain. */
    b->umac_state_p1 = sp1;
    b->umac_state_p2 = sp2;
    b->umac_msg_words = (uint32_t *)(b->d + offset + 4);
    b->umac_remaining_words = remaining;
    tailcall.call(ctx, TAILCALL_UMAC3);
    /* Tail call failed — emit unsigned. */
    mystat.atomic_increment(SIGN_FAIL_TAILCALL_UMAC_START);
    finish_unsigned(b, b->idx, ctx);
  } else {
    /* Single-word message — compute MAC inline. */
    uint64_t mac = UMAC3_FINALIZE_MAC(pad_key, sp1, sp2);
    umac3_wipe_keys(b);
    emit_signed_record(b, &b->idx, mac, ctx);
  }
}
/******************************************************************************
 * Helper functions for tamper detection: key embedding and validation.
 ******************************************************************************/

/*
 * Emit the first signing-key seed once at the start of the stream.
 * This bootstraps parser-side verification and is skipped after the seed has
 * already been embedded.
 */
static inline void 
embed_init_key(struct buf *b, u16 *i) {
  int z = 0;
  u16 *embedded = initial_seed_embedded.lookup(&z);
  if (embedded && *embedded == 1)
    return;

  struct signing_key_seed *seed = initial_batch_seed.lookup(&z);
  if (!seed || seed->k[0] == 0)
    return;

  if (*i < BUFSIZE - 200) {
    b->d[*i] = SIGNING_KEY_SEED_REC;
    (*i)++;
  }
  add_signing_key_seed(b, seed->k, i);

  /* Zero the seed after embedding so it cannot be emitted twice. */
  seed->k[0] = 0;
  seed->k[1] = 0;
  u16 flag = 1;
  initial_seed_embedded.update(&z, &flag);
}

/*
 * Emit the next signing-key seed at the batch sync point so the parser and
 * kernel stay aligned with the key-rotation schedule.
 */
static inline void 
embed_sync_key(struct buf *b, u16 *i, u64 sn) {
  if (sn % SIGNING_KEY_BATCH_SIZE != SIGNING_KEY_SYNC_POINT - 1)
    return;
  int z = 0;
  struct signing_key_seed *seed = next_batch_seed.lookup(&z);
  if (!seed || seed->k[0] == 0)
    return;

  if (*i < BUFSIZE - 200) {
    b->d[*i] = SIGNING_KEY_SEED_REC;
    (*i)++;
  }
  add_signing_key_seed(b, seed->k, i);
}

#endif

/******************************************************************************
 * emit_record() finalizes an unsigned record, appends the newline, checks
 * transmit thresholds, and releases the cache lock.
 ******************************************************************************/
static inline void 
emit_record(struct buf *b, u16 *i) {
  if (b && *i < BUFSIZE - 200) {
    b->d[*i] = '\n';
    (*i)++;
  }
  submit_finalized_record(b, i);
}

#ifdef THROTTLE
/*
 * Accounts the bytes of the open record group and, if pending_record is set,
 * of the record at d[current_record_start..idx), which it then submits.
 */
u8
tailcall_throttle_finalize(void *ctx) {
  struct buf *b = record_cache();
  if (!b)
    return 0;
  u64 bytes = b->acct_bytes;
  b->acct_bytes = 0;
  if (b->pending_record) {
    u16 i = b->idx;
    if (i > b->current_record_start)
      bytes += i - b->current_record_start;
    throttle_account(bytes);
    submit_finalized_record(b, &i);
  } else {
    throttle_account(bytes);
  }
  return 0;
}

// Time only threads already admitted to byte accounting.
TRACEPOINT_PROBE(sched, sched_switch) {
  int z = 0;
  u32 *control = throttle_detail.lookup(&z);
  if (!control || !*control)
    return 0;
  u64 now = bpf_ktime_get_ns();
  u32 prev = args->prev_pid;
  u32 next = args->next_pid;
  struct throttle_sched_value *p = throttle_sched.lookup(&prev);
  if (p && p->run_start_ns) {
    p->runtime_ns += now - p->run_start_ns;
    p->run_start_ns = 0;
  }
  struct throttle_sched_value *n = throttle_sched.lookup(&next);
  if (n)
    n->run_start_ns = now;
  return 0;
}

#endif

#if defined(THROTTLE) || defined(FILTER_INVALID_SYSCALLS)
// Drops per-thread state that would otherwise outlive the thread.
TRACEPOINT_PROBE(sched, sched_process_exit) {
#ifdef THROTTLE
  u32 tid = gettid();
  throttle_sched.delete(&tid);
#endif
#ifdef FILTER_INVALID_SYSCALLS
  u64 task = (u64)bpf_get_current_task();
  exec_stage_pending.delete(&task);
  exec_unstaged.delete(&task);
#endif
  return 0;
}
#endif

/*
 * Tail-call target for crypto-aware record finalization. Keeping this as a
 * separate BPF program avoids inlining the signing/key-window logic into large
 * producers such as execve.
 */
u8 
tailcall_sign_record(void *ctx) {
#ifdef TAMPER_DETECT
  int cache_key = 0;
#ifndef PERCPU_CACHE
  cache_key = bpf_get_smp_processor_id();
#endif
  int z = 0;
  struct buf *b = buf.lookup(&cache_key);
  if (!b)
    return 0;

  u16 i = b->idx;
  u64 sn = b->current_sn;
  u16 record_start = b->current_record_start;
  u16 payload_bytes = i - record_start;
  payload_bytes = mymin(payload_bytes, MAX_SIGNED_RECORD_BYTES);

  embed_init_key(b, &i);
  embed_sync_key(b, &i, sn);

  b->idx = i;

  u64 *sp = signing_key_window_start.lookup(&z);
  u64 *gep = signing_key_generated_until.lookup(&z);
  if (!sp || !gep)
    goto fail_map_lookup;

  u64 s = *sp;
  u64 gen_end = *gep;

  if (sn < s || sn >= gen_end)
    goto fail_key_window;

  u32 phys_idx = (u32)(sn % SIGNING_KEY_RING_SIZE);
  struct signing_key_batch *ring;
  int local_idx;
  if (phys_idx < SIGNING_KEY_BATCH_SIZE) {
    ring = signing_keys_lo.lookup(&z);
    local_idx = phys_idx;
  } else {
    ring = signing_keys_hi.lookup(&z);
    local_idx = phys_idx - SIGNING_KEY_BATCH_SIZE;
  }
  if (!ring)
    goto fail_map_lookup;
  local_idx = local_idx & (SIGNING_KEY_BATCH_SIZE - 1);

  u64 poly_key = ring->keys[local_idx][0];
  u64 pad_key = ring->keys[local_idx][1];

  u16 *initflag = initial_seed_embedded.lookup(&z);
  if (!initflag || *initflag != 1 || (poly_key == 0 && pad_key == 0))
    goto fail_zero_key;

  ring->keys[local_idx][0] = 0;
  ring->keys[local_idx][1] = 0;

  if (sn == s + SIGNING_KEY_BATCH_SIZE) {
    u64 new_s = s + SIGNING_KEY_HALF_BATCH;
    signing_key_window_start.update(&z, &new_s);
  }

  if (sn == gen_end - SIGNING_KEY_HALF_BATCH - 1) {
    u16 signal =
        (gen_end % SIGNING_KEY_RING_SIZE < SIGNING_KEY_BATCH_SIZE) ? 1 : 2;
    key_refill_request.update(&z, &signal);
  }

  if (payload_bytes > 0 && record_start < i) {
    b->idx = i;
    b->umac_signed_bytes = payload_bytes;
    umac3_sign(b, ctx, record_start, payload_bytes, poly_key, pad_key);
    return 0;
  }

fail_map_lookup:
  mystat.atomic_increment(SIGN_FAIL_MAP_LOOKUP);
  goto fail;
fail_key_window:
  mystat.atomic_increment(SIGN_FAIL_KEY_WINDOW);
  goto fail;
fail_zero_key:
  mystat.atomic_increment(SIGN_FAIL_ZERO_KEY);
  goto fail;
fail:
  finish_unsigned(b, i, ctx);
#endif
  return 0;
}

/*
 * Finalize a record. With tamper detection enabled, hand the record to a
 * dedicated signer program so heavy crypto code does not inflate every syscall
 * tracepoint program.
 */
#ifdef THROTTLE
/*
 * Terminates the record and, unless a record group is open, hands it to the
 * accounting tail program. Returns only if the record is still to be
 * submitted here: a grouped record, accounting off, or the tail call failed.
 * Every finish() site keeps one submit path, which the verifier budget needs.
 */
static inline void
account_record(struct buf *b, u16 *i, void *ctx) {
  if (*i < BUFSIZE - 200) {
    b->d[*i] = '\n';
    (*i)++;
  }
  if (b->record_group) { // Not the probe's last record: account it later.
    b->acct_bytes += *i - b->current_record_start;
    return;
  }
  if (!throttle_accounting_enabled())
    return;
  b->idx = *i;
  b->pending_record = 1;
  tailcall.call(ctx, TAILCALL_THROTTLE_FINALIZE);
  mystat.atomic_increment(THROTTLE_FINALIZE_TAILCALL_FAIL);
  b->pending_record = 0;
}
#endif

// Submits a record without signing: the last step of a probe or tail program.
static inline void
finish_unsigned(struct buf *b, u16 i, void *ctx) {
#ifdef THROTTLE
  account_record(b, &i, ctx);
  submit_finalized_record(b, &i);
#else
  emit_record(b, &i);
#endif
}

static inline void 
finish(struct buf *b, u16 i, void *ctx) {
#ifdef TAMPER_DETECT
#ifdef THROTTLE
  if (!b->record_group) { // Grouped records are not signed: see account_record().
#endif
  b->idx = i;
  tailcall.call(ctx, TAILCALL_SIGN_RECORD);
  mystat.atomic_increment(SIGN_FAIL_TAILCALL_SIGN_RECORD);
#ifdef THROTTLE
  }
#endif
#endif
  finish_unsigned(b, i, ctx);
}

/*
 * Tail-call target for the argv phase of execve logging.
 * Index 0 keeps appending argv chunks from the current per-CPU buffer. When
 * argv runs out, the helper either hands off to envp logging (LOG_ENV) or
 * finalizes the execve record immediately (no LOG_ENV).
 */
u8 
add_string_tail_argv(void *ctx) {
  u16 *idx;
  u64 ts = bpf_ktime_get_ns();
  // struct buf* b = get_cache(ts);
  // Same key as get_cache(): with PERCPU_CACHE, buf has one per-CPU slot (key 0).
  int z = 0;
#ifndef PERCPU_CACHE
  z = bpf_get_smp_processor_id();
#endif
  struct buf *b = buf.lookup(&z);
  if (b) {
    idx = &b->idx;
    u16 n = add_str_array0_32(b, b->argv, idx);
    b->nargvl += n;
    // check for more ARGV, if more than continue to tail call until finished
    if (n == 32 && (b->nargvl < (MAX_ARG - 32
#ifdef TAMPER_DETECT
                                 - 256
#endif
                                 ))) {
      b->argv = b->argv + n;
      tailcall.call(ctx, TAILCALL_ADD_ARGV);
      mystat.atomic_increment(EXECVE_TAILCALL_ARGV_CONT_FAIL);
      write_u16_le(b, b->nargpos, b->nargvl);
      b->nargpos = 0;
#ifdef LOG_ENV
      // Fallback: reserve an empty env count if the argv tail call returned.
      write_u16_le(b, *idx, 0);
      *idx += 2;
#endif
      b->nargvl = 0;
      b->nenvpl = 0;
      finish_unsigned(b, *idx, ctx);
    } else {
      write_u16_le(b, b->nargpos, b->nargvl);
      b->nargpos = 0;
#ifdef LOG_ENV
      tailcall.call(ctx, TAILCALL_ADD_ENVP);
      mystat.atomic_increment(EXECVE_TAILCALL_ENVP_START_FAIL);
      // Fallback: reserve an empty env count if env tail logging is skipped.
      write_u16_le(b, *idx, 0);
      *idx += 2;
      b->nargvl = 0;
      b->nenvpl = 0;
      finish_unsigned(b, *idx, ctx);
#else
      b->nargvl = 0;
      b->nenvpl = 0;
      finish(b, *idx, ctx);
#endif
    }
  }

  return 0;
}

/*
 * Tail-call target for the envp phase of execve logging.
 * This is only used when LOG_ENV is enabled. It appends envp chunks after
 * argv has been fully recorded, then finalizes the record with the combined
 * argv+env payload.
 */
u8 
add_string_tail_envp(void *ctx) {
  u16 *idx;
  // Same key as get_cache(): with PERCPU_CACHE, buf has one per-CPU slot (key 0).
  int z = 0;
#ifndef PERCPU_CACHE
  z = bpf_get_smp_processor_id();
#endif
  struct buf *b = buf.lookup(&z);
  if (b) {
    idx = &b->idx;
    if (b->nenvpl == 0) {
      b->nargpos = *idx;
      *idx += 2;
    }
    u16 n = add_str_array0_32(b, b->envp, idx);
    b->nenvpl += n;
    u16 env_limit = (b->nargvl < MAX_ARG) ? (MAX_ARG - b->nargvl) : 0;
    if (env_limit > 32 && n == 32 && (b->nenvpl < (env_limit - 32
#ifdef TAMPER_DETECT
                                 - 256
#endif
                                 ))) {
      b->envp = b->envp + n;
      // tail call itself until finished
      tailcall.call(ctx, TAILCALL_ADD_ENVP);
      mystat.atomic_increment(EXECVE_TAILCALL_ENVP_CONT_FAIL);
      write_u16_le(b, b->nargpos, b->nenvpl);
      b->nargvl = 0;
      b->nenvpl = 0;
      finish_unsigned(b, *idx, ctx);
    } else {
      write_u16_le(b, b->nargpos, b->nenvpl);
      b->nargvl = 0;
      b->nenvpl = 0;
      finish(b, *idx, ctx);
    }
  }

  return 0;
}

/******************************************************************************
 ******************************************************************************
 * Higher level marshalling functions. The lower level marshalling functions  *
 * handled a single argument or a single set of arguments. These higher level *
 * functions prepare the complete record: they call one of the init functions *
 * then add all the relevant arguments, and finally call the finish function  *
 * to complete the record. We have several of them below, one for each        *
 * system call entry/exit that is distinct in terms of argument types. Their  *
 * names indicate argument types.                                             *
 *                                                                            *
 * Note that most system calls exits have just a return value to send back to *
 * the user level, so sc_exit() and sc_exitt() are the most frequently used   *
 * for marshalling an exit record. But some system call exits have more data  *
 * return, e.g., an accept system call that returns the information of the    *
 * connected peer. The remaining x() and xt() functions are used for them.    *
 *****************************************************************************/
static inline void 
log_sc_long0(void *ctx, int sc, char scnm, int scwt) {
   u16 i, hdr; struct buf *b;
  if ((b = init(sc, scnm, scwt, &i, &hdr))) {
    finish(b, i, ctx);
  }
}

static inline void 
log_sc_long1(void *ctx, int sc, char scnm, int scwt, long a1) {
   u16 i, hdr; struct buf *b;
  if ((b = init(sc, scnm, scwt, &i, &hdr))) {
    add_long1(b, a1, &i, hdr);  
    finish(b, i, ctx);
  }
}

static inline void 
log_sc_long2(void *ctx, int sc, char scnm, int scwt, long a1, long a2) {
   u16 i, hdr; struct buf *b;
  if ((b = init(sc, scnm, scwt, &i, &hdr))) {
    add_long2(b, a1, a2, &i, hdr);
    finish(b, i, ctx);
  }
}

static inline void 
log_sc_long3(void *ctx, int sc, char scnm, int scwt, long a1, long a2, long a3) {
   u16 i, hdr; struct buf *b;
  if ((b = init(sc, scnm, scwt, &i, &hdr))) {
    add_long3(b, a1, a2, a3, &i, hdr);
    finish(b, i, ctx);
  }
}

static inline void 
log_sc_long4(void *ctx, int sc, char scnm, int scwt, long a1, long a2, 
             long a3, long a4) {
   u16 i, hdr; struct buf *b;
  if ((b = init(sc, scnm, scwt, &i, &hdr))) {
    add_long3(b, a1, a2, a3, &i, hdr);
    add_long_ex(b, a4, &i);
    finish(b, i, ctx);
  }
}

static inline void 
log_sc_long5(void *ctx, int sc, char scnm, int scwt, long a1, long a2, 
             long a3, long a4, long a5) {
   u16 i, hdr; struct buf *b;
  if ((b = init(sc, scnm, scwt, &i, &hdr))) {
    add_long3(b, a1, a2, a3, &i, hdr);
    add_long_ex(b, a4, &i);
    add_long_ex(b, a5, &i);
    finish(b, i, ctx);
  }
}

static inline void 
log_sc_str_long1(void *ctx, int sc, char scnm, int scwt,
                 const char* fn, long a1) {
   u16 i, hdr; struct buf *b;
  if ((b = init(sc, scnm, scwt, &i, &hdr))) {
    add_long1(b, a1, &i, hdr);
    add_string(b, fn, &i);
    finish(b, i, ctx);
  }
}

static inline void 
log_sc_str_long2(void *ctx, int sc, char scnm, int scwt, const char* fn, 
                 long a1, long a2) {
   u16 i, hdr; struct buf *b;
  if ((b = init(sc, scnm, scwt, &i, &hdr))) {
    add_long2(b, a1, a2, &i, hdr);
    add_string(b, fn, &i);
    finish(b, i, ctx);
  }
}

static inline void 
log_sc_str_long3(void *ctx, int sc, char scnm, int scwt, const char* fn, 
                 long a1, long a2, long a3) {
   u16 i, hdr; struct buf *b;
  if ((b = init(sc, scnm, scwt, &i, &hdr))) {
    add_long3(b, a1, a2, a3, &i, hdr);
    add_string(b, fn, &i);
    finish(b, i, ctx);
  }
}

static inline void 
log_sc_str_long4(void *ctx, int sc, char scnm, int scwt, 
                 const char* fn, long a1, long a2, long a3, long a4) {
   u16 i, hdr; struct buf *b;
  if ((b = init(sc, scnm, scwt, &i, &hdr))) {
    add_long3(b, a1, a2, a3, &i, hdr);
    add_long_ex(b, a4, &i);
    add_string(b, fn, &i);
    finish(b, i, ctx);
  }
}

static inline void 
log_sc_str_long5(void *ctx, int sc, char scnm, int scwt, 
                 const char* fn, long a1, long a2, long a3, long a4, long a5) {
   u16 i, hdr; struct buf *b;
  if ((b = init(sc, scnm, scwt, &i, &hdr))) {
    add_long3(b, a1, a2, a3, &i, hdr);
    add_long_ex(b, a4, &i);
    add_long_ex(b, a5, &i);
    add_string(b, fn, &i);
    finish(b, i, ctx);
  }
}

static inline void 
log_sc_str2_long2(void *ctx, int sc, char scnm, int scwt, 
                  const char* s1, const char* s2, long a1, long a2) {
   u16 i, hdr; struct buf *b;
  if ((b = init(sc, scnm, scwt, &i, &hdr))) {
    add_long2(b, a1, a2, &i, hdr);
    add_string(b, s1, &i);
    add_string(b, s2, &i);
    finish(b, i, ctx);
  }
}

static inline void 
log_sc_str2_long3(void *ctx, int sc, char scnm, int scwt, 
                  const char* s1, const char* s2, long a1, long a2, long a3) {
   u16 i, hdr; struct buf *b;
  if ((b = init(sc, scnm, scwt, &i, &hdr))) {
    add_long3(b, a1, a2, a3, &i, hdr);
    add_string(b, s1, &i);
    add_string(b, s2, &i);
    finish(b, i, ctx);
  }
}

static inline void 
log_sc_str2_long4(void *ctx, int sc, char scnm, int scwt, 
                  const char* s1, const char* s2, 
                  long a1, long a2, long a3, long a4) {
   u16 i, hdr; struct buf *b;
  if ((b = init(sc, scnm, scwt, &i, &hdr))) {
    add_long3(b, a1, a2, a3, &i, hdr);
    add_long_ex(b, a4, &i);
    add_string(b, s1, &i);
    add_string(b, s2, &i);
    finish(b, i, ctx);
  }
}

static inline void 
log_sc_str2_long5(void *ctx, int sc, char scnm, int scwt, 
                  const char* s1, const char* s2, 
                  long a1, long a2, long a3, long a4, long a5) {
   u16 i, hdr; struct buf *b;
  if ((b = init(sc, scnm, scwt, &i, &hdr))) {
    add_long3(b, a1, a2, a3, &i, hdr);
    add_long_ex(b, a4, &i);
    add_long_ex(b, a5, &i);
    add_string(b, s1, &i);
    add_string(b, s2, &i);
    finish(b, i, ctx);
  }
}

static inline void 
log_sc_str3_long2(void *ctx, int sc, char scnm, int scwt, 
                  const char *s1, const char *s2,
                  const char *s3, long a1, long a2) {
  u16 i, hdr;
  struct buf *b;
  if ((b = init(sc, scnm, scwt, &i, &hdr))) {
    add_long2(b, a1, a2, &i, hdr);
    add_string(b, s1, &i);
    add_string(b, s2, &i);
    add_string(b, s3, &i);
    finish(b, i, ctx);
  }
}

static inline int
log_sc_data_long2(void *ctx, int sc, char scnm, int scwt,
                  void* data, int len, long a1, long a2) {
   u16 i, hdr; struct buf *b; int fail=0;
  if ((b = init(sc, scnm, scwt, &i, &hdr))) {
    add_long2(b, a1, a2, &i, hdr);
    fail = add_data(b, data, len, &i);
    finish(b, i, ctx);
  }
  return fail;
}

static inline int
log_sc_data_long3(void *ctx, int sc, char scnm, int scwt,
                  void* data, int len, long a1, long a2, long a3) {
   u16 i, hdr; struct buf *b; int fail=0;
  if ((b = init(sc, scnm, scwt, &i, &hdr))) {
    add_long3(b, a1, a2, a3, &i, hdr);
    fail = add_data(b, data, len, &i);
    finish(b, i, ctx);
  }
  return fail;
}

static inline void unexp_arg_lookup_err(void *ctx, int sc) {
  if (sc < 500 && getpid() != EAUDIT_PID) {
    int z = 0;
    struct log_lv *ll = log_level.lookup(&z);
    if (ll && ll->log_wt <= WT_UNIMPORTANT) {
      // Count first: with -H, finish() ends this program in a tail call.
      mystat.atomic_increment(UNEXP_ARG_LOOKUP_FAIL);
      errcount.atomic_increment(sc);
      log_sc_long2(ctx, sc, ERR_REP, 8, ARG_LOOKUP_ERR, sc);
    }
  }
}

/******************************************************************************
 ******************************************************************************
 * Often, we need to remember some context between calls and returns, e.g.,   *
 * to store some pointer arguments on sys_enter and then retrieve target mem  *
 * in sys_exit. In other cases, we want to intercept an exit only if we       *
 * intercepted the entry. We can use a single map for all these cases, since  *
 * the information needs to be remembered between two successive events from  *
 * the same pid. But we use more than one because some syscalls require more  *
 * info to be stored, e.g., information about remote address in an accept.    *
 * For the rest, we fix the value to be u64 and reuse a single map.           *
 *****************************************************************************/
// We define a per-task map for stashing syscall arguments between entry and
// exit. We use a separate map just for args, as opposed to consolidating into
// a struct that captures all task-related info. This make sense because it:
//  (a) Easier to separate and enable/disable features indedpendently
//  (b) Args are stored on almost every syscall, while the remaining
//  task-related
//      info is accessed only for specific system calls, e.g., reads, opens,
//      etc.
struct long3 {
  u64 d1;
  u64 d2;
  u64 d3;
};
BPF_TABLE("lru_hash", u32, struct long3, arg3, MAX_TASKS);
// Entries are short-lived, from syscall entry to exit. So there is essentially
// no risk of LRU evicting valid entries. In fact, MAX_TASKS need not even be
// very large: the number of simultaneously active syscalls can't be too high.
// Risks are minimal even if we consider attacks by non-root processes. And
// if we do run out of space, the worst possible result is a lost syscall.

// Because this map are initialized at syscall entry and cleaned up at exit,
// there is no chance of stale entries, or the risk of reuse when pids are
// recycled. No need for locks either, since each map is accessed using the
// subject's tid, and one thread can be making only one syscall at a time.

static inline void
arg3_record(long l1, long l2, long l3, int tid) {
  struct long3 info = {l1, l2, l3};
  arg3.update(&tid, &info);
}

static inline int
arg3_retrieve_and_delete(void *ctx, long* l1, long* l2, long* l3, int tid, int sc) {
   struct long3* succ = arg3.lookup(&tid);
  if (succ) {
    *l1 = succ->d1;
    *l2 = succ->d2;
    *l3 = succ->d3;
    arg3.delete(&tid);
    return 1;
   }
   else {
    unexp_arg_lookup_err(ctx, sc);
    return 0;
  }
}

BPF_TABLE("lru_hash", u32, u64, arg, MAX_TASKS);

static inline void
arg_record(u64 d, int tid) {
   arg.update(&tid, &d);
}

static inline int
arg_retrieve_and_delete(void *ctx, u64* info, int tid, int sc) {
   u64* succ = arg.lookup(&tid);
  if (succ) {
    *info = *succ;
    arg.delete(&tid);
    return 1;
   }
   else {
    unexp_arg_lookup_err(ctx, sc);
    return 0;
  }
}

struct long5 {
  u64 d1;
  u64 d2;
  u64 d3;
  u64 d4;
  u64 d5;
};

BPF_TABLE("lru_hash", u32, struct long5, arg5, MAX_TASKS);

static inline void
arg5_record(u64 d1, u64 d2, u64 d3, u64 d4, u64 d5, int tid) {
  struct long5 info = {d1, d2, d3, d4, d5};
  arg5.update(&tid, &info);
}

static inline int
arg5_retrieve_and_delete(void *ctx, long* d1, long* d2, long* d3, long* d4,
                         long* d5, int tid, int sc) {
   struct long5* succ = arg5.lookup(&tid);
  if (succ) {
    *d1 = succ->d1;
    *d2 = succ->d2;
    *d3 = succ->d3;
    *d4 = succ->d4;
    *d5 = succ->d5;
    arg5.delete(&tid);
    return 1;
   }
   else {
    unexp_arg_lookup_err(ctx, sc);
    return 0;
  }
}

typedef u64 ObjId;

#if defined(ID_NOT_FD) || defined(FILTER_REP_RDWR)
/******************************************************************************
 ******************************************************************************
 * Support functions to lookup OS information on file descriptors, and create *
 * 64-bit ids from them. These ids are intended to be collision-resistant     *
 * hashes of the objects referenced by fds. Since we are able to look up the  *
 * info on the OS, we don't have to carefully track the binding of fds or     *
 * their evolution over time. Instead, we can look them up on the first read  *
 * or write operation that uses the id. From then on, these ids should be     *
 * remembered, so that we don't have to look up the OS on each read/write.    *
 * (But it is OK if we need to recompute it --- this is something happens if  *
 * the cached info is evicted by LRU algorithm used in the maps.)             *
 *                                                                            *
 * The ids have 2 parts: a 1 to 3 bit object type, plus 61 to 63 bits that    *
 * should provide a collision probability of 1 in 2^60 to 2^62. Valid object  *
 * types include: FILE, PIPE, SELF_NET (sockets for intra-host communication),*
 * and sockets for intranet or internet communication. Collision resistance is*
 * slightly weaker for certain fdtypes, e.g., UNIX domain sockets, as we have *
 * prioritized faster algorithms over collision resistance. For others, e.g., *
 * files, collision resistance is minimized at the cost of somewhat higher    *
 * computational costs.                                                       *
 *****************************************************************************/
static inline ObjId
file2fid(struct file* file, u64 *mtime) {
   struct inode* in = file->f_inode;

  // Inode reuse is fairly common, e.g., on my laptop (ext4), each of the 100
  // distinct files created by the following loop get the same exact inode
  // but a distinct generation.
  //     for ((i=0; i<100; i++)); do rm -f xx; touch xx; done
  // From the intended purpose of i_generation in the context of NFS, this
  // behavior seems right. I would have expected the generation count to
  // increase sequentially, but perhaps some randomization is being used to
  // defend against some stale handle reuse attacks on NFS? (pure speculation)
  u64 ino = in->i_ino;
  u64 sdev = in->i_sb->s_dev;
  u64 gen = in->i_generation;

  // We use two independent universal hash functions to compute a 32-bit and
  // then a 31-bit hash. Combined into a 63-bit hash, this should give us a
  // collision probability of 1 in 2^63, which is negligible for files on a
  // host. Note that all of the above quantities that feed into the id are
  // 32-bit or less (as of the time this code is written). In fact, the numbers
  // are sufficiently below 2^32 that there is no overflow in the additions
  // involved. (BTW, the added overhead of of the arithmetic operations below
  // is insignificant enough that it is hard to measure.)

   u64 a1 = 2237624219ul; // A random number between 2^31 and 2^32
   u64 a2 = 1336889963ul; // Another random number below 2^32
   u64 p1 = (1ul<<32)-5;  // A prime number less than 2^32
   u64 h1 = (a1*ino + a2*gen) % p1;

   u64 b1 = 3024840434ul; // Another random number below 2^32
   u64 b2 = 2790851613ul; // Another random number below 2^32
   u64 p2 = (1ul<<31)-1;  // A prime less than 2^31
   u64 h2 = (b1*ino + b2*sdev) % p2;

  if (mtime)
    *mtime = in->
#if LINUX_VERSION_CODE <= KERNEL_VERSION(6, 7, 0)
             i_mtime.tv_sec;
#elif LINUX_VERSION_CODE <= KERNEL_VERSION(6, 11, 0)
             __i_mtime.tv_sec;
#else
             i_mtime_sec;
#endif

  if (!ino || !sdev) {
    file_unfound_err();
#if (PRINTK_LOG_LEVEL >= 4)
    bpf_trace_printk("file error? ino=%lx dev=%lx gen=%lx", ino, sdev, gen);
#endif
  }
   if (h1==0 || h2==0)
    fdtoid_errs();
   return mkid(FILE_ID, (h2<<32)|h1);
}

static inline ObjId
file2pipeid(struct file* file) {
   struct inode* in = file->f_inode;
  // inodes are created for pipes but perhaps inode numbers are meaningless. In
  // our experiments, we see two successive pipe calls generating the same
  // inode numbers, i.e., 4 fds that have the same i_no. OTOH, there is a
  // pointer i_pipe that stores information about the pipe (such as the
  // buffers, mutextes, etc.) which seems to be reliable: it is shared by the
  // two sides of the pipe, and is not reused until a pipe is closed. (In our
  // tests, i_generation is always zero for pipes.) Ideally, we would like
  // something that does not get reused at all. Our best solution is one that
  // combines the inode and pipe structure pointer.

  u64 ino = in->i_ino;
  u64 pipe_ptr = (u64)in->i_pipe;
  u64 a = 8975298380752413961ul;
  u64 b = (u64)-6719241545104527607l;
  if (!ino || !pipe_ptr)
    pipe_unfound_err();

   return mkid(PIPE_ID, a*ino + b*(pipe_ptr>>3));
}

// For IP addrs, our id is (meant to be) unique for the 4-tuple (srcip, srcport,
// dstip, dstport) PROVIDED both ends are local to the host. OTHERWISE, our id
// only incorporates remote ip and remote port. This allows us to treat all
// reads of remote IPs as equivalent. For connections between processes on the
// host, the use of 4-tuple ensures that each connection is accurately traced,
// rather than mixing up all the flows involving one of the ends. SECONDLY, for
// remote endpoints, we use current time in deriving the id, allowing the
// trustworthiness of remote endpoints to be different at different times. We
// convert time into an "epoch" by shifting kernel clock (ns) by
// NS_TO_LOCAL_EP_EPOCH bits or NS_TO_FOREIGN_EP_EPOCH bits. (Since we
// accurately trace local endpoints to the right subject at all times, there is
// no need to use time for their ids.)
// Network address classification is intentionally disabled. All sockets use
// the symmetric endpoint-pair identifier.
static inline ObjId
inetid2objid(u64 remid, u64 selfid, int kind, int fmly) {
  u64 a = 2897563066638482501ul;
  u64 rv = (remid+a)*(selfid+a);
  // We DON'T want something like a*rem + b*self, as we want to create a
  // single objid even if rem and self are switched. Addition of (randomly
  // chosen) "a" reduces likelihood that the product will become zero.
   if (rv==0) fdtoid_errs();
   return mkid(SELF_NET_ID, rv<<2|(fmly != AF_INET));
  // When encoding IP addresses into IDs, we use the least significant two bits
  // for address family, with AF_INET=0, AF_INET6=1, AF_UNIX=2, OTHER=3. (Note
  // that the entire id is shifted left to include FD type --- we are referring
  // to the LS bits before this shift.)
}

#define IPV4LOCALHOST ((127<<24)+1)
static inline int
ip4addrtype(u32 ip) {
   int rv;
   if (ip == INADDR_ANY || ((ip>>24) == 0x7f))
      rv = SELF_NET_ID; 
   else if ((ip & NETMASK1) == NETADDR1 ||
            (ip & NETMASK2) == NETADDR2 ||
            (ip & NETMASK3) == NETADDR3) 
      rv = LOCAL_NET_ID; // %%%% Note: doesn't detect all local addresses.
   else rv = FOREIGN_NET_ID;
   return rv;
}

// @@@@ Fill in the netmask stuff, otherwise every address is considered foreign!
static inline int
ip6addrtype(struct in6_addr* addr) {
   int rv;
   //if ((int)bpf_get_prandom_u32() > 0) // @@@@
   //   rv = SELF_NET_ID;
   // else if ((int)bpf_get_prandom_u32() > (1<<29)) // @@@@
      rv = FOREIGN_NET_ID;
   //else rv = LOCAL_NET_ID;
   return rv;
}

// Unlike v4addr2id, v6addr2id works on just one half of the 4-tuple at a time.
// The caller needs to combine the two halves into one.
static inline ObjId
v6ep2id(struct in6_addr* addr, u32 port) {
   u64 d1 = *(u64*)addr;
   u64 d2 = *((u64*)addr + 1);
   u64 a = 7277111512771247327ul;
   u64 b = 2846993281888046111ul;
   u64 p1 = (1ul<<22)-3;  // Prime numbers to get a 43 bit id
   u64 p2 = (1ul<<21)-9; 
   d1 = a*d1 % p1;
   d2 = b*d2 % p2;
   if (d1==0 || d2==0) fdtoid_errs();
   return (d1<<37)|(((u64)port)<<21)|d2;
}

/* To derive an id from a UNIX domain socket in the abstract name space.   */
static inline ObjId
usock_abs2id(char *n, int len) { 
   // We compute a rolling hash of string p. The hash is a polynomial of the
   // form \sum_{i=0}^{len-1} p[i]*x^i mod N where x is a random number as
   // initialized above. This is the form of Carter-Wegman-Rabin-Karp
   // fingerprinting, with some modifications for efficiency. First is to set N
   // to be 2^64, a suboptimal choice from the perspective of collisions but
   // probably fine because the number of UNIX domain sockets should be
   // relatively small. Second, p isn't a string but a vector of u64s. Third,
   // we only use the first 128 bytes of p.

   u64* p = (u64*)n;
   u64 x = 7892540079625801679ul, rv = 1, t;
   int l = len;

   if (len < 8) goto done; rv = rv*x + *p; p++; len -= 8; /* 1 */
   if (len < 8) goto done; rv = rv*x + *p; p++; len -= 8; /* 2 */
   if (len < 8) goto done; rv = rv*x + *p; p++; len -= 8; /* 3 */
   if (len < 8) goto done; rv = rv*x + *p; p++; len -= 8; /* 4 */
   if (len < 8) goto done; rv = rv*x + *p; p++; len -= 8; /* 5 */
   if (len < 8) goto done; rv = rv*x + *p; p++; len -= 8; /* 6 */
   if (len < 8) goto done; rv = rv*x + *p; p++; len -= 8; /* 7 */
   if (len < 8) goto done; rv = rv*x + *p; p++; len -= 8; /* 8 */
   if (len < 8) goto done; rv = rv*x + *p; p++; len -= 8; /* 9 */
   if (len < 8) goto done; rv = rv*x + *p; p++; len -= 8; /*10 */
   if (len < 8) goto done; rv = rv*x + *p; p++; len -= 8; /*11 */
   if (len < 8) goto done; rv = rv*x + *p; p++; len -= 8; /*12 */
   if (len < 8) goto done; rv = rv*x + *p; p++; len -= 8; /*13 */
   if (len < 8) goto done; rv = rv*x + *p; p++; len -= 8; /*14 */
   if (len < 8) goto done; rv = rv*x + *p; p++; len -= 8; /*15 */
   if (len > 8) len = 8; // truncate if more than 128 bytes

done: /* Invariant: 0 <= len <= 8 */
   t = *p;
   t = t << (8*(8-len)); // @@@@ Correct shift dir for little endian x86
   rv = rv*x + t;

   return rv;
}

static inline ObjId
usock_fn2id(char *n) {
   // Same rolling hash as above, but used for sockets in the file system name
   // space. Two points: (1) We could not reuse the above function, as it 
   // won't get past the verifier in the second use, (2) Perhaps we can count 
   // on this class of UNIX-domain sockets to be present in the file system,
   // and hence use the file-derived id. But I am not sure about some corner
   // cases, e.g., unbound sock. 

   u64 rv=1;
   char s[104];
   u64 x = 7892540079625801679ul, *t, tt;

   int len = bpf_probe_read_str(s, sizeof(s), n);
   int l = len;
   t = (u64*)s; 
   if (len < 8) goto done; rv = rv*x + *t; t++; len -= 8; /* 1 */
   if (len < 8) goto done; rv = rv*x + *t; t++; len -= 8; /* 2 */
   if (len < 8) goto done; rv = rv*x + *t; t++; len -= 8; /* 3 */
   if (len < 8) goto done; rv = rv*x + *t; t++; len -= 8; /* 4 */
   if (len < 8) goto done; rv = rv*x + *t; t++; len -= 8; /* 5 */
   if (len < 8) goto done; rv = rv*x + *t; t++; len -= 8; /* 6 */
   if (len < 8) goto done; rv = rv*x + *t; t++; len -= 8; /* 7 */
   if (len < 8) goto done; rv = rv*x + *t; t++; len -= 8; /* 8 */
   if (len < 8) goto done; rv = rv*x + *t; t++; len -= 8; /* 9 */
   if (len < 8) goto done; rv = rv*x + *t; t++; len -= 8; /*10 */
   if (len < 8) goto done; rv = rv*x + *t; t++; len -= 8; /*11 */
   if (len < 8) goto done; rv = rv*x + *t; t++; len -= 8; /*12 */
   if (len > 8) len = 8;

 done:
   if (len > 0) {
      tt = *t;
      tt = tt << (8*(8-len));// @@@@ Correct shift dir for little endian x86
      rv = rv*x + tt; /* 13: max length used is 104 bytes */
   }
   return rv;
}

/* Use the above two functions to compute an id for a UNIX domain socket.     */
/* Also handles the case of unnamed sockets.                                  */
static inline ObjId
usock2id(struct unix_sock* usk, int peer) {
   u64 rv = 1;
   struct unix_address *ua = usk->addr;
   int len = ua? ua->len : 0;
   if (len <= 2) { 
      // There is some complexity involving unbound sockets vs unnamed sockets.
      // Apparently, unbound sockets can have len=0, but unnamed ones should have
      // len=2. Since we don't have any address info in either case, we hope
      // the location of usk won't change during the lifetime of either type
      // of socket. If so, we can use the location of usk as the id. (Note: both
      // are different from abstract sockets (len > 2) handled below.)
      rv = (u64)usk; 
#if (PRINTK_LOG_LEVEL > 4)
      bpf_trace_printk("usock2id unnamed/unbound socket: peer=%d, id=%lx", 
                       peer, rv);
#endif
      return rv;
   }

   struct sockaddr_un *sa = ua->name;
   if (sa->sun_family != AF_UNIX) {
#if (PRINTK_LOG_LEVEL >= 4)
      bpf_trace_printk("usock2id error: sun_family=%d", sa->sun_family);
#endif
      return 0;
   }

   char *n = sa->sun_path;
   if (*n)
     return usock_fn2id(n);
   else return usock_abs2id(n, len);
}

/* Determine socket type, use the right function above to compute an id */
static inline ObjId
file2sockid(struct file* fst) {
   u64 rv=0;
   struct socket* sock = fst->private_data;
   struct sock* sk = sock->sk;
   u16 fmly = sk->sk_family;

   if (fmly == AF_INET || fmly == AF_INET6) {
     struct inet_sock* inetsk = (struct inet_sock *)sk;
     u32 selfport = inetsk->inet_sport;
     selfport = ntohs(selfport);
     u32 remport = inetsk->inet_dport;
     remport = ntohs(remport);
     u32 remid, selfid; int kind;

     if (fmly == AF_INET) { // IP V4
       u32 remip = inetsk->inet_daddr;
       remip = ntohl(remip);
       u32 selfip = inetsk->inet_rcv_saddr;
       selfip = ntohl(selfip);
       if (selfip == INADDR_ANY)
          selfip = inetsk->inet_saddr;

       kind = ip4addrtype(remip);
       remid  = (((u64)remip) <<16) | remport;
       selfid = (((u64)selfip)<<16) | selfport;
     }

     else { // IP V6
       struct in6_addr remip = sk->sk_v6_daddr;
       struct in6_addr selfip = sk->sk_v6_rcv_saddr;
       if (*(u64*)&selfip == 0 && *((u64*)&selfip + 1) == 0) //INADDR_ANY
          selfip = inetsk->pinet6->saddr;

       kind = ip6addrtype(&remip);
       remid = v6ep2id(&remip, remport);
       selfid = v6ep2id(&selfip, selfport);
     }
     return inetid2objid(remid, selfid, kind, fmly);
   }

   else if (fmly == AF_UNIX) {
     struct unix_sock* usk = (struct unix_sock*)sk;
     struct unix_sock* rusk = (struct unix_sock*)usk->peer;
     rv = usock2id(usk, 0);
     if (rusk)
        rv *= usock2id(rusk, 1);
     if (!rv)
        fdtoid_errs();
     return mkid(SELF_NET_ID, ((rv>>2)<<2)|2);
   }

#if (PRINTK_LOG_LEVEL >= 4)
   if (fmly != 16) // suppress NETLINK socket related errors
      bpf_trace_printk("Unsupported socket family=%d", fmly);
#endif
   return mkid(SELF_NET_ID, 0); // Return some meaningful default
}

/******************************************************************************
 * Top-level function to compute an id from a file descriptor. If mtime is
 * non-null then modification time is filled in for files, dirs and devices.
 ******************************************************************************/
static inline ObjId
fdtoid(int fd, ObjId* mtime) {
   if (mtime) *mtime = 0;
   fdtoid_calls();
   struct task_struct *t = (struct task_struct *)bpf_get_current_task();
   struct files_struct *fst = t->files;
   struct fdtable* fdt = fst->fdt;
   if (fdt && fd < fdt->max_fds) {
      struct file** fds = fdt->fd;
      struct file* file = fds[fd];
      struct inode* in = file->f_inode;
      if (in) {
         u32 mode = in->i_mode;
         if (S_ISREG(mode))
            return file2fid(file, mtime);
         else if (S_ISSOCK(mode))
            return file2sockid(file); // @@@@
         if (S_ISFIFO(mode))
            return file2pipeid(file);
         else if (S_ISDIR(mode) || S_ISLNK(mode))
            return file2fid(file, mtime);
         else /* char or block device */
            return file2fid(file, mtime);
      }
      else inode_unfound_err();
   }
   else fd_unfound_err();
   return mkid(SELF_NET_ID, 0); // Return some meaningful default
}

#endif

#ifdef FILTER_REP_RDWR
/******************************************************************************
 ******************************************************************************
 * We implement two kinds of data reduction: 
 *
 *   [A] skip redundant and/or repetitive read/writes by the same subject
 *   [B] skip repeated opens by the same subject
 * 
 * Note that [B] => [A]. Moreover, when open reduction is enabled, read/write
 * reductions operate across multiple opens. [A] suppresses a read or write
 * exactly when it does not introduce a new dependency. Suppressed byte counts
 * are carried into the next emitted event.
 ******************************************************************************
 * [B] is relatively simple as compared to [A]: if a process closes and then
 * reopens the same object (i.e., the id is the same) then we treat it as if the
 * close and open didn't happen at all. This seems like a simple interpretation.
 * It also dictates that we suppress all close operations in this mode, i.e.,
 * they are never logged. Note that dup's are not logged when [A] is enabled.
 *****************************************************************************
 *****************************************************************************
 * Note that there is still and important case where post-processing can
 * recognize redundancies that the current technique cannot. Specifically, if a
 * subject makes several writes to an object but no one reads the object, it is
 * safe to combine all the writes into one *without* changing dependence. (The
 * subject's version should be changing between these writes-- otherwise only
 * the first of these writes would not have propagated to the pbject.) Note that
 * this reduction depends on future information: whether someone sees the
 * results of a write before a subsequent update overwrites the first one. So,
 * we will need to buffer such writes and wait in order to remove them. Such
 * buffering runs counter to our goals of minimizing the tampering window. It
 * will also be hard to implement such logic in ebpf due to the lack of loops. A
 * post-processing improvement can implement this without running into these
 * difficulties. Moreover, post-processing can do a lot more, such as removing
 * all references to files that were removed before they were read (by anyone
 * other than its creator). In otherwords, we will likely need an offline
 * component for dependency-preserving reduction, so might as well defer aspects
 * of reduction that don't match the goals and limitations of the primary data
 * collection step.
 *****************************************************************************
 *****************************************************************************
 *****************************************************************************
 * Now, onto the details of how we implement the above-mentioned reductions.
 * There are three key data structures that support [A]:
 *   obj_tab: LRU table mapping 64-bit id computed by fdtoid() to ObjInfo.
 *  subj_tab: LRU table mapping pid to SubjInfo.
 *    fi_tab: LRU table mapping fdkey = (fd, pid) pair to fileinfo, which 
 *            maintains subject-relevant info for the objects used by it.
 * These data structures are described in more detail below. 
 *****************************************************************************/

struct ObjInfo {
   u64 info; 
   // Low 6 bits: total number of fds pointing to this object.
   // Next 30 bits: object version number.
};

BPF_TABLE("lru_hash", ObjId, struct ObjInfo, obj_tab, MAX_OBJS);
// Commands such as find/tar can easily create so many new objects that every
// existing object will be evicted from this table. To prevent this, we should
// proactively delete objects from this table when all references to them have
// been closed. To do this, we need a refcount, which we maintain inside
// ObjInfo. (Note that if an ObjInfo does get evicted, this does not affect
// correctness but only (temporarily) reduces the effectiveness of the
// read/write optimization on these evicted objects. So, the worst outcome of an
// attack on this table is that read/write optimization becomes less effective.)
//
// ObjIds uniquely identify objects over time, so there is no reuse risk. But
// races are possible since multiple processes or threads may modify it at the
// same time. Ref count operations don't impact correctness of optimization,
// just its effectiveness, so the lack of locks is fine. Race conditions
// involving the remaining fields can lead to missed new dependencies. We will
// decide later if this is a big enough problem for us to use locks. Note: we
// can use bcc's atomic increment, but will need to separate the fields into
// distinct variables. Otherwise, we will need to unpack/repack bit fields,
// which cannot be done in a way that avoids race conditions (since ebpf does
// not give us a lock primitive at the tracepoint probes).

#define OBJ_REFCT_BITS 6
#define OBJ_VER_BITS 30
#define OBJ_VER_MASK ((1ul<<OBJ_VER_BITS)-1)
#define MAX_REFCT ((1<<OBJ_REFCT_BITS)-16)
// Hopefully, there won't be more than 16 concurrent refct operations on an
// object, and hence no possibility of overflowing refcount in the code below
// for updating refcounts.

#define refcount(oi) ((oi).info & ((1ul<<OBJ_REFCT_BITS)-1))
#define reset_refct(oi) \
   (oi).info = (((oi).info >> OBJ_REFCT_BITS) << OBJ_REFCT_BITS) | 0x1

#define inc_refct(oi) (oi).info++
#define dec_refct(oi) (oi).info--

#define objver(oi) (((oi).info >> OBJ_REFCT_BITS) & OBJ_VER_MASK)
#define inc_objver(oi) \
   (oi).info = ((oi).info & ((1ul<<OBJ_REFCT_BITS)-1)) | \
      ((((objver(oi))+1) & OBJ_VER_MASK) << OBJ_REFCT_BITS)

#define init_objinfo(oi) \
   (oi).info = \
      ((((u64)bpf_get_prandom_u32()) & OBJ_VER_MASK) << OBJ_REFCT_BITS)|1
// We initialize the starting version to be a random number. This way, there
// is only a very small chance that the new object will have a version
// number that could be mistaken as the version already read by a subject. (Note
// that this can happen only when an ObjInfo is auto-created after eviction.)

static inline void
link_oi(struct ObjInfo* oid) {
   u32 refct = refcount(*oid);
   if (refct <= MAX_REFCT)
      inc_refct(*oid);
   if (refct == MAX_REFCT)
      objinfo_overflow();
   // Note: If there are no races, then overflow will be triggered only once
   // per objinfo, regardless of how many times link_oi is called on it: once
   // refct goes above MAX_REFCT, it will never come back down.
}

// Returns a valid ObjInfo if oid is deleted; otherwise returns invalid value.
// A valid return value has refct <= 0, invalid one has refct MAX_REFCT. 
static inline struct ObjInfo
unlink_oi(ObjId oid) {
   struct ObjInfo rv = {MAX_REFCT};
   struct ObjInfo *oi = obj_tab.lookup(&oid);
   if (oi) { // If found, decrement refcount
      u32 refct = refcount(*oi);
      if (refct < MAX_REFCT) {
         if (refct <= 1) {
            rv = *oi;
            obj_tab.delete(&oid);
         }
         else dec_refct(*oi);
      }
      // If it is above the max, then we cannot rule out overflow, so
      // we don't delete. LRU should get rid of it eventually.
   }
   return rv;
}

static inline struct ObjInfo*
init_oi(ObjId oid) {
   struct ObjInfo ioi;
   init_objinfo(ioi);
   obj_tab.insert(&oid, &ioi);
   struct ObjInfo *rv = obj_tab.lookup(&oid); 
   if (!rv) 
      objinfo_hard_fail();
   return rv;
} 

static inline struct ObjInfo* 
lookup_or_init_oi(ObjId oid, int addref, int complain) {
   struct ObjInfo *rv = obj_tab.lookup(&oid);
   if (rv) { 
      if (addref) 
         link_oi(rv);
   }
   else {
      if (complain)
         deleted_objinfo();
      rv = init_oi(oid);
   }
   return rv;
}

static inline u32
getobjver(ObjId oid, int addref, int complain) {
   struct ObjInfo* oi = lookup_or_init_oi(oid, addref, complain);
   if (oi)
      return objver(*oi);
   else return 0;
}

/****************************************************************************** 
 ******************************************************************************
 * We maintain info about subjects for the purposes of repeated read/write    *
 * optimization. The most important piece of info here is the subject version *
 * number, incremented each time the subject acquires a new dependency. It is *
 * OK to increment when we don't know if the dependency is new, but unsound if*
 * we fail to increment when there is a new dependence. For this reason, it is*
 * better to maintain a subject version for a task group, as the tasks inside *
 * may share memory, and hence a read by one task may change the dependence of*
 * other tasks in the task group. (Of course, it is possible for tasks NOT to *
 * share memory, and if so, this knowledge can be applied to achieve further  *
 * reduction in a post-processing phase. Our goal here is to reduce the amount*
 * of primary data that is logged, while ensuring soundness and simplicity of *
 * implementation. So we prefer this post-processing option.)                 *
 *****************************************************************************/

struct SubjInfo {
   u8 flag_and_thr_ct;       // 7 bits for num threads, 1 bit per_thread_fi flag
   u16 tseq;                 // Leading bits of subj creation time, used for
                             // disambiguating pids. +1 tseq = +64 seconds
   u32 subj_ver;
};

BPF_TABLE("lru_hash", u32 /*pid*/, struct SubjInfo, subj_tab, MAX_TASKS);
// Shell scripts can create more than MAX_TASKS child processes in a very short
// period, a period during which most other processes are likely idle. As a
// result, all existing processes may be evicted from subj_tab, and then
// read/write optimization will have to restart from scratch for all of them. To
// preempt this, we should proactively remove entries from this table as soon as
// processes exit. (From a correctness perspective, such eviction is OK: we will
// reinitialize these subjects when they make their next syscall.) To do this,
// we need to keep track of the number of threads in a task group, and delete
// subjinfo when the last thread exits. We also need to reset the thread count
// to one if an execve is performed. (Note: normal (single-threaded) processes 
// have exactly one thread.)

// PIds are reused, so we need to avoid subjinfo for one use of pid being mixed
// up with a reuse of the same pid. This is easy: each time a new process is
// created, we override the contents of subj_tab to reflect the current use. For
// single-threaded processes, subj_tab can be accessed safely without locks. For
// multi-threaded processes, locks are needed. However, the scope of race is
// reduced in the case of subjects because it is only among the threads in a
// thread group. And even these race conditions are unlikely because the process
// will then have the same races.

#define MAX_THREADS 116 // A margin of 12 for possible errors
#define S_THR_MASK 0xfe
#define S_THR_SHIFT 1

#define per_thread_fi(si) ((si).flag_and_thr_ct & 0x1)
#define reset_per_thread_fi(si) \
   (si).flag_and_thr_ct &= S_THR_MASK

#define nthreads(si) (((si).flag_and_thr_ct & S_THR_MASK) >> S_THR_SHIFT)
#define inc_thr(si) (si).flag_and_thr_ct += (1 << S_THR_SHIFT)
#define dec_thr(si) (si).flag_and_thr_ct -= (1 << S_THR_SHIFT)

#define reset_si(si) \
   (si).flag_and_thr_ct = 0x2 // per_thread flag=0, num threads=1

#define ts_to_tseq(tsns) (((tsns) >> 36) & 0xffff)

#define subj_tseq(si) ((si).tseq)
#define subjver(si) ((si).subj_ver)

// %%%% Convert to locked increment
#define inc_subjver(si) (si).subj_ver++

static inline void
set_per_thread_fi(struct SubjInfo* si) {
   si->flag_and_thr_ct |= 0x1;
   per_thr_fi_subj();
}

static inline void
init_si(struct SubjInfo *si, u64 ts_ns) {
   reset_si(*si);
   si->tseq = ts_to_tseq(ts_ns);
   si->subj_ver = bpf_get_prandom_u32();
   // Like Objinfo, init ver is random 
}

static inline void
delete_subj(int pid) {
   // We had some logic to clean up unclosed fds of processes that exited
   // uncleanly. Unfortunately, given the lack of loops in ebpf, and that we
   // don't know of a simple way to identify unclosed fds, we had to give up.
   // cleanup_proc_fi(pid);
   subj_tab.delete(&pid);
}

static inline void
make_si(u32 pid, int per_thread_fi, int add_thread) {
      struct SubjInfo isi = {0};
      init_si(&isi, bpf_ktime_get_ns());
      if (add_thread) {
         deleted_subjinfo();
         inc_thr(isi);
      }
      if (per_thread_fi)
         set_per_thread_fi(&isi);
      subj_tab.insert(&pid, &isi);
}

///////////////////////////////////////////////////////////////////////////////
// When per_thread_fi is enabled, we lookup fileinfo using thread ids. But we
// still keep one SubjInfo for a thread group, so no changes are needed for
// SubjInfo-related routines. (In practice, processes tend to be single-threaded
// or follow the pthread model where fds are shared across threads. In both
// cases, maintaining fileinfo for the whole process is the right way.)

static inline void
add_si(u32 pid, int per_thread_fi, int add_thread) {
   inc_subj();
   struct SubjInfo *si = subj_tab.lookup(&pid);
   if (si) {
      if (add_thread) {
         u32 nthr = nthreads(*si);
         if (nthr <= MAX_THREADS)
            inc_thr(*si);
         if (nthr == MAX_THREADS) 
            subjinfo_overflow();
         if (per_thread_fi)
            set_per_thread_fi(si);
         return;
      }
      else {
         undeleted_subjinfo();
         delete_subj(pid);
      }

   }
   make_si(pid, per_thread_fi, add_thread); // @@@@ ?? Shouldn't this be in else?
}

static inline struct SubjInfo* 
lookup_or_init_si(int pid) {
   struct SubjInfo *rv = subj_tab.lookup(&pid);
   if (!rv) { 
      deleted_subjinfo();
      make_si(pid, 0, 0);
      rv = subj_tab.lookup(&pid); 
      if (!rv) 
         subjinfo_hard_fail();
   }
   return rv;
}

static inline void
dec_threads(u32 pid) {
   struct SubjInfo *si = subj_tab.lookup(&pid);
   if (si) { // If found, decrement refcount
      if (per_thread_fi(*si))
         ; // cleanup_proc_fi(gettid());
      u32 nthr = nthreads(*si);
      if (nthr < MAX_THREADS) {
         if (nthr <= 1)
            delete_subj(pid);
         else dec_thr(*si);
      }
      // If it is above the max, then we cannot rule out overflow, so we don't
      // delete. LRU should get rid of it eventually. We won't increment error
      // counts, as the error would already have been counted when the count
      // went above MAX_THREADS.
   }
   else deleted_subjinfo(); // Should have been there, but must have been 
   // evicted, or deleted prematurely due to lost increments. But we don't
   // insert a manufactured subjinfo, as we have zero info about the subject.
}

static inline void
reset_threads() {
   int pid = getpid();
   struct SubjInfo *si = subj_tab.lookup(&pid);
   if (si)
      reset_si(*si);
   else {
      deleted_subjinfo();
      make_si(pid, 0, 0);
   }
}

#else

#define unlink_oi(x)

static inline void
add_si(u32 pid, int per_thread_fi, int add_thread) {
   inc_subj();
}
#endif


#if defined(ID_NOT_FD) || defined(FILTER_REP_RDWR)
struct fdkey {
   int pid;
   int fd;
};
typedef u64 SidOid;

static inline SidOid
mkSidOid(u64 sid, ObjId oid) {
   u64 a = 4180931754112693231;
   u64 b = 6142800075450824493;
   return (a+sid)*(b+oid); 
}

#ifdef INSTRUMENT_CACHED_FDINFO
BPF_TABLE("lru_hash", SidOid, ObjId, fi_instr_cache, MAX_OBJS); 
#endif
// We use a global map, as opposed to a per-subject map. The latter choice
// will require each subject's table to be large enough to accommodate the
// "biggest" subjects in terms of FD use, while a global table can be sized
// for the average subject. 

/******************************************************************************
 * Fileinfo supports suppression of repeated reads/writes on the same object.
 * New dependency based reduction is the most important and also the most
 * complex among the options. The part about incrementing object versions on
 * each write, and comparing this version with last_read field in fdi is
 * obviously correct. The second aspect of the optimization it to (i) skip
 * object version increment if the writing subject's version (last_written)
 * hasn't changed since its last write, and (ii) if the object's version is
 * upped, then updating the last_read version as well, *provided* that the
 * last_read version corresponded to the object's latest version before this
 * update. These two steps are enough to skip version generation in many cases.
 * For instance, in the case of sockets, there are usually two writers, and this
 * logic is enough to ensure that writes by one subject don't result in a new
 * version for the same subject. As a result, if one subject performs a series
 * of writes without intervening reads by the peer, the peer will see just one
 * new version at the end. A similar observation can be made about a file
 * written by one or more writers and read by one or more readers. Finally, for
 * files that are written and later read by the same process, all reads can be
 * seen as redundant and suppressed.
 *****************************************************************************/

struct fileinfo {
   ObjId oid;
#ifdef FILTER_REP_RDWR                              
   u64 last_op_time_and_status; // cached flag plus the last-operation timestamp
   u32 rdbytes; // MS 5 bits reserved; LS 27 bits hold unreported bytes.
   u32 wrbytes;
#ifdef FILTER_DEP
   u32 last_read;    // Last object version read using this FD
   u32 last_written; // Subject's last version at the time of last write
#endif
#endif
};

BPF_TABLE("lru_hash", struct fdkey, struct fileinfo, fi_tab, MAX_FDS); 

// We use a global map, as opposed to a per-subject map. The latter choice
// will require each subject's table to be large enough to accommodate the
// "biggest" subjects in terms of FD use, while a global table can be sized
// for the average subject. 

/****************************************************************************** 
 * Similar to SubjInfo and ObjInfo maps, fileinfo maps can also get overrun by
 * activity bursts that use a large number of files. So, we again need a means
 * to promptly release these entries. One obvious place is close. But some
 * processes may exit without closing fds, so we also need to check possibly
 * open fds at the point of exit, and close them all. This was supposed to be
 * done in the cleanup_proc_fi, but has been abandoned due to complications
 * mentioned earlier.
 ******************************************************************************
 * Typically, applications use pthreads, which invokes clone with CLONE_FILES
 * flag. So, we will almost always have CLONE_FILES with CLONE_THREAD. This has
 * been confirmed for Firefox and Chrome. In this typical case, fi's can be
 * looked up using a combination of fd and pid. In the unusual cases where fds
 * are not shared across threads, we catch this by examining clone flags and
 * setting the per_thread_fi flag of the subject. For such subjects, tids are
 * used for looking up fi's.
 ******************************************************************************
 * Although fi's may be looked up using tid, note that subject version is
 * incremented for any read by any thread in a process. As such, per_thread_fi
 * is NOT a source of unsoundness, although it makes reductions less effective.
 ******************************************************************************
 * Reuse of pids will continue to be a problem in fi_tab. However, due to the
 * steps taken to remove stale entries, it can happen only if all of the
 * following conditions hold:
 *
 *   1. A process exits uncleanly (w/o closing all fds).
 *   2. Its pid is reused.
 *   3. The (fd, pid) pair survives LRU-based eviction. This is not easy: pids
 *      aren't reused until over 4M other processes have been created. Each
 *      such process will insert entries into fi_tab so the old ones should
 *      be long gone by the time of reuse, UNLESS the LRU algorithm has bugs,
 *      or doesn't even provide basic correctness such as unused entries will
 *      eventually be evicted.
 *   4. The fd is not explicitly opened but is inherited from the parent after
 *      a fork. (Or else we would have updated the fileinfo at open time.)
 *
 * For now, (3) seems to be fool-proof, and (1) is also low probability event.
 * (4) is also not high probability. So, we won't worry about reuse.
 *****************************************************************************
 * Race conditions are also possible, but they all involve threads within a
 * single process. Moreover, these threads should be concurrently reading or
 * writing the same fd. (Successful concurrent opens or closes of the same fd
 * are not possible.) Since
 *   (a) the vast majority of Linux processes are single-threaded,
 *   (b) multithreaded processes do not typically access the same fd at the
 *       same time (it would not even work correctly several years ago), and
 *   (c) one process cannot cause races involving flows of another process.
 * For these reasons, we will ignore this problem for now.
 *****************************************************************************/

#ifdef FILTER_REP_RDWR

#define bytes_rep(info) ((info) >> 27)
#define bytes_unrep(info) ((info) & ((1<<27)-1))
#define rdwrbytes(reported, unreported) (((reported) << 27) \
                                        | ((unreported) & ((1<<27)-1)))

#define is_cached(x) ((x).last_op_time_and_status & 0x1)
#define set_cached(x) (x).last_op_time_and_status |= 0x1

#define last_op_time(x) ((x).last_op_time_and_status & ~0x1ul)
#define upd_last_time(x, ts) \
   (x).last_op_time_and_status = \
      ((x).last_op_time_and_status & 0x1ul) | ((ts) & ~0x1ul)

#endif   

static inline void
fi_init(struct fileinfo* fi, ObjId oid, u64 ts,
        u32 last_read, u32 last_written) {
   fi->oid = oid;
#ifdef FILTER_REP_RDWR
   fi->last_op_time_and_status = 0;
   upd_last_time(*fi, ts);
   fi->rdbytes = 0;
   fi->wrbytes = 0;
#ifdef FILTER_DEP
   fi->last_read = last_read;
   fi->last_written = last_written;
#endif
#endif
}

// Some basic operations on fi_tab. More complex operations will be defined
// after introducing maps for remembering read/write info across multiple opens.
static inline void
update_fi(int fd, struct fileinfo* fi, int pid, int reusing) {
#ifdef INSTRUMENT_CACHED_FDINFO
   SidOid po = mkSidOid(pid, fi->oid);
   if (fi_instr_cache.lookup(&po)) {
      if (!reusing)
         missed_file_reuse();
   }
   else fi_instr_cache.update(&po, &fi->oid);
#endif

   struct fdkey fdk = {pid, fd};
   fi_tab.update(&fdk, fi);
}

static inline struct fileinfo*
lookup_fi(int fd, int pid) {
   struct fdkey fdk = {pid, fd};
   return fi_tab.lookup(&fdk);
}

static inline void
copy_fi(int srcfd, int dstfd, int pid) {
   struct fdkey sfdk = {pid, srcfd};
   struct fileinfo* fi = fi_tab.lookup(&sfdk);
   if (fi) {
      struct fdkey dfdk = sfdk;
      dfdk.fd = dstfd;
      fi_tab.update(&dfdk, fi);
   }
}

static inline void
move_fi(int srcfd, int dstfd, int pid) {
   struct fdkey sfdk = {pid, srcfd};
   struct fileinfo* fi = fi_tab.lookup(&sfdk);
   if (fi) {
      struct fdkey dfdk = sfdk;
      dfdk.fd = dstfd;
      fi_tab.update(&dfdk, fi);
      fi_tab.delete(&sfdk);
   }
}

static inline void
delete_fi(int fd, int pid) {
   struct fdkey fdk = {pid, fd};
   fi_tab.delete(&fdk);
}

#ifdef FILTER_REP_OPEN
/****************************************************************************** 
 * Some objects are repeatedly used by the *very same* process. Examples: a
 * browser repeatedly accessing a web site, a server repeatedly used by the
 * same client, a temp file written and then read later by a process, etc. In
 * these cases, we can perform dependency reduction across these "sessions:"
 *
 *   (a) suppress repeated opens, just reporting the first one, and
 *   (b) treating the reads/writes across these sessions as if they happened
 *       in a single session. This allows for more aggressive reduction
 *
 * To support this, we cache fileinfo after a process closes an fd. If the same
 * process reopens this object, we reuse the cached fileinfo instead of newly
 * creating it. As a result, information such as the last version read or
 * written by the subject can be used to suppress even the very first read/write
 * in a new session. The dependency state therefore continues across sessions,
 * allowing more read/writes to be suppressed. For this to work, fileinfo
 * should be stashed
 * away somewhere. We can use another LRU table for this, but that table will
 * contain fileinfo of *every* closed file descriptor. Since re-opens of fds are
 * rare, and single use is common, this table will quickly fill up, and
 * candidates for reuse will likely get evicted. So we rely on two caches:
 *  
 *   -- fi_temp_cache is used to store fileinfo for closed fds. This cache is
 *      subject overruns and evictions, so we may miss opportunities for the
 *      the first reuse of the file by a process.
 *
 *   -- if a fileinfo is reopened, then it is marked. If it is closed for a 
 *      second time, it is moved to fi_reuse_cache. Since this cache contains
 *      only objects that were reopened by a process, entries in this cache
 *      are unlikely to get evicted. 
 *
 *   -- during the time fileinfo is in these caches, the object referenced by
 *      them maybe evicted from obj_tab. So, we save a copy in a second table
 *      called fi_temp_tab. (Although we prepared for the ObjInfo to be deleted,
 *      it is often the case that it is still in obj_tab. If so, we reuse it
 *      from there and simply delete the copy in fi_temp_tab. But in the rare
 *      case where it is no longer in the obj_tab, we delete from the temp_tab
 *      and reinsert it there. Note that at this point, the ObjInfo should be
 *      reset, requiring the reinitialization of many fields.
 *
 * Note that fi_temp_cache cannot be organized using fd numbers because there is
 * no relationship between fds used across reopens. So, the caches are keyed by
 * SidOid, i.e., the combination of the subject's pid and the object id. (To
 * cope with reuse of pid's, we also compare the timestamps on SubjInfo with
 * those on fileinfo --- a reuse would be characterized by the SubjInfo's
 * timestamp being later than that of fileinfo. These timestamps are incremented
 * once every ~1 minute, which is OK since pid reuse don't happen for 4M new
 * processes. We can catch reuse upto 32K minutes (about 0.8 months) --- long
 * enough that LRU should have got rid of the stale entries by then. )
 *
 * Race conditions are possible but unlikely because the caches are organized by
 * pid. In particular, a race is possible if multiple threads of the same
 * process are simultaneously reopening a file that was previously opened by the
 * subject; or one thread is trying to close and another trying to reopen. Not
 * only does this seem unlikely, it is also the case that the cache contents
 * don't get updated. For all these races, we ignore the possibility of races,
 * at least for now.
 ******************************************************************************* 
 * We did investigate an alternate design that uses (a) a two level maps fdkey
 * -> (object, subjid) -> fileinfo, and (b) used a single cache fileinfos. For a
 * few reasons, this design did not work satisfactorily, so it was abandoned. A
 * copy of this logic can be found in the file called logreduce_branch.c
 ******************************************************************************/

BPF_TABLE("lru_hash", SidOid, struct fileinfo, fi_temp_cache, TEMP_CACHE_SZ); 
BPF_TABLE("lru_hash", SidOid, struct fileinfo, fi_reuse_cache, FDI_REUSE_SZ);
BPF_TABLE("lru_hash", ObjId, struct ObjInfo, fi_temp_tab, TEMP_CACHE_SZ);

#endif

#ifdef FILTER_REP_RDWR
static inline int
lookup_cached_fi(int fd, ObjId oid, int pid, struct SubjInfo* si, bool for_rdwr) {
#ifdef FILTER_REP_OPEN
   SidOid key = mkSidOid(pid, oid);
   // First try the reuse cache
   struct fileinfo* fi = fi_reuse_cache.lookup(&key);
   if (fi) {
      if (fi->oid == oid) { // Right object
         u16 subjstart = subj_tseq(*si);
         u16 fistart = ts_to_tseq(last_op_time(*fi));
         if (fistart - subjstart < 0x8000) { 
            // valid fi: subj started first. Move it from the cache to fi_tab.
            update_fi(fd, fi, pid, 1);
            fi_reuse_cache.delete(&key);
            if (!for_rdwr)
               file_reuse_succ();
            return 1;
         }
         else {
            // fileinfo in the cache is stale, delete it.
            fi_reuse_cache.delete(&key);
            file_reuse_stale();
         }
      }
      else sidoid_collision();
   }
 
   // Didn't find in the reuse cache, so try the temp cache     
   fi = fi_temp_cache.lookup(&key);
   if (fi) {
      if (fi->oid == oid) { // Right object
         u16 subjstart = subj_tseq(*si);
         u16 fistart = ts_to_tseq(last_op_time(*fi));
         if (fistart - subjstart < 0x8000) { // valid fi: subj started first
            set_cached(*fi); // Mark so it will be put in reuse_cache in future.
            struct ObjInfo *oi = obj_tab.lookup(&fi->oid);
            if (!oi) {
               // Object deleted from obj_tab because no process has it open.
               // We lookup in the temp tab and if present, move to obj_tab.
               // Since this will be a new reference to the object, the
               // ref count should be reset to 1.
               // @@@@@ But this is broken! The temp_tab will have stale values
               // @@@@@ for object version, so is unsound to use. Should examine
               // @@@@@ the impact of this, and then remove temp_tab altogether:
               // it seems there's no way to ensure correct info in temp_tab.
               oi = fi_temp_tab.lookup(&fi->oid);
               if (oi) {
                  reset_refct(*oi);
                  obj_tab.insert(&fi->oid, oi);
                  fi_temp_tab.delete(&fi->oid);
               }
            }
            else link_oi(oi);
            if (!oi) {
               deleted_oi_tmp_cache();
               init_oi(fi->oid);
            }
            // Move fileinfo from temp_cache to fi_tab.
            update_fi(fd, fi, pid, 1);
            fi_temp_cache.delete(&key);
            if (!for_rdwr)
               file_reuse_succ();
            return 1;
         }
         else {
            // fileinfo in the cache is stale, delete it.
            fi_temp_cache.delete(&key);
            file_reuse_stale();
         }
      }
      else sidoid_collision();
   }
   if (!for_rdwr)
      file_reuse_fail();
#endif
   return 0;
}
#endif

// Some files are empty to start with, i.e., !has_unread_data. If so, we can
// initlialize fd so that the current version has already been read. Otherwise,
// we set the version in the fi to be one before the object's version.
static inline int
init_fi(int fd, ObjId oid, int pid, int has_unread_data, bool for_rdwr) {
   int rv = 0;
   struct fileinfo fi;
#ifdef FILTER_REP_RDWR
   struct SubjInfo* si = lookup_or_init_si(pid);
   if (si) {
      if (per_thread_fi(*si)) // If per_thread_fi is set then maintain fd
         pid = gettid();      // information per task, not per task group
      if (!(rv=lookup_cached_fi(fd, oid, pid, si, for_rdwr))) {
         fi_init(&fi, oid, bpf_ktime_get_ns(),
                 getobjver(oid, 1, 0)-has_unread_data, subjver(*si)-1);
         update_fi(fd, &fi, pid, 0);
      }
   }
#else
   fi_init(&fi, oid, 0, 0, 0);
   update_fi(fd, &fi, pid, 0);
#endif
   return rv;
}

// init_fi should be called when creating a new fd, e.g., from open, connect,
// accept. In other contexts, we are looking up an existing fi, but we should
// call lookup_or_init because this fi may have been evicted. If so, we need
// to recompute the id for this fd and then reinitilize fi.
static inline struct fileinfo*
lookup_or_init_fi(int fd, int pid) {
   struct fileinfo *rv = lookup_fi(fd, pid);
   if (!rv) {
      deleted_fi();
      ObjId oid = fdtoid(fd, 0);
      init_fi(fd, oid, pid, 1, true);
      rv = lookup_fi(fd, pid);
      if (!rv)
         fi_hard_fail();
   }
   return rv;
}

static inline ObjId
lookup_fdtooi(int fd, int pid) {
   struct fileinfo *rv = lookup_fi(fd, pid);
   if (!rv)
      // We call this from proc(), which is invoked before writing out syscall
      // data. The fi in question must have been accessed just now, so this
      // fail is unlikely. In any case, the correct behavior is to recompute
      // the id from fd and return it.      
      return fdtoid(fd, 0);
   else return rv->oid;
}

// cleanup is called from close: since the fd is closed, we should remove
// the fi from fi_tab. (This info will will be stashed in the caches as needed.)
// When data reduction features are in effect, the last read may not have been
// reported so there may be unreported bytes read or written. This is returned
// to the caller so it can report them to the user level as additional 
// "argument" for close. 
// @@@@ But this is broken when repeated opens are suppressed, as we suppress
// @@@@ close in this case. An alternative is to report a read/write instead,
// @@@@ but we don't do this for three reasons: (a) it seems to run counter to
// @@@@ the goals of data reduction, (b) the read/write will be a "manufactured"
// @@@@ one, as it does not match the time of an actual read/write, and (c) if
// @@@@ new dependency based reduction is in play, number of bytes read/written
// @@@@ seem not critical, and hence can be skipped.

static inline void
cleanup_fi(int fd, int pid, long *unrep_read, long *unrep_write) {
   struct fileinfo* fi = lookup_fi(fd, pid);
   if (fi) {
#ifdef FILTER_REP_RDWR
      if (unrep_read) *unrep_read = bytes_unrep(fi->rdbytes);
      if (unrep_write) *unrep_write = bytes_unrep(fi->wrbytes);

#ifdef FILTER_REP_OPEN
      SidOid po = mkSidOid(pid, fi->oid);
      if (is_cached(*fi)) {
         fi_reuse_cache.insert(&po, fi);
         return; // @@@@!!!! Seems wrong NOT to call delete_fi
      }
      else {
         fi_temp_cache.insert(&po, fi);
         struct ObjInfo oi = unlink_oi(fi->oid);
         if (refcount(oi) < MAX_REFCT)
            fi_temp_tab.insert(&fi->oid, &oi);
      }
#else
      unlink_oi(fi->oid);
#endif      
#endif 
      delete_fi(fd, pid);
   }
}
#endif 

#ifdef FILTER_REP_RDWR

/****************************************************************************** 
 ****************************************************************************** 
 * Helper functions to support suppression of repeated reads/writes from the
 * same fd. Most of these functions are just boolean functions, but we return an
 * integer value that partially captures the reason why a read or write is being
 * flagged as useful. This debug value flows through to the user level when
 * things are appropriately configured, and can be used for testing and
 * debugging. In this case, the code + 777700000 is returned as the number of
 * bytes read. Use of 7777 is so as to stand out in the output. Note that this
 * info can be returned for those read/writes that are NOT suppressed.
 *****************************************************************************/

static inline int
enough_ver_diff(u32 srcver, u32 dstver) {
   u32 verdiff = srcver - dstver;
   // If srcver or dstver or both are random --- this is what happens if
   // objinfo or subjinfo is evicted and recreated --- the result is still
   // a positive number that is most likely above the threshold below. Thus,
   // these evicted cases (and many other errors), with very high probability,
   // won't compromise soundness.

   return verdiff >= 1;
}

static inline int
fi_is_newdep(struct fileinfo *fi, u8 is_read, struct SubjInfo* si) {
#ifndef FILTER_DEP
   return 0;
#else
   int rv = 1;
   if (si) {
      if (is_read) {
         struct ObjInfo* oi = lookup_or_init_oi(fi->oid, 0, 1);
         if (oi) {
            if (enough_ver_diff(objver(*oi), fi->last_read))
               rv = 1;
            else rv = 0;
         }
      }
      else if (enough_ver_diff(subjver(*si), fi->last_written))
         rv = 4;
      else rv = 0;
   }
   return rv;
#endif
}

static inline void
fi_add_rdwr_bytes(u32* bytes, u32 nb) {
   u32 unreported = bytes_unrep(*bytes) + nb;
   u32 reported = bytes_rep(*bytes);
   *bytes = rdwrbytes(reported, unreported);
}

static inline u64
fi_upd_rdwr(u32* bytes, u32 nb, int newdep) {
   u64 rv = bytes_unrep(*bytes) + nb;
   *bytes = rdwrbytes(0, 0);
   return rv;
}

static inline u64
fi_do_rdwr(struct fileinfo *fi, u8 is_read, u64 nb, u64 ts,
           int newdep, struct SubjInfo* si) {
   u64 rv=0;
   if (is_read)
      rv = fi_upd_rdwr(&fi->rdbytes, nb, newdep);
   else rv = fi_upd_rdwr(&fi->wrbytes, nb, newdep);
   upd_last_time(*fi, ts);

#ifdef FILTER_DEP
   if (newdep) {
      struct ObjInfo* oi = obj_tab.lookup(&fi->oid);
      if (oi) {
         if (is_read) {
            fi->last_read = (u32)objver(*oi);
            inc_subjver(*si);
         }
         else {
            fi->last_written = subjver(*si);
            bool update_ver = true;
#ifdef NO_REMOTE_VER
            update_ver = !is_remote(fi->oid);
#endif
            if(update_ver){
               inc_objver(*oi);
            }
      }
   }
   }
#endif

   return ++rv; // Add one so it will never be zero
}

static inline u64
useful_rdwr(int fd, u64 nb, u8 is_read, u64 ts, int pid) {
   u64 rv=0; int newdep=0;
   // We may pass lots of time without logging any syscall because they are
   // all redundant. During this time, syscalls already in buf are delayed 
   // indefinitely from being received. So, occasionally check_xmit them.
//#ifdef FLUSH_IN_RDWR
   if ((ts & 0x700) == 0) { 
      // Should hold for 1/8th of the calls; or, for 0.25us every 2us
      struct buf* b = get_cache(ts);
      if (b) {
         if (cached_toolong(b->idx, b->start_ts, ts)
#ifndef FULL_TIME
              || (MS_BITS(b->start_ts) != MS_BITS(ts))
#endif
         )
         check_xmit1(b, &b->idx, ts, 1, 0, XMIT_TIME);
         unlock_cache(b);
      }
   }
//#endif
   struct SubjInfo* si = lookup_or_init_si(pid);
   if (!si) 
      mystat.atomic_increment(SUBJINFO_DELETED_RDWR);
   if ((si) && per_thread_fi(*si)) 
      pid = gettid();
   struct fileinfo* fi = lookup_or_init_fi(fd, pid);
   if (si && fi) {
      profile_fd(fd, nthreads(*si));
#ifdef FILTER_DEP
      if ((rv = newdep = fi_is_newdep(fi, is_read, si)))
         ;
#else
      rv = 31;
#endif

      if (rv)  {
#ifdef FILTER_REASON
         rv += 777700001;
#else
         rv = 
#endif
            fi_do_rdwr(fi, is_read, nb, ts, newdep, si);
         rdwr_recorded();
      }
      else {
         rdwr_suppressed();
         if (is_read)
            fi_add_rdwr_bytes(&fi->rdbytes, nb);
         else fi_add_rdwr_bytes(&fi->wrbytes, nb);
      }
      return rv;
   }
#ifdef FILTER_REASON
   return 7777001 + 8;
#else
   return nb+1; // Our convention is to return 1+# of bytes 
#endif
}
#endif

#ifdef ID_NOT_FD
static inline u64
proc(long fd) {
   u64 rv = fd;
   if (fd >= 0) {
      int pid = getpid();
      // Since most processes tend to be single-threaded or follow the pthread 
      // model where fds are shared across threads, we use the pid to store the 
      // fd to oi lookup. This avoids having to additionally store SubjInfo for 
      // using id.
#ifdef FILTER_REP_RDWR
      struct SubjInfo* si = lookup_or_init_si(pid);
      if ((si) && per_thread_fi(*si)) 
         pid = gettid();
#endif
      ObjId oid =  lookup_fdtooi(fd, pid);
      if (oid)
         rv = oid;
   }
   return rv;
}

#else
#define proc(x) x
#endif

/*****************************************************************************
 * END OF DATA REDUCTION RELATED FUNCTIONS.
 *****************************************************************************
 * From here on, we define functions that are directly used by syscall handlers.
 * Basically, logic that will be used in multiple syscall handlers is factored
 * into functions with a similar name, such as store_open_args, log_open_exit,
 * pipe_enter, pipe_exit, etc. These functions, in turn, use another level of
 * helpers related to data reduction, e.g., init_file_fi and init_pipe_fi.
 ****************************************************************************/

static inline int
init_file_fi(int fd, ObjId* data, int dlen, int pid, int has_unread) {
   // dlen should be 8 if we don't want file modification time. If dlen == 12
   // then file modification time (32-bits, seconds) is included.
   int rv = 0;
   u64 oid;
   int *mtime=NULL;
#ifdef USE_MTIME
   if (dlen == 12)
      mtime = &data[2];
#endif

#if defined(ID_NOT_FD) || defined(FILTER_REP_RDWR)
   oid = fdtoid(fd, NULL);
   *(u64*)data = oid;
   rv = init_fi(fd, oid, pid, has_unread, false);
#endif
   return rv;
}

static inline void
init_pipe_fi(int fd1, int fd2, ObjId* data, int pid) {
#if defined(ID_NOT_FD) || defined(FILTER_REP_RDWR)
   u64 oid = fdtoid(fd1, NULL);
   *data = oid;
   init_fi(fd1, oid, pid, 0, false);
   init_fi(fd2, oid, pid, 0, false);
#endif
}

static inline void
store_open_args(const char* fn, int at_fd, int flags, int mode) {
   int wt = (flags & (O_APPEND | O_WRONLY | O_RDWR))? WT_OPENWR : WT_OPENRD;
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= wt)
      arg3_record((long)fn, at_fd, ((u64)mode << 32) | flags, gettid());
}

// @@@@ We get too many arg lookup fails for openat (~10%) --- most noticeable
// @@@@ on a short run with firefox on nytimes or washington post. This error is
// @@@@ not seen on longer runs, presumably because the number of opens falls
// @@@@ below 0.2% of syscalls (the threshold for flagging this err) by then.
// @@@@ (Interestingly, firefox causes these errors but chrome doesn't.)
static inline void
log_open_exit(void *ctx, int sc, long ret) {
   char *fn;
   long at_fd;
   long md_flags;
   int useful=1;
   int pid = getpid();

   ObjId data=0;
   if (arg3_retrieve_and_delete(ctx, (long*)&fn, &at_fd, &md_flags, gettid(), sc)) {
      if (!is_err(ret)) {
         int may_read = !(md_flags & O_WRONLY);   // We MUST test this way since
         int has_no_data = (md_flags & O_EXCL) || // O_RDONLY = 0.
            ((md_flags & (O_WRONLY|O_RDWR)) && (md_flags & O_TRUNC));
         useful = !init_file_fi(ret, &data, 8, pid, 
                                may_read && !has_no_data);
      }
#ifndef REPORT_OPEN_ERRS
      else return;
#endif

      if (!useful) {
#if (PRINTK_LOG_LEVEL > 4)
         bpf_trace_printk(" open reused: pid=%d, file=%s", pid, fn);
#endif
         return;
      }

      int wt = (md_flags & (O_APPEND|O_WRONLY|O_RDWR))? WT_OPENWR : WT_OPENRD;
      log_sc_str_long5(ctx, sc, OPEN_EX, wt, fn, md_flags, at_fd, 
                       ret, proc(at_fd), 
#ifdef ID_NOT_FD
                       data);
#else
      ret);
#endif
   }
}

/****************************************************************************** 
 ******************************************************************************
 * pipe and socketpair take an array[2] as argument and fill them with fds.   *
 * We need to store the address of this array at the entry in a map. This map *
 * needs to be global because the return can go to a different CPU. On the    *
 * exit event, we need to read at this cached address and retrieve the fds.   *
 * We wrap this extra functionality into two helper functions pipe_enter and  *
 * that are used for pipe, pipe2 and socketpair.                              *
 *****************************************************************************/
static inline void
pipe_enter(int* fds) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_PIPE) {
      arg_record((u64)fds, gettid());
   }
}

static inline void
pipe_exit(void *ctx, int sc, char scnm, long ret) {
   ObjId oid=0;
   int err = is_err(ret);
   int* fdaddr;
   int tid, pid;
   gettidpid(&tid, &pid);

   if (arg_retrieve_and_delete(ctx, (u64*)&fdaddr, tid, sc)) {
      if (!should_log_result(ret))
         return;
      long fds;
      if (!err) {
         if (bpf_probe_read(&fds, 8, fdaddr)) {
            err = 1;
            pipe_read_data_err();
         }
         else ret = fds;
      }

      if (!err) 
         init_pipe_fi(ret&0xffffffff, (int)(ret>>32), &oid, pid);

      log_sc_long1(ctx, sc, scnm, WT_PIPE, ret); 
      // @@@@ Broken when IDs rather than FDs are used. But this is moot
      // since we disable logging of pipe syscall in ID mode.
   }
}

/****************************************************************************** 
 ******************************************************************************
 * Now we are onto the main task: writing the handlers for each system call   *
 * entry and exit. @@@@ TODO: investigate:                                    *
 *                                                                            *
 *   (a) additional tracepoints and/or LSM hooks that can be helpful to track *
 *                                                                            *
 *   (b) or, these points may be more convenient because they operate on data *
 *       that is already in kernel space, and is hence less prone to errors   *
 *       such as pagefaults, or race conditions.                              *
 *                                                                            *
 * We start with functions for opening a file. We record a open as an openat, *
 * adding AT_FDCWD as an extra argument                                       *
 *****************************************************************************/
#ifdef LOG_OPEN
TRACEPOINT_PROBE(syscalls, sys_enter_open) {
   store_open_args(args->filename, AT_FDCWD, args->flags, args->mode);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_open) {
   log_open_exit(args, args->__syscall_nr, args->ret);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_openat) {
   store_open_args(args->filename, (int)args->dfd, args->flags, args->mode);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_openat) {
   log_open_exit(args, args->__syscall_nr, args->ret);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_creat) {
   store_open_args(args->pathname,AT_FDCWD,O_CREAT|O_WRONLY|O_TRUNC,args->mode);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_creat) {
   log_open_exit(args, args->__syscall_nr, args->ret);
   return 0;
}

///////////////////////////////////////////////////////////////////////////
// Truncate is rare enough that we omit repeated read/write optimizations. 
// We also omit oids because our current oid computation requires fds.
TRACEPOINT_PROBE(syscalls, sys_enter_truncate) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_TRUNC) 
      arg3_record((long)args->path, (long)args->length, 0, gettid());
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_truncate) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_TRUNC) {
      char* path;
      long length;
      long l3;
      if (arg3_retrieve_and_delete(args, (long*)(&path), &length, &l3, gettid(), 
                                   args->__syscall_nr) &&
          should_log_result(args->ret))
         log_sc_str_long2(args, args->__syscall_nr, TRUNC_EX, WT_TRUNC,
                          path, length, args->ret);
   }
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_ftruncate) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_TRUNC)
      arg3_record(args->__syscall_nr, args->fd, args->length, gettid());
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_ftruncate) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   long fd;
   long length, _ign;
   if (ll && ll->log_wt <= WT_TRUNC
          && arg3_retrieve_and_delete(args, &_ign, &fd, &length, gettid(), 
                                      args->__syscall_nr) &&
          should_log_result(args->ret))
      log_sc_long3(args, args->__syscall_nr, FTRUNC_EX, WT_TRUNC, 
                   proc(fd), length, (fd << 1) | (args->ret & 0x1));
   return 0;
}
#endif

TRACEPOINT_PROBE(syscalls, sys_enter_close) {
   long unreported_read=0, unreported_write=0;
#if defined(ID_NOT_FD) || defined(FILTER_REP_RDWR)
   cleanup_fi(args->fd, getpid(), &unreported_read, &unreported_write);
#endif

// @@@@ If unreported read, (and/or write) submit a read (and/or write) event

#ifdef LOG_CLOSE
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_CLOSE) 
      log_sc_long3(args, args->__syscall_nr, CLOSE_EN, WT_CLOSE, (int)args->fd, 
                  unreported_read, unreported_write);
#endif
   return 0;
}

// Nothing is lost by leaving out this.
/*
#ifdef LOG_CLOSE  
#ifdef LOG_CLOSE_EXIT
TRACEPOINT_PROBE(syscalls, sys_exit_close) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_CLOSE_EX)
      log_sc_exit(args->__syscall_nr, CLOSE_EX, args->ret);
   return 0;
}
#endif
#endif
*/

/****************************************************************************** 
 ******************************************************************************
 * Now we are onto a bunch of functions that change the meaning of file       *
 * descriptors, such as dup. Also included in this group is fcntl, which can  *
 * be used in place of dup. Because fcntl can be very frequent, we only track *
 * fcntl calls with the DUP operation code. The rest are ignored.             *
 *****************************************************************************/
#ifdef LOG_DUP
static inline void
dup_entry(int fd) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_DUP)
      arg_record(fd, gettid());
}

static inline void
dup_exit(void *ctx, int sc, char scnm, int scwt, u64 ret, int errsc) {
   long in_fd;
   int tid, pid;
   gettidpid(&tid, &pid);
   if (arg_retrieve_and_delete(ctx, (u64*)&in_fd, tid, errsc)) {
      int newfd = ret;
      if (!should_log_result(newfd))
         return;
#ifdef FILTER_REP_RDWR
      if (!is_err(newfd)) {
         if (scnm == DUP_EX)
            copy_fi(in_fd, newfd, pid);
         else move_fi(in_fd, newfd, pid);
      }
#endif
      log_sc_long2(ctx, sc, scnm, scwt, in_fd, newfd);
   }
}

TRACEPOINT_PROBE(syscalls, sys_enter_dup) {
   dup_entry(args->fildes);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_dup) {
   dup_exit(args, args->__syscall_nr, DUP_EX, WT_DUP,args->ret, args->__syscall_nr);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_dup2) {
   dup_entry(args->oldfd);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_dup2) {
   dup_exit(args, args->__syscall_nr, DUP2_EX, WT_DUP, args->ret, args->__syscall_nr);
   return 0;
}

// We will record dup2 and dup3 as dup2, ignoring the flag argument of dup3.
TRACEPOINT_PROBE(syscalls, sys_enter_dup3) {
   dup_entry(args->oldfd);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_dup3) {
   dup_exit(args, args->__syscall_nr, DUP2_EX, WT_DUP, args->ret, args->__syscall_nr);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_fcntl) { // Log only if it is DUP operation
   u64 cmd = args->cmd;
   if (cmd == F_DUPFD || cmd == F_DUPFD_CLOEXEC)
      dup_entry(args->fd);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_fcntl) {
   dup_exit(args, args->__syscall_nr, DUP_EX, WT_DUP, args->ret, 600);
   return 0;
}
#endif

#ifdef LOG_PIPE
TRACEPOINT_PROBE(syscalls, sys_enter_pipe) {
   pipe_enter(args->fildes);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_pipe) {
   pipe_exit(args, args->__syscall_nr, PIPE_EX, args->ret);
   return 0;
}

//@@@@ Protocol info is not being sent. fix.
TRACEPOINT_PROBE(syscalls, sys_enter_socketpair) {
   pipe_enter(args->usockvec);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_socketpair) {
   pipe_exit(args, args->__syscall_nr, SOCKPAIR_EX, args->ret);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_pipe2) {
   pipe_enter(args->fildes);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_pipe2) {
   pipe_exit(args, args->__syscall_nr, PIPE_EX, args->ret);
   return 0;
}

/* Disable: no good reason to support, plus it is not tested through
TRACEPOINT_PROBE(syscalls, sys_enter_socket) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_SOCKET)
      log_sc_long3(args->__syscall_nr, SOCKET_EN, WT_SOCKET, args->family, 
        args->type, args->protocol);
   return 0;
}
*/
#endif

/****************************************************************************** 
 ******************************************************************************
 * Next are several network-related opertions. Many of them need to obtain    *
 * the socket address of the peer. As before, we use a hash map to record the *
 * address of the sockaddr structure, and then read from this location at the *
 * system call exit. A helper function store_saddr is used at the entry, and  *
 * log_sc_with_saddr at the exit. These helpers are reused across several     *
 * network-related system calls such as recvfrom, accept, getpeername, etc.   *
 *****************************************************************************/
static inline void
store_saddr_arg(int scwt, struct sockaddr* saddr, int* slen, long fd) {
  int z = 0;
  struct log_lv *ll = log_level.lookup(&z);
  if (ll && ll->log_wt <= scwt)
     arg3_record((long)saddr, (long)slen, fd, gettid());
}

static inline void
log_sc_exit_with_saddr(void *ctx, int sc, char scnm, int scwt, long ret,
                       int flag, int errsc) {
   // flag=1 means accept, flag=0 means getpeername or recvfrom
   ObjId oid=0;
   void* saddr;
   long alen;
   long fd;
   int slen=0;
   int useful=1;
   int tid = gettid();
   if (arg3_retrieve_and_delete(ctx, (long*)&saddr, (long*)&alen, &fd, tid, errsc)) {
      // For syscalls that reach here, it is OK if we don't log error returns
      if (!is_err(ret)) {
         if (flag) {
#if defined(ID_NOT_FD) || defined(FILTER_REP_RDWR)
            oid = fdtoid(ret, 0);
            useful = !init_fi(ret, oid, getpid(), 1, false);
#if (PRINTK_LOG_LEVEL > 4)
            if (!useful)
               bpf_trace_printk("accept reused: pid=%d, oid=%lx", getpid(), oid);
#endif
#endif
         }
         if (useful) {
            if (saddr && alen) {
               if (bpf_probe_read((void*)&slen, 4, (void*)alen)) {
                  saddr_read_data_err();
                  slen = 0;
               }
            }

            if (log_sc_data_long3(ctx, sc, scnm, scwt, saddr, slen, fd, ret,
#ifdef ID_NOT_FD
                                    oid))
#else
                                    fd))
#endif
               saddr_data_err();
         }
      }
#ifdef REPORT_OPEN_ERRS
      else {
         slen = 0;
         log_sc_data_long3(ctx, sc, scnm, scwt, saddr, slen, fd, ret, 0);
      }
#endif
   }
}

#ifdef LOG_NET_OPEN
TRACEPOINT_PROBE(syscalls, sys_enter_accept) {
   store_saddr_arg(WT_ACCEPT, args->upeer_sockaddr, args->upeer_addrlen, 
                   args->fd);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_accept) {
   int sc = args->__syscall_nr;
   log_sc_exit_with_saddr(args, sc, ACCEPT_EX, WT_ACCEPT, args->ret, 1, sc);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_accept4) {
   store_saddr_arg(WT_ACCEPT, args->upeer_sockaddr, args->upeer_addrlen, 
                   args->fd);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_accept4) {
   int sc = args->__syscall_nr;
   log_sc_exit_with_saddr(args, sc, ACCEPT_EX, WT_ACCEPT, args->ret, 1, sc);
   return 0;
}

// We don't log socket, but do cleanup the returned fd.
TRACEPOINT_PROBE(syscalls, sys_exit_socket) {
#if defined(ID_NOT_FD) || defined(FILTER_REP_RDWR)
   cleanup_fi(args->ret, getpid(), 0, 0);
#endif
   return 0;
}

/****************************************************************************** 
 ******************************************************************************
 * Connect, bind and sendto are similar to the above functions with one       *
 * difference: aockaddr is already known, and is not returned by the syscall. *
 *****************************************************************************/

TRACEPOINT_PROBE(syscalls, sys_enter_connect) {
   int fd = (int)args->fd;
   arg3_record((long)args->uservaddr, (long)args->addrlen, fd, gettid());
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_connect) {
   void* saddr;
   long addrlen;
   long fd;
   int useful=1;
   if (arg3_retrieve_and_delete(args, (long*)&saddr, &addrlen, &fd, gettid(), 
                                args->__syscall_nr)) {
      ObjId id=fd; 
      if (!is_err(args->ret)) {
#if defined(ID_NOT_FD) || defined(FILTER_REP_RDWR)
         id = fdtoid(fd, 0);
         useful = !init_fi(fd, id, getpid(), 1, false);
#if (PRINTK_LOG_LEVEL >= 4)
         if (!useful)
            bpf_trace_printk("connect reused: pid=%d, fd=%d, oid=%lx", 
                             getpid(), fd, id);
         else bpf_trace_printk("connect new: pid=%d, fd=%d, oid=%lx", 
                               getpid(), fd, id);
#endif      
#endif
      }
      if (useful
#ifndef REPORT_OPEN_ERRS
          && !is_err(args->ret)
#endif
                                 ) {
         open_record_group();
         if (log_sc_data_long3(args, args->__syscall_nr, CONNECT_EX, WT_CONNECT,
                                 saddr, (int)addrlen, fd, id, args->ret))
            conn_data_err();
         close_record_group(args);
      }
   }
   return 0;
}

#ifndef LOG_REP_RDWR
TRACEPOINT_PROBE(syscalls, sys_enter_getpeername) {
   store_saddr_arg(WT_GETPEER, args->usockaddr, args->usockaddr_len, args->fd);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_getpeername) {
   int sc = args->__syscall_nr;
   log_sc_exit_with_saddr(args, sc, GETPEER_EX, WT_GETPEER, args->ret, 0, sc);
   return 0;
}
#endif

TRACEPOINT_PROBE(syscalls, sys_enter_bind) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_BIND)
      arg3_record((long)args->umyaddr, args->addrlen, args->fd, gettid());
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_bind) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   long umyaddr, addrlen, fd;
   if (ll && ll->log_wt <= WT_BIND)
      if (arg3_retrieve_and_delete(args, &umyaddr, &addrlen, &fd, gettid(), 
                                   args->__syscall_nr) &&
          should_log_result(args->ret))
      {
         open_record_group();
         if (log_sc_data_long2(args, args->__syscall_nr, BIND_EX, WT_BIND, 
                               (void*)umyaddr, addrlen, fd, args->ret))
                               // fd is not connected to anything so proc(fd)
            bind_data_err();   // is likely useless. Might as well send just fd.
         close_record_group(args);
      }
   return 0;
}
#endif

/****************************************************************************** 
 ******************************************************************************
 * Next are several system calls that are read-like. They are quite simple to *
 * handle, but do need the extra checks/calls for supporting repeated read    *
 * suppression optimization.                                                  *
 *****************************************************************************/
#ifdef LOG_READ
// We only record the fd and return value for all flavors of read. Other
// arguments, such as the write offset, are being ignored.

static inline void
read_entry(int fd) {
   int tid = gettid();
   if (getpid() == EAUDIT_PID) return;
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_READ)
         arg_record(fd, tid);
}

static inline void
read_entry1(void *addr, void* addr_len, int fd) {
   int tid = gettid();
   if (getpid() == EAUDIT_PID) return;
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_READ) {
      if (!addr || !addr_len)
         arg_record(fd, tid);
      else store_saddr_arg(WT_RECVFROM, addr, addr_len, fd);
   }
}

static inline void
log_read(void *ctx, int sc, int scnm, int fd, long ret) {
   if (is_err(ret)) {
#ifdef REPORT_RDWR_ERRS
      log_sc_long3(ctx, sc, scnm, WT_READ, fd, proc(fd), ret);
#endif
   }
   else {
#ifdef FILTER_REP_RDWR
      u64 ts = bpf_ktime_get_ns();
      ret = useful_rdwr(fd, ret, 1, ts, getpid());
      if (ret-- > 0)
#endif
         log_sc_long3(ctx, sc, scnm, WT_READ, fd, proc(fd), ret);
   }
}

static inline int
read_exit(void *ctx, int sc, int scnm, long ret, int errsc) {
   long fd; 
   int tid = gettid();
   int success = arg_retrieve_and_delete(ctx, (u64*)&fd, tid, errsc);
   
   if (success) {
      log_read(ctx, sc, scnm, fd, ret);
   }
      
   return success;
}

static inline void
read_exit1(void *ctx, int sc, int scnm, int scwt, long ret) {
   if (!read_exit(ctx, sc, READ_EX, ret, 600)) // suppress errmsg if arg not found
      log_sc_exit_with_saddr(ctx, sc, scnm, scwt, ret, 0, sc);
}

TRACEPOINT_PROBE(syscalls, sys_enter_read) {
   read_entry(args->fd);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_readv) {
   read_entry(args->fd);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_recvmsg) {
   read_entry(args->fd);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_recvmmsg) {
   read_entry(args->fd);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_pread64) {
   read_entry(args->fd);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_preadv) {
   read_entry(args->fd);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_preadv2) {
   read_entry(args->fd);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_recvfrom) {
   read_entry1(args->addr, args->addr_len, args->fd);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_read) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_READEX)
      read_exit(args, args->__syscall_nr, READ_EX, args->ret, args->__syscall_nr);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_readv) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_READEX)
      read_exit(args, args->__syscall_nr, READ_EX, args->ret, args->__syscall_nr);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_recvmsg) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_READEX)
      read_exit(args, args->__syscall_nr, READ_EX, args->ret, args->__syscall_nr);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_recvmmsg) {
   read_exit(args, args->__syscall_nr, READ_EX, args->ret, args->__syscall_nr);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_pread64) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_READEX)
      read_exit(args, args->__syscall_nr, READ_EX, args->ret, args->__syscall_nr);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_preadv) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_READEX)
      read_exit(args, args->__syscall_nr, READ_EX, args->ret, args->__syscall_nr);
   return 0; 
}

TRACEPOINT_PROBE(syscalls, sys_exit_preadv2) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_READEX)
      read_exit(args, args->__syscall_nr, READ_EX, args->ret, args->__syscall_nr);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_recvfrom) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_READEX)
      read_exit1(args, args->__syscall_nr, RECVFROM_EX, WT_RECVFROM, args->ret);
   return 0;
}

#endif

/****************************************************************************** 
 ******************************************************************************
 * Next are several system calls that are write-like, and their handling is   *
 * very similar to that of reads.                                             *
 *****************************************************************************/
#ifdef LOG_WRITE
// We only record the fd and return value for all flavors of read. Other
// arguments, such as the write offset, are being ignored.

static inline void
write_entry(int fd) {
   int tid = gettid();
   if (getpid() == EAUDIT_PID) return;
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_WRITE)
      arg_record(fd, tid);
}

static inline void
write_entry1(void* addr, int len, int fd) {
   int tid = gettid();
   if (getpid() == EAUDIT_PID) return;
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_WRITE) {
      if (!addr || !len) 
         arg_record(fd, tid);
      else arg3_record((long)addr, len, fd, tid);
   }
}

static inline void
log_write(void *ctx, int sc, int scnm, int fd, long ret) {
   if (is_err(ret)) {
#ifdef REPORT_RDWR_ERRS
      log_sc_long3(ctx, sc, scnm, WT_WRITE, fd, proc(fd), ret);
#endif
   }
   else {
#ifdef FILTER_REP_RDWR
      u64 ts = bpf_ktime_get_ns();
      ret = useful_rdwr(fd, ret, 0, ts, getpid());
      if (ret-- > 0) 
#endif
         log_sc_long3(ctx, sc, scnm, WT_WRITE, fd, proc(fd), ret);
   }
}

static inline int
write_exit(void *ctx, int sc, int scnm, long ret, int errsc) {
   long fd; 
   int tid = gettid();
   int success = arg_retrieve_and_delete(ctx, (u64*)&fd, tid, errsc);
   if (success)
      log_write(ctx, sc, scnm, fd, ret);
   return success;
}

static inline void
write_exit1(void *ctx, int sc, int scnm, int scwt, long ret) {
   if (!write_exit(ctx, sc, WRITE_EX, ret, 600)) { // suppress errmsg if arg unfound
      // Control reaches here on sendto when the socket is not connected. 
      // It is unclear if dependency optimization is feasible here -- normally
      // we use it for connected sockets, and the peer info is somehow used
      // in deriving id. It may not be possible to derive that here, which 
      // would mean no dependency optimization. That's why we dont call 
      // exit_with_saddr here, instead reimplementing a subset of that function
      void* saddr;
      long addrlen;
      long fd;
      int tid = gettid();
      if (arg3_retrieve_and_delete(ctx, (long*)&saddr, &addrlen, &fd, tid, sc)
#ifndef REPORT_RDWR_ERRS
          && !is_err(ret)
#endif
                          ) {
         if (addrlen < 0) addrlen=0;
         open_record_group();
         if (log_sc_data_long2(ctx, sc, scnm, scwt, saddr, addrlen, fd, ret))
                   // fd is unconnected, similar to bind; so send fd, not id.
            sendto_data_err();
         close_record_group(ctx);
      }
   }
}

static inline void sendfile64_entry(int in_fd, int out_fd) {
  int tid = gettid();
  if (getpid() == EAUDIT_PID)
    return;
  int z = 0;
  struct log_lv *ll = log_level.lookup(&z);
  if (ll && ll->log_wt <= WT_SENDFILE64) {
    long all_fd = (((long)in_fd) << 32) + out_fd;
    arg_record(all_fd, tid);
  }
}

static inline int sendfile64_exit(void *ctx, int sc, int scnm, long ret) {
   u64 all_fd;
   int success = arg_retrieve_and_delete(ctx, &all_fd, gettid(), sc);
   if (success) {
      int in_fd = all_fd >> 32;
      int out_fd = all_fd & ((1l << 32) - 1);
      open_record_group();
      log_read(ctx, sc, READ_EX, in_fd, ret);
      log_write(ctx, sc, WRITE_EX, out_fd, ret);
      close_record_group(ctx);
   }
   return success;
}

TRACEPOINT_PROBE(syscalls, sys_enter_sendfile64) {
  sendfile64_entry(args->in_fd, args->out_fd);
  return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_sendfile64) {
  sendfile64_exit(args, args->__syscall_nr, READ_EX, args->ret);
  return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_copy_file_range) {
  sendfile64_entry(args->fd_in, args->fd_out);
  return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_copy_file_range) {
  sendfile64_exit(args, args->__syscall_nr, READ_EX, args->ret);
  return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_write) {
   write_entry(args->fd);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_writev) {
   write_entry(args->fd);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_sendmsg) {
   write_entry(args->fd);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_sendmmsg) {
   write_entry(args->fd);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_pwrite64) {
   write_entry(args->fd);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_pwritev) {
   write_entry(args->fd);
   return 0; // offset is not an important argument.
}

TRACEPOINT_PROBE(syscalls, sys_enter_pwritev2) {
   write_entry(args->fd);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_sendto) {
   write_entry1(args->addr, args->addr_len, args->fd);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_write) {
   write_exit(args, args->__syscall_nr, WRITE_EX, args->ret, args->__syscall_nr);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_writev) {
   write_exit(args, args->__syscall_nr, WRITE_EX, args->ret, args->__syscall_nr);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_sendmsg) {
   write_exit(args, args->__syscall_nr, WRITE_EX, args->ret, args->__syscall_nr);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_sendmmsg) {
   write_exit(args, args->__syscall_nr, WRITE_EX, args->ret, args->__syscall_nr);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_pwrite64) {
   write_exit(args, args->__syscall_nr, WRITE_EX, args->ret, args->__syscall_nr);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_pwritev) {
   write_exit(args, args->__syscall_nr, WRITE_EX, args->ret, args->__syscall_nr);
   return 0; 
}

TRACEPOINT_PROBE(syscalls, sys_exit_pwritev2) {
   write_exit(args, args->__syscall_nr, WRITE_EX, args->ret, args->__syscall_nr);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_sendto) {
   write_exit1(args, args->__syscall_nr, SENDTO_EX, WT_SENDTO, args->ret);
   return 0;
}
#endif

/****************************************************************************** 
 ******************************************************************************
 * Now, onto mmap and mprotect. Only file-backed mmaps are needed to capture  *
 * provenance, so we omit other types of mmaps, UNLESS they set execute perm. *
 * In this case, we record it even if it is not file-backed, since it may be  *
 * used to load or inject code. For mprotect, we only record them if they are *
 * being used for code loading, i.e., have exec perm set.                     *
 *****************************************************************************/
#ifdef LOG_MMAP
TRACEPOINT_PROBE(syscalls, sys_enter_mprotect) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   int wt;
   if (ll && ll->log_wt <= WT_MMAP) {
      // Normally, log only if security-relevant: execute permission
      int mmap_imp = (args->prot & PROT_EXEC);

      if (!mmap_imp
#ifdef LOG_MMAPALL 
          && ll->log_wt > WT_MMAPALL
#endif
      )
         return 0;

      long prot = args->prot;
      // encode protection bits the same was as file permissions
      prot = (((prot & PROT_READ) !=0) << 2) |
         (((prot & PROT_WRITE)!=0) << 1) |
         ((prot & PROT_EXEC) !=0);

      arg3_record(args->start, args->len, prot, gettid());
   }
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_mprotect) {
   long start, len, prot;
   if (arg3_retrieve_and_delete(args, &start, &len, &prot, gettid(), 600)
#ifndef REPORT_MMAP_ERRS
       && !is_err(args->ret)
#endif
                            ) {
      log_sc_long3(args, args->__syscall_nr, MPROTECT_EX, WT_MMAP,
                    start, len, (args->ret<<32) | prot);
   }
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_mmap) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_MMAP) {
      int file_backed = ((args->fd >= 0) && !(args->flags & MAP_ANONYMOUS));
      int exec_perm = (args->prot & PROT_EXEC);
      int mmap_imp = file_backed || exec_perm;

      if (!mmap_imp
#ifdef LOG_MMAPALL 
          && ll->log_wt > WT_MMAPALL
#endif
      )
         return 0;


      long prot = args->prot;
      // encode protection bits the same was as file permissions
      prot = (((prot & PROT_READ) !=0) << 2) |
         (((prot & PROT_WRITE)!=0) << 1) |
         ((prot & PROT_EXEC) !=0);
      long flags = args->flags; // Note: flags has int type

      flags = (flags << 32) | prot;
      long scwt = mmap_imp? WT_MMAP : WT_MMAPALL;
      arg5_record(scwt, args->addr, args->len, flags, args->fd, gettid());
   }
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_mmap) {
   int z = 0; 
   long addr, len, flags, scwt, fd;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_MMAP) {
      if (!arg5_retrieve_and_delete(args, &scwt,&addr,&len,&flags,&fd, gettid(), 600))
         return 0;
      log_sc_long5(args, args->__syscall_nr, MMAP_EX, scwt, proc((long)fd), 
                   addr, len, flags, args->ret);
      // @@@@ We are not sending the fd, only proc(fd). Leaving it that way since
      // @@@@ the chance of mmap on unobserved open is a very rare case.
   }
   return 0;
}
#endif

/****************************************************************************** 
 ******************************************************************************
 * Next are several file-name related syscalls such as link, unlink, symlink, *
 * rename, mkdir, and so on.                                                  *
 *****************************************************************************/

#ifdef LOG_FILENAME_OP
static inline void
log_unlink(void *ctx, int sc, long pathname, long fd, long ret) {
   if (!should_log_result(ret))
      return;
   log_sc_str_long3(ctx, sc, UNLINK_EX, WT_UNLINK, (char*)pathname, fd, proc(fd),
                   ret);
}

TRACEPOINT_PROBE(syscalls, sys_enter_unlink) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_UNLINK)
      arg3_record((long)args->pathname, AT_FDCWD, 0, gettid());
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_unlink) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   int sc = args->__syscall_nr;
   long pathname, fd, _ign;
   if (ll && ll->log_wt <= WT_UNLINK && 
         arg3_retrieve_and_delete(args, &pathname, &fd, &_ign, gettid(), sc))
      log_unlink(args, sc, pathname, fd, args->ret);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_unlinkat) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_UNLINK)
      arg3_record((long)args->pathname, args->dfd, 0, gettid());
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_unlinkat) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   int sc = args->__syscall_nr;
   long pathname, fd, _ign;
   if (ll && ll->log_wt <= WT_UNLINK && 
         arg3_retrieve_and_delete(args, &pathname, &fd, &_ign, gettid(), sc))
      log_unlink(args, sc, pathname, fd, args->ret);
   return 0;
}

static inline void
log_mkdir(void *ctx, int sc, long pathname, long fd, long mode, long ret) {
   if (!should_log_result(ret))
      return;
   log_sc_str_long3(ctx, sc, MKDIR_EX, WT_MKDIR, (char*)pathname, fd, proc(fd),
                    (mode << 32)|(ret&0xffffffff));
}

TRACEPOINT_PROBE(syscalls, sys_enter_mkdir) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_MKDIR)
      arg3_record((long)args->pathname, AT_FDCWD, args->mode, gettid());
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_mkdir) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   int sc = args->__syscall_nr;
   long pathname, fd, mode;
   if (ll && ll->log_wt <= WT_MKDIR && 
         arg3_retrieve_and_delete(args, &pathname, &fd, &mode, gettid(), sc))
      log_mkdir(args, sc, pathname, fd, mode, args->ret);
      
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_mkdirat) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_MKDIR)
      arg3_record((long)args->pathname, args->dfd, args->mode, gettid());
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_mkdirat) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   int sc = args->__syscall_nr;
   long pathname, fd, mode;
   if (ll && ll->log_wt <= WT_MKDIR && 
         arg3_retrieve_and_delete(args, &pathname, &fd, &mode, gettid(), sc))
      log_mkdir(args, sc, pathname, fd, mode, args->ret);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_rmdir) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_RMDIR)
      arg_record((long)args->pathname, gettid());
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_rmdir) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   int sc = args->__syscall_nr;
   u64 pathname;
   if (ll && ll->log_wt <= WT_RMDIR && 
         arg_retrieve_and_delete(args, &pathname, gettid(), sc) &&
         should_log_result(args->ret))
      log_sc_str_long1(args, sc, RMDIR_EX, WT_RMDIR, (char*)pathname, args->ret);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_chdir) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_CHDIR)
      arg_record((long)args->filename, gettid());
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_chdir) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   int sc = args->__syscall_nr;
   u64 filename;
   if (ll && ll->log_wt <= WT_CHDIR &&
         arg_retrieve_and_delete(args, &filename, gettid(), sc) &&
         should_log_result(args->ret))
      log_sc_str_long1(args, sc, CHDIR_EX, WT_CHDIR, (char*)filename, args->ret);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_fchdir) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_CHDIR)
      arg_record(args->fd, gettid());
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_fchdir) {
   int z = 0;
   u64 fd;
   int sc = args->__syscall_nr;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt<=WT_CHDIR && arg_retrieve_and_delete(args, &fd, 
                        gettid(), sc) &&
       should_log_result(args->ret))
      log_sc_long3(args, sc, FCHDIR_EX, WT_CHDIR, fd, proc(fd), args->ret);
   return 0;
}

static inline void 
log_link(void *ctx, int sc, long oldnm, long newnm, long fd1, long fd2, long fl,
         long ret) {
   if (!should_log_result(ret))
      return;
   log_sc_str2_long5(ctx, sc, LINK_EX, WT_LINK, (char*)oldnm, (char*)newnm, fd1,
                     fd2, (fl<<32)|(ret&0xffffffff), proc(fd1), proc(fd2));
}

TRACEPOINT_PROBE(syscalls, sys_enter_link) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_LINK)
      arg5_record((u64)args->oldname, (u64)args->newname, AT_FDCWD, 
                  AT_FDCWD, AT_FDCWD, gettid());
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_link) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   int sc = args->__syscall_nr;
   long oldname, newname, fd1, fd2, flag;
   if (ll && ll->log_wt <= WT_LINK && 
       arg5_retrieve_and_delete(args, &oldname,&newname,&fd1,&fd2,&flag, gettid(), sc))
      log_link(args, sc, oldname, newname, fd1, fd2, flag, args->ret);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_linkat) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_LINK)
      arg5_record((u64)args->oldname, (u64)args->newname, args->olddfd, 
                  args->newdfd, args->flags, gettid());
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_linkat) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   int sc = args->__syscall_nr;
   long oldname, newname, fd1, fd2, flag;
   if (ll && ll->log_wt <= WT_LINK && 
       arg5_retrieve_and_delete(args, &oldname, &newname,&fd1,&fd2,&flag,gettid(), sc))
      log_link(args, sc, oldname, newname, fd1, fd2, flag, args->ret);
   return 0;
}

static inline void
log_symlink(void *ctx, int sc, long oldname, long newname, long fd, long ret) {
   if (!should_log_result(ret))
      return;
   log_sc_str2_long3(ctx, sc, SYMLINK_EX, WT_SYMLINK, (const char *)oldname, 
                     (const char *)newname, fd, proc(fd), ret);
}

TRACEPOINT_PROBE(syscalls, sys_enter_symlink) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_SYMLINK)
      arg3_record((long)args->oldname, (long)args->newname, AT_FDCWD, gettid());
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_symlink) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   int sc = args->__syscall_nr;
   long oldname, newname, dir_fd;
   if (ll && ll->log_wt <= WT_SYMLINK &&
         arg3_retrieve_and_delete(args, &oldname, &newname, &dir_fd, gettid(), sc))
      log_symlink(args, sc, oldname, newname, dir_fd, args->ret);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_symlinkat) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_SYMLINK)
      arg3_record((long)args->oldname, (long)args->newname,args->newdfd,gettid());
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_symlinkat) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   int sc = args->__syscall_nr;
   long oldname, newname, dir_fd;
   if (ll && ll->log_wt <= WT_SYMLINK &&
         arg3_retrieve_and_delete(args, &oldname, &newname, &dir_fd, gettid(), sc))
      log_symlink(args, sc, oldname, newname, dir_fd, args->ret);
   return 0;
}

static inline void
log_rename(void *ctx, int sc, long oldnm, long newnm, long ofd, long nfd, 
           long fl, long ret) {
   if (!should_log_result(ret))
      return;
   log_sc_str2_long5(ctx, sc, RENAME_EX, WT_RENAME, (const char*)oldnm, 
                     (const char*)newnm, ofd, nfd, (fl<<32)|(ret&0xffffffff),
                     proc(ofd), proc(nfd));
}

TRACEPOINT_PROBE(syscalls, sys_enter_rename) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_RENAME)
      arg5_record((long)args->oldname, (long)args->newname, AT_FDCWD, 
                  AT_FDCWD, 0, gettid());
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_rename) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   int sc = args->__syscall_nr;
   long oldname, newname, f1, f2, f3;
   if (ll && ll->log_wt <= WT_RENAME &&
         arg5_retrieve_and_delete(args, &oldname, &newname,&f1,&f2,&f3,
                                  gettid(), sc)) {
      log_rename(args, sc, oldname, newname, f1, f2, f3, args->ret);
   }
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_renameat) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_RENAME)
      arg5_record((long)args->oldname, (long)args->newname, args->olddfd, 
                  args->newdfd, 0, gettid());
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_renameat) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   int sc = args->__syscall_nr;
   long oldname, newname, f1, f2, f3;
   if (ll && ll->log_wt <= WT_RENAME &&
         arg5_retrieve_and_delete(args, &oldname, &newname,&f1,&f2,&f3,
                                  gettid(), sc)) {
      log_rename(args, sc, oldname, newname, f1, f2, f3, args->ret);
   }
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_renameat2) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_RENAME)
      arg5_record((long)args->oldname, (long)args->newname, args->olddfd, 
                  args->newdfd, args->flags, gettid());
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_renameat2) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   int sc = args->__syscall_nr;
   long oldname, newname, f1, f2, f3;
   if (ll && ll->log_wt <= WT_RENAME &&
         arg5_retrieve_and_delete(args, &oldname, &newname,&f1,&f2,&f3,
                                  gettid(), sc)) {
      log_rename(args, sc, oldname, newname, f1, f2, f3, args->ret);
   }
   return 0;
}

static inline void
log_mknod(void *ctx, int sc, long filename, long mode, long dev, long fd, long ret) {
   if (!should_log_result(ret))
      return;
   log_sc_str_long4(ctx, sc, MKNOD_EX, WT_MKNOD, (const char*)filename, 
                    fd, dev, (mode << 8)|(ret&0xff), proc(fd));
}

TRACEPOINT_PROBE(syscalls, sys_enter_mknod){
    int z = 0;
    struct log_lv *ll = log_level.lookup(&z);
    if (ll && ll->log_wt <= WT_MKNOD)
      arg3_record((long)args->filename, args->mode, args->dev, gettid());
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_mknod) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   int sc = args->__syscall_nr;
   long filename, mode, dev;
   if (ll && ll->log_wt <= WT_MKNOD &&
       arg3_retrieve_and_delete(args, &filename, &mode, &dev, gettid(), sc))
      log_mknod(args, sc, filename, mode, dev, AT_FDCWD, args->ret);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_mknodat) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_MKDIR)
      arg3_record((long)args->filename, (args->dfd<<32)|args->mode, 
                  args->dev, gettid());
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_mknodat) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   int sc = args->__syscall_nr;
   long filename, mode, dev;
   if (ll && ll->log_wt <= WT_MKNOD &&
       arg3_retrieve_and_delete(args, &filename, &mode, &dev, gettid(), sc))
      log_mknod(args, sc, filename, mode&0xffffffff, dev, mode>>32, args->ret);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_tee) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_TEE)
      arg3_record(args->fdin, args->fdout, args->len, gettid());
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_tee) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   int sc = args->__syscall_nr;
   long fdin, fdout, len;
   if (ll && ll->log_wt <= WT_TEE &&
       arg3_retrieve_and_delete(args, &fdin, &fdout, &len, gettid(), sc)) {
      open_record_group();
      log_read(args, sc, READ_EX, fdin, args->ret);
      log_write(args, sc, WRITE_EX, fdout, args->ret);
      close_record_group(args);
   }
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_mount) {
  int z = 0;
  struct log_lv *ll = log_level.lookup(&z);
  if (ll && ll->log_wt <= WT_MOUNT)
      arg5_record((long)args->dev_name, (long)args->dir_name, (long)args->type,
                  args->flags, 0, gettid());
  return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_mount) {
  int z = 0;
  struct log_lv *ll = log_level.lookup(&z);
   int sc = args->__syscall_nr;
  long dev_name, dir_name, type, flags, _ign;
  if (ll && ll->log_wt <= WT_MOUNT &&
      arg5_retrieve_and_delete(args, &dev_name,&dir_name,&type,&flags,&_ign,gettid(),sc) &&
      should_log_result(args->ret))
     log_sc_str3_long2(args, sc, MOUNT_EX, WT_MOUNT, (const char*)dev_name, 
                   (const char*)dir_name, (const char*)type, flags, args->ret);
  return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_umount) {
  int z = 0;
  struct log_lv *ll = log_level.lookup(&z);
  if (ll && ll->log_wt <= WT_MOUNT)
   arg3_record((long)args->name, args->flags, 0, gettid());
  return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_umount) {
  int z = 0;
  struct log_lv *ll = log_level.lookup(&z);
  int sc = args->__syscall_nr;
  long name, flags, _ign;
  if (ll && ll->log_wt <= WT_MOUNT &&
         arg3_retrieve_and_delete(args, &name, &flags, &_ign, gettid(), sc) &&
         should_log_result(args->ret))
      log_sc_str_long2(args, sc, UMOUNT_EX, WT_MOUNT, (const char*)name, 
                       flags, args->ret);
  return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_splice) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_SPLICE)
      arg3_record(args->len, args->fd_in, args->fd_out, gettid());
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_splice) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   int sc = args->__syscall_nr;
   long len, fd_in, fd_out;
   if (ll && ll->log_wt <= WT_SPLICE &&
       arg3_retrieve_and_delete(args, &len, &fd_in, &fd_out, gettid(), sc)) {
      open_record_group();
      log_read(args, sc, READ_EX, fd_in, args->ret);
      log_write(args, sc, WRITE_EX, fd_out, args->ret);
      close_record_group(args);
   }
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_vmsplice) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_VMSPLICE)
      arg3_record(args->fd, args->flags, 0, gettid());
      
   return 0;
}

// @@@@ To handle this properly, we need to look up kernel data structures to
// @@@@ determine if this has been opened for read or write, and record as
// @@@@ a read or write.
TRACEPOINT_PROBE(syscalls, sys_exit_vmsplice) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   int sc = args->__syscall_nr;
   long fd, flags, _ign;
   if (ll && ll->log_wt <= WT_VMSPLICE &&
         arg3_retrieve_and_delete(args, &fd, &flags, &_ign, gettid(), sc) &&
         should_log_result(args->ret))
      log_sc_long3(args, sc, VMSPLICE_EX, WT_VMSPLICE, fd, proc(fd), args->ret);
   return 0;
}

#endif

/****************************************************************************** 
 ******************************************************************************
 * Next are several process-related syscalls such as kill, ptrace, and so on. *
 *****************************************************************************/

static inline void 
log_kill_entry(void *ctx, int sc, long pid, int sig) {
   if (sig > 0) {// zero signal is never sent, and can be used to 
         // check for process existence (man page). Suppress it or else 
         // some programs (e.g., tail -f --pid) explode with kills.
      arg_record(0, gettid());
      log_sc_long2(ctx, sc, KILL_EN, WT_KILL, pid, sig);
   }
}

#ifdef FILTER_INVALID_SYSCALLS
// Filtered kill/tkill/tgkill: the entry probe saves the call and the exit
// probe logs the usual entry/exit pair only if the signal was sent.
static inline void
save_kill_call(long target, int sig) {
   if (sig > 0) // Signal 0 is never logged, as without the filter.
      arg3_record(target, sig, 0, gettid());
}

static inline void
log_kill_exit(void *ctx, int sc, long ret) {
   long target, sig, unused;
   // Error code 600: no saved call (signal 0, or logging off) is not an error.
   if (!arg3_retrieve_and_delete(ctx, &target, &sig, &unused, gettid(), 600) ||
         is_err(ret))
      return;
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_KILL) {
      open_record_group();
      log_sc_long2(ctx, sc, KILL_EN, WT_KILL, target, sig);
      log_sc_long1(ctx, 600, KILL_EX, 0, ret);
      close_record_group(ctx);
   }
}
#endif


TRACEPOINT_PROBE(syscalls, sys_enter_kill) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_KILL) {
#ifdef FLUSH_CACHE_2
   if (args->sig == 0 && getpid() == EAUDIT_PID) {
      if (!should_skip_daemon_flush()) {
         u64 ts = bpf_ktime_get_ns();
         for (int j=0; j < NUMCPU; j++)
            flush_cache(j, ts);
      }
   }   
#endif
#ifdef FILTER_INVALID_SYSCALLS
      save_kill_call(args->pid, args->sig);
#else
      log_kill_entry(args, args->__syscall_nr, args->pid, args->sig);
#endif
   }
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_tkill) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_KILL)
      if (args->sig > 0) // zero signal is never sent, and can be used to 
         // check for process existence (man page). Suppress it or else 
         // some programs (e.g., tail -f --pid) explode with kills.
#ifdef FILTER_INVALID_SYSCALLS
         save_kill_call((long)args->pid << 32, args->sig);
#else
         log_kill_entry(args, args->__syscall_nr, (args->pid << 32), args->sig);
#endif
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_tgkill) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_KILL)
      if (args->sig > 0) // zero signal is never sent, and can be used to 
         // check for process existence (man page). Suppress it or else 
         // some programs (e.g., tail -f --pid) explode with kills.
#ifdef FILTER_INVALID_SYSCALLS
         save_kill_call(((long)args->pid << 32) | (args->tgid & 0xffffffff),
                        args->sig);
#else
         log_kill_entry(args, args->__syscall_nr, 
                        ((args->pid)<<32)|args->tgid, args->sig);
#endif
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_kill) {
#ifdef FILTER_INVALID_SYSCALLS
   log_kill_exit(args, args->__syscall_nr, args->ret);
#else
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   u64 ignore;
   if (ll && ll->log_wt <= WT_KILL && 
       arg_retrieve_and_delete(args, &ignore, gettid(), 600))
      log_sc_long1(args, 600, KILL_EX, 0, args->ret);
#endif
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_tkill) {
#ifdef FILTER_INVALID_SYSCALLS
   log_kill_exit(args, args->__syscall_nr, args->ret);
#else
   int z = 0;
   u64 ignore;
   struct log_lv *ll = log_level.lookup(&z);
   long pid, sig, _ign;
   if (ll && ll->log_wt <= WT_KILL && 
       arg_retrieve_and_delete(args, &ignore, gettid(), 600))
         log_sc_long1(args, 600, KILL_EX, 0, args->ret);
#endif
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_tgkill) {
#ifdef FILTER_INVALID_SYSCALLS
   log_kill_exit(args, args->__syscall_nr, args->ret);
#else
   int z = 0;
   u64 ignore;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_KILL && 
       arg_retrieve_and_delete(args, &ignore, gettid(), 600))
      log_sc_long1(args, 600, KILL_EX, 0, args->ret);
#endif
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_ptrace) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_PTRACE)
      log_sc_long2(args, args->__syscall_nr, PTRACE_EN, WT_PTRACE, 
                   args->request, args->pid);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_ptrace) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_PTRACE)
      log_sc_long1(args, 600, PTRACE_EX, 0, args->ret);
   return 0;
}

/****************************************************************************** 
 ******************************************************************************
 * Next are several operations to change file permissions.                    *
 *****************************************************************************/

#ifdef LOG_PERM_OP
static inline void
log_chmod(void *ctx, int sc, long filename, long fd, long mode, long flags, long ret) {
   if (!should_log_result(ret))
      return;
   log_sc_str_long4(ctx, sc, CHMOD_EX, WT_CHMOD, (const char *)filename, 
                    fd, mode, (flags<<8)|ret, proc(fd));
}

TRACEPOINT_PROBE(syscalls, sys_enter_chmod) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_CHMOD)
      arg3_record((long)args->filename, args->mode, AT_FDCWD, gettid());
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_chmod) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   int sc = args->__syscall_nr;
   long filename, mode, fd;
   if (ll && ll->log_wt <= WT_CHMOD &&
         arg3_retrieve_and_delete(args, &filename, &mode, &fd, gettid(), sc))
      log_chmod(args, sc, filename, fd, mode, 0, args->ret);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_fchmodat) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_CHMOD)
      arg3_record((long)args->filename, args->mode, 
         (args->dfd<<32)/*|(args->flag&0xffffffff)*/, gettid());
         // @@@@ flags may be available in a future version. Until then,
         // @@@@ leave this commented out.
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_fchmodat) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   int sc = args->__syscall_nr;
   long filename, mode, dfd;
   if (ll && ll->log_wt <= WT_CHMOD &&
         arg3_retrieve_and_delete(args, &filename, &mode, &dfd, gettid(), sc))
      log_chmod(args, sc, filename, dfd>>32, mode, dfd&0xffffffff, args->ret);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_fchmod) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_FCHMOD)
      arg3_record(args->fd, args->mode, 0, gettid());
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_fchmod) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   int sc = args->__syscall_nr;
   long fd, mode, _ign;
   if (ll && ll->log_wt <= WT_FCHMOD &&
         arg3_retrieve_and_delete(args, &fd, &mode, &_ign, gettid(), sc) &&
         should_log_result(args->ret))
      log_sc_long3(args, sc, FCHMOD_EX, WT_FCHMOD, mode, proc(fd), 
                   (fd<<8)|((char)args->ret));
   return 0;
}

static inline void
log_chown(void *ctx, int sc, long fd, long file, long user, long group, 
          long fl, long ret) {
   if (!should_log_result(ret))
      return;
   log_sc_str_long5(ctx, sc, CHOWN_EX, WT_CHOWN, (const char*)file, fd, user, 
                    group, proc(fd), (fl<<8)|((char)ret));
}


TRACEPOINT_PROBE(syscalls, sys_enter_chown) {
  int z = 0;
  struct log_lv *ll = log_level.lookup(&z);
  if (ll && ll->log_wt <= WT_CHOWN)
   arg3_record((long)args->filename, args->user, 
               args->group, gettid());
  return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_chown) {
  int z = 0;
  struct log_lv *ll = log_level.lookup(&z);
  int sc = args->__syscall_nr;
  long filename, user, group;
  if (ll && ll->log_wt <= WT_CHOWN &&
      arg3_retrieve_and_delete(args, &filename, &user, &group, gettid(), sc))
     log_chown(args, sc, AT_FDCWD, filename, user, group, 0, args->ret);
  return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_lchown) {
  int z = 0;
  struct log_lv *ll = log_level.lookup(&z);
  if (ll && ll->log_wt <= WT_LCHOWN)
   arg3_record((long)args->filename, args->user, args->group, gettid());
  return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_lchown) {
  int z = 0;
  struct log_lv *ll = log_level.lookup(&z);
  int sc = args->__syscall_nr;
  long filename, user, group;
  if (ll && ll->log_wt <= WT_LCHOWN &&
         arg3_retrieve_and_delete(args, &filename, &user, &group, gettid(), sc))
   log_chown(args, sc, AT_FDCWD, filename, user, group,AT_SYMLINK_NOFOLLOW,args->ret);
  return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_fchownat) {
  int z = 0;
  struct log_lv *ll = log_level.lookup(&z);
  if (ll && ll->log_wt <= WT_CHOWN)
   arg5_record((long)args->filename, (int)args->dfd,
               args->user, args->group, args->flag, gettid());
  return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_fchownat) {
  int z = 0;
  struct log_lv *ll = log_level.lookup(&z);
  int sc = args->__syscall_nr;
  long filename, user, group;
  long dfd, flags;
  if (ll && ll->log_wt <= WT_CHOWN &&
      arg5_retrieve_and_delete(args, &filename,&dfd,&user,&group,&flags, gettid(), sc))
     log_chown(args, sc, dfd, filename, user, group, flags, args->ret);
  return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_fchown) {
  int z = 0;
  struct log_lv *ll = log_level.lookup(&z);
  if (ll && ll->log_wt <= WT_FCHOWN)
   arg3_record(args->fd, args->user, args->group, gettid());
  return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_fchown) {
  int z = 0;
  struct log_lv *ll = log_level.lookup(&z);
  int sc = args->__syscall_nr;
  long fd, user, group;
  if (ll && ll->log_wt <= WT_FCHOWN &&
      arg3_retrieve_and_delete(args, &fd, &user, &group, gettid(), sc) &&
      should_log_result(args->ret))
    log_sc_long4(args, sc, FCHOWN_EX, WT_FCHOWN, user, group, 
                 (fd<<8)|((char)args->ret), proc(fd));
  return 0;
}

/****************************************************************************** 
 ******************************************************************************
 * Next are several operations related to uid/gid change for processes.       *
 * We encode them all into two operations: setresuid and setresgid.           *
 *****************************************************************************/
TRACEPOINT_PROBE(syscalls, sys_enter_setresuid) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_SETUID)
      arg3_record(args->ruid, args->euid, args->suid, gettid());
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_setreuid) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_SETUID)
      arg3_record(args->ruid, args->euid, INVAL_UID, gettid());
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_setuid) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_SETUID)
      arg3_record(INVAL_UID, args->uid, INVAL_UID, gettid());
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_setresuid) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   int sc = args->__syscall_nr;
   long ruid, euid, suid;
   if (ll && ll->log_wt <= WT_SETUID && 
       arg3_retrieve_and_delete(args, &ruid, &euid, &suid, gettid(), sc) &&
       should_log_result(args->ret))
      log_sc_long4(args, sc, SETUID_EX, WT_SETUID, ruid, euid, suid, args->ret);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_setreuid) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   int sc = args->__syscall_nr;
   long ruid, euid, suid;
   if (ll && ll->log_wt <= WT_SETUID &&
         arg3_retrieve_and_delete(args, &ruid, &euid, &suid, gettid(), sc) &&
         should_log_result(args->ret))
      log_sc_long4(args, sc, SETUID_EX, WT_SETUID, ruid, euid, suid, args->ret);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_setuid) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   int sc = args->__syscall_nr;
   long a1, a2, a3;
   if (ll && ll->log_wt <= WT_SETUID &&
         arg3_retrieve_and_delete(args, &a1, &a2, &a3, gettid(), sc) &&
         should_log_result(args->ret))
      log_sc_long4(args, sc, SETUID_EX, WT_SETUID, a1, a2, a3, args->ret);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_setresgid) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_SETGID)
      arg3_record(args->rgid, args->egid, args->sgid, gettid());
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_setregid) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_SETGID)
      arg3_record(args->rgid, args->egid, INVAL_UID, gettid());
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_setgid) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_SETGID)
      arg3_record(INVAL_UID, args->gid, INVAL_UID, gettid());
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_setresgid) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   int sc = args->__syscall_nr;
   long a1, a2, a3;
   if (ll && ll->log_wt <= WT_SETGID &&
         arg3_retrieve_and_delete(args, &a1, &a2, &a3, gettid(), sc) &&
         should_log_result(args->ret))
      log_sc_long4(args, sc, SETGID_EX, WT_SETGID, a1, a2, a3, args->ret);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_setregid) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   int sc = args->__syscall_nr;
   long a1, a2, a3;
   if (ll && ll->log_wt <= WT_SETGID &&
         arg3_retrieve_and_delete(args, &a1, &a2, &a3, gettid(), sc) &&
         should_log_result(args->ret))
      log_sc_long4(args, sc, SETGID_EX, WT_SETGID, a1, a2, a3, args->ret);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_setgid) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   int sc = args->__syscall_nr;
   long a1, a2, a3;
   if (ll && ll->log_wt <= WT_SETGID &&
         arg3_retrieve_and_delete(args, &a1, &a2, &a3, gettid(), sc) &&
         should_log_result(args->ret))
      log_sc_long4(args, sc, SETGID_EX, WT_SETGID, a1, a2, a3, args->ret);
   return 0;
}
#endif

/****************************************************************************** 
 ******************************************************************************
 * Process creation and deletion operations. The first group conains fork,    *
 * vfork and clone, while the latter contains exit and exit_group . We record *
 * record some extra information for these syscalls, specifically, uids+gids. *
 *****************************************************************************/

#ifdef LOG_PROC_OP
#ifdef FILTER_INVALID_SYSCALLS
/*
 * Filtered fork/vfork/clone/clone3. The entry probe saves the call, and the
 * parent logs the usual entry/exit record pair from sched_process_fork, which
 * runs once the child exists and before it can run. A failed call logs
 * nothing, and the child's records always follow the pair, as eConsumer
 * requires even for a vfork-style child that execs before its parent returns.
 */
struct clone_call {
   u64 flags;
   u32 sc;
   u8 entry_code; // FORK_EN or CLONE_EN
   u8 logged;     // The pair has been logged.
};
BPF_TABLE("lru_hash", u32, struct clone_call, clone_calls, MAX_TASKS);

static inline void
save_clone_call(int sc, char entry_code, u64 flags) {
   struct clone_call call = {};
   call.flags = flags;
   call.sc = sc;
   call.entry_code = entry_code;
   u32 tid = gettid();
   clone_calls.update(&tid, &call);
}

// Logs the record pair of a successful call made by the current task.
// child_tid is the host-namespace id, which is what the child's records carry.
static inline void
log_clone_pair(void *ctx, const struct clone_call *call, long child_tid) {
   int tid, pid;
   gettidpid(&tid, &pid);
   if (call->flags & CLONE_THREAD)
      add_si(pid, !(call->flags & CLONE_FILES), 1);
   struct task_struct *t = (struct task_struct *)bpf_get_current_task();
   long parent_tid = t->real_parent->pid;
   long ids = (child_tid & 0xffffffff) | (parent_tid << 32);
   u64 uidgid = t->cred->egid.val;
   uidgid = (uidgid << 32) | t->cred->euid.val;
   long cgroup = bpf_get_current_cgroup_id();
   open_record_group();
   if (call->entry_code == FORK_EN) {
      log_sc_long0(ctx, call->sc, FORK_EN, WT_FORK);
      log_sc_long3(ctx, 600, FORK_EX, WT_CRITICAL, uidgid, cgroup, ids);
   } else {
      log_sc_long1(ctx, call->sc, CLONE_EN, WT_FORK, call->flags);
      log_sc_long3(ctx, 600, CLONE_EX, WT_CRITICAL, uidgid, cgroup, ids);
   }
   close_record_group(ctx);
}

TRACEPOINT_PROBE(sched, sched_process_fork) {
   u32 tid = gettid();
   struct clone_call *call = clone_calls.lookup(&tid);
   if (!call || call->logged)
      return 0;
   call->logged = 1;
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_FORK)
      log_clone_pair(args, call, args->child_pid);
   return 0;
}

// Runs for every return, whatever the log level, so no saved call outlives
// its syscall.
static inline void
log_clone_exit(void *ctx, int sc, char entry_code, long ret) {
   int tid, pid;
   gettidpid(&tid, &pid);
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   int logging = ll && ll->log_wt <= WT_FORK;
   if (ret == 0) { // The child's return: the pair was logged before it ran.
      if (logging && tid == pid)
         add_si(pid, 0, 0);
      return;
   }
   struct clone_call call = {};
   struct clone_call *saved = clone_calls.lookup(&tid);
   if (saved) {
      call = *saved;
      clone_calls.delete(&tid);
   } else { // Saved call lost: log a success late, without flags, not never.
      call.sc = sc;
      call.entry_code = entry_code;
   }
   if (!call.logged && !is_err(ret) && logging)
      log_clone_pair(ctx, &call, ret);
}
#endif

TRACEPOINT_PROBE(syscalls, sys_enter_fork) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_FORK) {
#ifdef FILTER_INVALID_SYSCALLS
      save_clone_call(args->__syscall_nr, FORK_EN, 0);
#else
      arg_record(0, gettid());
      log_sc_long0(args, args->__syscall_nr, FORK_EN, WT_FORK);
#endif
   }
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_vfork) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_FORK) {
#ifdef FILTER_INVALID_SYSCALLS
      save_clone_call(args->__syscall_nr, FORK_EN, 0);
#else
      arg_record(0, gettid());
      log_sc_long0(args, args->__syscall_nr, FORK_EN, WT_FORK);
#endif
   }
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_clone) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_FORK) {
#ifdef FILTER_INVALID_SYSCALLS
      save_clone_call(args->__syscall_nr, CLONE_EN, args->clone_flags);
#else
      arg_record(args->clone_flags, gettid());
      log_sc_long1(args, args->__syscall_nr, CLONE_EN, WT_FORK, args->clone_flags);
#endif
   }
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_clone3) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_FORK) {
      long flags = 0; // zero is probably a good default
      bpf_probe_read_user(&flags, 8, args->uargs);
#ifdef FILTER_INVALID_SYSCALLS
      save_clone_call(args->__syscall_nr, CLONE_EN, flags);
#else
      arg_record(flags, gettid());
      log_sc_long1(args, args->__syscall_nr, CLONE_EN, WT_FORK, flags);
#endif
   }
   return 0;
}

/*
  Note that clone can return in the child before it returns in the parent. Only
  the parent gets the return value as the child pid, and the child does not
  know anything about its parent from the return code of fork/clone. This can
  be inconvenient when processing syscall data, as we will have to process
  data from a child before we have constructed much information about the child,
  such as the parent id, or the file descriptors inherited from the parent.
  The following options are available to supply the missing information:

  1. the cloner can provide a poiner argument such that the kernel writes to
     this memory location before clone returns to child. However, the parent
     may not provide a valid pointer, so the kernel does not store this info
     and hence we cannot access this info.

  2. We can go to the task struct and ask for the parent process (as shown in
     the code below that is commented out) but if the CLONE_PARENT flag is set,
     the parent will be the parent process of the cloner, and NOT the cloner.
     (It is possible that there are other cases as well, e.g., in the presence
     of a ptrace.)

  3. We can rely on the tgid of the cloner and clonee being the same. However,
     if the CLONE_THREAD flag is not set, clonee will go into its own
     thread group, so its tgid will become different from that of the cloner.

  There seems to be one mechanism to overcome all this, which is to use the
  real_parent field of the task_struct. This field is not well documented, but
  what little information is available suggests that it is exactly what we need.
  We pick it up, and pack it along with the return value, which must be 32-bit
  for fork/exec. 
*/
// Sometimes, clone returns a strange number instead of a thread id. Could
// it be some PID namespace issues? Best to add parent pid info (or 
// something else) to reliably relate parent to child. Alternatively,
// look at the scheduler hook (see examples/ directory here).

static inline void
log_sc_exit_with_ids(void *ctx, long sc, char scnm, long ret) {
   u64 flags=0;
   int tid, pid;
   gettidpid(&tid, &pid);
   int clone = arg_retrieve_and_delete(ctx, &flags, tid, 600);
   int scwt = 0;

   if (!is_err(ret) && ((scnm == FORK_EX) || (scnm == CLONE_EX))) {
      if (ret != 0)  {// parent process
         scwt = WT_CRITICAL;
         if (clone && (flags & CLONE_THREAD)) {
            if (!(flags & CLONE_FILES)) {
               add_si(pid, 1, 1);
            }
            else add_si(pid, 0, 1);
         }
      }
      else {
         scwt = WT_IMPORTANT;
         if (tid == pid) // Not a thread, so create subjinfo for the new pid
            add_si(pid, 0, 0);
      }
   }

   // In all other cases, SubjInfo has already been created.
   struct task_struct *t = (struct task_struct *)bpf_get_current_task();
   long parent_tid = t->real_parent->pid;
   ret = (ret & 0xffffffff) | (parent_tid << 32);

   // bpf_get_current_uid_gid() returns real userid. Who needs that?
   // So we need to navigate task_struct get the effective uid/gid
   u64 uidgid = t->cred->egid.val;
   uidgid = (uidgid << 32) | t->cred->euid.val;

   long cgroup = bpf_get_current_cgroup_id();
   log_sc_long3(ctx, 600, scnm, scwt, uidgid, cgroup, ret);
   // Previously, weight was zero, but this can cause long delays for the
   // exit event to get to the user level. This can lead to errors in
   // matching fork entries and exits, which, in turn, has the potential
   // for misattribution or mishandling of syscalls.
}


// Without the filter, each return logs its own exit record.
static inline void
log_fork_exit(void *ctx, int sc, char entry_code, char exit_code, long ret) {
#ifdef FILTER_INVALID_SYSCALLS
   log_clone_exit(ctx, sc, entry_code, ret);
#else
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
   if (ll && ll->log_wt <= WT_FORK)
      log_sc_exit_with_ids(ctx, sc, exit_code, ret);
#endif
}

TRACEPOINT_PROBE(syscalls, sys_exit_fork) {
   log_fork_exit(args, args->__syscall_nr, FORK_EN, FORK_EX, args->ret);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_vfork) {
   log_fork_exit(args, args->__syscall_nr, FORK_EN, FORK_EX, args->ret);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_clone) {
   log_fork_exit(args, args->__syscall_nr, CLONE_EN, CLONE_EX, args->ret);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_clone3) {
   log_fork_exit(args, args->__syscall_nr, CLONE_EN, CLONE_EX, args->ret);
   return 0;
}


TRACEPOINT_PROBE(syscalls, sys_enter_exit) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
#ifdef FILTER_DEP
   dec_threads(getpid());
#endif
   if (ll && ll->log_wt <= WT_EXIT)
      log_sc_long1(args, args->__syscall_nr, EXIT_EN, WT_EXIT, args->error_code);
   return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_exit_group) {
   int z = 0;
   struct log_lv *ll = log_level.lookup(&z);
#ifdef FILTER_DEP
   delete_subj(getpid());
#endif
   if (ll && ll->log_wt <= WT_EXIT)
      log_sc_long1(args, args->__syscall_nr, EXITGRP_EN, WT_EXIT, args->error_code);
   return 0;
}


/*******************************************************************************
 *******************************************************************************
 * Finally, execve. It is the most complex of syscalls because of many         *
 * indirectly referenced arguments (argv and env strings). The complexities    *
 * associated with them are discussed further below. There is also another     *
 * difficulty relating to hitting the verifier's limits on code size/number    *
 * of branches in the code. We have solved this using tail calls               *
 *******************************************************************************
 * If the parent forks and then uses read-only arguments to execve, reading    *
 * these args in an ebpf probe can result in pagefaults due to lazy copying    *
 * of page tables from parent to child. Since pagefault handlers are disabled  *
 * when executing probes, we get errors. These errors contribute to string,    *
 * argv and data errs below. See the following link for more explanation:      *
 *                                                                             *
https://lists.iovisor.org/g/iovisor-dev/topic/accessing_user_memory_and/21386221
 *                                                                             *
 * One work-around suggested is to read the data at the exit of system call.   *
 * I would have thought that the memory has been overwritten by the time       *
 * execve returns. Indeed, the test so far suggests that this is the case, so  *
 * we need to look at other hooks where the data may have been copied over     *
 * from the user level, such as the scheduler's execve, or one of LSM hooks.   *
 ******************************************************************************/
#ifdef FILTER_INVALID_SYSCALLS
/*
 * Filtered execve/execveat. A successful exec replaces the caller's memory
 * before the exit probe runs, so the entry probe copies the arguments into a
 * per-task exec_stage_pending entry and the exit probe logs the usual
 * entry/exit record pair only if the exec succeeded. If no entry is free, the
 * exec is logged unfiltered rather than not at all.
 *
 * Entry layout: d[0] holds the header's long-size bits and d[1..idx) the
 * entry record's payload, in log_execve()'s format.
 */
// Size of the fixed copy of a staged payload into the record cache.
#define EXEC_STAGE_COPY_BYTES (BUFSIZE - 264)
// One add_str_array0_32() call appends at most this many bytes.
#define EXEC_STAGE_CHUNK_BYTES (32 * (MAX_SLEN + 1))
// A chunk starts only below this offset, so the chunk and a two-byte env
// count after it still fit: the payload never exceeds EXEC_STAGE_COPY_BYTES.
#define EXEC_STAGE_LIMIT (EXEC_STAGE_COPY_BYTES - EXEC_STAGE_CHUNK_BYTES - 2)

static inline struct buf *
exec_stage_lookup() {
  u64 task = (u64)bpf_get_current_task();
  return exec_stage_pending.lookup(&task);
}

// Both staging programs index through s->idx itself, as the record-cache
// tail programs do: the verifier bounds each write from the reloaded value.
u8
stage_exec_envp(void *ctx) {
  struct buf *s = exec_stage_lookup();
  if (!s)
    return 0;
  u16 *idx = &s->idx;
  if (s->nenvpl == 0) { // First chunk: reserve the env count.
    s->nargpos = *idx;
    *idx += 2;
    if (s->nargpos >= EXEC_STAGE_LIMIT) { // No room for env strings.
      write_u16_le(s, s->nargpos, 0);
      return 0;
    }
  }
  u16 n = add_str_array0_32(s, s->envp, idx);
  s->nenvpl += n;
  u16 limit = s->nargvl < MAX_ARG ? MAX_ARG - s->nargvl : 0;
  if (limit > 32 && n == 32 && s->nenvpl < limit - 32 &&
      *idx < EXEC_STAGE_LIMIT) {
    s->envp += n;
    tailcall.call(ctx, TAILCALL_STAGE_EXEC_ENVP);
    mystat.atomic_increment(EXECVE_TAILCALL_ENVP_CONT_FAIL);
  }
  write_u16_le(s, s->nargpos, s->nenvpl);
  return 0;
}

u8
stage_exec_argv(void *ctx) {
  struct buf *s = exec_stage_lookup();
  if (!s)
    return 0;
  u16 *idx = &s->idx;
  u16 n = add_str_array0_32(s, s->argv, idx);
  s->nargvl += n;
  if (n == 32 && s->nargvl < MAX_ARG - 32 && *idx < EXEC_STAGE_LIMIT) {
    s->argv += n;
    tailcall.call(ctx, TAILCALL_STAGE_EXEC_ARGV);
    mystat.atomic_increment(EXECVE_TAILCALL_ARGV_CONT_FAIL);
  }
  write_u16_le(s, s->nargpos, s->nargvl);
#ifdef LOG_ENV
  s->nenvpl = 0;
  tailcall.call(ctx, TAILCALL_STAGE_EXEC_ENVP);
  mystat.atomic_increment(EXECVE_TAILCALL_ENVP_START_FAIL);
  write_u16_le(s, *idx, 0); // Empty env array.
  *idx += 2;
#endif
  return 0;
}

// Stages the exec of the current task; returns nonzero if no entry was free.
static inline int
stage_execve(void *ctx, int sc, const char *fn, const char *const *argv,
             const char *const *envp, long fd, long flags) {
  int z = 0;
  struct buf *blank = exec_stage_template.lookup(&z);
  if (!blank)
    return -1;
  u64 task = (u64)bpf_get_current_task();
  if (exec_stage_pending.update(&task, blank)) {
    mystat.atomic_increment(EXEC_STAGE_MAP_FAIL);
    return -1;
  }
  struct buf *s = exec_stage_pending.lookup(&task);
  if (!s)
    return -1;
  u16 i = 1;
  s->d[0] = 0;
  s->exec_cont_sc = sc;
  s->nargvl = 0;
  s->nenvpl = 0;
  add_long3(s, flags, fd, proc(fd), &i, 0);
  add_string(s, fn, &i);
  s->nargpos = i;
  i += 2;
  s->idx = i;
  s->argv = argv;
#ifdef LOG_ENV
  s->envp = envp;
#endif
  tailcall.call(ctx, TAILCALL_STAGE_EXEC_ARGV);
  mystat.atomic_increment(EXECVE_TAILCALL_ARGV_START_FAIL);
  write_u16_le(s, s->nargpos, 0);
#ifdef LOG_ENV
  write_u16_le(s, i, 0);
  i += 2;
#endif
  s->idx = i;
  return 0;
}

// Runs for every exec return, whatever the log level, so no entry outlives
// its syscall.
static inline void
log_staged_execve(void *ctx, int sc, long ret) {
  u64 task = (u64)bpf_get_current_task();
  int z = 0;
  struct log_lv *ll = log_level.lookup(&z);
  int logging = ll && ll->log_wt <= WT_EXECVE;
  struct buf *s = exec_stage_pending.lookup(&task);
  if (!s) {
    // An exec logged unfiltered at its entry still needs its exit record.
    if (exec_unstaged.lookup(&task)) {
      exec_unstaged.delete(&task);
      if (logging)
        log_sc_exit_with_ids(ctx, sc, EXECVE_EX, ret);
    }
    return;
  }
  if (is_err(ret) || !logging) {
    exec_stage_pending.delete(&task);
    return;
  }
  u16 n = s->idx;
  u32 payload = ((u32)n - 1) & 0x3fff;
  if (s->exec_cont_sc != sc || n < 1 || payload > EXEC_STAGE_COPY_BYTES) {
    mystat.atomic_increment(EXEC_STAGE_INVALID);
    exec_stage_pending.delete(&task);
    return;
  }
  u8 sizes = s->d[0] & 0x3f;
  u16 i, hdr;
#ifdef LOG_ENV
  char scnm = EXECVEE_EN;
#else
  char scnm = EXECVE_EN;
#endif
  struct buf *b = init(sc, scnm, WT_EXECVE, &i, &hdr);
  if (!b) {
    exec_stage_pending.delete(&task);
    return;
  }
  b->d[hdr] |= sizes;
  bpf_probe_read_kernel(&b->d[i], EXEC_STAGE_COPY_BYTES, &s->d[1]);
  u32 end = i + payload;
  if (end >= BUFSIZE - 200) {
    mystat.atomic_increment(EXEC_STAGE_INVALID);
    exec_stage_pending.delete(&task);
    b->idx = b->current_record_start;
    unlock_cache(b);
    return;
  }
  b->idx = end;
  b->exec_cont_sc = sc;
  b->exec_cont_ret = ret;
  exec_stage_pending.delete(&task);
  tailcall.call(ctx, TAILCALL_COMMIT_EXEC);
  mystat.atomic_increment(EXEC_STAGE_COMMIT_TAILCALL_FAIL);
  b->idx = b->current_record_start;
  unlock_cache(b);
}

// Marks an exec logged unfiltered because no staging entry was free.
static inline void
mark_exec_unstaged() {
  u64 task = (u64)bpf_get_current_task();
  u8 marked = 1;
  exec_unstaged.update(&task, &marked);
}

/* Commit the staged entry and its matching exit in one tail program. */
u8
commit_staged_exec(void *ctx) {
  int cache_key = 0;
#ifndef PERCPU_CACHE
  cache_key = bpf_get_smp_processor_id();
#endif
  struct buf *b = buf.lookup(&cache_key);
  if (!b)
    return 0;
  u16 i = b->idx;
  if (i >= BUFSIZE - 200) {
    mystat.atomic_increment(EXEC_STAGE_INVALID);
    b->idx = b->current_record_start;
    unlock_cache(b);
    return 0;
  }
  int sc = b->exec_cont_sc;
  long ret = b->exec_cont_ret;
  b->record_group = 1;
  finish(b, i, ctx);
  log_sc_exit_with_ids(ctx, sc, EXECVE_EX, ret);
  close_record_group(ctx);
  return 0;
}
#endif

// Builds the entry-side execve/execveat record: header, pathname, then argv
// (and envp under LOG_ENV) copied in 32-string chunks by the tail programs.
// The per-CPU cache lock init() takes is held across the whole tail-call chain
// and released only by finish()/emit_record(), so nothing between here and
// there may return without one of them running.
static inline void 
log_execve(void *ctx, int sc, const char* fn, const char* const *argv, 
           const char* const *envp, long fd, long flags) {
   u16 i, hdr; struct buf *b; 
#ifdef LOG_ENV
  char scnm = EXECVEE_EN;
#else
  char scnm = EXECVE_EN;
#endif
  if ((b = init(sc, scnm, WT_EXECVE, &i, &hdr))) {
    add_long3(b, flags, fd, proc(fd), &i, hdr);
    add_string(b, fn, &i);
    b->nargpos = i;
    i += 2;
    b->idx = i;
    b->argv = argv;
    b->nargvl = 0;
    b->nenvpl = 0;
#ifdef LOG_ENV
    b->envp = envp;
#endif
    tailcall.call(ctx, TAILCALL_ADD_ARGV);
    mystat.atomic_increment(EXECVE_TAILCALL_ARGV_START_FAIL);

    // Fallback: preserve the record shape if the argv tail call is unavailable.
    write_u16_le(b, b->nargpos, 0);
#ifdef LOG_ENV
    write_u16_le(b, i, 0);
    i += 2;
#endif
    finish(b, i, ctx);
  }
}

TRACEPOINT_PROBE(syscalls, sys_enter_execve) {
  // u64 pidtid = bpf_get_current_pid_tgid();
  // u64 fn = (u64)args->filename;
  // execve.update(&pidtid, &fn);

  int z = 0;
  struct log_lv *ll = log_level.lookup(&z);
  if (ll && ll->log_wt <= WT_EXECVE) {
#ifdef FILTER_INVALID_SYSCALLS
    if (!stage_execve(args, args->__syscall_nr, args->filename, args->argv,
                      args->envp, AT_FDCWD, 0))
      return 0;
    mark_exec_unstaged();
#endif
    log_execve(args, args->__syscall_nr, args->filename, args->argv, args->envp,
               AT_FDCWD, 0);
  }
  return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_execveat) {
  int z = 0;
  struct log_lv *ll = log_level.lookup(&z);
  if (ll && ll->log_wt <= WT_EXECVE) {
#ifdef FILTER_INVALID_SYSCALLS
    if (!stage_execve(args, args->__syscall_nr, args->filename, args->argv,
                      args->envp, args->fd, args->flags))
      return 0;
    mark_exec_unstaged();
#endif
    log_execve(args, args->__syscall_nr, args->filename, args->argv, args->envp,
               args->fd, args->flags);
  }
  return 0;
}

// Resets reduction state before logging: the staged commit ends this program
// in a tail call.
static inline void
log_execve_exit(void *ctx, int sc, long ret) {
#ifdef FILTER_REP_RDWR
  reset_threads();
#endif
#ifdef FILTER_INVALID_SYSCALLS
  log_staged_execve(ctx, sc, ret);
#else
  int z = 0;
  struct log_lv *ll = log_level.lookup(&z);
  if (ll && ll->log_wt <= WT_EXECVE)
    log_sc_exit_with_ids(ctx, sc, EXECVE_EX, ret);
#endif
}

TRACEPOINT_PROBE(syscalls, sys_exit_execve) {
  log_execve_exit(args, args->__syscall_nr, args->ret);
  return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_execveat) {
  log_execve_exit(args, args->__syscall_nr, args->ret);
  return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_init_module) {
  int z = 0;
  struct log_lv *ll = log_level.lookup(&z);
  if (ll && ll->log_wt <= WT_INITMOD)
    arg_record((long)args->uargs, gettid());
  return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_init_module) {
  int z = 0;
  struct log_lv *ll = log_level.lookup(&z);
  int sc = args->__syscall_nr;
  u64 uargs;
  if (ll && ll->log_wt <= WT_INITMOD &&
      arg_retrieve_and_delete(args, &uargs, gettid(), sc) &&
      should_log_result(args->ret))
    log_sc_str_long1(args, sc, INITMOD_EX, WT_INITMOD, 
                     (const char *)uargs, args->ret);
  return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_finit_module) {
  int z = 0;
  struct log_lv *ll = log_level.lookup(&z);
  if (ll && ll->log_wt <= WT_FINITMOD)
    arg3_record((long)args->uargs, args->fd, args->flags, gettid());
  return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_finit_module) {
  int z = 0;
  struct log_lv *ll = log_level.lookup(&z);
  int sc = args->__syscall_nr;
  long uargs, fd, flags;
  if (ll && ll->log_wt <= WT_FINITMOD &&
      arg3_retrieve_and_delete(args, &uargs, &fd, &flags, gettid(), sc) &&
      should_log_result(args->ret))
    log_sc_str_long4(args, sc, FINITMOD_EX, WT_FINITMOD, (const char *)uargs, 
                    fd, flags, args->ret, proc(fd));
  return 0;
}
#endif
