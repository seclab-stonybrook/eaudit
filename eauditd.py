#!/usr/bin/python3
#******************************************************************************
#  Copyright 2022-23 R. Sekar and Secure Systems Lab, Stony Brook University
#******************************************************************************
# This file is part of eAudit.
#
# eAudit is free software: you can redistribute it and/or modify it under the
# terms of the GNU General Public License as published by the Free Software
# Foundation, either version 3 of the License, or (at your option) any later
# version.
#
# eAudit is distributed in the hope that it will be useful, but WITHOUT ANY
# WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR
# A PARTICULAR PURPOSE. See the GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License along with
# eAudit. If not, see <https://www.gnu.org/licenses/>.
#****************************************************************************

import sys, platform, os, getopt, ctypes, math, stat
import random, traceback
from byte_calibration import load as load_byte_calibration

import signal
import time
import subprocess
import resource
import threading

# libbcc embeds its own libstdc++ and exports its locale ids process-wide. Load
# the system libstdc++ first: loaded later (by ecapd.so), its facet numbering
# collides with libbcc's, so `stream >> number` in ecapd.so neither parses nor
# fails, and `while (in >> pid)` in the throttle controller never ends.
ctypes.CDLL("libstdc++.so.6", mode=ctypes.RTLD_GLOBAL)
from bcc import BPF
from time import sleep

def eprint(*args, **kwargs):
    print(*args, file=sys.stderr, flush=True, **kwargs)

consumer_rv = 0

#################################################################
# Parse command-line options
#################################################################
def usage():
  lines = ["Usage: " + sys.argv[0] + " <arguments>",
"   -h or --help: print this usage message",
"   -b <bufsz>: max cache size (range: 0.01 to 12KB)",
"   -c [s<n>|o<n>|f<n>]: set the size of the cache (1<<n).",
"       Use this option multiple times to specify multiple parameters.",
"       s<int>: subject cache size exponent",
"       o<int>: object cache size exponent",
"       f<int>: fdinfo and reuse cache size exponent",
"   -C: use percpu message caches", 
"   -d: debug dependencies", 
"   -fd: SRW dependency-preserving read/write reduction",
"   -fo: SROW dependency-preserving reduction across opens",
"   -A <int>: Use idle cache flushing algorithm given by <int>",
"          0: A0 (no flushing), 1: A1 (community flushing),",
"          2: A2 (daemon flushing), 3: A3 (hybrid A1+A2) ",
"   -H: enable tamper detection (UMAC3 signing of records)",
"   -i: use file descriptors instead of ids.",
"   -m <prefix> or --machine-friendly <prefix>: machine-friendly output format ",
"       where <prefix> is added to parameter names in output", 
"   --no-rem-ver: Disables updating versions for remote objects",
"   --filter-invalid: do not log syscalls that failed without effect (see README)",
"   --load-only: compile and load the eBPF programs, then exit",
"   -p: add a 8-bit processor id to each record",
"   -r <rbufsz>: ring size in MiB, a power of two from 1 to 1024 (default 64)",
"   -s: print a summary of system calls made",
"   -t <time>: max time messages can be cached (range 1K to 16M nanoseconds)",
"   -u[mor]: report unsuccessful system calls.",
"         m: unsuccessful mprotects", 
"         o: unsuccessful opens (includes accepts, connects, etc.)",
"         r: unsuccessful read/writes",
"   -v<level>: set verbosity 0: silent 1: error 2: warning 3: info 4+: debug",
"   -w <winsz>: set ring-buffer push interval (useful range: 1 to 16)", 
"   --throttle-observe: report producers without limiting them",
"   --throttle: enable process/cgroup byte-rate CPU throttling",
"   --throttle-calibration <file>: version-4 paper B_MAX, B_MAX*, C, A_MAX, T_P, T_G profile",
"   --throttle-window-us <usec>: controller interval (default 4000)",
"   --throttle-alpha <fraction>: paper feedback aggressiveness (default: 0.5)",
"   --throttle-root: include effective-UID-0 processes (excluded by default)",
"   --controller-priority <prio>: SCHED_RR controller priority (default: 20)",
"   --consumer-priority <prio>: SCHED_RR consumer priority (default: 30)",
"******* Options following a \"--\" are passed to the user level agent *******",
  ];
  eprint("\n".join(lines));
  os._exit(1)

# Set up a few parameters needed by the eBPF probe

# Global options on the use of sequence numbers, caches, etc.
#-------------------------------------------------------------------------------
long_seqnum = False     # True: use 32-bit seq#, else 16-bit sequence #s.
incl_procid = False     # Whether to include a 1-bit CPU # in syscall records
percpu_cache = False    # False: use PERCPU_MAPS for caches, else use normal maps.
max_cache_time = 1<<20  # Force clearing of msg cache after this much time, even
# if it's below size/weight threshold. It is meaningful only if !percpu_cache. 

# Performance-related parameters
#-------------------------------------------------------------------------------
# perf_fac sets the (initial) size (in KB) and weight threshold (approximate
# unit: number of execve calls in the buffer) for the per-CPU cache, i.e., the
# size/weight of cache before it is queued on ring buffer. Additionally, if the
# weight threshold is crossed, ring buffer call will have the wakeup flag set.
# Default perf_fac setting is in the range of p=100 --- somewhat larger for some
# applications, and possibly lower for others. This is because perf_fac is in
# KB, while p is set in number of syscalls.

perf_fac       = 2  # Similar to p parameter.
ringbuf_size   = 64 # in MB
ringbuf_explicit = False
push_interval  = 5  # w parameter value
flush_algo     = 2  # Default to A2 (daemon flushing) when -A is omitted.
tamper_detect  = False
throttle_mode = 0
throttle_observe = False
throttle_window_us = 4000
throttle_alpha = 0.5
throttle_root = False
throttle_calibration = None
consumer_drain_rate = adversarial_max_rate = 0.0
benign_max_rate = benign_wall_max_rate = 0.0
process_threshold = cgroup_threshold = 0.0
ring_buffer_seconds = 1.0
controller_priority = 20
consumer_priority = 30
# True: read/writes report a unique id for each file; False: report fd argument.
#-------------------------------------------------------------------------------
ID_NOT_FD                 = True

# @@@@ These masks need to be inferred automatically, based on network config.
# The default values below are likely meaningless. (Used in id generation to
# determine if an IP address is local to an enterprise or remote. This affects
# how frequently we generate a new id for the same network endpoint.)
IP4NETMASK1=0
IP4NETMASK2=0
IP4NETMASK3=0
IP4NETADDR1=1
IP4NETADDR2=1
IP4NETADDR3=1
NS_TO_LOCAL_EP_EPOCH   = 36 # about 1.15 minutes
NS_TO_FOREIGN_EP_EPOCH = 40 # about 18.3 minutes

# Parameters related to suppression of repeated reads and writes.
#-------------------------------------------------------------------------------
filter_rw = False         # no reduction of any kind if this flag is false
filter_open = False       # suppress repeated opens in SROW mode

debug_dep = False         # Turns on FILTER_REASON to be set in ebpf probe: this
# causes file ids to be replaced by codes indicating reason for recording an op.

# Parameters to disable/enable features
#-------------------------------------------------------------------------------
update_remote_versions = True
filter_invalid = False
load_only = False

# Weights of different system call groups. 
#-------------------------------------------------------------------------------
WT_THRESH      = (1<<10)
WT_CRITICAL    = (WT_THRESH+1)
WT_IMPORTANT   = (WT_THRESH >> 1)
WT_ENDPOINT    = (WT_THRESH >> 5)
WT_DGRAM       = (WT_THRESH >> 6)
WT_FDTRACK     = (WT_THRESH >> 7)
WT_RDWR        = (WT_THRESH >> 8)
WT_UNIMPORTANT = (WT_THRESH >> 9)
WT_REDUNDANT   = (WT_THRESH >> 10)

# The following are used to set the sizes of various caches. Should tune further
# after some deployment experience.
#-------------------------------------------------------------------------------
max_tasks = 1<<13;
max_objs = 1<<16;
max_fds  = 1<<14;
temp_cache_sz = 1<<14;
fdi_reuse_sz = 1<<14;

# Other key parameters that don't need further documentation.
#-------------------------------------------------------------------------------
machine_friendly = ""

# Some parameters useful for debugging and/or to get more info
#-------------------------------------------------------------------------------
verbosity = 2
prt_summary = False
REPORT_MMAP_ERRS          = False
REPORT_RDWR_ERRS          = False
REPORT_OPEN_ERRS          = False

# Parameters for signing key generation and the circular key ring.
#-------------------------------------------------------------------------------
SIGNING_KEY_SIZE = 16
SIGNING_KEY_BATCH_SIZE = 131072
SIGNING_KEY_RING_SIZE = 2 * SIGNING_KEY_BATCH_SIZE
SIGNING_KEY_HALF_BATCH = SIGNING_KEY_BATCH_SIZE // 2
clib = "./ecapd.so"
ebpf_prog = "eauditk.c"

try:
    opts, user_args = getopt.getopt(sys.argv[1:], "b:CdA:f:iHhl:m:pr:st:u:v:w:c:I:",
                               ["help", "no-rem-ver", "filter-invalid", "load-only",
                                "throttle",
                                "throttle-observe",
                                "throttle-calibration=",
                                "throttle-window-us=",
                                "throttle-alpha=",
                                "throttle-root",
                                "controller-priority=",
                                "consumer-priority="])

    for opt, val in opts:
        if opt == "-b":
            perf_fac = float(val);
            if perf_fac < 0.01 or perf_fac > 12:
                eprint("Invalid value for per-cpu buffer size (0.01 to 12)")
                sys.exit(1)
        elif opt == "-c":
            if val.find("s") >= 0:
                exp = int(val[val.find("s")+1:])
                max_tasks = 1<<exp
            elif val.find("o") >= 0:
                exp = int(val[val.find("o")+1:])
                max_objs = 1<<exp
            elif val.find("f") >= 0:
                exp = int(val[val.find("f")+1:])
                max_fds = 1<<exp
                temp_cache_sz = max_fds
                fdi_reuse_sz = max_fds
            else:
                eprint("Invalid cache size selector")
                usage()
        elif opt == "-C":
            percpu_cache = not percpu_cache;
        elif opt == "-d":
            debug_dep=True
        elif opt == "-f":
            if val not in {"d", "o"}:
                eprint("Reduction mode must be -fd (SRW) or -fo (SROW)")
                sys.exit(1)
            filter_rw = True
            filter_open = val == "o"
        elif opt == "-A":
                flush_algo = int(val);
                if (flush_algo < 0 or flush_algo > 3):
                    eprint("Invalid cache flushing option");
        elif opt in {"-h", "--help"}:
            usage()
        elif opt == "-H":
            tamper_detect = True
        elif opt == "-i":
            ID_NOT_FD=False
        elif opt == "-l":
            clib = val
        elif opt in {"-m", "--machine-friendly"}:
            machine_friendly = val
        elif opt == "--no-rem-ver":
            update_remote_versions = False
        elif opt == "--filter-invalid":
            filter_invalid = True
        elif opt == "--load-only":
            load_only = True
        elif opt == "--throttle":
            throttle_mode = 2
        elif opt == "--throttle-observe":
            throttle_observe = True
            throttle_mode = max(throttle_mode, 1)
        elif opt == "--throttle-calibration":
            throttle_calibration = val
        elif opt == "--throttle-window-us":
            throttle_window_us = int(val)
        elif opt == "--throttle-alpha":
            throttle_alpha = float(val)
        elif opt == "--throttle-root":
            throttle_root = True
        elif opt == "--controller-priority":
            controller_priority = int(val)
        elif opt == "--consumer-priority":
            consumer_priority = int(val)
        elif opt == "-p":
            incl_procid = not incl_procid
        elif opt == "-r":
            ringbuf_size = int(val);
            ringbuf_explicit = True
            if ringbuf_size not in {1,2,4,8,16,32,64,128,256,512,1024}:
                eprint("Ring buffer size must be a power of two from 1 to 1024 (MiB)")
                sys.exit(1)
        elif opt == "-s":
            prt_summary = True
        elif opt == "-t":
            max_cache_time = int(val)
            if max_cache_time < 1000:
                eprint("maximum message cache time must be over 1000")
                max_cache_time = 1000;
            if max_cache_time > (1 << 24):
                eprint("maximum message cache time must be under 16M")
                max_cache_time = 1 << 24;
        elif opt == "-u":
            if val.find("m") >= 0:
                REPORT_MMAP_ERRS=True
            if val.find("o") >= 0:
                REPORT_OPEN_ERRS=True
            if val.find("r") >= 0:
                REPORT_RDWR_ERRS=True                
        elif opt == "-v":
            verbosity = int(val)
        elif opt == "-w":
            push_interval = int(val);
            if push_interval < 1 or push_interval > 16:
                eprint("Invalid value for ring buffer push interval (1..16)")
                sys.exit(1)
        else: usage()

except getopt.GetoptError as err:
    eprint(err)
    usage()

except:
    eprint("Invalid options.");
    usage()

if throttle_window_us < 1000 or throttle_window_us > 1000000:
    eprint("Throttle window must be between 1000 and 1000000 microseconds")
    sys.exit(1)
if not math.isfinite(throttle_alpha) or throttle_alpha <= 0 or throttle_alpha > 1:
    eprint("Throttle alpha must be in the range (0, 1]")
    sys.exit(1)

if throttle_mode and throttle_window_us != 4000:
    eprint("Warning: non-default throttle window %d us (paper default 4000)" % throttle_window_us)
if throttle_observe and throttle_mode == 2:
    eprint("Note: --throttle-observe is ignored because --throttle is set")
if throttle_calibration and not throttle_mode:
    eprint("Warning: --throttle-calibration is ignored without --throttle or --throttle-observe")
if throttle_mode == 2 and not throttle_calibration:
    eprint("--throttle requires --throttle-calibration <version-4-file>")
    sys.exit(1)
if throttle_calibration:
    try:
        (benign_max_rate, benign_wall_max_rate, consumer_drain_rate,
         adversarial_max_rate, process_threshold, cgroup_threshold,
         ring_buffer_seconds) = load_byte_calibration(
             throttle_calibration, enforce=throttle_mode == 2)
    except (OSError, UnicodeError, ValueError, OverflowError) as error:
        eprint("Invalid byte calibration: %s" % error)
        sys.exit(1)
if throttle_mode == 2:
    required_bytes = adversarial_max_rate * ring_buffer_seconds
    required_mib = max(1, math.ceil(required_bytes / (1024 * 1024)))
    paper_ring_mib = 1 << (required_mib - 1).bit_length()
    if paper_ring_mib > 1024:
        eprint("Paper-calibrated ring requires %d MiB; maximum supported is 1024 MiB" % paper_ring_mib)
        sys.exit(1)
    if ringbuf_explicit and ringbuf_size < paper_ring_mib:
        available_seconds = (ringbuf_size * 1024 * 1024) / adversarial_max_rate
        eprint("Using explicitly selected %d MiB ring; calibrated A_MAX burst "
               "coverage is %.3fs instead of %.3fs (automatic size: %d MiB)" %
               (ringbuf_size, available_seconds, ring_buffer_seconds,
                paper_ring_mib))
    elif ringbuf_size < paper_ring_mib:
        eprint("Sizing ring from A_MAX to %d MiB" % paper_ring_mib)
        ringbuf_size = paper_ring_mib
if not 1 <= controller_priority <= 99 or not 1 <= consumer_priority <= 99:
    eprint("Real-time priorities must be in the range 1 to 99")
    sys.exit(1)
if throttle_mode and consumer_priority <= controller_priority:
    eprint("Ring consumer priority must be greater than controller priority")
    sys.exit(1)

if filter_invalid and tamper_detect:
    eprint("--filter-invalid cannot be combined with -H: the filter logs record "
           "pairs from one eBPF program, and signing ends a program after its "
           "first record")
    sys.exit(1)

# -H loads libkeygen.so after the eBPF compile; check for it now, so a default
# build fails at once with a clear message instead of a traceback later.
if tamper_detect and not os.path.isfile("./libkeygen.so"):
    eprint("-H needs libkeygen.so from the tamper build: run make eauditd-tamper")
    sys.exit(1)

if (clib is None):
    eprint("Do not Invoke directly, use ecapd or eauditd shell script")
    sys.exit(1)

#################################################################
# Set up the C++ library to which we output ebpf data
#################################################################
try:
    provider = ctypes.cdll.LoadLibrary(clib)
except OSError:
    eprint("Unable to load the system C library")
    traceback.print_exc(file=sys.stderr)
    sys.exit()

logprinter = provider.logprinter
logprinter.argtypes = [ctypes.c_void_p, ctypes.c_uint64, ctypes.c_uint64]
logprinter.restype = ctypes.c_long

init_consumer = provider.init_consumer
init_consumer.argtypes = [ctypes.c_int, ctypes.POINTER(ctypes.c_char_p)]
init_consumer.restype = ctypes.c_long

nread = provider.nread
nread.argtypes = None
nread.restype = ctypes.c_long

nwritten = provider.nwritten
nwritten.argtypes = None
nwritten.restype = ctypes.c_long

do_write = provider.dowrite
do_write.argtypes = None
do_write.restype = ctypes.c_long

ncalls = provider.calls
ncalls.argtypes = None
ncalls.restype = ctypes.c_long

end_op = provider.end_op
end_op.argtypes = None
end_op.restype = ctypes.c_long

class ThrottleMapFds(ctypes.Structure):
    _fields_ = [("tasks", ctypes.c_int),
                ("detail", ctypes.c_int),
                ("stats", ctypes.c_int),
                ("events", ctypes.c_int)]

class ThrottleConfig(ctypes.Structure):
    _fields_ = [("mode", ctypes.c_int),
                ("ncpu", ctypes.c_int),
                ("window_us", ctypes.c_uint),
                ("controller_prio", ctypes.c_uint),
                ("poll_prio", ctypes.c_uint),
                ("throttle_root", ctypes.c_uint),
                ("consumer_drain_rate", ctypes.c_double),
                ("adversarial_max_rate", ctypes.c_double),
                ("ring_buffer_seconds", ctypes.c_double),
                ("alpha", ctypes.c_double),
                ("benign_max_rate", ctypes.c_double),
                ("benign_wall_max_rate", ctypes.c_double),
                ("process_threshold", ctypes.c_double),
                ("cgroup_threshold", ctypes.c_double)]

class ThrottleDefenseSummary(ctypes.Structure):
    _fields_ = [("mode", ctypes.c_int),
                ("triggered", ctypes.c_int),
                ("enforced", ctypes.c_int),
                ("enforcement_events", ctypes.c_uint64),
                ("restoration_events", ctypes.c_uint64),
                ("active_constraints", ctypes.c_uint64),
                ("trigger_ms", ctypes.c_double),
                ("enforce_ms", ctypes.c_double),
                ("convergence_ms", ctypes.c_double),
                ("min_quota_cpus", ctypes.c_double),
                ("ring_peak_bytes", ctypes.c_uint64),
                ("ring_capacity_bytes", ctypes.c_uint64),
                ("ring_peak_fill_rate", ctypes.c_double),
                ("reason", ctypes.c_char * 32),
                ("target", ctypes.c_char * 256)]

# Only the capture consumer (ecapd.so) carries the throttle controller: it
# measures the drain rate from the bytes that consumer serializes. The full
# recorder (eauditd.so) has no controller, so bind the API only when
# throttling is asked for -- otherwise `eauditd` could not start at all.
if throttle_mode:
    if not hasattr(provider, "throttle_start"):
        eprint("--throttle and --throttle-observe need the capture consumer "
               "(ecapd, ecapd.so); %s has no throttle controller" % clib)
        sys.exit(1)
    throttle_start = provider.throttle_start
    throttle_start.argtypes = [ctypes.POINTER(ThrottleConfig),
                               ctypes.POINTER(ThrottleMapFds)]
    throttle_start.restype = ctypes.c_int

    throttle_configure_poll_thread = provider.throttle_configure_poll_thread
    throttle_configure_poll_thread.argtypes = None
    throttle_configure_poll_thread.restype = ctypes.c_int

    throttle_stop = provider.throttle_stop
    throttle_stop.argtypes = None
    throttle_stop.restype = ctypes.c_int

    throttle_windows = provider.throttle_windows
    throttle_windows.argtypes = None
    throttle_windows.restype = ctypes.c_long

    # The ctypes mirrors must match the structs in eauditd.h.
    for _mirror, _size_function in ((ThrottleConfig, "throttle_config_size"),
                                    (ThrottleMapFds, "throttle_map_fds_size"),
                                    (ThrottleDefenseSummary,
                                     "throttle_defense_summary_size")):
        _size = getattr(provider, _size_function)
        _size.argtypes = None
        _size.restype = ctypes.c_ulong
        if _size() != ctypes.sizeof(_mirror):
            raise SystemExit("%s layout mismatch: C says %d bytes, the Python mirror "
                             "is %d; update %s in eauditd.py to match eauditd.h" %
                             (_mirror.__name__, _size(), ctypes.sizeof(_mirror),
                              _mirror.__name__))

    throttle_get_defense_summary = provider.throttle_get_defense_summary
    throttle_get_defense_summary.argtypes = [ctypes.POINTER(ThrottleDefenseSummary)]
    throttle_get_defense_summary.restype = ctypes.c_int

#################################################################
# Set up support functions needed before we load the ebpf code
#################################################################
class GracefulKiller:
    kill_now = False
    def __init__(self):
        signal.signal(signal.SIGPIPE, signal.SIG_DFL)
        signal.signal(signal.SIGINT, self.exit_gracefully)
        signal.signal(signal.SIGTERM, self.exit_gracefully)
        signal.signal(signal.SIGHUP, self.exit_gracefully)

    def exit_gracefully(self, *args):
        self.kill_now = True

    def ignore_sig(self, *args):
        pass

killer = GracefulKiller()

def ppf2(n):
    if (n < 10):
        return "0" + str(n)
    else: return str(n)

def pp(n):
    if n < 1000: return str(n);
    if n < 1000000: return str(n//1000)+"."+ ppf2((n % 1000)//10)+"K"
    if n < 1000000000: return str(n//1000000)+"."+ppf2((n % 1000000)//10000)+"M"
    if n < 1000000000000: 
        return str(n//1000000000)+"."+ppf2((n % 1000000000)//10000000)+"G"

###############################################################################
# Set up all the parameters used by the ebpf probe. Some of them could be set
# at runtime, but for now, it seems good enough to set them up at load time.
###############################################################################
# First, key performance params. Small => low latency, less chance for attacks
# to wipe events before they reach the log file. Large => better performance.
###############################################################################
src = """
#define  TX_THRESH %d
#define  TX_WT_THRESH %d
#define RINGBUF_PAGES %d
#define RINGBUF_PUSH_INTERVAL %d // Fraction of ringbuf outputs that wakeup
#define MAX_TASKS %d
#define MAX_OBJS %d
#define MAX_FDS %d
#define TEMP_CACHE_SZ %d
#define FDI_REUSE_SZ %d
""" % (perf_fac*1024, WT_THRESH, ringbuf_size*256, push_interval, 
       max_tasks, max_objs, max_fds, temp_cache_sz, fdi_reuse_sz);

src += """
#define WT_THRESH      %d
#define WT_CRITICAL    %d
#define WT_IMPORTANT   %d
#define WT_ENDPOINT    %d
#define WT_DGRAM       %d
#define WT_FDTRACK     %d
#define WT_RDWR        %d
#define WT_UNIMPORTANT %d
#define WT_REDUNDANT   %d
#define RSEED          %dul
""" % (WT_THRESH, WT_CRITICAL, WT_IMPORTANT,
       WT_ENDPOINT, WT_DGRAM, WT_FDTRACK, WT_RDWR,
       WT_UNIMPORTANT, WT_REDUNDANT, random.randrange(1<<63))

src += """
#define MAXCACHETIME             %dul
#define PRINTK_LOG_LEVEL         %d
""" % (max_cache_time, verbosity)

src += """
#define EAUDIT_PID               %d
#define NETMASK1                 %x
#define NETMASK2                 %x
#define NETMASK3                 %x
#define NETADDR1                 %x
#define NETADDR2                 %x
#define NETADDR3                 %x
#define NS_TO_LOCAL_EP_EPOCH     %d
#define NS_TO_FOREIGN_EP_EPOCH   %d
""" % (os.getpid(), 
       IP4NETMASK1, IP4NETMASK2, IP4NETMASK3, 
       IP4NETADDR1, IP4NETADDR2, IP4NETADDR3,
       NS_TO_LOCAL_EP_EPOCH, NS_TO_FOREIGN_EP_EPOCH)

if ID_NOT_FD:
    src += "#define ID_NOT_FD\n" 

if filter_rw:
    src += "#define FILTER_REP_RDWR\n"
    src += "#define FILTER_DEP\n"
    if filter_open:
        src += "#define FILTER_REP_OPEN\n" 

if not update_remote_versions:
    src += "#define NO_REMOTE_VER\n"

if filter_invalid:
    src += "#define FILTER_INVALID_SYSCALLS\n"

src += "#define NUMCPU " + str(os.cpu_count()) + "\n";
if percpu_cache:
    src += "#define  PERCPU_CACHE\n"
else:
    if (flush_algo == 3):
        src += "#define FLUSH_CACHE_1\n"
        src += "#define FLUSH_CACHE_2\n"
    else:
        src += "#define FLUSH_CACHE_" + str(flush_algo) + "\n"

if tamper_detect:
    long_seqnum = True
    src += "#define TAMPER_DETECT\n"
    src += "#define UMAC3\n"

if throttle_mode:
    src += "#define THROTTLE\n"

if not long_seqnum:
    src += "#define  SHORT_SEQNUM\n"
if incl_procid:
    src += "#define  INCL_PROCID\n"

if REPORT_MMAP_ERRS:
    src += "#define  REPORT_MMAP_ERRS\n"
if REPORT_RDWR_ERRS:
    src += "#define  REPORT_RDWR_ERRS\n"
if REPORT_OPEN_ERRS:
    src += "#define  REPORT_OPEN_ERRS\n"

if debug_dep:
    src += "#define  FILTER_REASON\n"

kernel_src = open(ebpf_prog, "r").read()
# Inline this helper so BCC rewrites its map methods in the main source unit.
accounting_include = '#include "byte_accounting.h"'
if throttle_mode:
    if kernel_src.count(accounting_include) != 1:
        raise SystemExit("expected one byte_accounting.h include in eauditk.c")
    kernel_src = kernel_src.replace(
        accounting_include, open("byte_accounting.h", "r").read())
src += kernel_src




# Kernel >=7.0's struct filename has an anonymous struct member (GNU
# extension) that our clang only accepts with -fms-extensions; older kernels
# lack it, so skip the flag there.
kernel_version = tuple(int(x) for x in platform.release().split("-")[0].split(".")[:3])
bpf_cflags = ["-fms-extensions"] if kernel_version >= (7, 0, 0) else []
bpf_debug = int(os.environ.get("EPROV_BPF_DEBUG", "0"), 0)
b = BPF(text=src, cflags=bpf_cflags, debug=bpf_debug);

# The kernel skips a tracing program, and only counts a recursion miss, on a
# CPU where another BPF program or a bpf() map syscall is active. Events lost
# that way are never logged and never reach the lost-bytes counter.
class BpfObjInfoAttr(ctypes.Structure):  # bpf_attr for BPF_OBJ_GET_INFO_BY_FD
    _fields_ = [("bpf_fd", ctypes.c_uint32), ("info_len", ctypes.c_uint32),
                ("info", ctypes.c_uint64)]

def skipped_syscall_program_runs(bpf):
    nr = {"x86_64": 321, "aarch64": 280}.get(platform.machine())
    if nr is None:
        return None
    libc = ctypes.CDLL(None, use_errno=True)
    total = 0
    for name, func in bpf.funcs.items():
        if b"__syscalls__" not in (name if isinstance(name, bytes) else name.encode()):
            continue
        info = ctypes.create_string_buffer(232)  # struct bpf_prog_info
        attr = BpfObjInfoAttr(func.fd, len(info), ctypes.addressof(info))
        if libc.syscall(nr, 15, ctypes.byref(attr), ctypes.sizeof(attr)) < 0:
            return None
        if attr.info_len >= 216:  # recursion_misses (Linux 5.12+) at 208
            total += ctypes.c_uint64.from_buffer(info, 208).value
    return total

# First, stop logging.
log_level = b["log_level"];
log_level[ctypes.c_int(0)] = (ctypes.c_int*1) (1000);

# Set up tail calls file descriptors for logging all argv and envp of execve.
#-------------------------------------------------------------------------------
# Keep these slots continuous and aligned with the TAILCALL_* macros in eauditk.c.
TAILCALL_ADD_ARGV = 0
TAILCALL_ADD_ENVP = 1
TAILCALL_UMAC3 = 2
TAILCALL_SIGN_RECORD = 3
TAILCALL_THROTTLE_FINALIZE = 4
TAILCALL_STAGE_EXEC_ARGV = 5
TAILCALL_STAGE_EXEC_ENVP = 6
TAILCALL_COMMIT_EXEC = 7

fd_add_argv = b.load_func("add_string_tail_argv", BPF.TRACEPOINT)
fd_add_envp = b.load_func("add_string_tail_envp", BPF.TRACEPOINT)
prog_array = b.get_table("tailcall")
prog_array[ctypes.c_int(TAILCALL_ADD_ARGV)] = ctypes.c_int(fd_add_argv.fd)
prog_array[ctypes.c_int(TAILCALL_ADD_ENVP)] = ctypes.c_int(fd_add_envp.fd)

if filter_invalid:
    fd_stage_exec_argv = b.load_func("stage_exec_argv", BPF.TRACEPOINT)
    fd_stage_exec_envp = b.load_func("stage_exec_envp", BPF.TRACEPOINT)
    fd_commit_exec = b.load_func("commit_staged_exec", BPF.TRACEPOINT)
    prog_array[ctypes.c_int(TAILCALL_STAGE_EXEC_ARGV)] = ctypes.c_int(
        fd_stage_exec_argv.fd)
    prog_array[ctypes.c_int(TAILCALL_STAGE_EXEC_ENVP)] = ctypes.c_int(
        fd_stage_exec_envp.fd)
    prog_array[ctypes.c_int(TAILCALL_COMMIT_EXEC)] = ctypes.c_int(
        fd_commit_exec.fd)

if throttle_mode:
    fd_throttle_finalize = b.load_func("tailcall_throttle_finalize",
                                      BPF.TRACEPOINT)
    prog_array[ctypes.c_int(TAILCALL_THROTTLE_FINALIZE)] = ctypes.c_int(
        fd_throttle_finalize.fd)

if tamper_detect:
    fd_umac3 = b.load_func("tailcall_umac3", BPF.TRACEPOINT)
    fd_sign_record = b.load_func("tailcall_sign_record", BPF.TRACEPOINT)
    prog_array[ctypes.c_int(TAILCALL_UMAC3)] = ctypes.c_int(fd_umac3.fd)
    prog_array[ctypes.c_int(TAILCALL_SIGN_RECORD)] = ctypes.c_int(
        fd_sign_record.fd)

    # libkeygen.so mirrors the kernel-side key schedule in userspace so the
    # parser and the daemon can derive the same signing material.
    keygen_lib = ctypes.CDLL("./libkeygen.so")

    # ctypes signatures for the helpers that load seeds and expand batches.
    keygen_lib.generate_signing_keys_and_load.argtypes = [ctypes.c_char_p, ctypes.c_int]
    keygen_lib.generate_signing_keys_and_load.restype = ctypes.c_int
    keygen_lib.load_signing_key_seed.argtypes = [ctypes.c_char_p, ctypes.c_int]
    keygen_lib.load_signing_key_seed.restype = ctypes.c_int
    # Per-CPU maps used to stage the current batch, the next batch seed, and
    # the ring-window bookkeeping that tells the daemon which half is live.
    signing_keys_lo_map = b["signing_keys_lo"]
    map_fd_lo = signing_keys_lo_map.get_fd()
    signing_keys_hi_map = b["signing_keys_hi"]
    map_fd_hi = signing_keys_hi_map.get_fd()
    next_seed_map = b["next_batch_seed"]
    map_fd_next_seed = next_seed_map.get_fd()
    initial_seed_map = b["initial_batch_seed"]
    map_fd_initial_seed = initial_seed_map.get_fd()
    key_window_start_map = b["signing_key_window_start"]
    generated_until_map = b["signing_key_generated_until"]

if tamper_detect:
    # Update the lower half of the key ring before logging starts.
    initial_batch_seed_bytes = os.urandom(SIGNING_KEY_SIZE)
    key_buf = ctypes.create_string_buffer(initial_batch_seed_bytes)
    ret = keygen_lib.load_signing_key_seed(key_buf, map_fd_initial_seed)
    if ret != 0:
        eprint("Failed to load initial signing key seed into BPF map "
               "(ret=%d)" % ret)
        sys.exit(1)
    ret = keygen_lib.generate_signing_keys_and_load(key_buf, map_fd_lo)
    if ret != 0:
        eprint("Failed to load initial signing key batch into lower "
               "key-ring map (ret=%d)" % ret)
        sys.exit(1)

    # Preload the next keys so the kernel can embed it at the sync point and
    # the parser can regenerate the upper half of the ring in lockstep.
    next_batch_seed_bytes = os.urandom(SIGNING_KEY_SIZE)
    key_buf = ctypes.create_string_buffer(next_batch_seed_bytes)
    ret = keygen_lib.load_signing_key_seed(key_buf, map_fd_next_seed)
    if ret != 0:
        eprint("Failed to load next signing key seed into BPF map "
               "(ret=%d)" % ret)
        sys.exit(1)
    ret = keygen_lib.generate_signing_keys_and_load(key_buf, map_fd_hi)
    if ret != 0:
        eprint("Failed to load next signing key batch into upper key-ring "
               "map (ret=%d)" % ret)
        sys.exit(1)

    # The initial generation window covers the full ring: [0, 2*batch_size).
    gen_end = SIGNING_KEY_RING_SIZE
    key_window_start_map[ctypes.c_int(0)] = (ctypes.c_ulonglong * 1)(0)
    generated_until_map[ctypes.c_int(0)] = (ctypes.c_ulonglong * 1)(gen_end)

if load_only:
    eprint("eBPF programs loaded")
    sys.exit(0)

time.sleep(2)

user_args.insert(0, clib)
if (not percpu_cache) and flush_algo != 1:                                                             
    user_args.insert(1, str(max_cache_time)) 
init_args = [x.encode('utf-8') for x in user_args];
nargs = len(init_args)
init_args_c = (ctypes.c_char_p * nargs)(*init_args)
init_consumer(ctypes.c_int(nargs), init_args_c)

throttle_started = False
if throttle_mode:
    throttle_cfg = ThrottleConfig(throttle_mode, os.cpu_count(),
                                  throttle_window_us,
                                  controller_priority,
                                  consumer_priority, int(throttle_root),
                                  consumer_drain_rate,
                                  adversarial_max_rate, ring_buffer_seconds,
                                  throttle_alpha,
                                  benign_max_rate, benign_wall_max_rate,
                                  process_threshold, cgroup_threshold)
    throttle_fds = ThrottleMapFds(b["throttle_tasks"].get_fd(),
                                  b["throttle_detail"].get_fd(),
                                  b["mystat"].get_fd(),
                                  b["events"].get_fd())
    rv = throttle_start(ctypes.byref(throttle_cfg), ctypes.byref(throttle_fds))
    if rv < 0:
        eprint("Unable to start throttle controller: %s" % os.strerror(-rv))
        end_op()
        sys.exit(1)
    throttle_started = True
    rv = throttle_configure_poll_thread()
    if rv < 0 and throttle_mode == 2:
        throttle_stop()
        end_op()
        sys.exit(1)

#################################################################
# Load the ebpf program and listen to events
#################################################################
b["events"].open_ring_buffer(logprinter);

# Allow time for any events that were logged before the stop operation above.
# Complain if any bytes have been lost by now.
#
b.ring_buffer_consume()
time.sleep(0.1)
b.ring_buffer_consume()
stats = [v.value for (i, v) in b["mystat"].items()]
bytes_sent = stats[1]
if bytes_sent != nread() and verbosity >= 2:
    eprint("At start: bytes sent=%d differs from received=%d" % 
          (bytes_sent, nread()));

# Turn logging back on, proceed to normal operation
#
ierrcount = b["errcount"].values()
log_level[ctypes.c_int(0)] = (ctypes.c_int*1) (0);
if throttle_started:
    eprint("Throttle controller ready") # the eval scripts wait for this line

stats = [v.value for (i, v) in b["mystat"].items()]
unexp_lkp_fail = stats[50]
wakes_rcvd = 0

# Dedicated signing-key refill thread: this keeps key expansion off the hot
# ring-buffer path so record delivery stays responsive while tamper detection
# is enabled.
key_refill_stop = threading.Event()

def signing_key_refill_thread_fn():
    global gen_end
    refilled_key_batches = 0
    while not key_refill_stop.is_set():
        try:
            sig = b["key_refill_request"][ctypes.c_int(0)].value
            if sig in [1, 2]:
                next_batch_seed_bytes = os.urandom(SIGNING_KEY_SIZE)
                key_buf = ctypes.create_string_buffer(next_batch_seed_bytes)
                keygen_lib.load_signing_key_seed(key_buf, map_fd_next_seed)
                if sig == 2:
                    keygen_lib.generate_signing_keys_and_load(key_buf, map_fd_hi)
                else:
                    keygen_lib.generate_signing_keys_and_load(key_buf, map_fd_lo)
                gen_end += SIGNING_KEY_BATCH_SIZE
                generated_until_map[ctypes.c_int(0)] = \
                    (ctypes.c_ulonglong * 1)(gen_end)
                b["key_refill_request"][ctypes.c_int(0)] = ctypes.c_int(0)
                refilled_key_batches += 1
            else:
                time.sleep(0.001)
        except Exception:
            break
    if verbosity >= 2:
        eprint("Signing key refill thread: generated %d batches" %
               refilled_key_batches)

if tamper_detect:
    key_refill_thread = threading.Thread(
        target=signing_key_refill_thread_fn, daemon=True)
    key_refill_thread.start()

try:
    while not killer.kill_now:
        b.ring_buffer_poll()
        # No bpf() map syscall per wakeup (no BPF program reads msgs_rcvd): it
        # raises bpf_prog_active with only migration disabled, so while this
        # thread is preempted inside it the kernel skips every eAudit program
        # on its CPU.
        do_write()
        wakes_rcvd += 1
except KeyboardInterrupt:
    pass
finally:
    # Release every throttling constraint, whatever ended the loop.
    if throttle_started:
        throttle_stop()

if tamper_detect:
    key_refill_stop.set()
    key_refill_thread.join(timeout=2)

# Stop production before draining the records already committed to the ring.
# The level must exceed WT_CRITICAL (1025): at 1000, execve/fork/kill/setuid
# records keep flowing after the final drain and are reported as lost.
log_level[ctypes.c_int(0)] = (ctypes.c_int * 1)(WT_CRITICAL + 1)

if verbosity >= 3:
    eprint("Received interrupt, emptying ring buffer")

while True:
    prev_rcvd = nread()
    do_write()
    b.ring_buffer_consume()
    if prev_rcvd == nread():
        break

time.sleep(0.1)

while True:
    prev_rcvd = nread()
    do_write()
    b.ring_buffer_consume()
    if prev_rcvd == nread():
        break

do_write()
end_op()
time.sleep(0.01)

eprint('======================== Summary from eauditd.py ========================')
if throttle_started and verbosity >= 2:
    eprint("Throttle controller: windows=%d" % throttle_windows())

nzcounts = [(i.value, v.value) for (i, v) in b["count"].items() if v.value != 0];
stats = [v.value for (i, v) in b["mystat"].items()]
nsubj = stats[34]

if prt_summary:
    eprint("\nSystem call counts (%d new processes)"
           % nsubj);
    eprint("=======================================");
totsc=0;
for k, v in sorted(nzcounts, key=lambda itm: itm[1]):
    totsc += v;
    if (prt_summary):
        eprint("%3d: %6d" % (k, v));
if (prt_summary):
    eprint("-------------------");

rb_drops = stats[0];
if (rb_drops > 0) and (verbosity > 0):
    eprint("*** Dropped data *** Ring buffer output failed %d times" % rb_drops)
skipped_runs = skipped_syscall_program_runs(b)
if skipped_runs and verbosity > 0:
    eprint("*** Dropped data *** The kernel skipped syscall programs %d times "
           "(BPF recursion protection)" % skipped_runs)

bytes_sent = stats[1]
bytes_got = nread();
msgs_sent = stats[2] and stats[2] or stats[2]+1;
if msgs_sent == 0:
    msgs_sent = 0.01
if totsc == 0:
    totsc = 0.01
wakes_sent = stats[3] and stats[3] or stats[3]+1;
nflushes = stats[51];
nflushchecks = stats[52];
if (verbosity > 0):
#  if prt_summary:
    eprint("%s Calls, %siB (%s lost), Size: call=%d record=%d\n" % \
      (pp(totsc), pp(bytes_got), pp(bytes_sent-bytes_got), \
       bytes_sent/totsc, bytes_sent/msgs_sent));

if verbosity >= 2:
  eprint("%d ringbuf calls with wakeup flag, %d without, %d actual wakes" % 
       (wakes_sent, msgs_sent-wakes_sent, wakes_rcvd));
  if nflushes > 0:
      eprint("%d flushes of an idle core's cache (%0.3f%% of syscalls)" \
             % (nflushes, nflushes*100.0/totsc))

fn_errs = stats[4];
if (fn_errs > 0) and (verbosity > 2):
    eprint("*** %d file names could not be retrieved ***" % fn_errs)

data_errs = stats[5];
if (data_errs > 0) and (verbosity > 2):
    eprint("*** %d data fields could not be retrieved ***" % data_errs)

argv_errs = stats[6];
if (argv_errs > 0) and (verbosity > 2):
    eprint("*** %d errors while reading argv or envp arrays ***" % argv_errs)

fcntl_errs = stats[7];
if (fcntl_errs > 0) and (verbosity > 0):
    eprint("*** %d errors in matching fcntl calls ***" % fcntl_errs)

saddr_errs = stats[8];
if (saddr_errs > 0) and (verbosity > 0):
    eprint("*** %d errors in matching receive socket addr calls ***" % saddr_errs)

pipe_errs = stats[9];
if (pipe_errs > 0) and (verbosity > 0):
    eprint("*** %d errors in matching pipe calls and returns ***" % pipe_errs)

mmap_errs = stats[10] and (verbosity > 0);
if (mmap_errs > 1):
    eprint("*** %d errors in matching mmap calls and returns ***" % mmap_errs)

rdwr_rec = stats[11];
rdwr_supp = stats[12];
if (rdwr_rec + rdwr_supp > 0) and (verbosity >= 2):
    eprint("*** %d read/writes, %d recorded ***" % (rdwr_rec+rdwr_supp, rdwr_rec))

str_trunc_err = stats[13];
if (str_trunc_err > 0) and (verbosity >= 2):
    eprint("*** %d strings were too long and were truncated ***" % (str_trunc_err))

data_trunc_err = stats[14];
data_ops = 0;
for i in range(14, 23):
    data_ops += stats[i]
if (data_trunc_err > 0) and (verbosity >= 2):
    if verbosity > 2 or data_trunc_err * 100 > data_ops:
        eprint("*** %d of %d data operations were too long and were truncated ***" 
               % (data_trunc_err, data_ops))

for i in range(16, 23):
    ct = stats[i]
    if (verbosity > 2 and ct > 0  or verbosity == 2 and ct*1000 > data_ops):
        eprint("*** %d data read errors of kind %d ***" % (ct, i))

idgen = stats[29];
idgenerrs = stats[28];
if (idgen > 0) and (verbosity >= 2):
    if (verbosity > 2 and idgenerrs > 0) or idgenerrs*300 > idgen:
        eprint("*** %d fdtoid calls, %d errors ***" % (idgen, idgenerrs))

for i in range(23, 28):
    ct = stats[i]
    if (verbosity > 2 and ct > 0)  or (verbosity == 2 and ct*1000000 > idgen):
        eprint("*** %0.3f%% id gen errors of kind %d ***" % (ct*100.0/idgen, i))

ct = stats[30]
if ct > 0:
    eprint("****** %d subjid hard failures ******" % (ct))

ct = stats[31]
if verbosity > 2 or (verbosity==2 and (ct > 100 and ct*1000 > nsubj)):
    eprint("*** Too many (%d) unknown or deleted subjects: ***" % (ct))
    eprint("*** Too many (%d) unknown or deleted subjects at rdwr: ***" % (stats[57]))

ct = stats[32]
if (verbosity > 2 and ct > 0) or (verbosity==2 and ct*10000 > nsubj):
    eprint("*** Too many (%d) instances of unfreed subjinfo: ***" % (ct))

ct = stats[33]
if (verbosity > 2 and ct > 0) or (verbosity==2 and ct*10000 > nsubj):
    eprint("*** Too many (%d) subjects with too many threads: ***" % (ct))

ct = stats[35]
if ct > 0:
    eprint("****** %d objid hard failures ******" % (ct))

ct = stats[36]
if (verbosity > 2 and ct > 0) or (verbosity==2 and (ct > 100 and ct*1000 > idgen)):
    eprint("*** Too many (%d) unknown or deleted objects: ***" % (ct))

ct = stats[37]
if (verbosity > 2 and ct > 0) or (verbosity==2 and (ct > 20 and ct*5000 > idgen)):
    eprint("*** Too many objects (%d) used by too many subjects: ***" % (ct))

ct = stats[48]
if (verbosity >= 2 and ct > 0):
    eprint("*** %d syscalls lost due to lock contention: ***" % (ct))

if tamper_detect:
    sf_key_window = stats[59]
    sf_zero_key   = stats[60]
    sf_tailcall_sign_record = stats[61]
    sf_map_lookup = stats[62]
    sf_tailcall_umac_start = stats[63]
    sf_tailcall_umac_cont = stats[64]
    sf_tailcall = (sf_tailcall_sign_record + sf_tailcall_umac_start
                   + sf_tailcall_umac_cont)
    ct = sf_key_window + sf_zero_key + sf_tailcall + sf_map_lookup
    if (verbosity >= 2 and ct > 0):
        eprint("*** %d syscalls MAC generation failure: ***" % (ct))
        eprint("      key window exhaustion: %d" % sf_key_window)
        eprint("      zero/uninitialized key: %d" % sf_zero_key)
        eprint("      tail call failure: %d" % sf_tailcall)
        eprint("        sign-record handoff: %d" % sf_tailcall_sign_record)
        eprint("        UMAC start handoff: %d" % sf_tailcall_umac_start)
        eprint("        UMAC continuation: %d" % sf_tailcall_umac_cont)
        eprint("      map lookup failure: %d" % sf_map_lookup)

execve_tailcall_argv_start = stats[65]
execve_tailcall_argv_cont = stats[66]
execve_tailcall_envp_start = stats[67]
execve_tailcall_envp_cont = stats[68]
ct = (execve_tailcall_argv_start + execve_tailcall_argv_cont
      + execve_tailcall_envp_start + execve_tailcall_envp_cont)
if verbosity >= 2 and ct > 0:
    eprint("*** %d execve tail call failures: ***" % ct)
    eprint("      argv start: %d" % execve_tailcall_argv_start)
    eprint("      argv continuation: %d" % execve_tailcall_argv_cont)
    eprint("      envp start: %d" % execve_tailcall_envp_start)
    eprint("      envp continuation: %d" % execve_tailcall_envp_cont)

if throttle_mode and stats[75] > 0:
    eprint("*** %d records submitted without byte accounting (finalizer tail "
           "call failed) ***" % stats[75])
if throttle_mode and (stats[73] or stats[74]):
    eprint("*** Byte accounting map failures: scheduler-state=%d task=%d ***" %
           (stats[73], stats[74]))

# Execs the invalid-call filter could not log as staged; integrity counts the
# ones whose record pair was lost.
exec_stage_map_fail = stats[76]
exec_stage_invalid = stats[78]
exec_stage_commit_fail = stats[79]
exec_stage_lost = exec_stage_invalid + exec_stage_commit_fail
if filter_invalid and verbosity >= 2 and (exec_stage_map_fail or exec_stage_lost):
    eprint("*** Filtered execve: %d logged unfiltered (no staging entry), "
           "%d dropped (invalid staging %d, commit tail call failures %d) ***" %
           (exec_stage_map_fail, exec_stage_lost, exec_stage_invalid,
            exec_stage_commit_fail))

ct = stats[49]
if (verbosity >= 2 and ct > 0):
    eprint("*** %d unexpected map lookup failures: ***" % (ct))

arg_lookup_fail = stats[50] - unexp_lkp_fail
if (verbosity > 0 and arg_lookup_fail*500 > totsc): 
    eprint("*** %0.2f%% unexpected argument lookup failures: ***" % 
           (arg_lookup_fail*100.0/totsc));
    if arg_lookup_fail*200 > totsc: 
        eprint("\tSysCall #errors")
        errcount = b["errcount"].values()
        for i in range(0, len(ierrcount)):
            e = errcount[i].value - ierrcount[i].value
            if e > 0:
                eprint("\t%d\t%d" % (i, e))

reuse_opens = stats[38];
new_opens = stats[39];
missed_reuse = stats[40];
deleted_fi = stats[41];
deleted_fdi = stats[42];
if (reuse_opens > 0) and (verbosity >= 2):
  if missed_reuse > 0:
    eprint("*** %d opens, %d recorded, %d reuse opportunities missed ***" % 
           (reuse_opens+new_opens, new_opens, missed_reuse))
  else:
    eprint("*** %d opens, %d recorded ***" % (reuse_opens+new_opens, new_opens))

ct = deleted_fdi;
if (verbosity > 2 and ct > 0) or (verbosity==2 and 
                                  (ct > 500 and ct*100 > (rdwr_supp+rdwr_rec))):
    eprint("*** Too many fds (%d) uninitialized: ***" % (ct));

if (deleted_fi > 0 and verbosity > 0):
    eprint("*** Too many fileinfo (%d) unfound: ***" % (deleted_fi));

for i in range(43, 48):
    ct = stats[i];
    if (ct > 0 and verbosity > 0):
        eprint("*** %d data errors of kind %d ***" % (ct, i))

if throttle_started:
    defense = ThrottleDefenseSummary()
    if throttle_get_defense_summary(ctypes.byref(defense)) == 0:
        mode_name = {1: "observe", 2: "enforce"}.get(defense.mode, "off")
        reason = defense.reason.decode("utf-8", "replace")
        target = defense.target.decode("utf-8", "replace")
        lost_bytes = bytes_sent - bytes_got
        integrity_ok = (rb_drops == 0 and lost_bytes == 0 and not skipped_runs
                        and exec_stage_lost == 0)
        if not defense.triggered:
            status = "not-triggered"
            outcome = "NO ATTACK DETECTED; throttling was not required"
        elif defense.enforced:
            status = "enforced"
            outcome = "ATTACK DETECTED AND THROTTLED"
        elif defense.mode == 1:
            status = "detected-not-enforced"
            outcome = "ATTACK DETECTED; observe mode, not throttled"
        else:
            status = "detected-not-enforced"
            outcome = "ATTACK DETECTED BUT NOT THROTTLED"
        ring_pct = (100.0 * defense.ring_peak_bytes /
                    defense.ring_capacity_bytes
                    if defense.ring_capacity_bytes else 0.0)
        latency_ms = (defense.enforce_ms - defense.trigger_ms
                      if defense.triggered and defense.enforced else -1.0)
        eprint("\nDefense summary")
        eprint("===============")
        eprint("Mode: %s" % mode_name)
        eprint("Outcome: %s" % outcome)
        eprint("Detection: triggered=%s reason=%s first-trigger=%s" %
               ("yes" if defense.triggered else "no", reason,
                "%.3fms" % defense.trigger_ms if defense.triggered else "n/a"))
        eprint("Enforcement: applied=%s target=%s updates=%d "
               "minimum-quota=%s latency=%s" %
               ("yes" if defense.enforced else "no", target,
                defense.enforcement_events,
                "%.3f CPUs" % defense.min_quota_cpus
                if defense.enforced else "n/a",
                "%.3fms" % latency_ms if defense.enforced else "n/a"))
        if defense.enforced:
            eprint("Enforcement convergence: %.3fms" % defense.convergence_ms)
        recovery_ok = defense.active_constraints == 0
        eprint("Recovery: %s active-constraints=%d quota-restorations=%d" %
               ("CLEAR" if recovery_ok else "WARNING",
                defense.active_constraints, defense.restoration_events))
        eprint("Ring defense: peak=%d/%d bytes (%.1f%%) "
               "peak-fill-rate=%.0f bytes/s output-failures=%d" %
               (defense.ring_peak_bytes, defense.ring_capacity_bytes,
                ring_pct, defense.ring_peak_fill_rate, rb_drops))
        eprint("Audit integrity: %s; lost-bytes=%d ring-output-failures=%d "
               "skipped-syscall-programs=%s" %
               ("PASS" if integrity_ok else "FAIL", lost_bytes, rb_drops,
                "unknown" if skipped_runs is None else skipped_runs))

        if machine_friendly:
            eprint("%sdefense_mode %s" % (machine_friendly, mode_name))
            eprint("%sdefense_status %s" % (machine_friendly, status))
            eprint("%sdefense_triggered %d" %
                   (machine_friendly, 1 if defense.triggered else 0))
            eprint("%sdefense_enforced %d" %
                   (machine_friendly, 1 if defense.enforced else 0))
            eprint("%sdefense_reason %s" % (machine_friendly, reason))
            eprint("%sdefense_target %s" % (machine_friendly, target))
            eprint("%sdefense_trigger_ms %.3f" %
                   (machine_friendly, defense.trigger_ms))
            eprint("%sdefense_enforce_ms %.3f" %
                   (machine_friendly, defense.enforce_ms))
            eprint("%sdefense_latency_ms %.3f" %
                   (machine_friendly, latency_ms))
            eprint("%sdefense_convergence_ms %.3f" %
                   (machine_friendly, defense.convergence_ms))
            eprint("%sdefense_updates %d" %
                   (machine_friendly, defense.enforcement_events))
            eprint("%sdefense_restorations %d" %
                   (machine_friendly, defense.restoration_events))
            eprint("%sdefense_active_constraints %d" %
                   (machine_friendly, defense.active_constraints))
            eprint("%sdefense_recovery %s" %
                   (machine_friendly, "clear" if recovery_ok else "warning"))
            eprint("%sdefense_min_quota_cpus %.3f" %
                   (machine_friendly, defense.min_quota_cpus))
            eprint("%sdefense_ring_peak_pct %.3f" %
                   (machine_friendly, ring_pct))
            eprint("%sdefense_ring_failures %d" %
                   (machine_friendly, rb_drops))
            eprint("%sdefense_integrity %s" %
                   (machine_friendly, "pass" if integrity_ok else "fail"))

if machine_friendly:
    eprint("%ssyscalls %d" % (machine_friendly, totsc))
    eprint("%sskipped_syscall_programs %d" %
           (machine_friendly, -1 if skipped_runs is None else skipped_runs))
    eprint("%ssent %d" % (machine_friendly, bytes_sent))
    eprint("%slost %d" % (machine_friendly, bytes_sent-bytes_got))
    eprint("%savgcallsize %d" % (machine_friendly, bytes_sent/totsc))
    eprint("%savgcachesize %d" % (machine_friendly, bytes_sent/msgs_sent))
    eprint("%savgp %d" % (machine_friendly, (totsc+msgs_sent-1)/msgs_sent))
    avgw = (msgs_sent+wakes_rcvd-1)/wakes_rcvd if wakes_rcvd else 0
    eprint("%savgw %d" % (machine_friendly, avgw))
    if filter_rw:
        eprint("%stot_rdwr %d" % (machine_friendly, rdwr_rec+rdwr_supp))
        eprint("%srec_rdwr %d" % (machine_friendly, rdwr_rec))
        eprint("%stot_open %d" % (machine_friendly, reuse_opens+new_opens))
        eprint("%srec_open %d" % (machine_friendly, new_opens))
        eprint("%sfi_fail %0.2f%%" % (machine_friendly, (deleted_fi*100)/(rdwr_rec+rdwr_supp)))
    if ID_NOT_FD:
        eprint("%sid_fail %0.2f%%" % (machine_friendly, (idgenerrs*100)/idgen))
    eprint("%sarg_fail %0.2f%%" % (machine_friendly, (arg_lookup_fail*100)/totsc))

if verbosity > 2:
    #b["fduse"].print_log2_hist("fd#")
    #print(" ")
    b["msg_delivery_lag"].print_log2_hist("queued messages (#)")
    b["cache_flush_lag"].print_log2_hist("cache_flush_lag (us)")

eprint('====================== END Summary from eauditd.py ======================')
time.sleep(0.01)


# Performance effects of some of the less performance-sensitive options:
# On LG17, kernel 6.2.0-26, fbm2 4 16
# Base: 6.2/26s
# ./ecapd -v0 -C -l -S: Agent: 0.7 Benchmark: 7.9/32.3
# ./ecapd -v0 -C -l   : Agent: 0.6 Benchmark: 8.1/33.5
# ./ecapd -v0 -C      : Agent: 0.7 Benchmark: 8.1/33.5
# ./ecapd -v0         : Agent: 0.8 Benchmark: 8.2/34
# Summary: -l flag has negligible effect.
#          -S is potentially the most overhead-inducing but too important.
#          -C has minimal impact as well. 
# Conclusion: Eliminate -l and -S, continue current default for -C.
