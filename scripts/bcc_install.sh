#!/bin/bash
# Install BCC and its Python 3 bindings from upstream source.
#
# The Ubuntu release is detected at run time and the matching LLVM toolchain is
# selected from it:
#
#   20.04 focal   -> LLVM 12      23.04/23.10 lunar/mantic -> LLVM 16
#   21.x          -> LLVM 12      24.04 noble, 24.10, 25.x -> LLVM 18
#   22.04 jammy   -> LLVM 14      anything else            -> probed
#
# The choice is then checked against the package index rather than trusted, so
# a release whose archive disagrees with that table still resolves. Two
# spellings of the LLVM runtime package are probed, because noble's 64-bit
# time_t rebuild renamed libllvmN to libllvmNt64 for the versions that predate
# it (libllvm14 -> libllvm14t64; libllvm18 kept its name).
set -euo pipefail

# ------------------ Logging ------------------ #
fatal() { echo "[FATAL] $1" >&2; exit 1; }
info()  { echo "[INFO] $1"; }
warn()  { echo "[WARN] $1"; }

# ------------------ Options ------------------ #
skip_update=0
llvm_override=""
dry_run=0
# Pinned so the artifact builds the same BCC every time; BCC_REF=main (or any
# tag) overrides, BCC_REF= builds the upstream default branch.
bcc_ref=${BCC_REF-v0.33.0}

usage() {
    cat <<'EOF'
Usage: scripts/bcc_install.sh [--skip-update] [--llvm MAJOR] [--dry-run]
  --skip-update   do not run `apt-get update` first
  --llvm MAJOR    force an LLVM major version instead of detecting one
  --dry-run       report the detected release and the packages that would be
                  installed, then exit without changing anything
Environment:
  BCC_REF         git ref to build (default: v0.33.0; empty = default branch)
EOF
}

while (( $# )); do
    case "$1" in
        --skip-update) skip_update=1; shift ;;
        --dry-run) dry_run=1; skip_update=1; shift ;;
        --llvm) (( $# >= 2 )) || fatal "--llvm needs a major version"
                llvm_override=$2; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
done

# ------------------ Already installed? ------------------ #
# Only an import check: loading a probe program needs root and a BPF-capable
# kernel, neither of which is guaranteed where this script runs (image builds,
# provisioning). The functional check happens after the install instead.
if (( ! dry_run )) && python3 -c 'from bcc import BPF' >/dev/null 2>&1; then
    info "BCC Python bindings are already installed."
    exit 0
fi

if (( EUID == 0 )); then
    SUDO=()
else
    SUDO=(sudo)
    (( dry_run )) || sudo -v
fi

# The index has to be current before candidate versions can be probed.
if (( ! skip_update )); then
    "${SUDO[@]}" apt-get update || fatal "apt-get update failed"
fi

# ------------------ Release and LLVM detection ------------------ #
# A package is usable when apt knows a candidate version for it.
package_available() {
    local candidate
    candidate=$(apt-cache policy -- "$1" 2>/dev/null | awk '/Candidate:/ {print $2}')
    [[ -n $candidate && $candidate != "(none)" ]]
}

# An LLVM major version is usable when both the compiler and the clang
# development packages exist; everything else is derived from it.
llvm_usable() {
    package_available "llvm-$1-dev" && package_available "libclang-$1-dev"
}

distro=""
version_id=""
if [[ -r /etc/os-release ]]; then
    distro=$(. /etc/os-release && echo "${ID:-}")
    version_id=$(. /etc/os-release && echo "${VERSION_ID:-}")
elif command -v lsb_release >/dev/null 2>&1; then
    distro=$(lsb_release -is | tr '[:upper:]' '[:lower:]')
    version_id=$(lsb_release -rs)
fi
info "Detected distro: ${distro:-unknown} ${version_id:-unknown}"
[[ $distro == ubuntu || $distro == debian || -z $distro ]] || \
    warn "untested distro '$distro'; the LLVM version will be probed"

if [[ -n $llvm_override ]]; then
    llvm_major=$llvm_override
    llvm_usable "$llvm_major" || \
        fatal "llvm-$llvm_major-dev / libclang-$llvm_major-dev are not available"
else
    # The release picks the version BCC is normally built against there. The
    # descending sweep appended afterwards is what keeps a release this script
    # predates -- or a Debian derivative -- working: it finds whatever LLVM the
    # archive actually carries.
    case "$distro-$version_id" in
        ubuntu-20.04|ubuntu-21.*)               preferred=(12 13 14) ;;
        ubuntu-22.04|ubuntu-22.10)              preferred=(14 15 16) ;;
        ubuntu-23.*)                            preferred=(16 15 17 14) ;;
        ubuntu-24.*|ubuntu-25.*)                preferred=(18 17 16 15 14) ;;
        *)                                      preferred=(18 17 16 15 14) ;;
    esac
    preferred+=($(seq 30 -1 10))
    llvm_major=""
    for candidate_major in "${preferred[@]}"; do
        if llvm_usable "$candidate_major"; then
            llvm_major=$candidate_major
            break
        fi
    done
    [[ -n $llvm_major ]] || {
        echo "[FATAL] no usable llvm-*-dev / libclang-*-dev pair found on" \
             "${distro:-this system} ${version_id}" >&2
        echo "        tried LLVM majors 30 down to 10; enable the archive" \
             "component that carries them (universe on Ubuntu), or pass" \
             "--llvm MAJOR" >&2
        exit 1
    }
fi
info "Building BCC against LLVM $llvm_major"

# ------------------ Package list ------------------ #
packages=(zip bison build-essential cmake flex git libedit-dev python3
          zlib1g-dev libelf-dev libfl-dev python3-setuptools liblzma-dev
          libdebuginfod-dev "llvm-$llvm_major-dev" "libclang-$llvm_major-dev")

# libllvmN on jammy and earlier, libllvmNt64 where the t64 rebuild renamed it.
# Neither being present is survivable: the -dev package depends on whichever
# one the release ships.
for runtime in "libllvm$llvm_major" "libllvm${llvm_major}t64"; do
    if package_available "$runtime"; then
        packages+=("$runtime")
        break
    fi
done

# Not needed to build libbcc, only to build or exercise parts of the upstream
# tree. libpolly-N-dev in particular is packaged separately only from LLVM 16
# on, so a release that lacks one of these must not fail the install.
for optional in "libpolly-$llvm_major-dev" arping netperf iperf; do
    package_available "$optional" && packages+=("$optional")
done

if (( dry_run )); then
    info "would install: ${packages[*]}"
    info "would build: https://github.com/iovisor/bcc.git ${bcc_ref:-(default branch)}"
    exit 0
fi

"${SUDO[@]}" env DEBIAN_FRONTEND=noninteractive apt-get install -y "${packages[@]}" || \
    fatal "failed to install dependencies"

# ------------------ Build ------------------ #
# A temporary directory, not ./src: this script is called from install.sh with
# the repository as the working directory, and must not create or delete
# anything there.
build_root=$(mktemp -d)
trap 'rm -rf -- "$build_root"' EXIT

source_dir="$build_root/bcc"
build_dir="$source_dir/build"

if [[ -n $bcc_ref ]]; then
    info "Cloning BCC $bcc_ref"
    git clone --depth 1 --branch "$bcc_ref" https://github.com/iovisor/bcc.git \
        "$source_dir" || fatal "git clone of $bcc_ref failed"
else
    info "Cloning BCC (upstream default branch)"
    git clone --depth 1 https://github.com/iovisor/bcc.git "$source_dir" || \
        fatal "git clone failed"
fi

mkdir -p "$build_dir"
cmake -S "$source_dir" -B "$build_dir" || fatal "cmake failed"
make -C "$build_dir" -j "$(nproc)" || fatal "build failed"
"${SUDO[@]}" make -C "$build_dir" install || fatal "make install failed"

# Second configure pass adds the Python target, then that target alone is built.
cmake -S "$source_dir" -B "$build_dir" -DPYTHON_CMD=python3 || \
    fatal "binding cmake failed"
make -C "$build_dir/src/python" -j "$(nproc)" || fatal "python binding build failed"
"${SUDO[@]}" make -C "$build_dir/src/python" install || \
    fatal "python binding install failed"

# libbcc lands in /usr/local/lib, which is not in the linker cache by default.
"${SUDO[@]}" ldconfig

# ------------------ Verify ------------------ #
if ! python3 -c 'from bcc import BPF'; then
    echo "[FATAL] BCC was built and installed, but 'from bcc import BPF' fails." >&2
    installed=$(find /usr/local/lib /usr/lib -maxdepth 4 -type d -path '*packages/bcc' \
                     2>/dev/null | head -1)
    [[ -n $installed ]] && \
        echo "        The bindings are at ${installed%/bcc}; add it to PYTHONPATH." >&2
    exit 1
fi

# Importing proves the bindings load; compiling and loading a probe proves the
# clang/LLVM pairing actually works against this kernel.
#
# The environment may legitimately forbid that -- a docker *build* runs as root
# but has no BPF access, and the same is true of an unprivileged container or a
# CI worker. So the probe distinguishes the two failures by exit status: 2 is
# "not permitted here" (a warning), anything else is a broken install.
bpf_smoke_test() {
    ${1:+sudo -n} python3 - <<'PY'
import errno, sys

# BCC reports a refused bpf() as a plain Exception carrying libbcc's message,
# not as PermissionError, so the message is what has to be classified.
DENIED = ("not permitted", "permission denied", "super-user", "superuser",
          "operation not permitted")
try:
    from bcc import BPF
    BPF(text="int kprobe__sys_clone(void *ctx) { return 0; }")
except PermissionError:
    sys.exit(2)
except OSError as error:
    sys.exit(2 if error.errno in (errno.EPERM, errno.EACCES) else 1)
except Exception as error:
    message = str(error).lower()
    print(error, file=sys.stderr)
    sys.exit(2 if any(token in message for token in DENIED) else 1)
PY
}

probe_status=0
if (( EUID == 0 )); then
    bpf_smoke_test || probe_status=$?
elif sudo -n true 2>/dev/null; then
    bpf_smoke_test sudo || probe_status=$?
else
    probe_status=2
fi
case "$probe_status" in
    0) info "Probe program compiled and loaded." ;;
    2) warn "probe-load check skipped: this environment does not permit bpf()." ;;
    *) fatal "BCC installed, but compiling/loading a probe program failed" ;;
esac

info "BCC and its Python bindings installed successfully."
