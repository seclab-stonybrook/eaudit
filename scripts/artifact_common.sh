#!/bin/bash
# Shared result recording and host validation for the artifact entry points.

artifact_init() {
    local suite=$1 requested=${2:-}
    shift 2
    local stamp
    stamp=$(date -u +%Y%m%dT%H%M%SZ)
    RESULT_DIR=${requested:-"$REPO/results/${suite}-${stamp}"}
    if [[ -e "$RESULT_DIR" ]]; then
        echo "result path already exists: $RESULT_DIR" >&2
        return 1
    fi
    mkdir -p "$RESULT_DIR/logs"
    RESULT_DIR=$(realpath -- "$RESULT_DIR")
    COMMAND_LOG="$RESULT_DIR/commands.log"
    STATUS_FILE="$RESULT_DIR/status.tsv"
    printf 'step\tstatus\tstarted_utc\tended_utc\tlog\n' > "$STATUS_FILE"
    {
        echo "suite=$suite"
        echo "started_utc=$(date -u +%FT%TZ)"
        echo "repository=$(basename -- "$REPO")"
        echo "revision=$(git -C "$REPO" rev-parse HEAD 2>/dev/null || echo unknown)"
        echo "dirty=$(git -C "$REPO" status --porcelain 2>/dev/null | sed -n '1p' | grep -q . && echo yes || echo no)"
        echo "kernel=$(uname -srmo)"
        echo "cpus=$(nproc)"
        echo "memory_kib=$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)"
        printf 'command=%q' "$0"
        local argument
        for argument in "$@"; do
            argument=${argument//$RESULT_DIR/<results>}
            argument=${argument//$REPO/<repo>}
            printf ' %q' "$argument"
        done
        printf '\n'
    } > "$RESULT_DIR/config.txt"
}

record_command() {
    local argument
    printf '[%s]' "$(date -u +%FT%TZ)" >> "$COMMAND_LOG"
    for argument in "$@"; do
        argument=${argument//$RESULT_DIR/<results>}
        argument=${argument//$REPO/<repo>}
        printf ' %q' "$argument" >> "$COMMAND_LOG"
    done
    printf '\n' >> "$COMMAND_LOG"
}

run_step() {
    local name=$1
    shift
    local started ended rc log
    started=$(date -u +%FT%TZ)
    log="$RESULT_DIR/logs/$name.log"
    record_command "$@"
    echo "[$started] START $name"
    set +e
    "$@" 2>&1 | tee "$log"
    rc=${PIPESTATUS[0]}
    set -e
    ended=$(date -u +%FT%TZ)
    if (( rc == 0 )); then
        printf '%s\tPASS\t%s\t%s\tlogs/%s.log\n' "$name" "$started" "$ended" "$name" >> "$STATUS_FILE"
        echo "[$ended] PASS  $name"
    else
        printf '%s\tFAIL(%d)\t%s\t%s\tlogs/%s.log\n' "$name" "$rc" "$started" "$ended" "$name" >> "$STATUS_FILE"
        echo "[$ended] FAIL  $name (exit $rc)" >&2
    fi
    return "$rc"
}

preflight_reset() { PREFLIGHT_ERRORS=(); }

preflight_error() { PREFLIGHT_ERRORS+=("$*"); }

require_command() {
    command -v "$1" >/dev/null 2>&1 || preflight_error "missing command '$1'"
}

require_file() {
    [[ -f "$1" ]] || preflight_error "missing file '$1'"
}

require_dir() {
    [[ -d "$1" ]] || preflight_error "missing directory '$1'"
}

preflight_runtime() {
    local command
    for command in bash python3 make g++ awk sed grep timeout realpath nproc ps \
                   stat df systemctl systemd-run; do
        require_command "$command"
    done
    # ecapd runs the logger under time(1), not the bash keyword.
    type -P time >/dev/null || preflight_error "missing command 'time' (package time)"
    sudo -n true >/dev/null 2>&1 || preflight_error "passwordless cached sudo is unavailable (run: sudo -v)"
    python3 -c 'from bcc import BPF' >/dev/null 2>&1 || preflight_error "Python BCC bindings are unavailable"
    sudo -n test -r /sys/kernel/btf/vmlinux || preflight_error "kernel BTF is unavailable at /sys/kernel/btf/vmlinux"
    if ! sudo -n test -d /sys/kernel/tracing/events/syscalls && \
       ! sudo -n test -d /sys/kernel/debug/tracing/events/syscalls; then
        preflight_error "kernel syscall tracepoint schemas are unavailable"
    fi
    [[ $(stat -fc %T /sys/fs/cgroup 2>/dev/null) == cgroup2fs ]] || preflight_error "cgroup v2 is not mounted at /sys/fs/cgroup"
    [[ -d /run/systemd/system ]] || preflight_error "systemd is not running as the host service manager"
    require_file "$REPO/eval/run_throttle_case"
    # The suites' calibration step installs /etc/eprov-ring-v4.calibration
    # (measured, or the bundled fallback); only an explicit profile must exist.
    [[ -z ${EPROV_RING_CALIBRATION:-} ]] || require_file "$EPROV_RING_CALIBRATION"
    local free_gib
    free_gib=$(df -Pk "$RESULT_DIR" | awk 'NR == 2 {print int($4 / 1048576)}')
    (( free_gib >= ${EPROV_MIN_FREE_GIB:-8} )) || preflight_error "only ${free_gib} GiB free; ${EPROV_MIN_FREE_GIB:-8} GiB required"
}

# preflight_full_assets is unused: kernbuild and browser are not part of this
# artifact, so its kernel-source and browser checks no longer apply.
#preflight_full_assets() {
#    require_command httperf
#    require_command curl
#    require_command firefox
#    require_command xdotool
#    require_command pkill
#    require_dir "$REPO/eval/kernel"
#    require_file "$REPO/eval/kernel/Makefile"
#    require_dir "$REPO/eval/browser/tmp"
#    local browser_batches
#    browser_batches=$(find "$REPO/eval/browser/tmp" -maxdepth 1 -type f -name 'url_batch_[0-9][0-9]' 2>/dev/null | wc -l || true)
#    (( browser_batches >= 13 )) || preflight_error "browser URL batches are incomplete (need 13, found $browser_batches)"
#    [[ -n ${DISPLAY:-} ]] || preflight_error "DISPLAY is unset; the browser workload needs a graphical session"
#    curl -fsS --max-time 3 http://127.0.0.1:81/ >/dev/null 2>&1 || preflight_error "nginx workload endpoint is unavailable on port 81"
#}

preflight_finish() {
    if (( ${#PREFLIGHT_ERRORS[@]} == 0 )); then
        printf 'preflight\tPASS\t%s\t%s\tconfig.txt\n' "$(date -u +%FT%TZ)" "$(date -u +%FT%TZ)" >> "$STATUS_FILE"
        return 0
    fi
    {
        echo "Preflight failed before any experiment started:"
        printf '  - %s\n' "${PREFLIGHT_ERRORS[@]}"
    } | tee "$RESULT_DIR/logs/preflight.log" >&2
    printf 'preflight\tFAIL\t%s\t%s\tlogs/preflight.log\n' "$(date -u +%FT%TZ)" "$(date -u +%FT%TZ)" >> "$STATUS_FILE"
    return 1
}

start_sudo_keepalive() {
    (while sudo -n true >/dev/null 2>&1; do sleep 45; done) &
    SUDO_KEEPALIVE_PID=$!
}

stop_sudo_keepalive() {
    if [[ -n ${SUDO_KEEPALIVE_PID:-} ]]; then
        kill "$SUDO_KEEPALIVE_PID" 2>/dev/null || true
        wait "$SUDO_KEEPALIVE_PID" 2>/dev/null || true
    fi
}
