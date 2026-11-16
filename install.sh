#!/bin/bash
# Provision and validate a host for the artifact runners.
set -euo pipefail

REPO=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
install_packages=1
calibrate=0
full_assets=0
check_only=0
calibration_source=""
fallback_calibration="$REPO/eval/eprov-ring-v4.fallback.calibration"

usage() {
    cat <<'EOF'
Usage: ./install.sh [options]
  --calibrate           create and install the host-specific throttle profile
  --calibration FILE    install an already generated throttle profile
  --full-assets         fetch kernel source and prepare browser inputs
  --skip-packages       do not use apt-get
  --check-only          only report whether prerequisites are present
EOF
}

while (( $# )); do
    case "$1" in
        --calibrate) calibrate=1; shift ;;
        --calibration) (( $# >= 2 )) || { echo "--calibration needs a file" >&2; exit 2; }; calibration_source=$2; shift 2 ;;
        --full-assets) full_assets=1; shift ;;
        --skip-packages) install_packages=0; shift ;;
        --check-only) check_only=1; install_packages=0; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
done

if (( EUID == 0 )); then
    SUDO=()
else
    SUDO=(sudo)
fi

source "$REPO/scripts/calibration_common.sh"

check_host() {
    local failed=0 command
    for command in bash python3 make g++ awk sed grep timeout realpath nproc \
                   stat systemctl systemd-run; do
        if ! command -v "$command" >/dev/null 2>&1; then
            echo "missing command: $command" >&2
            failed=1
        fi
    done
    # ecapd runs the logger under time(1); `command -v` would find the bash keyword.
    if ! type -P time >/dev/null; then
        echo "missing command: time (package time)" >&2
        failed=1
    fi
    if ! python3 -c 'from bcc import BPF' >/dev/null 2>&1; then
        echo "missing Python BCC bindings" >&2
        failed=1
    fi
    if ! "${SUDO[@]}" test -r /sys/kernel/btf/vmlinux; then
        echo "missing kernel BTF: /sys/kernel/btf/vmlinux" >&2
        failed=1
    fi
    if ! "${SUDO[@]}" test -d /sys/kernel/tracing/events/syscalls && \
       ! "${SUDO[@]}" test -d /sys/kernel/debug/tracing/events/syscalls; then
        echo "kernel syscall tracepoint schemas are unavailable" >&2
        failed=1
    fi
    if [[ $(stat -fc %T /sys/fs/cgroup 2>/dev/null) != cgroup2fs ]]; then
        echo "cgroup v2 is not mounted at /sys/fs/cgroup" >&2
        failed=1
    fi
    if [[ ! -r /etc/eprov-ring-v4.calibration ]]; then
        echo "missing /etc/eprov-ring-v4.calibration (use --calibrate or --calibration FILE)" >&2
        failed=1
    elif ! active_calibration_valid; then
        echo "invalid or insecure /etc/eprov-ring-v4.calibration" >&2
        failed=1
    elif active_calibration_is_fallback; then
        echo "WARNING: bundled fallback calibration is active; throttling is not host-calibrated." >&2
    fi
    if (( full_assets )); then
        [[ -f "$REPO/eval/kernel/Makefile" ]] || { echo "missing eval/kernel source" >&2; failed=1; }
        command -v firefox >/dev/null 2>&1 || { echo "missing firefox" >&2; failed=1; }
        command -v xdotool >/dev/null 2>&1 || { echo "missing xdotool" >&2; failed=1; }
        local browser_batches
        browser_batches=$(find "$REPO/eval/browser/tmp" -maxdepth 1 -type f -name 'url_batch_[0-9][0-9]' 2>/dev/null | wc -l || true)
        (( browser_batches >= 13 )) || { echo "browser URL batches are incomplete" >&2; failed=1; }
    fi
    return "$failed"
}

if (( check_only )); then
    check_host
    echo "Artifact prerequisites are present."
    exit 0
fi

if (( EUID != 0 )); then
    sudo -v
fi

if (( install_packages )); then
    "${SUDO[@]}" apt-get update
    packages=(build-essential g++ make python3 libelf-dev zlib1g-dev libssl-dev
              bc flex bison curl time xz-utils
              nginx httperf procps linux-headers-"$(uname -r)")
    if (( full_assets )); then
        packages+=(firefox xdotool)
    fi
    "${SUDO[@]}" env DEBIAN_FRONTEND=noninteractive apt-get install -y "${packages[@]}"
    "$REPO/scripts/bcc_install.sh" --skip-update
fi

# Keep the benchmark web service isolated from the distribution's port-80 site.
webroot=/var/www/eprov-artifact
site=/etc/nginx/sites-available/eprov-artifact
"${SUDO[@]}" mkdir -p "$webroot"
printf '%s\n' '<!doctype html><title>artifact workload</title><p>ok</p>' | \
    "${SUDO[@]}" tee "$webroot/index.html" >/dev/null
nginx_tmp=$(mktemp)
trap 'rm -f -- "$nginx_tmp"' EXIT
cat > "$nginx_tmp" <<EOF
server {
    listen 81 default_server;
    listen [::]:81 default_server;
    root $webroot;
    # A miss must be a 404, not a silent fall-through to index.html: the
    # httperf URIs used to resolve to a 57-byte page and still return 200,
    # which made the benchmark look healthy while measuring nothing.
    location = / { try_files /index.html =404; }
    location / { try_files \$uri \$uri/index.html =404; }
}
EOF
"${SUDO[@]}" install -m 0644 "$nginx_tmp" "$site"
"${SUDO[@]}" ln -sfn "$site" /etc/nginx/sites-enabled/eprov-artifact

# The tree eval/httperf/uris.txt replays. Must exist before nginx is checked.
EPROV_SUDO="${SUDO[*]}" "$REPO/eval/httperf/make_content.sh" "$webroot"

"${SUDO[@]}" nginx -t
# `enable --now` is a no-op when nginx is already running -- which it is in the
# container image, started by systemd at boot -- so the new site would never be
# loaded and port 81 would stay closed. reload-or-restart covers both a fresh
# host (not running yet) and a running server with stale config.
if ! "${SUDO[@]}" systemctl is-enabled --quiet nginx; then
    "${SUDO[@]}" systemctl enable nginx
fi
"${SUDO[@]}" systemctl reload-or-restart nginx

if (( full_assets )); then
    if [[ ! -f "$REPO/eval/kernel/Makefile" ]]; then
        archive=$(mktemp --suffix=.tar.xz)
        asset_dir=$(mktemp -d)
        trap 'rm -f -- "$nginx_tmp" "$archive"; rm -rf -- "$asset_dir"' EXIT
        curl -fL --retry 3 -o "$archive" \
            https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-6.6.2.tar.xz
        tar -xJf "$archive" -C "$asset_dir"
        mv "$asset_dir/linux-6.6.2" "$REPO/eval/kernel"
    fi
    mkdir -p "$REPO/eval/browser/tmp"
    python3 "$REPO/eval/browser/sample-urls.py" \
        "$REPO/eval/browser/urls.csv" "$REPO/eval/browser/tmp/bm_urls" 125
    rm -f -- "$REPO/eval/browser/tmp"/url_batch_*
    split -l 10 -a 2 -d "$REPO/eval/browser/tmp/bm_urls" \
        "$REPO/eval/browser/tmp/url_batch_"
fi

make -C "$REPO" all
make -C "$REPO/eval/postmark"
for directory in chmod clone3 execve kill mprotect rename setuid; do
    [[ -f "$REPO/eval/$directory/Makefile" ]] || {
        echo "missing workload Makefile: eval/$directory/Makefile" >&2
        exit 1
    }
    make -C "$REPO/eval/$directory"
done

if [[ -n $calibration_source ]]; then
    install_calibration "$calibration_source"
elif (( calibrate )); then
    # An explicit --calibrate always measures, even if an older profile
    # exists. If the measurement fails, throttling falls back to the bundled
    # (predefined) profile unless a valid one is already active.
    calibrate_or_fallback 1 "${EPROV_CALIBRATION_RESULTS:-}"
fi

check_host
curl -fsS --max-time 3 http://127.0.0.1:81/ >/dev/null
# A 200 on / proves only that nginx answers. Check one real asset's size too,
# so a webroot that 404s or falls through cannot pass validation.
asset_bytes=${EPROV_HTTPERF_ASSET_BYTES:-262144}
# Deliberately not `head -1`: 19 of the URIs are small .html stubs, and if one
# of those ever sorts first the size comparison below would reject a good host.
probe=$(grep -m1 -v '\.html$' "$REPO/eval/httperf/uris.txt")
got=$(curl -fsS --max-time 5 -o /dev/null -w '%{size_download}' \
        "http://127.0.0.1:81${probe}") || {
    echo "the httperf workload asset ${probe} is not served on port 81" >&2
    exit 1
}
if (( got != asset_bytes )); then
    echo "http://127.0.0.1:81${probe} returned ${got} bytes, expected ${asset_bytes}" >&2
    echo "(re-run $REPO/eval/httperf/make_content.sh)" >&2
    exit 1
fi
echo "Installation and host validation completed."
