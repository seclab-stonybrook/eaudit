# Throttle-profile installation shared by install.sh and the suite runners.
# Source after setting REPO; SUDO and fallback_calibration have defaults.

if ! declare -p SUDO >/dev/null 2>&1; then
    if (( EUID == 0 )); then SUDO=(); else SUDO=(sudo); fi
fi
: "${fallback_calibration:=$REPO/eval/eprov-ring-v4.fallback.calibration}"

active_calibration_valid() {
    python3 - "$REPO" /etc/eprov-ring-v4.calibration <<'PY' >/dev/null 2>&1
import sys
sys.path.insert(0, sys.argv[1])
from byte_calibration import load
load(sys.argv[2], enforce=True)
PY
}

active_calibration_is_fallback() {
    grep -q '^# eprov-fallback-profile=1$' \
        /etc/eprov-ring-v4.calibration 2>/dev/null
}

validate_calibration_source() {
    python3 - "$REPO" "$1" <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
from byte_calibration import load
load(sys.argv[2])
PY
}

install_calibration() {
    local source=$1 installed_tmp
    validate_calibration_source "$source"
    installed_tmp=$("${SUDO[@]}" mktemp /etc/.eprov-ring-v4.calibration.XXXXXX)
    if ! "${SUDO[@]}" install -m 0644 "$source" "$installed_tmp" ||
       ! validate_calibration_source "$installed_tmp"; then
        "${SUDO[@]}" rm -f -- "$installed_tmp"
        return 1
    fi
    "${SUDO[@]}" mv -f -- "$installed_tmp" /etc/eprov-ring-v4.calibration
}

# calibrate_or_fallback FORCE [RESULTS_DIR]
# Measure this host and install the profile. FORCE=1 always measures; FORCE=0
# measures only when no valid profile is active. A failed measurement keeps a
# valid active profile or installs the bundled fallback (predefined
# thresholds), so the throttling experiments always have a profile. Returns
# nonzero only if no valid profile could be installed.
calibrate_or_fallback() {
    local force=$1 results=${2:-} active_was_valid=0 calibration_tmp
    local calibration_args
    active_calibration_valid && active_was_valid=1
    if (( ! force && active_was_valid )); then
        if active_calibration_is_fallback; then
            echo "Throttle calibration: bundled fallback profile is active" \
                 "(./install.sh --calibrate measures this host)." >&2
        else
            echo "Throttle calibration: host-measured profile is active." >&2
        fi
        return 0
    fi
    # An explicit measurement keeps the active profile intact until the
    # replacement has passed validation.
    calibration_tmp=$(mktemp)
    rm -f -- "$calibration_tmp"
    # Keep the calibrator and its workloads under the invoking account;
    # run_throttle_case elevates only the logger/systemd operations it
    # needs. Running the whole calibrator through sudo would measure root
    # workloads even though the artifact experiments run as this user.
    calibration_args=(--output "$calibration_tmp")
    if [[ -n $results ]]; then
        calibration_args+=(--results "$results")
    fi
    if "$REPO/eval/calibrate_ring" "${calibration_args[@]}"; then
        install_calibration "$calibration_tmp"
        rm -f -- "$calibration_tmp"
        echo "Throttle calibration: installed the host-measured profile." >&2
        return 0
    fi
    rm -f -- "$calibration_tmp"
    if (( active_was_valid )) && ! active_calibration_is_fallback; then
        echo "WARNING: host calibration failed; keeping the previously measured profile." >&2
    elif (( active_was_valid )); then
        echo "WARNING: host calibration failed; keeping the bundled fallback profile." >&2
    else
        echo "WARNING: host calibration failed; installing the bundled fallback profile." >&2
        install_calibration "$fallback_calibration" || return 1
    fi
    echo "WARNING: see the calibration evidence for the reason; rerun" \
         "./install.sh --calibrate to retry." >&2
}
