#!/bin/bash
# Make sure the throttling experiments have an active calibration profile.
#   --force        measure even if a valid profile is already active
#   --results DIR  keep the calibration evidence in DIR
# Without --force this is a no-op on a host that already has a valid
# /etc/eprov-ring-v4.calibration. Otherwise it measures this host and, if the
# measurement fails, installs the bundled fallback profile.
set -euo pipefail

REPO=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
force=0
results=""
while (( $# )); do
    case "$1" in
        --force) force=1; shift ;;
        --results) (( $# >= 2 )) || { echo "--results needs a directory" >&2; exit 2; }; results=$2; shift 2 ;;
        -h|--help) sed -n '2,7s/^# \{0,1\}//p' "$0"; exit 0 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done
source "$REPO/scripts/calibration_common.sh"
calibrate_or_fallback "$force" "$results"
