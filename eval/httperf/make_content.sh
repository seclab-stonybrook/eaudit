#!/bin/bash
# Materialise the static tree that eval/httperf/uris.txt references.
#
# The measurements replay uris.txt against nginx on port 81. The URIs are the
# paths of the original lab web server, whose content is not redistributable,
# so the tree is synthesised here instead: same paths, same response sizes.
#
# Sizes are the measurement-affecting parameter and are inherited from the
# stand-in tree the numbers in the paper were taken with:
#
#     .pdf/.jpg/.png   262144 bytes (256 KiB)
#     .html            a short stub, as on the original site
#
# Without this tree every URI falls through to the webroot's index.html and
# httperf measures ~60-byte replies -- a syscall and byte profile that has
# nothing to do with the intended workload, and which also feeds
# eval/calibrate_ring's benign envelope.
set -euo pipefail

HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
uris=$HERE/uris.txt
webroot=${1:-/var/www/eprov-artifact}
asset_bytes=${EPROV_HTTPERF_ASSET_BYTES:-262144}

[[ -r $uris ]] || { echo "make_content.sh: no $uris" >&2; exit 1; }

# install.sh keeps its own SUDO array; honour it when we are called from there,
# otherwise work it out. Escalate only when the webroot really is not ours --
# in the image this runs as root at build time and needs no sudo at all.
if [[ -n ${EPROV_SUDO+x} ]]; then
    read -r -a SUDO <<<"$EPROV_SUDO"
elif (( EUID == 0 )); then
    SUDO=()
elif [[ -d $webroot && -w $webroot ]]; then
    SUDO=()
elif [[ ! -e $webroot && -w $(dirname -- "$webroot") ]]; then
    SUDO=()
else
    SUDO=(sudo -n)
fi

# Built under a staging directory owned by the caller, then moved into place,
# so the common case needs exactly one sudo and no per-file privilege.
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT

made=0
while IFS= read -r uri || [[ -n $uri ]]; do
    [[ -n $uri && $uri != \#* ]] || continue
    [[ $uri == /* ]] || { echo "make_content.sh: not an absolute URI: $uri" >&2; exit 1; }
    # Refuse anything that could escape the webroot.
    [[ $uri != *..* ]] || { echo "make_content.sh: rejecting $uri" >&2; exit 1; }
    dest=$stage${uri}
    mkdir -p -- "$(dirname -- "$dest")"
    case "$uri" in
        *.html)
            printf '%s\n' \
                '<!doctype html><title>artifact workload</title><p>ok</p>' > "$dest" ;;
        *)
            truncate -s "$asset_bytes" -- "$dest" ;;
    esac
    made=$((made + 1))
done < "$uris"

"${SUDO[@]}" mkdir -p -- "$webroot"
# Replace wholesale: a stale tree from an older uris.txt would keep serving.
"${SUDO[@]}" rm -rf -- "$webroot/content"
"${SUDO[@]}" cp -a -- "$stage/content" "$webroot/content"
"${SUDO[@]}" chmod -R a+rX -- "$webroot/content"

echo "httperf content: $made files under $webroot/content (assets ${asset_bytes} B)"
