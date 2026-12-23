#!/usr/bin/env bash
# Replaces zoneinfo.zip with the time zone data of the installed Go toolchain
# and writes its release and checksum into zones.go. A new release changes the
# rules by which every grant with business hours is judged, so say so in the
# commit.
set -euo pipefail

cd -- "$(dirname -- "$0")"
source="$(go env GOROOT)/lib/time"
release="$(sed -n 's/^DATA=\([0-9][0-9][0-9][0-9][a-z]*\)$/\1/p' "$source/update.bash")"
if [[ -z "$release" ]]; then
    echo "No time zone release found in $source/update.bash" >&2
    exit 1
fi
install -m 644 -- "$source/zoneinfo.zip" zoneinfo.zip
sum="$(sha256sum zoneinfo.zip | cut -d ' ' -f 1)"
sed -i -e "s/^const TimeZoneRelease = .*/const TimeZoneRelease = \"$release\"/" \
    -e "s/^const zoneArchiveSHA256 = .*/const zoneArchiveSHA256 = \"$sum\"/" zones.go
echo "Time zone data $release"
