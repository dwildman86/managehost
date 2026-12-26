#!/bin/sh
# Copy the wildye-firewall source into edge-firewall/, which the installer and
# update build for edge servers: sh tools/sync-edge-firewall.sh [../wildye-firewall]
# Copies the committed HEAD only. Commit the result with ManageHost.
set -eu
repo=$(cd "$(dirname "$0")/.." && pwd)
src=${1:-"$repo/../wildye-firewall"}
[ -d "$src/.git" ] || { echo "no wildye-firewall checkout at $src" >&2; exit 1; }
rm -rf "$repo/edge-firewall"
mkdir "$repo/edge-firewall"
git -C "$src" archive HEAD | tar -x -C "$repo/edge-firewall"
rm -rf "$repo/edge-firewall/.github" "$repo/edge-firewall/.gitignore"
git -C "$src" rev-parse HEAD > "$repo/edge-firewall/SOURCE"
echo "edge-firewall/ is wildye-firewall $(cut -c1-12 "$repo/edge-firewall/SOURCE")"
