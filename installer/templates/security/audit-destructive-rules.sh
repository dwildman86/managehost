#!/bin/bash
# ManageHost: writes the audit rules for destructive programs (mkfs, wipefs, shred, dd, the firewalls, kill),
# naming each program by the file it is now. A rule for a file that's gone stops the rest of the rules loading
# and fails audit-rules.service, and package updates move these files (alternatives, coreutils' variants), so
# this runs before every load (audit-rules.service's ExecStartPre) as well as on install and update.
#   audit-destructive-rules.sh <rules file>
set -u
out=${1:-/etc/audit/rules.d/managehost-destructive.rules}
tmp=$(mktemp) || exit 0
seen=" "
printf '%s\n' '## ManageHost: destructive programs (managed by ManageHost; edits are overwritten).' > "$tmp"
for p in mkfs mkfs.ext4 mkfs.xfs mkfs.btrfs mke2fs wipefs shred dd iptables ip6tables nft kill; do
    real=$(PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin command -v "$p" 2> /dev/null) || continue
    [[ "$real" == /* ]] || continue
    real=$(readlink -f "$real") || continue
    [[ -f "$real" && -x "$real" ]] || continue
    [[ "$seen" == *" ${real} "* ]] && continue
    seen+="${real} "
    printf -- '-a always,exit -F arch=b64 -S execve -F exe=%s -k mh-destructive\n' "$real" >> "$tmp"
done
if ! cmp -s "$tmp" "$out" 2> /dev/null; then
    install -m 0640 "$tmp" "$out"
fi
rm -f "$tmp"
exit 0
