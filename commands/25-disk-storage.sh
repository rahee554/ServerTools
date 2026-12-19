#!/usr/bin/env bash
# AF-TITLE: Disk & Storage Health
# AF-DESC: Space/inode usage, SMART, RAID/LVM/ZFS health, mount options, swap
# AF-CATEGORY: system
# AF-ICON: 💾
# AF-APPLIES: 
# AF-TAGS: system,performance,quick
# ============================================================================
# AF Studio module 25-disk-storage
# Read-only. Exit codes: 0 = PASS/INFO, 1 = WARN, 2 = FAIL.
# Adapts to the host: unsupported/absent components are skipped, never failed.
# ============================================================================
set -uo pipefail

MODULE_NAME="25-disk-storage"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/../lib/common.sh"
AF_MODULE="$MODULE_NAME"
STATUS="PASS"; DETAILS=""

check_usage() {
    print_subsection_header "Capacity"
    local line use mp
    while read -r _ _ _ _ use mp; do
        use="${use%\%}"; [[ "$use" =~ ^[0-9]+$ ]] || continue
        if   (( use >= 95 )); then add FAIL "$mp is ${use}% full"
        elif (( use >= 85 )); then add WARN "$mp is ${use}% full"
        else add PASS "$mp ${use}%"; fi
    done < <(df -P -x tmpfs -x devtmpfs -x squashfs -x overlay 2>/dev/null | tail -n +2)
    while read -r _ _ _ _ use mp; do
        use="${use%\%}"; [[ "$use" =~ ^[0-9]+$ ]] || continue
        (( use >= 90 )) && add FAIL "$mp inodes ${use}% used" || { (( use >= 80 )) && add WARN "$mp inodes ${use}% used"; }
    done < <(df -Pi -x tmpfs -x devtmpfs -x squashfs -x overlay 2>/dev/null | tail -n +2)
    findmnt -rno TARGET,OPTIONS 2>/dev/null | awk '$2 ~ /(^|,)ro(,|$)/ && $1 !~ /^\/(snap|sys|proc|dev|run|boot)/ {print $1}' | grep -v '^/snap' | while read -r m; do add WARN "$m is mounted read-only (possible FS error)"; done || true
    local logsz; logsz=$(du -sm /var/log 2>/dev/null | cut -f1 || echo 0)
    (( logsz > 2048 )) && add WARN "/var/log is ${logsz}MB (check logrotate)" || add INFO "/var/log size ${logsz}MB"
    local dsz; dsz=$(du -sm /var/lib/docker 2>/dev/null | cut -f1 || echo 0); (( dsz > 20480 )) && add WARN "/var/lib/docker is ${dsz}MB (docker system prune?)"
}
check_hardware() {
    print_subsection_header "Hardware health"
    if af_has smartctl && [[ $EUID -eq 0 ]] && ! af_has virtual; then
        local d; for d in $(lsblk -dno NAME,TYPE 2>/dev/null | awk '$2=="disk"{print $1}'); do
            local h; h=$(smartctl -H "/dev/$d" 2>/dev/null | grep -i 'overall-health\|SMART Health' | head -1)
            [[ -z "$h" ]] && continue
            grep -qiE 'PASSED|OK' <<< "$h" && add PASS "SMART /dev/$d: PASSED" || add FAIL "SMART /dev/$d: $h"
        done
    elif af_has virtual; then add INFO "Virtual machine ($(af_fact virtual)): SMART not applicable, check provider disk health"
    else add INFO "smartctl missing or not root: install smartmontools for disk health"; fi
    if af_has mdraid; then
        grep -E '\[[U_]+\]' /proc/mdstat | grep -q '_' && add FAIL "Software RAID degraded: $(grep -B1 '_' /proc/mdstat | head -2 | tr '\n' ' ')" || add PASS "mdraid arrays healthy"
    fi
    if af_has zfs; then zpool status -x 2>/dev/null | grep -q 'all pools are healthy' && add PASS "ZFS pools healthy" || add FAIL "ZFS: $(zpool status -x 2>/dev/null | head -2 | tr '\n' ' ')"; fi
    if af_has lvm; then lvs --noheadings -o lv_name,lv_attr 2>/dev/null | awk '{print substr($2,5,1)}' | grep -q 'm\|p' && add INFO "LVM thin/mirror volumes present"; fi
    local swap; swap=$(free -m | awk '/^Swap:/ {print $2}')
    [[ "$swap" == 0 ]] && add INFO "No swap configured" || add PASS "Swap ${swap}MB"
    dmesg 2>/dev/null | grep -qiE 'I/O error|EXT4-fs error|XFS.*corrupt|Buffer I/O' && add FAIL "Kernel logged disk I/O or filesystem errors (dmesg)"
}
main() {
    print_section_header "Section 25: Disk & Storage Health"
    check_usage || true; check_hardware || true
    finish_module "$MODULE_NAME" "$STATUS" "Storage audit finished with status $STATUS" "$DETAILS"
}
main "$@"
