#!/usr/bin/env bash
# AF-TITLE: Persistence & Integrity
# AF-DESC: Cron/systemd/ld.so.preload persistence, recently changed system files, odd executables in /tmp
# AF-CATEGORY: security
# AF-ICON: 🧷
# AF-APPLIES: 
# AF-TAGS: security,forensics
# ============================================================================
# AF Studio module 24-persistence-integrity
# Read-only. Exit codes: 0 = PASS/INFO, 1 = WARN, 2 = FAIL.
# Adapts to the host: unsupported/absent components are skipped, never failed.
# ============================================================================
set -uo pipefail

MODULE_NAME="24-persistence-integrity"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/../lib/common.sh"
AF_MODULE="$MODULE_NAME"
STATUS="PASS"; DETAILS=""

check_preload() {
    print_subsection_header "Preload & startup hooks"
    [[ -s /etc/ld.so.preload ]] && add FAIL "/etc/ld.so.preload is non-empty: $(tr '\n' ' ' < /etc/ld.so.preload) (classic rootkit hook)" || add PASS "No ld.so.preload"
    [[ -s /etc/rc.local ]] && grep -vqE '^\s*(#|exit 0|$)' /etc/rc.local && add WARN "/etc/rc.local has commands - review"
    local f
    for f in /etc/profile /etc/bash.bashrc /root/.bashrc /root/.profile; do
        [[ -f $f ]] && grep -qE 'curl[^|]*\|\s*(ba)?sh|wget[^|]*\|\s*(ba)?sh|base64\s+-d|/dev/tcp/' "$f" 2>/dev/null && add FAIL "Suspicious download/exec in $f"
    done
    [[ -z "$(find /etc/profile.d -newermt '-7 days' -type f 2>/dev/null | head -1)" ]] && add PASS "No recent /etc/profile.d changes" || add WARN "Recently modified /etc/profile.d: $(find /etc/profile.d -newermt '-7 days' -type f | head -3 | tr '\n' ' ')"
}
check_cron() {
    print_subsection_header "Scheduled tasks"
    local f bad=0
    local files; files=$(ls /etc/crontab /etc/cron.d/* /var/spool/cron/crontabs/* /var/spool/cron/* 2>/dev/null || true)
    for f in $files; do
        grep -qE 'curl[^|]*\|\s*(ba)?sh|wget[^|]*\|\s*(ba)?sh|base64\s+-d|/dev/tcp/|nc\s+.*-e|python.*socket|\.(x|sh) *>? */dev/null.*(/tmp|/dev/shm)' "$f" 2>/dev/null && { add FAIL "Suspicious cron content in $f"; bad=1; }
        grep -qE '(/tmp|/dev/shm|/var/tmp)/' "$f" 2>/dev/null && { add WARN "$f runs something from a temp directory"; bad=1; }
    done
    local w; w=$(find /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly -type f -perm -0002 2>/dev/null | head -3 || true)
    [[ -n "$w" ]] && { add FAIL "World-writable cron files: $w"; bad=1; }
    local rc; rc=$(find /etc/cron* /var/spool/cron -type f -newermt '-7 days' 2>/dev/null | head -5 | tr '\n' ' ' || true)
    [[ -n "$rc" ]] && add INFO "Cron files modified in last 7 days: $rc"
    [[ $bad -eq 0 ]] && add PASS "No suspicious cron entries"
    if command_exists systemctl; then
        local u; u=$(find /etc/systemd/system /usr/lib/systemd/system -maxdepth 2 -name '*.service' -newermt '-7 days' 2>/dev/null | head -5 | tr '\n' ' ' || true)
        [[ -n "$u" ]] && add INFO "systemd units created/changed in last 7 days: $u"
        grep -rlE '(/tmp|/dev/shm|/var/tmp)/' /etc/systemd/system 2>/dev/null | head -3 | while read -r x; do add WARN "systemd unit references temp dir: $x"; done || true
    fi
}
check_tmp() {
    print_subsection_header "Temp directories"
    local d out
    for d in /tmp /var/tmp /dev/shm; do
        [[ -d $d ]] || continue
        out=$(find "$d" -maxdepth 3 -type f -executable -size +10k 2>/dev/null | head -20 || true)
        local elf=""
        while read -r f; do [[ -z "$f" ]] && continue; head -c4 "$f" 2>/dev/null | grep -q 'ELF' && elf+="$f "; done <<< "$out"
        [[ -n "$elf" ]] && add WARN "Executable binaries in $d: $elf" || add PASS "No executable ELF files in $d"
        local hid; hid=$(find "$d" -maxdepth 2 -name '.*' ! -name '.' ! -name '..' ! -name '.X11-unix' ! -name '.ICE-unix' ! -name '.font-unix' ! -name '.XIM-unix' ! -name '.Test-unix' ! -name '.s.PGSQL*' 2>/dev/null | head -5 | tr '\n' ' ')
        [[ -n "$hid" ]] && add INFO "Hidden entries in $d: $hid"
    done
}
check_recent_system() {
    print_subsection_header "Recently changed critical files (7 days)"
    local f ch=""
    for f in /etc/passwd /etc/shadow /etc/group /etc/sudoers /etc/ssh/sshd_config /etc/hosts /etc/resolv.conf /etc/ld.so.conf; do
        [[ -e $f && -n "$(find "$f" -newermt '-7 days' 2>/dev/null)" ]] && ch+="$f "
    done
    [[ -n "$ch" ]] && add INFO "Changed: $ch(expected if you administered the server)" || add PASS "No critical config changes in 7 days"
    local suid; suid=$(find /usr /opt /home /tmp /var -xdev -type f -perm -4000 -newermt '-7 days' 2>/dev/null | head -5 | tr '\n' ' ' || true)
    [[ -n "$suid" ]] && add WARN "New SUID files in last 7 days: $suid" || add PASS "No new SUID binaries"
    if command_exists dpkg && command_exists debsums && [[ $EUID -eq 0 ]]; then
        local bad; bad=$(timeout 120 debsums -s -c 2>/dev/null | grep -E '^/(bin|sbin|usr/bin|usr/sbin)' | head -5 | tr '\n' ' ' || true)
        [[ -n "$bad" ]] && add FAIL "Packaged binaries differ from checksums: $bad" || add PASS "debsums: system binaries match package checksums"
    else add INFO "Install debsums for package-integrity verification"; fi
}
main() {
    print_section_header "Section 24: Persistence & Integrity"
    check_preload || true; check_cron || true; check_tmp || true; check_recent_system || true
    finish_module "$MODULE_NAME" "$STATUS" "Persistence/integrity audit finished with status $STATUS" "$DETAILS"
}
main "$@"
