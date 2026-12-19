#!/usr/bin/env bash
# AF-TITLE: Resource & Service Health
# AF-DESC: Load, memory, swap, OOM kills, failed systemd units, zombies, file-descriptor and conntrack pressure
# AF-CATEGORY: performance
# AF-ICON: 📈
# AF-APPLIES: 
# AF-TAGS: performance,system,quick
# ============================================================================
# AF Studio module 33-resource-health
# Read-only. Exit codes: 0 = PASS/INFO, 1 = WARN, 2 = FAIL.
# Adapts to the host: unsupported/absent components are skipped, never failed.
# ============================================================================
set -uo pipefail

MODULE_NAME="33-resource-health"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/../lib/common.sh"
AF_MODULE="$MODULE_NAME"
STATUS="PASS"; DETAILS=""

main() {
    print_section_header "Section 33: Resource & Service Health"
    local cores load1 load5; cores=$(nproc 2>/dev/null || echo 1)
    read -r load1 load5 _ < /proc/loadavg
    awk -v l="$load5" -v c="$cores" 'BEGIN{exit !(l>c*2)}' && add FAIL "5-min load $load5 on $cores cores (>2x)" \
        || { awk -v l="$load5" -v c="$cores" 'BEGIN{exit !(l>c)}' && add WARN "5-min load $load5 exceeds core count $cores" || add PASS "Load $load1/$load5 on $cores cores"; }
    local mt ma st sf; mt=$(awk '/MemTotal/ {print $2}' /proc/meminfo); ma=$(awk '/MemAvailable/ {print $2}' /proc/meminfo)
    local pct=$(( ma * 100 / mt ))
    (( pct < 5 )) && add FAIL "Only ${pct}% memory available" || { (( pct < 15 )) && add WARN "Only ${pct}% memory available" || add PASS "${pct}% memory available ($((ma/1024))MB)"; }
    st=$(awk '/SwapTotal/ {print $2}' /proc/meminfo); sf=$(awk '/SwapFree/ {print $2}' /proc/meminfo)
    if (( st > 0 )); then local su=$(( (st - sf) * 100 / st )); (( su > 60 )) && add WARN "Swap ${su}% used (memory pressure)" || add PASS "Swap use ${su}%"; fi
    local oom; oom=$( { journalctl -k --since '-7 days' --no-pager 2>/dev/null || dmesg 2>/dev/null; } | grep -ciE 'out of memory|oom-kill|killed process' || true)
    (( oom > 0 )) && add WARN "$oom OOM-killer events in 7 days (undersized RAM or leak)" || add PASS "No OOM kills in 7 days"
    if command_exists systemctl && af_has systemd; then
        local failed; failed=$(systemctl --failed --no-legend --no-pager 2>/dev/null | awk '{print $2}' | head -10 | tr '\n' ' ')
        [[ -n "${failed// /}" ]] && add WARN "Failed systemd units: $failed" || add PASS "No failed systemd units"
        systemctl is-system-running 2>/dev/null | grep -q degraded && add WARN "systemd state: degraded"
    fi
    local z; z=$(ps -eo stat= 2>/dev/null | grep -c '^Z' || true)
    (( z > 20 )) && add WARN "$z zombie processes" || add PASS "Zombie processes: $z"
    local fn; fn=$(awk '{print $1" "$3}' /proc/sys/fs/file-nr)
    local fo="${fn% *}" fm="${fn#* }"; (( fo * 100 / fm > 80 )) && add WARN "File descriptors ${fo}/${fm} in use" || add PASS "File descriptors ${fo}/${fm}"
    if [[ -r /proc/sys/net/netfilter/nf_conntrack_count ]]; then
        local cc cm; cc=$(cat /proc/sys/net/netfilter/nf_conntrack_count); cm=$(cat /proc/sys/net/netfilter/nf_conntrack_max)
        (( cc * 100 / cm > 80 )) && add WARN "conntrack table ${cc}/${cm} nearly full (packet drops)" || add PASS "conntrack ${cc}/${cm}"
    fi
    local top; top=$(ps -eo pmem,comm --no-headers --sort=-pmem 2>/dev/null | head -3 | awk '{printf "%s(%s%%) ", $2, $1}')
    add INFO "Top memory: $top"
    local up; up=$(awk '{print int($1/86400)}' /proc/uptime); add INFO "Uptime ${up} days"
    (( up > 365 )) && add WARN "Uptime > 1 year: kernel is certainly unpatched"
    finish_module "$MODULE_NAME" "$STATUS" "Resource health finished with status $STATUS" "$DETAILS"
}
main "$@"
