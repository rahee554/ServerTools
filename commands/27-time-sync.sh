#!/usr/bin/env bash
# AF-TITLE: Time Synchronisation
# AF-DESC: NTP/chrony sync state and offset; clock errors break TLS, DKIM, Kerberos and logs
# AF-CATEGORY: system
# AF-ICON: 🕒
# AF-APPLIES: 
# AF-TAGS: system,quick
# ============================================================================
# AF Studio module 27-time-sync
# Read-only. Exit codes: 0 = PASS/INFO, 1 = WARN, 2 = FAIL.
# Adapts to the host: unsupported/absent components are skipped, never failed.
# ============================================================================
set -uo pipefail

MODULE_NAME="27-time-sync"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/../lib/common.sh"
AF_MODULE="$MODULE_NAME"
STATUS="PASS"; DETAILS=""

main() {
    print_section_header "Section 27: Time Synchronisation"
    local sync=""
    if command_exists timedatectl; then
        sync=$(timedatectl show -p NTPSynchronized --value 2>/dev/null || true)
        local tz; tz=$(timedatectl show -p Timezone --value 2>/dev/null || true)
        add INFO "Timezone: ${tz:-unknown}; local time $(date '+%F %T %Z')"
        [[ "$sync" == yes ]] && add PASS "System clock is NTP-synchronised" || { [[ -n "$sync" ]] && add FAIL "System clock is NOT synchronised"; }
    fi
    if af_has chrony && command_exists chronyc; then
        local off; off=$(chronyc tracking 2>/dev/null | awk '/System time/ {print $4}')
        local stratum; stratum=$(chronyc tracking 2>/dev/null | awk '/Stratum/ {print $3}')
        [[ -n "$off" ]] && { awk -v o="$off" 'BEGIN{exit !(o>1.0)}' && add WARN "chrony offset ${off}s" || add PASS "chrony offset ${off}s (stratum ${stratum:-?})"; }
        [[ "$stratum" == 0 || "$stratum" == 16 ]] && add FAIL "chrony stratum $stratum: no usable time source"
    elif af_has ntpd && command_exists ntpq; then
        ntpq -pn 2>/dev/null | grep -q '^\*' && add PASS "ntpd has a selected peer" || add WARN "ntpd has no selected peer"
    elif af_has timesyncd; then add INFO "systemd-timesyncd in use (SNTP; consider chrony for servers)"
    else add WARN "No time-sync daemon detected (install chrony)"; fi
    af_has virtual && add INFO "Virtual machine: ensure host time sync / avoid double correction"
    [[ -z "$sync" ]] && ! command_exists timedatectl && add INFO "timedatectl unavailable"
    finish_module "$MODULE_NAME" "$STATUS" "Time sync audit finished with status $STATUS" "$DETAILS"
}
main "$@"
