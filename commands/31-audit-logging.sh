#!/usr/bin/env bash
# AF-TITLE: Logging, Auditing & Brute-force Activity
# AF-DESC: auditd, journald persistence, logrotate, auth log analysis and top attacking sources
# AF-CATEGORY: security
# AF-ICON: 📜
# AF-APPLIES: 
# AF-TAGS: security,logs
# ============================================================================
# AF Studio module 31-audit-logging
# Read-only. Exit codes: 0 = PASS/INFO, 1 = WARN, 2 = FAIL.
# Adapts to the host: unsupported/absent components are skipped, never failed.
# ============================================================================
set -uo pipefail

MODULE_NAME="31-audit-logging"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/../lib/common.sh"
AF_MODULE="$MODULE_NAME"
STATUS="PASS"; DETAILS=""

auth_lines() {
    if [[ -r /var/log/auth.log ]]; then tail -n 50000 /var/log/auth.log
    elif [[ -r /var/log/secure ]]; then tail -n 50000 /var/log/secure
    elif command_exists journalctl; then journalctl -u ssh -u sshd --since '-24h' --no-pager -o cat 2>/dev/null | tail -n 50000
    fi
}
main() {
    print_section_header "Section 31: Logging, Auditing & Brute-force Activity"
    print_subsection_header "Logging infrastructure"
    af_has auditd && add PASS "auditd running ($(auditctl -l 2>/dev/null | grep -vc 'No rules' || echo 0) rules)" || add WARN "auditd not running (no kernel-level audit trail)"
    if [[ -d /var/log/journal ]]; then add PASS "journald logs are persistent"; else add INFO "journald is volatile (lost on reboot) - mkdir /var/log/journal"; fi
    af_has rsyslog && add PASS "rsyslog active" || add INFO "rsyslog not active"
    grep -rqsE '^\s*[^#].*@@?[0-9a-z]' /etc/rsyslog.conf /etc/rsyslog.d 2>/dev/null && add PASS "Logs forwarded to a remote syslog" || add INFO "No remote log forwarding (attackers can wipe local logs)"
    command_exists logrotate && add PASS "logrotate installed" || add WARN "logrotate missing: logs can fill the disk"
    local big; big=$(find /var/log -xdev -type f -size +500M 2>/dev/null | head -3 | tr '\n' ' ')
    [[ -n "$big" ]] && add WARN "Log files > 500MB (rotation problem?): $big"
    local m; for f in /var/log/auth.log /var/log/syslog /var/log/secure; do
        [[ -f $f ]] && { m=$(stat -c %a "$f"); [[ "$m" =~ [0-9][0-9][2367]$ ]] && add FAIL "$f writable by others ($m)" || { [[ "$m" =~ [0-9][0-9][4-7]$ ]] && add WARN "$f readable by everyone ($m)"; }; }
    done
    print_subsection_header "Authentication activity (recent log window)"
    local lines; lines=$(auth_lines || true)
    if [[ -z "$lines" ]]; then add INFO "Auth log not readable (run as root)"; else
        local fails; fails=$(grep -cE 'Failed password|Invalid user|authentication failure|Connection closed by (invalid|authenticating)' <<< "$lines" || true)
        local ok; ok=$(grep -c 'Accepted' <<< "$lines" || true)
        add INFO "SSH: $ok successful, $fails failed events in window"
        (( fails > 5000 )) && add WARN "Heavy brute-force pressure ($fails failures)" || true
        local top; top=$(grep -E 'Failed password|Invalid user' <<< "$lines" | grep -oE 'from [0-9a-f:.]+' | awk '{print $2}' | sort | uniq -c | sort -rn | head -5 | awk '{printf "%s(%s) ", $2, $1}')
        [[ -n "$top" ]] && add INFO "Top sources: $top"
        grep -E 'Accepted' <<< "$lines" | grep -q 'for root' && add WARN "Root logged in over SSH recently"
        grep -E 'Accepted password' <<< "$lines" | head -1 | grep -q . && add WARN "Password-based SSH logins succeeded (prefer keys only)"
        local newips; newips=$(grep 'Accepted' <<< "$lines" | grep -oE 'from [0-9a-f:.]+' | awk '{print $2}' | sort -u | wc -l)
        add INFO "$newips distinct source IPs with successful SSH login"
    fi
    print_subsection_header "sudo usage"
    local su; su=$( { grep -h 'sudo:.*COMMAND' /var/log/auth.log /var/log/secure 2>/dev/null || true; } | tail -n 5000 | grep -c COMMAND || true)
    add INFO "$su sudo commands logged in window"
    finish_module "$MODULE_NAME" "$STATUS" "Logging/auth audit finished with status $STATUS" "$DETAILS"
}
main "$@"
