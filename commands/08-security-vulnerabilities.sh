#!/usr/bin/env bash
# AF-TITLE: Security Baseline
# AF-DESC: Accounts, permissions, patches, exposure, relay, firewall
# AF-CATEGORY: security
# AF-ICON: 🛡️
# AF-APPLIES: 
# AF-TAGS: security,quick

# ============================================================================
# AF Mail & Security Analyzer v3.1 - Security Vulnerability Assessment
# ============================================================================
# Module: 08-security-vulnerabilities
# Exit codes: 0 = PASS/INFO, 1 = WARN, 2 = FAIL
# Environment: AF_DOMAIN (override domain), see docs/CONFIGURATION.md
# ============================================================================

set -uo pipefail

MODULE_NAME="08-security-vulnerabilities"
MODULE_DESC="Security Vulnerability Assessment"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/../lib/common.sh"
AF_MODULE="$MODULE_NAME"

STATUS="PASS"
DETAILS=""

# Record a finding: add <PASS|WARN|FAIL|INFO> <message>
add() {
    local level="$1"; shift
    local msg="$*"
    case "$level" in
        PASS) echo -e "  ${GREEN}✓${RESET} $msg" ;;
        WARN) echo -e "  ${YELLOW}⚠️  $msg${RESET}"; STATUS=$(worst_status "$STATUS" WARN) ;;
        FAIL) echo -e "  ${RED}✗ $msg${RESET}";  STATUS=$(worst_status "$STATUS" FAIL) ;;
        *)    echo -e "  ${BLUE}ℹ${RESET} $msg" ;;
    esac
    DETAILS+="[$level] $msg"$'\n'
}

check_accounts() {
    print_subsection_header "Accounts"
    local uid0
    uid0=$(awk -F: '$3==0 && $1!="root" {print $1}' /etc/passwd 2>/dev/null || true)
    [[ -n "$uid0" ]] && add FAIL "Non-root accounts with UID 0: $uid0" || add PASS "Only root has UID 0"
    if [[ -r /etc/shadow ]]; then
        local empty
        empty=$(awk -F: '$2=="" {print $1}' /etc/shadow || true)
        [[ -n "$empty" ]] && add FAIL "Accounts with EMPTY password: $empty" || add PASS "No empty passwords"
    else
        add INFO "Cannot read /etc/shadow (run as root for password checks)"
    fi
}

check_perms() {
    print_subsection_header "File permissions"
    local f mode
    for f in /etc/passwd:644 /etc/shadow:640 /etc/group:644 /etc/gshadow:640 /etc/ssh/sshd_config:644; do
        [[ -e "${f%%:*}" ]] || continue
        mode=$(stat -c %a "${f%%:*}")
        if (( 8#$mode & 8#002 )); then add FAIL "${f%%:*} is world-writable ($mode)"
        elif [[ "${f%%:*}" == /etc/shadow && $(( 8#$mode & 8#007 )) -ne 0 ]]; then add FAIL "/etc/shadow readable by others ($mode)"
        else add PASS "${f%%:*} mode $mode"; fi
    done
    local ww
    ww=$(find /etc -xdev -type f -perm -0002 2>/dev/null | head -5 || true)
    [[ -n "$ww" ]] && add FAIL "World-writable files in /etc: $(echo $ww)" || add PASS "No world-writable files in /etc"
}

check_updates() {
    print_subsection_header "Patch level"
    [[ -f /var/run/reboot-required ]] && add WARN "Reboot required (kernel/libc update pending)" || add PASS "No reboot pending"
    if command_exists apt-get; then
        local sec
        sec=$(apt-get -s -o Debug::NoLocking=1 upgrade 2>/dev/null | grep -c '^Inst.*[Ss]ecurity' || true)
        if   (( sec > 0 )); then add WARN "$sec security updates pending (apt upgrade)"
        else add PASS "No pending security updates (per local apt cache)"; fi
    fi
    if dpkg -s unattended-upgrades >/dev/null 2>&1; then add PASS "unattended-upgrades installed"
    elif command_exists dpkg; then add WARN "unattended-upgrades not installed"; fi
}

check_network() {
    print_subsection_header "Network exposure"
    if command_exists ss; then
        local risky p
        for p in 23 21 69 111 512 513 514 2049 3306 5432 6379 11211 27017; do
            if ss -H -ltn "( sport = :$p )" 2>/dev/null | awk '{print $4}' | grep -qvE '^(127\.|\[::1\])'; then
                risky+="$p "
            fi
        done
        [[ -n "${risky:-}" ]] && add WARN "Services exposed on non-loopback: ${risky}" || add PASS "No risky services exposed publicly"
    else
        add INFO "ss not available"
    fi
    local k v
    for k in net.ipv4.tcp_syncookies:1 net.ipv4.conf.all.rp_filter:1 net.ipv4.conf.all.accept_redirects:0 net.ipv4.conf.all.accept_source_route:0; do
        v=$(sysctl -n "${k%%:*}" 2>/dev/null || echo "?")
        [[ "$v" == "${k##*:}" ]] && add PASS "${k%%:*}=$v" || add WARN "${k%%:*}=$v (recommended ${k##*:})"
    done
}

check_mail() {
    print_subsection_header "Mail relay"
    if command_exists exim4 && [[ -r /etc/exim4/update-exim4.conf.conf ]]; then
        local nets
        nets=$(grep -E "^dc_relay_nets=" /etc/exim4/update-exim4.conf.conf | cut -d"'" -f2 || true)
        if [[ "$nets" == *"0.0.0.0/0"* || "$nets" == "*" ]]; then add FAIL "Exim relays for any network (dc_relay_nets=$nets) - OPEN RELAY"
        elif [[ -n "$nets" ]]; then add WARN "Exim relays for: $nets (verify)"
        else add PASS "Exim has no extra relay networks"; fi
    else
        add INFO "Exim4 config not found, relay check skipped"
    fi
}

check_misc() {
    print_subsection_header "Misc hardening"
    local suid
    suid=$(find /usr/bin /usr/sbin /bin /sbin -xdev -type f -perm -4000 2>/dev/null | wc -l || true)
    add INFO "$suid SUID binaries in standard paths"
    if command_exists findmnt; then
        findmnt -no OPTIONS /tmp 2>/dev/null | grep -q noexec && add PASS "/tmp mounted noexec" || add INFO "/tmp is not noexec (optional hardening)"
    fi
    if command_exists ufw; then ufw status 2>/dev/null | grep -q 'Status: active' && add PASS "UFW firewall active" || add WARN "UFW installed but inactive"
    elif command_exists iptables && iptables -S 2>/dev/null | grep -q '^-A'; then add PASS "iptables rules present"
    else add WARN "No active firewall detected"; fi
}

main() {
    print_section_header "Section 08: Security Vulnerability Assessment"
    check_accounts || true; check_perms || true; check_updates || true; check_network || true; check_mail || true; check_misc || true
    finish_module "$MODULE_NAME" "$STATUS" "Vulnerability assessment finished with status $STATUS" "$DETAILS"
}

main "$@"
