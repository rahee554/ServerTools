#!/usr/bin/env bash
# AF-TITLE: Firewall Policy
# AF-DESC: ufw / firewalld / nftables / iptables policy, default-drop, IPv6 parity, exposed ports
# AF-CATEGORY: network
# AF-ICON: 🧱
# AF-APPLIES: 
# AF-TAGS: security,network,quick
# ============================================================================
# AF Studio module 21-firewall
# Read-only. Exit codes: 0 = PASS/INFO, 1 = WARN, 2 = FAIL.
# Adapts to the host: unsupported/absent components are skipped, never failed.
# ============================================================================
set -uo pipefail

MODULE_NAME="21-firewall"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/../lib/common.sh"
AF_MODULE="$MODULE_NAME"
STATUS="PASS"; DETAILS=""

check_tools() {
    print_subsection_header "Active firewall"
    local active=""
    if command_exists ufw && ufw status 2>/dev/null | grep -q 'Status: active'; then active+="ufw "; add PASS "UFW is active"
        ufw status verbose 2>/dev/null | grep -i '^Default:' | sed 's/^/    /'
        ufw status verbose 2>/dev/null | grep -qi 'deny (incoming)\|reject (incoming)' && add PASS "UFW default incoming: deny" || add FAIL "UFW default incoming is not deny"
    fi
    if command_exists firewall-cmd && firewall-cmd --state 2>/dev/null | grep -q running; then active+="firewalld "; add PASS "firewalld is running (zone: $(firewall-cmd --get-default-zone 2>/dev/null))"; fi
    if command_exists nft && [[ -n "$(nft list ruleset 2>/dev/null | head -1)" ]]; then active+="nftables "; add PASS "nftables ruleset loaded ($(nft list ruleset 2>/dev/null | grep -c 'rule\|accept\|drop') lines)"; fi
    if command_exists iptables; then
        local pol rules
        pol=$(iptables -S INPUT 2>/dev/null | awk '/^-P INPUT/ {print $3}')
        rules=$(iptables -S 2>/dev/null | grep -c '^-A' || true)
        if [[ -n "$pol" ]]; then
            add INFO "iptables INPUT policy=$pol, $rules rules"
            [[ "$pol" == ACCEPT && "$rules" -le 2 && -z "$active" ]] && add FAIL "iptables INPUT is ACCEPT with no meaningful rules: server is unfiltered"
            [[ "$rules" -gt 2 ]] && active+="iptables "
        fi
    fi
    [[ -z "$active" ]] && add FAIL "No active host firewall detected (ufw/firewalld/nftables/iptables)"
    af_has crowdsec fail2ban && add PASS "Intrusion response present ($(af_has crowdsec && echo crowdsec) $(af_has fail2ban && echo fail2ban))" || add WARN "No fail2ban/crowdsec to react to scans and brute force"
}
check_ipv6() {
    print_subsection_header "IPv6 parity"
    af_has ipv6 || { add INFO "No global IPv6 address"; return 0; }
    if command_exists ip6tables; then
        local pol; pol=$(ip6tables -S INPUT 2>/dev/null | awk '/^-P INPUT/ {print $3}')
        local r6; r6=$(ip6tables -S 2>/dev/null | grep -c '^-A' || true)
        [[ "$pol" == ACCEPT && "$r6" -le 2 ]] && add FAIL "IPv6 INPUT is ACCEPT with no rules (IPv4 firewall may be bypassed via IPv6)" || add PASS "IPv6 filtering present (policy $pol, $r6 rules)"
    else add INFO "ip6tables not available"; fi
}
check_exposed() {
    print_subsection_header "Public listeners vs firewall"
    command_exists ss || return 0
    local pub; pub=$(ss -H -ltn 2>/dev/null | awk '{print $4}' | grep -vE '^(127\.|\[::1\]|::1)' | sed -E 's/.*:([0-9]+)$/\1/' | sort -nu | tr '\n' ' ')
    add INFO "Public TCP listeners: ${pub:-none}"
    if command_exists ufw && ufw status 2>/dev/null | grep -q 'Status: active'; then
        local p; for p in $pub; do ufw status 2>/dev/null | grep -qE "(^|[^0-9])$p(/tcp)?\s+ALLOW" || add INFO "Port $p listens but has no explicit UFW allow (blocked by default policy)"; done
    fi
}
main() {
    print_section_header "Section 21: Firewall Policy"
    check_tools || true; check_ipv6 || true; check_exposed || true
    [[ $EUID -ne 0 ]] && add INFO "Not root: rule inspection may be incomplete"
    finish_module "$MODULE_NAME" "$STATUS" "Firewall audit finished with status $STATUS" "$DETAILS"
}
main "$@"
