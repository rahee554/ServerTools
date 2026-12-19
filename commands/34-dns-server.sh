#!/usr/bin/env bash
# AF-TITLE: DNS Server Hardening
# AF-DESC: BIND/Unbound/dnsmasq: open recursion, version leakage, zone transfers, DNSSEC validation
# AF-CATEGORY: network
# AF-ICON: 📖
# AF-APPLIES: bind unbound dnsmasq
# AF-TAGS: security,network
# ============================================================================
# AF Studio module 34-dns-server
# Read-only. Exit codes: 0 = PASS/INFO, 1 = WARN, 2 = FAIL.
# Adapts to the host: unsupported/absent components are skipped, never failed.
# ============================================================================
set -uo pipefail

MODULE_NAME="34-dns-server"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/../lib/common.sh"
AF_MODULE="$MODULE_NAME"
STATUS="PASS"; DETAILS=""

main() {
    print_section_header "Section 34: DNS Server Hardening"
    local ip; ip="$(get_primary_ipv4)"
    if af_has bind; then
        print_subsection_header "BIND / named"
        local conf; conf=$(cat /etc/bind/named.conf* /etc/named.conf 2>/dev/null || true)
        command_exists named-checkconf && { named-checkconf >/dev/null 2>&1 && add PASS "named-checkconf OK" || add FAIL "named-checkconf reports errors"; }
        grep -qE 'allow-transfer\s*\{\s*(none|[0-9a-fA-F:.;/ ]+)\s*;?\s*\}' <<< "$conf" && ! grep -qE 'allow-transfer\s*\{\s*any' <<< "$conf" && add PASS "allow-transfer restricted" || add WARN "allow-transfer not clearly restricted (zone data leak)"
        grep -qE 'allow-recursion|recursion\s+no' <<< "$conf" && add PASS "Recursion restricted by config" || add WARN "No allow-recursion/recursion no: possible open resolver"
        grep -qE 'version\s+"' <<< "$conf" && add PASS "BIND version string overridden" || add INFO "BIND version not hidden (version.bind)"
        grep -qE 'dnssec-validation\s+(auto|yes)' <<< "$conf" && add PASS "DNSSEC validation enabled" || add INFO "dnssec-validation not enabled"
    fi
    if af_has unbound; then
        print_subsection_header "Unbound"
        local u; u=$(cat /etc/unbound/unbound.conf /etc/unbound/unbound.conf.d/*.conf 2>/dev/null || true)
        grep -qE 'access-control:\s*0\.0\.0\.0/0\s+allow' <<< "$u" && add FAIL "Unbound allows recursion from anywhere"
        grep -qE 'hide-version:\s*yes' <<< "$u" && add PASS "hide-version yes" || add INFO "hide-version not set"
    fi
    if af_has dnsmasq; then
        print_subsection_header "dnsmasq"
        grep -rqE '^\s*(bind-interfaces|interface=)' /etc/dnsmasq.conf /etc/dnsmasq.d 2>/dev/null && add PASS "dnsmasq bound to specific interfaces" || add WARN "dnsmasq may listen on all interfaces"
    fi
    print_subsection_header "Open-resolver probe"
    if command_exists dig && [[ -n "$ip" ]] && af_listen_port 53; then
        local r; r=$(dig +time=3 +tries=1 "@$ip" example.org A 2>/dev/null || true)
        if grep -q 'flags:.* ra' <<< "$r" && grep -q 'ANSWER: [1-9]' <<< "$r"; then
            add WARN "Server at $ip answers recursive queries (from this host). Test from OUTSIDE: dig @$ip example.org — if it answers, it is an open resolver (DDoS amplification risk)"
        else add PASS "No recursive answers for external names on $ip"; fi
        local v; v=$(dig +short +time=3 +tries=1 "@$ip" version.bind chaos txt 2>/dev/null || true)
        if [[ -z "$v" || "$v" == *"error"* || "$v" == *"no servers"* ]]; then add PASS "version.bind not disclosed"; else add WARN "version.bind discloses: $v"; fi
    else add INFO "Probe skipped (dig missing or no public :53 listener)"; fi
    finish_module "$MODULE_NAME" "$STATUS" "DNS server audit finished with status $STATUS" "$DETAILS"
}
main "$@"
