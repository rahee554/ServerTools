#!/usr/bin/env bash
# AF-TITLE: Reputation / Blacklists
# AF-DESC: IP DNSBL reputation scan
# AF-CATEGORY: mail
# AF-ICON: 🚫
# AF-APPLIES: mail_server
# AF-TAGS: mail,reputation

# ============================================================================
# AF Mail & Security Analyzer v3.1 - Reputation / DNSBL Check
# ============================================================================
# Module: 07-blacklist-check
# Exit codes: 0 = PASS/INFO, 1 = WARN, 2 = FAIL
# Environment: AF_DOMAIN (override domain), see docs/CONFIGURATION.md
# ============================================================================

set -uo pipefail

MODULE_NAME="07-blacklist-check"
MODULE_DESC="Reputation / DNSBL Check"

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

# Zones that answer 127.0.0.x for listings. Override with AF_DNSBL_ZONES.
ZONES=(${AF_DNSBL_ZONES:-zen.spamhaus.org bl.spamcop.net b.barracudacentral.org psbl.surriel.com dnsbl-1.uceprotect.net bl.mailspike.net})

check_ip() {
    local ip="$1" rev zone ans listed=0 checked=0
    rev="$(reverse_ipv4 "$ip")"
    for zone in "${ZONES[@]}"; do
        ans=$(dns_query A "$rev.$zone" | head -1 || true)
        if [[ -z "$ans" ]]; then
            checked=$((checked + 1))
            echo -e "  ${GREEN}✓${RESET} ${DIM}$zone${RESET}"
        elif [[ "$ans" =~ ^127\.255\.255\. || "$ans" == "127.255.255.254" ]]; then
            # Spamhaus & friends refuse queries from public/open resolvers
            add INFO "$zone refused the query ($ans) - use a local resolver for a valid result"
        elif [[ "$ans" =~ ^127\. ]]; then
            listed=$((listed + 1)); checked=$((checked + 1))
            add FAIL "$ip is LISTED on $zone ($ans)"
        else
            add INFO "$zone returned unexpected answer: $ans"
        fi
    done
    DETAILS+="ip=$ip checked=$checked listed=$listed"$'\n'
    if [[ $listed -eq 0 && $checked -gt 0 ]]; then add PASS "$ip clean on $checked blocklists"; fi
}

main() {
    print_section_header "Section 07: Reputation / Blacklist Check"
    if ! command_exists dig && ! command_exists host; then
        finish_module "$MODULE_NAME" INFO "Neither dig nor host installed (apt install dnsutils)" ""; return $?
    fi
    if ! dns_available; then
        finish_module "$MODULE_NAME" INFO "DNS resolver unreachable - blacklist result inconclusive" ""; return $?
    fi
    local ips="${AF_CHECK_IPS:-$(get_primary_ipv4)}"
    if [[ -z "$ips" ]]; then
        finish_module "$MODULE_NAME" INFO "No public IPv4 detected (set AF_CHECK_IPS)" ""; return $?
    fi
    local ip
    for ip in $ips; do
        if ! is_valid_ipv4 "$ip"; then add WARN "Skipping invalid IP: $ip"; continue; fi
        if [[ "$ip" =~ ^(10\.|127\.|192\.168\.|169\.254\.|172\.(1[6-9]|2[0-9]|3[01])\.) ]]; then
            add INFO "$ip is private - DNSBLs only list public addresses"; continue
        fi
        print_subsection_header "Checking $ip"
        check_ip "$ip" || true
    done
    finish_module "$MODULE_NAME" "$STATUS" "Reputation check finished with status $STATUS" "$DETAILS"
}

main "$@"
