#!/usr/bin/env bash
# AF-TITLE: Mail DNS Validation
# AF-DESC: MX/A/SPF/DKIM/DMARC/PTR/CAA verification
# AF-CATEGORY: mail
# AF-ICON: 🔍
# AF-APPLIES: mail_server
# AF-TAGS: mail,dns,security

# ============================================================================
# AF Mail & Security Analyzer v3.1 - DNS Configuration Validation
# ============================================================================
# Module: 05-dns-checks
# Exit codes: 0 = PASS/INFO, 1 = WARN, 2 = FAIL
# Environment: AF_DOMAIN (override domain), see docs/CONFIGURATION.md
# ============================================================================

set -uo pipefail

MODULE_NAME="05-dns-checks"
MODULE_DESC="DNS Configuration Validation"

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

check_mx_a() {
    print_subsection_header "MX / A records"
    local mx a
    mx=$(dns_query MX "$DOMAIN" | sort -n || true)
    a=$(dns_query A "$DOMAIN" || true)
    if [[ -n "$mx" ]]; then add PASS "MX: $(echo "$mx" | tr '\n' ';')"; else add WARN "No MX record for $DOMAIN"; fi
    if [[ -n "$a" ]]; then add PASS "A: $(echo "$a" | tr '\n' ' ')"; else add WARN "No A record for $DOMAIN"; fi
    if [[ -n "$mx" ]]; then
        local host
        while read -r _ host; do
            host="${host%.}"
            [[ -z "$host" ]] && continue
            if [[ -z "$(dns_query A "$host")$(dns_query AAAA "$host")" ]]; then
                add FAIL "MX target $host does not resolve"
            fi
            if [[ -n "$(dns_query CNAME "$host")" ]]; then
                add WARN "MX target $host is a CNAME (forbidden by RFC 2181/5321)"
            fi
        done <<< "$mx"
    fi
}

check_spf() {
    print_subsection_header "SPF"
    local txt spf count
    txt=$(dns_query TXT "$DOMAIN" || true)
    spf=$(echo "$txt" | grep -i 'v=spf1' || true)
    count=$(echo -n "$spf" | grep -c . || true)
    if [[ "$count" -eq 0 ]]; then add FAIL "No SPF record published"; return; fi
    [[ "$count" -gt 1 ]] && add FAIL "Multiple SPF records ($count) - receivers will return permerror"
    case "$spf" in
        *" -all"*) add PASS "SPF policy: hard fail (-all)" ;;
        *" ~all"*) add WARN "SPF policy: soft fail (~all) - consider -all once validated" ;;
        *" ?all"*) add WARN "SPF policy: neutral (?all) offers no protection" ;;
        *"+all"*)  add FAIL "SPF policy +all allows anyone to spoof your domain" ;;
        *)         add WARN "SPF has no terminal 'all' mechanism" ;;
    esac
    local lookups
    lookups=$(echo "$spf" | grep -oE '(include:|a:|mx:|ptr|exists:|redirect=)' | wc -l)
    [[ "$lookups" -gt 10 ]] && add FAIL "SPF has $lookups DNS-lookup mechanisms (limit is 10)"
    [[ "$spf" == *"ptr"* ]] && add WARN "SPF uses deprecated 'ptr' mechanism"
}

check_dmarc() {
    print_subsection_header "DMARC"
    local rec
    rec=$(dns_query TXT "_dmarc.$DOMAIN" | grep -i 'v=DMARC1' || true)
    if [[ -z "$rec" ]]; then add FAIL "No DMARC record at _dmarc.$DOMAIN"; return; fi
    case "$rec" in
        *"p=reject"*)     add PASS "DMARC policy: reject" ;;
        *"p=quarantine"*) add PASS "DMARC policy: quarantine" ;;
        *"p=none"*)       add WARN "DMARC policy p=none is monitor-only" ;;
        *)                add WARN "DMARC policy not recognised: $rec" ;;
    esac
    [[ "$rec" == *"rua="* ]] || add WARN "DMARC has no rua= aggregate report address"
}

check_dkim() {
    print_subsection_header "DKIM"
    local sel found=0
    for sel in ${AF_DKIM_SELECTORS:-default mail dkim selector1 selector2 google k1 s1 s2}; do
        if dns_query TXT "${sel}._domainkey.$DOMAIN" | grep -qi 'v=DKIM1\|p='; then
            add PASS "DKIM key found for selector '$sel'"; found=1
        fi
    done
    [[ $found -eq 1 ]] || add WARN "No DKIM key found for common selectors (set AF_DKIM_SELECTORS if you use a custom one)"
}

check_ptr() {
    print_subsection_header "Reverse DNS (PTR)"
    local ip ptr fwd
    ip="$(get_primary_ipv4)"
    if [[ -z "$ip" ]]; then add INFO "No primary IPv4 detected, skipping PTR"; return; fi
    ptr=$(dns_query PTR "$(reverse_ipv4 "$ip").in-addr.arpa" | head -1 | sed 's/\.$//' || true)
    if [[ -z "$ptr" ]]; then add WARN "No PTR for $ip - many receivers reject mail without rDNS"; return; fi
    add PASS "PTR for $ip: $ptr"
    fwd=$(dns_query A "$ptr" || true)
    if echo "$fwd" | grep -qx "$ip"; then add PASS "Forward-confirmed reverse DNS OK"
    else add WARN "PTR $ptr does not resolve back to $ip (FCrDNS mismatch)"; fi
}

check_misc() {
    print_subsection_header "Additional records"
    [[ -n "$(dns_query CAA "$DOMAIN")" ]] && add PASS "CAA record present" || add INFO "No CAA record (optional hardening)"
    dns_query TXT "_mta-sts.$DOMAIN" | grep -q 'v=STSv1' && add PASS "MTA-STS published" || add INFO "MTA-STS not published (optional)"
    dns_query TXT "_smtp._tls.$DOMAIN" | grep -q 'v=TLSRPTv1' && add PASS "TLS-RPT published" || add INFO "TLS-RPT not published (optional)"
}

main() {
    print_section_header "Section 05: DNS Configuration Checks"
    DOMAIN="$(get_mail_domain)"
    # Mail DNS lives on the registrable domain; strip a leading host label if the FQDN has no MX
    if ! is_valid_domain "$DOMAIN"; then
        finish_module "$MODULE_NAME" INFO "Domain '$DOMAIN' is not a public FQDN; DNS checks skipped" "domain=$DOMAIN"
        return $?
    fi
    if ! command_exists dig && ! command_exists host; then
        finish_module "$MODULE_NAME" INFO "Neither dig nor host installed (apt install dnsutils)" ""
        return $?
    fi
    echo -e "${CYAN}Domain: ${BOLD}$DOMAIN${RESET}"
    if ! dns_available; then
        finish_module "$MODULE_NAME" INFO "DNS resolver unreachable - results would be unreliable, checks skipped" "domain=$DOMAIN"
        return $?
    fi
    # Quick resolver sanity check so we don't report false failures when offline
    if [[ -z "$(dns_query NS "$DOMAIN")$(dns_query A "$DOMAIN")" ]]; then
        finish_module "$MODULE_NAME" WARN "Could not resolve $DOMAIN (no network or domain not delegated)" "domain=$DOMAIN"
        return $?
    fi
    check_mx_a || true; check_spf || true; check_dmarc || true; check_dkim || true; check_ptr || true; check_misc || true
    finish_module "$MODULE_NAME" "$STATUS" "DNS validation for $DOMAIN finished with status $STATUS" "$DETAILS"
}

main "$@"
