#!/usr/bin/env bash
# AF-TITLE: Mail Credibility
# AF-DESC: Sender identity, rDNS/HELO, auth alignment, domain reputation
# AF-CATEGORY: mail
# AF-ICON: 🏅
# AF-APPLIES: mail_server
# AF-TAGS: mail,security,reputation

# ============================================================================
# AF Mail & Security Analyzer v3.1 - Mail Credibility & Sender Identity
# ============================================================================
# Module: 16-mail-credibility
# Exit codes: 0 = PASS/INFO, 1 = WARN, 2 = FAIL
# Read-only: SMTP probes issue only EHLO/MAIL/RCPT/RSET/QUIT - never DATA.
# ============================================================================

set -uo pipefail

MODULE_NAME="16-mail-credibility"
MODULE_DESC="Mail Credibility & Sender Identity"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/../lib/common.sh"
AF_MODULE="$MODULE_NAME"

STATUS="PASS"
DETAILS=""
SMTP_HOST="${AF_SMTP_HOST:-127.0.0.1}"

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

# Credibility = would a receiving server trust mail from this host?
check_identity() {
    print_subsection_header "Server identity (banner / HELO / PTR)"
    local ip ptr fqdn banner bhost
    fqdn="$(hostname -f 2>/dev/null || hostname)"
    ip="$(get_primary_ipv4)"
    banner=$(smtp_dialog "$SMTP_HOST" 25 2>/dev/null | head -1 || true)
    if [[ -z "$banner" ]]; then add WARN "No SMTP banner from $SMTP_HOST:25 (MTA down?)"; return; fi
    add INFO "Banner: ${banner#S: }"
    bhost=$(awk '{print $2}' <<< "${banner#S: }")
    if [[ "$bhost" == "$fqdn" || "$bhost" == "$DOMAIN" ]]; then add PASS "Banner hostname ($bhost) matches server FQDN"
    else add WARN "Banner hostname '$bhost' differs from FQDN '$fqdn' (HELO/rDNS mismatch lowers trust)"; fi
    grep -qiE 'localhost|localdomain' <<< "$bhost" && add FAIL "Banner/HELO uses a non-public name ($bhost)"
    if [[ -n "$ip" ]] && ! [[ "$ip" =~ ^(10\.|127\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.) ]]; then
        ptr=$(dns_query PTR "$(reverse_ipv4 "$ip").in-addr.arpa" | head -1 | sed 's/\.$//' || true)
        if [[ -z "$ptr" ]]; then add FAIL "No PTR for $ip - Gmail/Microsoft will likely reject or spam-folder mail"
        elif [[ "$ptr" == "$bhost" ]]; then add PASS "PTR ($ptr) matches HELO name"
        else add WARN "PTR ($ptr) does not match HELO name ($bhost)"; fi
        grep -qiE '(^|[.-])(([0-9]{1,3}[.-]){3}[0-9]{1,3}|dynamic|dyn|dsl|pool|cable|static-?ip)' <<< "${ptr:-}" \
            && add WARN "PTR looks like a generic/dynamic ISP name ($ptr)"
    else
        add INFO "No public IPv4 detected; PTR check skipped"
    fi
}

check_auth_records() {
    print_subsection_header "Authentication records & alignment"
    local spf dmarc
    spf=$(dns_query TXT "$DOMAIN" | grep -i 'v=spf1' | head -1 || true)
    dmarc=$(dns_query TXT "_dmarc.$DOMAIN" | grep -i 'v=DMARC1' | head -1 || true)
    [[ -n "$spf" ]]   && add PASS "SPF present" || add FAIL "SPF missing"
    [[ -n "$dmarc" ]] && add PASS "DMARC present" || add FAIL "DMARC missing"
    local ip; ip="$(get_primary_ipv4)"
    if [[ -n "$spf" && -n "$ip" ]]; then
        if grep -qE "ip4:$ip(/32)?( |$)|[ +]mx( |$)|[ +]a( |$)|include:" <<< "$spf"; then
            add PASS "SPF appears to authorise this server ($ip) or delegates via include/a/mx"
        else add WARN "SPF does not obviously authorise $ip - outbound mail may fail SPF"; fi
    fi
    if [[ -n "$dmarc" ]]; then
        grep -q 'adkim=s' <<< "$dmarc" && add INFO "DKIM alignment: strict" || add INFO "DKIM alignment: relaxed (default)"
        grep -q 'pct=' <<< "$dmarc" && ! grep -q 'pct=100' <<< "$dmarc" && add WARN "DMARC pct is below 100 - policy applies to a fraction of mail"
    fi
    # DKIM signing actually configured locally?
    if command_exists opendkim || [[ -d /etc/dkimkeys || -d /etc/opendkim ]] || ls /etc/exim4/*dkim* /var/lib/rspamd/dkim >/dev/null 2>&1; then
        add PASS "Local DKIM signing component detected"
    else add WARN "No local DKIM signing component found (opendkim / Exim dkim / rspamd)"; fi
}

check_domain_reputation() {
    print_subsection_header "Domain reputation"
    local zone ans listed=0
    for zone in ${AF_DOMAIN_BLS:-dbl.spamhaus.org multi.surbl.org uribl.com}; do
        ans=$(dns_query A "$DOMAIN.$zone" | head -1 || true)
        if [[ "$ans" =~ ^127\.255\.255\. ]]; then add INFO "$zone refused query (open resolver) - inconclusive"
        elif [[ "$ans" =~ ^127\. ]]; then add FAIL "$DOMAIN listed on $zone ($ans)"; listed=1; fi
    done
    [[ $listed -eq 0 ]] && add PASS "Domain not listed on checked domain blocklists"
    if command_exists whois; then
        local created
        created=$(with_timeout 15 whois "$DOMAIN" 2>/dev/null | grep -iE '^(creation date|created|registered on)' | head -1 | sed 's/^[^:]*: *//' || true)
        if [[ -n "$created" ]] && date -d "$created" >/dev/null 2>&1; then
            local age=$(( ( $(date +%s) - $(date -d "$created" +%s) ) / 86400 ))
            if (( age < 30 )); then add WARN "Domain is only $age days old - new domains start with poor reputation"
            else add PASS "Domain age: $age days"; fi
        else add INFO "Domain age unavailable via whois"; fi
    else add INFO "whois not installed - domain age check skipped"; fi
}

check_role_addresses() {
    print_subsection_header "Role mailboxes (RFC 2142 / 5321)"
    local rcpt res
    res=$(smtp_dialog "$SMTP_HOST" 25 "EHLO $(hostname -f 2>/dev/null || hostname)" "MAIL FROM:<>" \
          "RCPT TO:<postmaster@$DOMAIN>" "RSET" "MAIL FROM:<>" "RCPT TO:<abuse@$DOMAIN>" 2>/dev/null || true)
    grep -A1 'RCPT TO:<postmaster' <<< "$res" | grep -q '^S: 250' && add PASS "postmaster@$DOMAIN accepted (required by RFC 5321)" \
        || add WARN "postmaster@$DOMAIN not accepted"
    grep -A1 'RCPT TO:<abuse' <<< "$res" | grep -q '^S: 250' && add PASS "abuse@$DOMAIN accepted" \
        || add WARN "abuse@$DOMAIN not accepted (needed for feedback loops / complaints)"
}

check_transport_trust() {
    print_subsection_header "Transport security"
    local ehlo
    ehlo=$(smtp_dialog "$SMTP_HOST" 25 "EHLO $(hostname -f 2>/dev/null || hostname)" 2>/dev/null || true)
    grep -qi 'STARTTLS' <<< "$ehlo" && add PASS "STARTTLS offered on port 25" || add FAIL "STARTTLS not offered on port 25"
    grep -qiE 'SMTPUTF8|PIPELINING' <<< "$ehlo" && add INFO "Modern ESMTP extensions advertised"
    local sc
    sc=$(awk '/^S: 250.*SIZE/ {print $NF}' <<< "$ehlo" | head -1 || true)
    [[ -n "$sc" ]] && add INFO "Max message size advertised: $(format_bytes "$sc")"
}

main() {
    print_section_header "Section 16: Mail Credibility & Sender Identity"
    DOMAIN="$(get_mail_domain)"
    echo -e "${CYAN}Domain: ${BOLD}$DOMAIN${RESET}  SMTP: ${BOLD}$SMTP_HOST:25${RESET}"
    check_identity || true
    if is_valid_domain "$DOMAIN" && { command_exists dig || command_exists host; } && dns_available; then
        check_auth_records || true; check_domain_reputation || true
    else add INFO "DNS-based checks skipped (non-public domain or no dig/host)"; fi
    check_role_addresses || true; check_transport_trust || true
    finish_module "$MODULE_NAME" "$STATUS" "Mail credibility check finished with status $STATUS" "$DETAILS"
}

main "$@"
