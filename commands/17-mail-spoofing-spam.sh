#!/usr/bin/env bash
# AF-TITLE: Spoofing & Spam Protection
# AF-DESC: Open relay, anti-spoofing policy, spam/AV stack, auth abuse
# AF-CATEGORY: mail
# AF-ICON: 🕵️
# AF-APPLIES: mail_server
# AF-TAGS: mail,security,quick

# ============================================================================
# AF Mail & Security Analyzer v3.1 - Mail Security: Spoofing, Relay & Spam Protection
# ============================================================================
# Module: 17-mail-spoofing-spam
# Exit codes: 0 = PASS/INFO, 1 = WARN, 2 = FAIL
# Read-only: SMTP probes issue only EHLO/MAIL/RCPT/RSET/QUIT - never DATA.
# ============================================================================

set -uo pipefail

MODULE_NAME="17-mail-spoofing-spam"
MODULE_DESC="Mail Security: Spoofing, Relay & Spam Protection"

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

check_open_relay() {
    print_subsection_header "Open relay test (RCPT only, nothing is sent)"
    local helo; helo="$(hostname -f 2>/dev/null || hostname)"
    local out
    out=$(smtp_dialog "$SMTP_HOST" 25 "EHLO $helo" "MAIL FROM:<relay-test@external-sender.invalid>" \
          "RCPT TO:<relay-test@external-recipient.invalid>" "RSET" \
          "MAIL FROM:<>" "RCPT TO:<relay-test@external-recipient.invalid>" 2>/dev/null || true)
    if [[ -z "$out" ]]; then add WARN "Could not connect to $SMTP_HOST:25"; return; fi
    if grep -A1 'RCPT TO:<relay-test@external-recipient' <<< "$out" | grep -q '^S: 250'; then
        if [[ "$SMTP_HOST" =~ ^(127\.|localhost|::1) ]]; then
            add WARN "Relay accepted over loopback (Exim trusts localhost). Re-run from an EXTERNAL host with AF_SMTP_HOST=<public IP> for a valid result"
        else
            add FAIL "Server ACCEPTED third-party relay - OPEN RELAY"
        fi
    else
        add PASS "Third-party relay rejected"
    fi
}

check_smtp_hygiene() {
    print_subsection_header "SMTP hygiene"
    local helo out; helo="$(hostname -f 2>/dev/null || hostname)"
    out=$(smtp_dialog "$SMTP_HOST" 25 "EHLO $helo" "VRFY root" "EXPN postmaster" 2>/dev/null || true)
    grep -A1 'C: VRFY' <<< "$out" | grep -qE '^S: 25[0-2]' && add WARN "VRFY enabled - allows account enumeration" || add PASS "VRFY disabled"
    grep -A1 'C: EXPN' <<< "$out" | grep -qE '^S: 25[0-2]' && add WARN "EXPN enabled - leaks alias membership" || add PASS "EXPN disabled"
    # Auth must not be offered in plaintext before STARTTLS
    if grep -qE '^S: 250.AUTH' <<< "$out"; then add WARN "AUTH advertised on port 25 before STARTTLS - credentials could be sent in clear"
    else add PASS "No plaintext AUTH advertised on port 25"; fi
    # Bad HELO acceptance
    out=$(smtp_dialog "$SMTP_HOST" 25 "HELO localhost" "MAIL FROM:<x@external-sender.invalid>" "RCPT TO:<postmaster@$DOMAIN>" 2>/dev/null || true)
    if grep -A1 'C: HELO' <<< "$out" | grep -q '^S: 250'; then
        add INFO "HELO 'localhost' accepted from this host (typical for loopback; verify from outside)"
    fi
}

check_spoof_domain_policy() {
    print_subsection_header "Anti-spoofing policy (DNS)"
    is_valid_domain "$DOMAIN" || { add INFO "Non-public domain, DNS policy skipped"; return; }
    local spf dmarc
    spf=$(dns_query TXT "$DOMAIN" | grep -i 'v=spf1' | head -1 || true)
    dmarc=$(dns_query TXT "_dmarc.$DOMAIN" | grep -i 'v=DMARC1' | head -1 || true)
    if [[ "$spf" == *"-all"* ]]; then add PASS "SPF -all: unauthorised senders are rejected"
    elif [[ -n "$spf" ]]; then add WARN "SPF is not -all: spoofed mail may still be accepted"
    else add FAIL "No SPF: anyone can spoof $DOMAIN"; fi
    if   [[ "$dmarc" == *"p=reject"* ]];     then add PASS "DMARC p=reject: spoofed mail is blocked by receivers"
    elif [[ "$dmarc" == *"p=quarantine"* ]]; then add WARN "DMARC p=quarantine: spoofed mail goes to spam (move to reject when stable)"
    elif [[ -n "$dmarc" ]]; then add FAIL "DMARC p=none: spoofing is only monitored, not blocked"
    else add FAIL "No DMARC: receivers have no instruction for spoofed mail"; fi
    [[ -n "$dmarc" && "$dmarc" != *"sp="* && "$dmarc" == *"p=none"* ]] && add INFO "No subdomain policy (sp=) set"
    # Null MX/parked subdomain protection is optional hardening
    [[ -n "$dmarc" && "$dmarc" == *"ruf="* ]] && add INFO "Forensic reports (ruf) configured"
}

check_inbound_verification() {
    print_subsection_header "Inbound spoof/spam filtering stack"
    local found=() svc
    for svc in rspamd spamassassin spamd clamav-daemon clamd opendkim opendmarc postfix-policyd-spf-python policyd-spf amavis amavisd greylistd; do
        service_active "$svc" && found+=("$svc")
    done
    [[ ${#found[@]} -gt 0 ]] && add PASS "Active filtering services: ${found[*]}" || add WARN "No spam/virus/DMARC filtering service is running"
    local has_spam=0 has_av=0 has_auth=0
    for svc in "${found[@]:-}"; do
        case "$svc" in rspamd|spamassassin|spamd|amavis|amavisd) has_spam=1 ;; esac
        case "$svc" in clamav-daemon|clamd|rspamd) has_av=1 ;; esac
        case "$svc" in opendmarc|opendkim|rspamd|policyd-spf*) has_auth=1 ;; esac
    done
    [[ $has_spam -eq 1 ]] || add WARN "No content/spam scanner (install rspamd or spamassassin)"
    [[ $has_av -eq 1 ]]   || add WARN "No antivirus scanner (clamav) detected"
    [[ $has_auth -eq 1 ]] || add WARN "No inbound SPF/DKIM/DMARC verifier detected (opendmarc/rspamd/policyd-spf)"

    # Exim ACL inspection
    local conf=""
    for f in /var/lib/exim4/config.autogenerated /etc/exim4/exim4.conf /etc/exim4/exim4.conf.template /etc/exim/exim.conf; do
        [[ -r "$f" ]] && { conf="$f"; break; }
    done
    if [[ -n "$conf" ]]; then
        add INFO "Exim config inspected: $conf"
        grep -qE '^\s*require\s+verify\s*=\s*sender|verify\s*=\s*sender' "$conf" && add PASS "Sender verification in ACL" || add WARN "No sender verification (verify = sender) in ACLs"
        grep -qE 'verify\s*=\s*helo|helo_verify_hosts|helo_try_verify' "$conf" && add PASS "HELO verification configured" || add WARN "HELO verification not configured"
        grep -qE 'dnslists\s*=|dnsbl' "$conf" && add PASS "DNSBL checks in ACL" || add WARN "No DNSBL lookups in Exim ACLs"
        grep -qE 'spf|dmarc|dkim_status' "$conf" && add PASS "SPF/DKIM/DMARC checks referenced in config" || add WARN "No SPF/DKIM/DMARC logic in Exim config"
        grep -qE 'spamd_address|spam\s*=|rspamd' "$conf" && add PASS "Spam scanner hooked into Exim" || add WARN "Spam scanner not hooked into Exim"
        grep -qE 'av_scanner|malware\s*=' "$conf" && add PASS "Antivirus hooked into Exim" || add WARN "Antivirus not hooked into Exim"
        grep -qE 'smtp_ratelimit|ratelimit\s*=' "$conf" && add PASS "Rate limiting configured" || add WARN "No SMTP rate limiting (compromised accounts can flood out)"
    elif [[ -r /etc/postfix/main.cf ]]; then
        add INFO "Postfix config inspected: /etc/postfix/main.cf"
        grep -qE 'reject_unknown_helo_hostname|reject_non_fqdn_helo' /etc/postfix/main.cf && add PASS "HELO restrictions set" || add WARN "No HELO restrictions"
        grep -qE 'reject_rbl_client' /etc/postfix/main.cf && add PASS "RBL checks set" || add WARN "No RBL checks"
        grep -qE 'reject_unauth_destination' /etc/postfix/main.cf && add PASS "reject_unauth_destination set" || add FAIL "reject_unauth_destination missing - possible open relay"
        grep -qE 'smtpd_milters|policyd-spf|opendmarc' /etc/postfix/main.cf && add PASS "Milter/policy filtering configured" || add WARN "No milters or policy services"
    else
        add INFO "No readable Exim/Postfix config (run as root)"
    fi
}

check_submission_auth() {
    print_subsection_header "Submission & authentication abuse"
    local p out
    for p in 587 465; do
        [[ $p -eq 465 ]] && continue
        out=$(smtp_dialog "$SMTP_HOST" "$p" "EHLO $(hostname -f 2>/dev/null || hostname)" 2>/dev/null || true)
        [[ -z "$out" ]] && { add INFO "Submission port $p not listening"; continue; }
        grep -qi STARTTLS <<< "$out" && add PASS "Port $p offers STARTTLS" || add FAIL "Port $p lacks STARTTLS"
        out=$(smtp_dialog "$SMTP_HOST" "$p" "EHLO x" "MAIL FROM:<a@$DOMAIN>" "RCPT TO:<relay-test@external-recipient.invalid>" 2>/dev/null || true)
        grep -A1 'RCPT TO:<relay' <<< "$out" | grep -q '^S: 250' && add FAIL "Port $p relays without authentication" || add PASS "Port $p requires authentication to relay"
    done
    # Brute-force pressure
    local log=""
    for f in /var/log/exim4/mainlog /var/log/mail.log; do [[ -r "$f" ]] && { log="$f"; break; }; done
    if [[ -n "$log" ]]; then
        local fails
        fails=$(tail -n 20000 "$log" | grep -ciE 'authenticator failed|auth.*fail|login authenticator' || true)
        if   (( fails > 500 )); then add WARN "$fails recent auth failures - active brute-force; ensure fail2ban covers mail"
        else add PASS "Auth failure volume normal ($fails in recent log window)"; fi
        local rej
        rej=$(tail -n 20000 "$log" | grep -ciE 'rejected (RCPT|after DATA)|blacklisted|SPF|DMARC' || true)
        add INFO "$rej spam/policy rejections in recent log window (filters are active if > 0)"
    else add INFO "No mail log readable for abuse statistics"; fi
}

check_outbound_abuse() {
    print_subsection_header "Outbound abuse / compromised-account indicators"
    if command_exists exim4 || command_exists exim; then
        local q
        q=$(exim4 -bpc 2>/dev/null || exim -bpc 2>/dev/null || echo "")
        if [[ "$q" =~ ^[0-9]+$ ]]; then
            if (( q > 500 )); then add FAIL "Queue holds $q messages - possible spam outbreak"
            elif (( q > 100 )); then add WARN "Queue holds $q messages"
            else add PASS "Queue size normal ($q)"; fi
        fi
        local frozen
        frozen=$(exim4 -bpr 2>/dev/null | grep -c '\*\*\* frozen' || true)
        (( frozen > 20 )) && add WARN "$frozen frozen messages (often bounce backscatter)"
    elif command_exists postqueue; then
        local q; q=$(postqueue -p 2>/dev/null | grep -c '^[0-9A-F]' || true)
        (( q > 200 )) && add WARN "Postfix queue holds $q messages" || add PASS "Queue size normal ($q)"
    fi
}

main() {
    print_section_header "Section 17: Mail Security - Spoofing, Relay & Spam Protection"
    DOMAIN="$(get_mail_domain)"
    echo -e "${CYAN}Domain: ${BOLD}$DOMAIN${RESET}  SMTP: ${BOLD}$SMTP_HOST${RESET}"
    check_open_relay || true; check_smtp_hygiene || true
    if { command_exists dig || command_exists host; } && dns_available; then check_spoof_domain_policy || true; else add INFO "DNS unavailable: anti-spoofing DNS policy check skipped (inconclusive)"; fi
    check_inbound_verification || true; check_submission_auth || true; check_outbound_abuse || true
    finish_module "$MODULE_NAME" "$STATUS" "Spoofing/spam protection check finished with status $STATUS" "$DETAILS"
}

main "$@"
