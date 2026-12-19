#!/usr/bin/env bash
# AF-TITLE: TLS Security
# AF-DESC: Certificate expiry and protocols on mail/web ports
# AF-CATEGORY: security
# AF-ICON: 🔒
# AF-APPLIES: mail_server web_server
# AF-TAGS: security,tls,mail

# ============================================================================
# AF Mail & Security Analyzer v3.1 - TLS/SSL Security Analysis
# ============================================================================
# Module: 06-tls-security
# Exit codes: 0 = PASS/INFO, 1 = WARN, 2 = FAIL
# Environment: AF_DOMAIN (override domain), see docs/CONFIGURATION.md
# ============================================================================

set -uo pipefail

MODULE_NAME="06-tls-security"
MODULE_DESC="TLS/SSL Security Analysis"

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

HOST="${AF_TLS_HOST:-127.0.0.1}"

port_open() { with_timeout 3 bash -c "exec 3<>/dev/tcp/$HOST/$1" 2>/dev/null; }

# probe <port> <starttls-proto|""> <label>
probe() {
    local port="$1" proto="$2" label="$3" sni out
    sni="$(get_mail_domain)"
    if ! port_open "$port"; then add INFO "$label (port $port) not listening"; return; fi
    local -a args=(-connect "$HOST:$port" -servername "$sni")
    [[ -n "$proto" ]] && args+=(-starttls "$proto")
    out=$(echo | with_timeout 12 openssl s_client "${args[@]}" 2>&1 || true)
    if ! grep -q 'BEGIN CERTIFICATE' <<< "$out"; then
        add WARN "$label (port $port): no certificate presented / handshake failed"; return
    fi
    local enddate days subject proto_v
    enddate=$(openssl x509 -noout -enddate 2>/dev/null <<< "$(sed -n '/BEGIN CERTIFICATE/,/END CERTIFICATE/p' <<< "$out")" | cut -d= -f2 || true)
    subject=$(openssl x509 -noout -subject 2>/dev/null <<< "$(sed -n '/BEGIN CERTIFICATE/,/END CERTIFICATE/p' <<< "$out")" | sed 's/^subject= *//' || true)
    proto_v=$(grep -m1 -oE 'Protocol *: *[A-Za-z0-9.]+|New, (TLSv[0-9.]+|SSLv[0-9])' <<< "$out" | sed -E 's/.*(TLSv[0-9.]+|SSLv[0-9]).*/\1/' || true)
    if [[ -n "$enddate" ]]; then
        days=$(( ( $(date -d "$enddate" +%s) - $(date +%s) ) / 86400 ))
        if   (( days < 0 ));  then add FAIL "$label ($port): certificate EXPIRED ${days#-} days ago"
        elif (( days < 14 )); then add FAIL "$label ($port): certificate expires in $days days"
        elif (( days < 30 )); then add WARN "$label ($port): certificate expires in $days days"
        else add PASS "$label ($port): certificate valid for $days more days"; fi
    fi
    [[ -n "$subject" ]] && add INFO "$label ($port) subject: $subject"
    grep -q 'self.signed\|self-signed' <<< "$out" && add WARN "$label ($port): self-signed certificate"
    grep -q 'Verify return code: [1-9]' <<< "$out" && add WARN "$label ($port): $(grep -m1 'Verify return code' <<< "$out" | sed 's/^ *//') (checked against $sni)"
    [[ -n "$proto_v" ]] && add INFO "$label ($port) negotiated: $proto_v"
    # Legacy protocol acceptance
    local v
    for v in tls1 tls1_1; do
        if echo | with_timeout 8 openssl s_client "${args[@]}" "-$v" 2>&1 | grep -q 'BEGIN CERTIFICATE'; then
            add WARN "$label ($port): legacy protocol ${v/tls1_1/TLS1.1} accepted"; v=""
        fi
    done
}

main() {
    print_section_header "Section 06: TLS/SSL Security Analysis"
    if ! command_exists openssl; then
        finish_module "$MODULE_NAME" INFO "openssl not installed; TLS checks skipped" ""; return $?
    fi
    echo -e "${CYAN}Target: ${BOLD}$HOST${RESET} (override with AF_TLS_HOST)"
    probe 25  smtp "SMTP"
    probe 465 ""   "SMTPS"
    probe 587 smtp "Submission"
    probe 143 imap "IMAP"
    probe 993 ""   "IMAPS"
    probe 110 pop3 "POP3"
    probe 995 ""   "POP3S"
    probe 443 ""   "HTTPS"
    if [[ -z "$DETAILS" || "$DETAILS" != *"certificate"* ]]; then
        add INFO "No TLS-enabled mail/web service answered on $HOST"
    fi
    # Plaintext auth exposure
    if port_open 110 && ! port_open 995; then add WARN "POP3 offered without POP3S"; fi
    finish_module "$MODULE_NAME" "$STATUS" "TLS analysis finished with status $STATUS" "$DETAILS"
}

main "$@"
