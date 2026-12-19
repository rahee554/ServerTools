#!/usr/bin/env bash
# AF-TITLE: Web Server Hardening
# AF-DESC: nginx/Apache config, TLS protocols, security headers, exposed sensitive files
# AF-CATEGORY: web
# AF-ICON: 🌍
# AF-APPLIES: web_server
# AF-TAGS: security,web
# ============================================================================
# AF Studio module 18-web-server
# Read-only. Exit codes: 0 = PASS/INFO, 1 = WARN, 2 = FAIL.
# Adapts to the host: unsupported/absent components are skipped, never failed.
# ============================================================================
set -uo pipefail

MODULE_NAME="18-web-server"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/../lib/common.sh"
AF_MODULE="$MODULE_NAME"
STATUS="PASS"; DETAILS=""

WEB_HOST="${AF_WEB_HOST:-$(get_mail_domain)}"

# Address to connect to for a local listener: its bound IP, or loopback if bound to wildcard
web_target() {
    local a; a=$(ss -H -ltn "( sport = :$1 )" 2>/dev/null | awk '{print $4}' | head -1)
    a="${a%:*}"; a="${a#[}"; a="${a%]}"
    case "$a" in ""|"*"|0.0.0.0|::) echo 127.0.0.1 ;; *) echo "$a" ;; esac
}

check_nginx() {
    af_has nginx || return 0
    print_subsection_header "nginx"
    command_exists nginx || { add INFO "nginx binary not in PATH"; return 0; }
    local dump
    dump=$(nginx -T 2>&1 || true)
    if grep -q "syntax is ok" <<< "$dump"; then add PASS "nginx configuration test passed"
    elif grep -q "permission denied" <<< "$dump"; then add INFO "nginx -T needs root for a full config audit"; return 0
    else add FAIL "nginx -t failed: $(grep -m1 emerg <<< "$dump")"; return 0; fi
    grep -qE '^\s*server_tokens\s+off' <<< "$dump" && add PASS "server_tokens off" || add WARN "server_tokens not disabled (version leak)"
    grep -qE '^\s*autoindex\s+on' <<< "$dump" && add WARN "autoindex on: directory listing enabled somewhere" || add PASS "No directory listing (autoindex)"
    if grep -E '^\s*ssl_protocols' <<< "$dump" | grep -qE 'TLSv1(\s|;)|TLSv1\.1|SSLv'; then add FAIL "Legacy TLS/SSL protocol enabled in ssl_protocols"
    else add PASS "No legacy ssl_protocols configured"; fi
    grep -qE '^\s*ssl_prefer_server_ciphers' <<< "$dump" || add INFO "ssl_prefer_server_ciphers unset (fine with TLS1.3-only clients)"
    grep -qE 'limit_req_zone|limit_conn_zone' <<< "$dump" && add PASS "Rate limiting (limit_req/limit_conn) configured" || add WARN "No nginx rate limiting configured"
    grep -qE 'client_max_body_size\s+(0|[0-9]{4,}[mM])' <<< "$dump" && add WARN "Very large client_max_body_size permits huge uploads"
    grep -qE 'add_header\s+Strict-Transport-Security' <<< "$dump" && add PASS "HSTS configured" || add INFO "HSTS not found in nginx config (may be set by app)"
}

check_apache() {
    af_has apache || return 0
    print_subsection_header "Apache"
    local ctl=""
    for c in apache2ctl apachectl httpd; do command_exists "$c" && { ctl="$c"; break; }; done
    [[ -z "$ctl" ]] && { add INFO "apachectl not found"; return 0; }
    "$ctl" -t >/dev/null 2>&1 && add PASS "Apache config test passed" || add WARN "Apache config test failed or needs root"
    local conf; conf=$(cat /etc/apache2/conf-enabled/*.conf /etc/apache2/apache2.conf /etc/httpd/conf/httpd.conf /etc/httpd/conf.d/*.conf 2>/dev/null || true)
    [[ -z "$conf" ]] && { add INFO "Apache config not readable"; return 0; }
    grep -qiE '^\s*ServerTokens\s+(Prod|ProductOnly)' <<< "$conf" && add PASS "ServerTokens Prod" || add WARN "ServerTokens not set to Prod (version leak)"
    grep -qiE '^\s*ServerSignature\s+Off' <<< "$conf" && add PASS "ServerSignature Off" || add WARN "ServerSignature not Off"
    grep -qiE '^\s*TraceEnable\s+Off' <<< "$conf" && add PASS "TraceEnable Off" || add WARN "TraceEnable not Off (XST)"
    grep -qiE '^\s*Options\s+.*Indexes' <<< "$conf" && add WARN "Options Indexes enabled (directory listing)" || add PASS "No Indexes option in global config"
    grep -qiE 'security2_module|mod_security|mod_evasive' <<< "$(apache2ctl -M 2>/dev/null || httpd -M 2>/dev/null || true)" \
        && add PASS "WAF/DoS module loaded (mod_security/evasive)" || add INFO "No ModSecurity/mod_evasive loaded"
    grep -qiE 'SSLProtocol.*(\+?SSLv|TLSv1[^.]|TLSv1\.1)' <<< "$conf" && add FAIL "Apache allows legacy SSLProtocol"
}

check_headers() {
    print_subsection_header "HTTP security headers (localhost, Host: $WEB_HOST)"
    command_exists curl || { add INFO "curl missing, header checks skipped"; return 0; }
    local scheme port hdr
    for scheme in https http; do
        port=443; [[ $scheme == http ]] && port=80
        af_listen_port "$port" || continue
        hdr=$(curl -sk -D - -o /dev/null --max-time 6 --resolve "$WEB_HOST:$port:$(web_target "$port")" "$scheme://$WEB_HOST/" 2>/dev/null || true)
        [[ -z "$hdr" ]] && { add INFO "$scheme://$WEB_HOST gave no response (set AF_WEB_HOST to a real site on this server)"; continue; }
        local code; code=$(head -1 <<< "$hdr" | awk '{print $2}')
        add INFO "$scheme://$WEB_HOST -> HTTP $code"
        if [[ $scheme == http ]]; then
            [[ "$code" =~ ^30[1278]$ ]] && grep -qi '^location: https' <<< "$hdr" && add PASS "HTTP redirects to HTTPS" || add WARN "Port 80 does not redirect to HTTPS"
            continue
        fi
        grep -qi '^strict-transport-security' <<< "$hdr" && add PASS "HSTS header" || add WARN "Missing Strict-Transport-Security"
        grep -qi '^x-content-type-options: *nosniff' <<< "$hdr" && add PASS "X-Content-Type-Options" || add WARN "Missing X-Content-Type-Options: nosniff"
        grep -qiE '^x-frame-options|frame-ancestors' <<< "$hdr" && add PASS "Clickjacking protection" || add WARN "Missing X-Frame-Options / frame-ancestors"
        grep -qi '^content-security-policy' <<< "$hdr" && add PASS "Content-Security-Policy" || add INFO "No Content-Security-Policy (recommended)"
        grep -qiE '^server: .*[0-9]+\.[0-9]+' <<< "$hdr" && add WARN "Server header leaks version: $(grep -i '^server:' <<< "$hdr" | tr -d '\r')"
        grep -qi '^x-powered-by' <<< "$hdr" && add WARN "X-Powered-By leaks stack: $(grep -i '^x-powered-by' <<< "$hdr" | tr -d '\r')"
    done
}

check_sensitive_files() {
    print_subsection_header "Exposed sensitive paths"
    command_exists curl || return 0
    local scheme=https port=443
    af_listen_port 443 || { af_listen_port 80 && { scheme=http; port=80; } || return 0; }
    local base="$scheme://$WEB_HOST" p code leak=0 answered=0
    for p in /.git/HEAD /.env /.svn/entries /wp-config.php.bak /phpinfo.php /info.php /server-status /backup.zip /dump.sql /.DS_Store /composer.json; do
        code=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 5 --resolve "$WEB_HOST:$port:$(web_target "$port")" "$base$p" 2>/dev/null || echo 000)
        [[ "$code" != 000 ]] && answered=1
        if [[ "$code" == 200 ]]; then
            case "$p" in /composer.json|/server-status) add WARN "$p returns 200" ;; *) add FAIL "$p is publicly readable (HTTP 200)" ;; esac; leak=1
        fi
    done
    if [[ $answered -eq 0 ]]; then add INFO "Web server did not answer for $WEB_HOST (inconclusive; set AF_WEB_HOST)"
    elif [[ $leak -eq 0 ]]; then add PASS "No common sensitive files exposed on $WEB_HOST"; fi
}

main() {
    print_section_header "Section 18: Web Server Hardening"
    check_nginx || true; check_apache || true; check_headers || true; check_sensitive_files || true
    finish_module "$MODULE_NAME" "$STATUS" "Web server audit finished with status $STATUS" "$DETAILS"
}
main "$@"
