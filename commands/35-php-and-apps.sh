#!/usr/bin/env bash
# AF-TITLE: PHP & Web Application Hardening
# AF-DESC: php.ini hardening, PHP-FPM pools, WordPress configuration and file permissions
# AF-CATEGORY: web
# AF-ICON: 🐘
# AF-APPLIES: php php_fpm wordpress
# AF-TAGS: security,web
# ============================================================================
# AF Studio module 35-php-and-apps
# Read-only. Exit codes: 0 = PASS/INFO, 1 = WARN, 2 = FAIL.
# Adapts to the host: unsupported/absent components are skipped, never failed.
# ============================================================================
set -uo pipefail

MODULE_NAME="35-php-and-apps"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/../lib/common.sh"
AF_MODULE="$MODULE_NAME"
STATUS="PASS"; DETAILS=""

php_ini_files() {
    local f; for f in $(php --ini 2>/dev/null | awk -F': *' '/Loaded Configuration|Scan for/ {print $2}'); do [[ -f $f ]] && echo "$f"; [[ -d $f ]] && ls "$f"/*.ini 2>/dev/null; done
    ls /etc/php/*/fpm/php.ini /etc/php/*/apache2/php.ini 2>/dev/null
}
ini_val() { grep -hiE "^\s*$1\s*=" "$@" 2>/dev/null | tail -1 | sed 's/.*=\s*//; s/\s*;.*//; s/"//g' | tr '[:upper:]' '[:lower:]'; }
check_php() {
    command_exists php || return 0
    print_subsection_header "PHP $(php -r 'echo PHP_VERSION;' 2>/dev/null)"
    local inis; inis=$(php_ini_files | sort -u | tr '\n' ' ')
    local ini; for ini in $(ls /etc/php/*/fpm/php.ini /etc/php/*/apache2/php.ini /opt/php*/etc/php.ini 2>/dev/null | sort -u); do
        [[ -r $ini ]] || continue
        add INFO "Auditing $ini"
        [[ "$(ini_val expose_php "$ini")" == off ]] && add PASS "expose_php=Off" || add WARN "expose_php is On (version header)"
        local de; de=$(ini_val display_errors "$ini"); [[ "$de" =~ ^(off|0|stderr|)$ ]] && add PASS "display_errors off" || add FAIL "display_errors=$de (leaks paths/queries to visitors)"
        [[ "$(ini_val allow_url_include "$ini")" =~ ^(on|1)$ ]] && add FAIL "allow_url_include=On (remote file inclusion)" || add PASS "allow_url_include off"
        [[ "$(ini_val allow_url_fopen "$ini")" =~ ^(on|1)$ ]] && add INFO "allow_url_fopen=On (needed by some apps)"
        local df; df=$(ini_val disable_functions "$ini"); [[ -z "$df" ]] && add WARN "disable_functions empty (exec/system/shell_exec/passthru allowed)" || add PASS "disable_functions set"
        [[ "$(ini_val session.cookie_httponly "$ini")" =~ ^(1|on)$ ]] && add PASS "session.cookie_httponly" || add WARN "session.cookie_httponly not enabled"
        [[ "$(ini_val session.use_strict_mode "$ini")" =~ ^(1|on)$ ]] && add PASS "session.use_strict_mode" || add INFO "session.use_strict_mode off"
        [[ "$(ini_val cgi.fix_pathinfo "$ini")" == 1 ]] && add WARN "cgi.fix_pathinfo=1 (nginx path-info execution risk; set 0)"
        local ul; ul=$(ini_val upload_max_filesize "$ini"); add INFO "upload_max_filesize=${ul:-default}"
    done
    for ini in /etc/php/*/fpm/pool.d/*.conf; do [[ -r $ini ]] || continue
        grep -qE '^\s*user\s*=\s*(root)\s*$' "$ini" && add FAIL "PHP-FPM pool runs as root: $ini"
        grep -qE '^\s*listen\s*=\s*(0\.0\.0\.0|\[::\]|\*)?:?[0-9]+' "$ini" && grep -qE '^\s*listen\s*=\s*(0\.0\.0\.0|\*)' "$ini" && add FAIL "PHP-FPM pool listens on all interfaces: $ini"
    done
    af_listen_port 9000 && ! ss -H -ltn "( sport = :9000 )" | awk '{print $4}' | grep -q '^127\.' && add FAIL "PHP-FPM TCP 9000 is not loopback-only (unauthenticated FastCGI = RCE)"
}
check_wordpress() {
    af_has wordpress || return 0
    print_subsection_header "WordPress sites"
    local cfg
    while read -r cfg; do
        [[ -z "$cfg" ]] && continue
        local dir; dir=$(dirname "$cfg"); local site; site=$(basename "$dir")
        local pm; pm=$(stat -c %a "$cfg"); [[ "$pm" =~ [0-9][0-9][4-7]$ ]] && add WARN "$site: wp-config.php is world-readable ($pm); use 640/600" || add PASS "$site: wp-config.php mode $pm"
        grep -qE "define\(\s*'WP_DEBUG'\s*,\s*true" "$cfg" && add WARN "$site: WP_DEBUG is on"
        grep -qE "DISALLOW_FILE_EDIT'\s*,\s*true" "$cfg" || add INFO "$site: set DISALLOW_FILE_EDIT to true"
        grep -qE "put your unique phrase here" "$cfg" && add FAIL "$site: default WordPress salts/keys in wp-config.php"
        local ver notes=""; ver=$(grep -oE "wp_version = '[0-9.]+'" "$dir/wp-includes/version.php" 2>/dev/null | grep -oE '[0-9.]+')
        [[ -f "$dir/xmlrpc.php" ]] && notes+="xmlrpc.php present; "
        [[ -f "$dir/readme.html" ]] && notes+="readme.html exposes version; "
        grep -qE "table_prefix\s*=\s*'wp_'" "$cfg" && notes+="default table prefix; "
        add INFO "$site: WordPress ${ver:-?} - ${notes:-no notes}"
        [[ -d "$dir/wp-content/uploads" ]] && { local ph; ph=$(find "$dir/wp-content/uploads" -name '*.php' 2>/dev/null | head -2 | tr '\n' ' '); [[ -n "$ph" ]] && add FAIL "$site: PHP files in uploads: $ph"; }
        local ww; ww=$(find "$dir" -maxdepth 3 -type f -perm -0002 2>/dev/null | head -2 | tr '\n' ' '); [[ -n "$ww" ]] && add WARN "$site: world-writable files: $ww"
        local bk; bk=$(find "$dir" -maxdepth 2 \( -name '*.sql' -o -name '*.zip' -o -name '*.bak' -o -name 'wp-config.php.*' -o -name '.env' \) 2>/dev/null | head -3 | tr '\n' ' '); [[ -n "$bk" ]] && add WARN "$site: backup/secret files in web root: $bk"
    done < <(timeout 15 find /var/www /home /srv -maxdepth 7 -name wp-config.php -not -path '*/node_modules/*' 2>/dev/null | head -${AF_MAX_SITES:-15})
}
main() {
    print_section_header "Section 35: PHP & Web Application Hardening"
    check_php || true; check_wordpress || true
    finish_module "$MODULE_NAME" "$STATUS" "PHP/app audit finished with status $STATUS" "$DETAILS"
}
main "$@"
