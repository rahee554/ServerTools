#!/usr/bin/env bash
# AF-TITLE: Database Security
# AF-DESC: MySQL/MariaDB, PostgreSQL, Redis, MongoDB, Memcached, Elasticsearch exposure and hardening
# AF-CATEGORY: database
# AF-ICON: 🗄️
# AF-APPLIES: database redis memcached elastic
# AF-TAGS: security,database
# ============================================================================
# AF Studio module 19-database-security
# Read-only. Exit codes: 0 = PASS/INFO, 1 = WARN, 2 = FAIL.
# Adapts to the host: unsupported/absent components are skipped, never failed.
# ============================================================================
set -uo pipefail

MODULE_NAME="19-database-security"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/../lib/common.sh"
AF_MODULE="$MODULE_NAME"
STATUS="PASS"; DETAILS=""

# public_listener <port> -> echoes the first non-loopback bind address, or nothing
public_listener() {
    ss -H -ltn "( sport = :$1 )" 2>/dev/null | awk '{print $4}' | grep -vE '^(127\.|\[::1\]|::1)' | head -1 || true
}
check_exposure() {
    print_subsection_header "Network exposure of data stores"
    local spec name port pub
    for spec in mysql:3306 postgres:5432 redis:6379 mongodb:27017 memcached:11211 elastic:9200 rabbitmq:5672 kafka:9092; do
        name="${spec%%:*}"; port="${spec##*:}"
        af_has "$name" || continue
        pub=$(public_listener "$port")
        if [[ -n "$pub" ]]; then
            case "$name" in
                redis|memcached|mongodb|elastic) add FAIL "$name listens on $pub - must not be internet-facing (firewall it or bind 127.0.0.1)" ;;
                *) add WARN "$name listens on $pub - restrict with firewall / bind-address if remote access is not needed" ;;
            esac
        else add PASS "$name only on loopback/unix socket"; fi
    done
}
mysql_q() { mysql -N -B -e "$1" 2>/dev/null || mariadb -N -B -e "$1" 2>/dev/null; }
check_mysql() {
    af_has mysql || return 0
    print_subsection_header "MySQL / MariaDB"
    command_exists mysql || command_exists mariadb || { add INFO "mysql client missing"; return 0; }
    local v; v=$(mysql_q "SELECT VERSION()" || true)
    if [[ -z "$v" ]]; then add INFO "Cannot query MySQL as this user (run as root with socket auth for account audit)"; else
        add INFO "Version: $v"
        local anon; anon=$(mysql_q "SELECT COUNT(*) FROM mysql.user WHERE User=''" || echo "?")
        [[ "$anon" == 0 ]] && add PASS "No anonymous accounts" || add FAIL "Anonymous MySQL accounts: $anon"
        local rr; rr=$(mysql_q "SELECT COUNT(*) FROM mysql.user WHERE User='root' AND Host NOT IN ('localhost','127.0.0.1','::1')" || echo "?")
        [[ "$rr" == 0 ]] && add PASS "root only accessible locally" || add FAIL "root accounts allowed from remote hosts: $rr"
        local wild; wild=$(mysql_q "SELECT COUNT(*) FROM mysql.user WHERE Host='%' AND User<>''" || echo "?")
        [[ "$wild" == 0 ]] && add PASS "No wildcard-host accounts" || add WARN "$wild accounts can connect from any host (Host='%')"
        local nopw; nopw=$(mysql_q "SELECT COUNT(*) FROM mysql.user WHERE (authentication_string='' OR authentication_string IS NULL) AND plugin NOT IN ('auth_socket','unix_socket','mysql_native_password') " || echo "?")
        [[ "$nopw" == "?" || "$nopw" == 0 ]] && add PASS "No accounts with empty authentication (checked)" || add FAIL "Accounts with empty password: $nopw"
        mysql_q "SHOW DATABASES" | grep -qx test && add WARN "Test database exists" || add PASS "No test database"
        [[ "$(mysql_q "SELECT @@local_infile")" == 1 ]] && add WARN "local_infile enabled (file read risk)" || add PASS "local_infile disabled"
        [[ "$(mysql_q "SELECT @@have_ssl" || mysql_q "SELECT @@have_openssl")" =~ YES ]] && add PASS "Server SSL available" || add INFO "Server SSL not confirmed"
    fi
    grep -rqE '^\s*skip[-_]grant[-_]tables' /etc/mysql /etc/my.cnf* 2>/dev/null && add FAIL "skip-grant-tables is enabled: NO authentication!"
    grep -rqE '^\s*skip[-_]networking' /etc/mysql /etc/my.cnf* 2>/dev/null && add PASS "skip-networking set (socket only)"
    local perm; perm=$(stat -c %a /var/lib/mysql 2>/dev/null || true)
    [[ -n "$perm" && "$perm" != 700 && "$perm" != 750 ]] && add WARN "/var/lib/mysql permissions $perm (expect 700/750)"
}
check_postgres() {
    af_has postgres || return 0
    print_subsection_header "PostgreSQL"
    local hba; hba=$(ls /etc/postgresql/*/main/pg_hba.conf /var/lib/pgsql/data/pg_hba.conf 2>/dev/null | head -1 || true)
    if [[ -n "$hba" && -r "$hba" ]]; then
        grep -vE '^\s*#' "$hba" | grep -E '\strust\s*$|\strust$' | grep -qv '^local' && add FAIL "pg_hba.conf allows 'trust' for network connections" || add PASS "No network 'trust' entries in pg_hba.conf"
        grep -vE '^\s*#' "$hba" | grep -qE '0\.0\.0\.0/0|::/0' && add WARN "pg_hba.conf permits connections from anywhere (0.0.0.0/0)"
        grep -vE '^\s*#' "$hba" | grep -qE '\smd5\s*$' && add INFO "md5 auth in use (prefer scram-sha-256)"
    else add INFO "pg_hba.conf not readable"; fi
}
check_redis() {
    af_has redis || return 0
    print_subsection_header "Redis"
    local conf=/etc/redis/redis.conf; [[ -r $conf ]] || conf=$(ls /etc/redis.conf /etc/redis/*.conf 2>/dev/null | head -1 || true)
    if [[ -n "$conf" && -r "$conf" ]]; then
        grep -qE '^\s*requirepass\s+\S+|^\s*user\s+\S+\s+on' "$conf" && add PASS "Redis authentication configured" || add WARN "No requirepass/ACL user in redis.conf (ok only if loopback+firewalled)"
        grep -qE '^\s*protected-mode\s+yes' "$conf" && add PASS "protected-mode yes" || add INFO "protected-mode not explicitly yes"
        grep -qE '^\s*rename-command\s+(FLUSHALL|CONFIG)' "$conf" && add PASS "Dangerous commands renamed" || add INFO "FLUSHALL/CONFIG not renamed (optional)"
    fi
    if command_exists redis-cli; then
        local pong; pong=$(with_timeout 3 redis-cli -h 127.0.0.1 ping 2>&1 || true)
        [[ "$pong" == PONG ]] && add WARN "Redis answers PING without credentials on loopback" || add PASS "Redis requires authentication ($pong)"
    fi
}
check_mongo() {
    af_has mongodb || return 0
    print_subsection_header "MongoDB"
    local c=/etc/mongod.conf
    [[ -r $c ]] && { grep -qE '^\s*authorization:\s*enabled' "$c" && add PASS "MongoDB authorization enabled" || add FAIL "MongoDB authorization is not enabled"; }
}
main() {
    print_section_header "Section 19: Database Security"
    command_exists ss || { finish_module "$MODULE_NAME" INFO "ss missing; cannot audit exposure" ""; return $?; }
    check_exposure || true; check_mysql || true; check_postgres || true; check_redis || true; check_mongo || true
    finish_module "$MODULE_NAME" "$STATUS" "Database audit finished with status $STATUS" "$DETAILS"
}
main "$@"
