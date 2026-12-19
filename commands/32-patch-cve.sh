#!/usr/bin/env bash
# AF-TITLE: Patch & End-of-Life Status
# AF-DESC: Security updates (apt/dnf/yum/apk/zypper), OS and runtime end-of-life, services needing restart
# AF-CATEGORY: security
# AF-ICON: 🩹
# AF-APPLIES: 
# AF-TAGS: security,patching,quick
# ============================================================================
# AF Studio module 32-patch-cve
# Read-only. Exit codes: 0 = PASS/INFO, 1 = WARN, 2 = FAIL.
# Adapts to the host: unsupported/absent components are skipped, never failed.
# ============================================================================
set -uo pipefail

MODULE_NAME="32-patch-cve"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/../lib/common.sh"
AF_MODULE="$MODULE_NAME"
STATUS="PASS"; DETAILS=""

check_os_eol() {
    print_subsection_header "OS support status"
    local id ver; id=$(. /etc/os-release 2>/dev/null; echo "${ID:-}"); ver=$(. /etc/os-release 2>/dev/null; echo "${VERSION_ID:-}")
    add INFO "OS: $id $ver"
    local eol=""
    case "$id:$ver" in
        ubuntu:14.04|ubuntu:16.04|ubuntu:18.04|ubuntu:20.04|ubuntu:22.10|ubuntu:23.04|ubuntu:23.10|ubuntu:24.10) eol="standard support ended" ;;
        debian:7|debian:8|debian:9|debian:10|debian:11) eol="end of life (LTS may have ended)" ;;
        centos:6|centos:7|centos:8|rhel:7*|rocky:8*|almalinux:8*) eol="at/after end of life or nearing it" ;;
        fedora:3[0-9]|fedora:40) eol="end of life" ;;
    esac
    [[ -n "$eol" ]] && add FAIL "$id $ver: $eol - plan an upgrade (no/limited security patches)" || add PASS "$id $ver is within support (verify against the vendor lifecycle page)"
}
check_updates() {
    print_subsection_header "Pending updates"
    if af_has pkg_apt; then
        local up sec
        up=$(apt list --upgradable 2>/dev/null | grep -c upgradable || true)
        sec=$(apt list --upgradable 2>/dev/null | grep -ci 'security' || true)
        (( sec > 0 )) && add FAIL "$sec security updates pending ($up total) - apt upgrade" || { (( up > 0 )) && add WARN "$up updates pending (none flagged security)" || add PASS "System is up to date (per local apt cache)"; }
        local age; age=$(( ( $(date +%s) - $(stat -c %Y /var/lib/apt/periodic/update-success-stamp /var/lib/apt/lists 2>/dev/null | sort -n | tail -1 || echo 0) ) / 86400 ))
        (( age > 7 )) && add WARN "apt cache not refreshed for ${age} days: pending counts may be stale"
        dpkg -s unattended-upgrades >/dev/null 2>&1 && add PASS "unattended-upgrades installed" || add WARN "unattended-upgrades not installed (automatic security patching)"
        command_exists needrestart && { local nr; nr=$(needrestart -b -r l 2>/dev/null | grep -c 'NEEDRESTART-SVC' || true); (( nr > 0 )) && add WARN "$nr services run outdated libraries (needrestart)"; }
        command_exists debsecan && { local c; c=$(debsecan --suite "$(. /etc/os-release; echo "$VERSION_CODENAME")" --only-fixed 2>/dev/null | wc -l); (( c > 0 )) && add WARN "debsecan: $c packages with fixable CVEs"; }
        dpkg --audit 2>/dev/null | grep -q . && add FAIL "dpkg reports broken packages"
    elif af_has pkg_dnf || af_has pkg_yum; then
        local mgr=dnf; command_exists dnf || mgr=yum
        local n; n=$(timeout 90 $mgr -q updateinfo list security 2>/dev/null | grep -c . || true)
        (( n > 0 )) && add FAIL "$n security advisories pending ($mgr)" || add PASS "No pending security advisories"
        rpm -q dnf-automatic >/dev/null 2>&1 || add WARN "dnf-automatic not installed"
    elif af_has pkg_apk; then local n; n=$(apk version -l '<' 2>/dev/null | grep -c . || true); (( n > 1 )) && add WARN "$((n-1)) apk packages upgradable" || add PASS "apk up to date"
    elif af_has pkg_zypper; then local n; n=$(zypper -q lp --category security 2>/dev/null | grep -c . || true); (( n > 0 )) && add FAIL "$n security patches pending" || add PASS "No security patches pending"
    elif af_has pkg_pacman; then local n; n=$(checkupdates 2>/dev/null | wc -l || true); (( n > 0 )) && add WARN "$n pacman updates pending"
    else add INFO "No supported package manager detected"; fi
    command_exists snap && { local s; s=$(snap refresh --list 2>/dev/null | tail -n +2 | wc -l); (( s > 0 )) && add INFO "$s snaps have refreshes pending"; }
}
check_runtimes() {
    print_subsection_header "Runtime versions"
    if command_exists php; then
        local v; v=$(php -r 'echo PHP_MAJOR_VERSION.".".PHP_MINOR_VERSION;' 2>/dev/null)
        case "$v" in 5.*|7.*|8.0|8.1) add FAIL "PHP $v is end-of-life" ;; 8.2) add WARN "PHP 8.2 security support ends 2026-12" ;; *) add PASS "PHP $v is supported" ;; esac
    fi
    command_exists python3 && { local pv; pv=$(python3 -c 'import sys;print("%d.%d"%sys.version_info[:2])'); [[ "$pv" =~ ^3\.([0-8])$ ]] && add WARN "System Python $pv is end-of-life"; }
    command_exists node && { local nv; nv=$(node -v | sed 's/v//; s/\..*//'); (( nv < 20 )) && (( nv % 2 == 0 )) && add WARN "Node.js v$nv is end-of-life" || add INFO "Node.js v$nv"; }
    command_exists openssl && add INFO "OpenSSL $(openssl version | awk '{print $2}')"
    command_exists sshd && add INFO "OpenSSH $(sshd -V 2>&1 | head -1 | grep -oE 'OpenSSH_[0-9.p]+' || ssh -V 2>&1 | grep -oE 'OpenSSH_[0-9.p]+')"
}
main() {
    print_section_header "Section 32: Patch & End-of-Life Status"
    check_os_eol || true; check_updates || true; check_runtimes || true
    finish_module "$MODULE_NAME" "$STATUS" "Patch audit finished with status $STATUS" "$DETAILS"
}
main "$@"
