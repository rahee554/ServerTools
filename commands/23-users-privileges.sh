#!/usr/bin/env bash
# AF-TITLE: Users & Privileges
# AF-DESC: sudoers, privileged groups, password aging, SSH keys, dormant and shared accounts
# AF-CATEGORY: security
# AF-ICON: 👥
# AF-APPLIES: 
# AF-TAGS: security,quick
# ============================================================================
# AF Studio module 23-users-privileges
# Read-only. Exit codes: 0 = PASS/INFO, 1 = WARN, 2 = FAIL.
# Adapts to the host: unsupported/absent components are skipped, never failed.
# ============================================================================
set -uo pipefail

MODULE_NAME="23-users-privileges"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/../lib/common.sh"
AF_MODULE="$MODULE_NAME"
STATUS="PASS"; DETAILS=""

check_sudo() {
    print_subsection_header "sudo / privileged groups"
    local nopw; nopw=$(grep -rhE '^[^#]*NOPASSWD' /etc/sudoers /etc/sudoers.d 2>/dev/null | head -5 || true)
    [[ -n "$nopw" ]] && add WARN "NOPASSWD sudo rules: $(tr '\n' ';' <<< "$nopw" | cut -c1-140)" || add PASS "No NOPASSWD sudo rules"
    local g
    for g in sudo wheel admin root docker lxd disk shadow adm; do
        local m; m=$(getent group "$g" | cut -d: -f4)
        [[ -n "$m" ]] && { case "$g" in docker|lxd|disk|shadow) add WARN "Group '$g' (root-equivalent) members: $m" ;; *) add INFO "Group '$g': $m" ;; esac; }
    done
    grep -rqE '^[^#]*ALL\s*=\s*\(ALL(:ALL)?\)\s+ALL' /etc/sudoers.d 2>/dev/null && add INFO "Custom full-sudo grants in /etc/sudoers.d"
    local sp; sp=$(stat -c %a /etc/sudoers 2>/dev/null || true); [[ -n "$sp" && "$sp" != 440 && "$sp" != 400 ]] && add WARN "/etc/sudoers mode $sp (expect 440)"
}
check_accounts() {
    print_subsection_header "Accounts"
    local dup; dup=$(cut -d: -f3 /etc/passwd | sort | uniq -d | tr '\n' ' ')
    [[ -n "$dup" ]] && add FAIL "Duplicate UIDs: $dup" || add PASS "No duplicate UIDs"
    local u shell uid
    local sysshell; sysshell=$(awk -F: '$3<1000 && $3!=0 && $7 !~ /(nologin|false|sync|shutdown|halt)$/ {print $1}' /etc/passwd | tr '\n' ' ')
    [[ -n "$sysshell" ]] && add WARN "System accounts with login shells: $sysshell" || add PASS "System accounts have no login shell"
    local humans; humans=$(awk -F: '$3>=1000 && $3<65534 && $7 !~ /(nologin|false)$/ {print $1}' /etc/passwd)
    add INFO "Interactive human accounts: $(echo $humans)"
    [[ -r /etc/shadow ]] || { add INFO "Need root for password-aging checks"; return 0; }
    for u in $humans root; do
        local line; line=$(grep "^$u:" /etc/shadow || true); [[ -z "$line" ]] && continue
        local pw maxd; pw=$(cut -d: -f2 <<< "$line"); maxd=$(cut -d: -f5 <<< "$line")
        [[ "$pw" == '!'* || "$pw" == '*' ]] && continue
        [[ -z "$maxd" || "$maxd" -ge 99999 ]] && add INFO "$u: password never expires"
    done
    local lk; lk=$(passwd -S root 2>/dev/null | awk '{print $2}')
    [[ "$lk" == P ]] && add INFO "root has a usable password (prefer key-only + sudo)" || true
}
check_ssh_keys() {
    print_subsection_header "SSH keys & home directories"
    local home user f m
    while IFS=: read -r user _ uid _ _ home shell; do
        [[ "$uid" -ge 1000 || "$user" == root ]] || continue
        [[ -d "$home" ]] || continue
        m=$(stat -c %a "$home" 2>/dev/null); [[ "$m" =~ [0-9][0-9][2367]$ ]] && add WARN "$home is world-writable ($m)"
        f="$home/.ssh/authorized_keys"
        if [[ -f $f ]]; then
            m=$(stat -c %a "$f"); [[ "$m" =~ ^(600|644|640|400)$ ]] || add WARN "$f mode $m"
            local n; n=$(grep -cE '^(ssh|ecdsa|sk-)' "$f" || true)
            add INFO "$user: $n authorized key(s)"
            grep -qE '^ssh-dss' "$f" && add FAIL "$user has a DSA key (obsolete/insecure)"
            [[ $(find "$f" -mtime -7 2>/dev/null | wc -l) -gt 0 ]] && add WARN "$f changed in the last 7 days - verify it was you"
        fi
        for f in .rhosts .netrc .shosts; do [[ -f "$home/$f" ]] && add FAIL "$home/$f exists (legacy trust file)"; done
        [[ -f "$home/.bash_history" && "$(stat -c %a "$home/.bash_history")" =~ [0-9][0-9][1-7]$ ]] && add WARN "$home/.bash_history readable by others"
    done < /etc/passwd
}
check_logins() {
    print_subsection_header "Login activity"
    command_exists last || return 0
    local recent; recent=$(last -n 200 -w 2>/dev/null | grep -vE 'reboot|wtmp|^$' | head -200 || true)
    add INFO "Distinct recent login sources: $(awk '{print $3}' <<< "$recent" | grep -E '^[0-9.]+$' | sort -u | wc -l)"
    local rl; rl=$(grep '^root ' <<< "$recent" | grep -vE 'tty|pts/[0-9]+ +:' | head -3)
    [[ -n "$rl" ]] && add WARN "Recent direct root logins: $(head -1 <<< "$rl" | tr -s ' ')"
    if command_exists lastb && [[ $EUID -eq 0 ]]; then
        local n; n=$(lastb -n 5000 2>/dev/null | grep -vc '^$\|btmp' || true)
        (( n > 1000 )) && add WARN "$n failed login records in btmp (sustained brute force)" || add PASS "Failed-login volume moderate ($n)"
    fi
}
main() {
    print_section_header "Section 23: Users & Privileges"
    check_sudo || true; check_accounts || true; check_ssh_keys || true; check_logins || true
    finish_module "$MODULE_NAME" "$STATUS" "User/privilege audit finished with status $STATUS" "$DETAILS"
}
main "$@"
