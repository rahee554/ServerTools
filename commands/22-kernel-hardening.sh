#!/usr/bin/env bash
# AF-TITLE: Kernel & OS Hardening
# AF-DESC: sysctl hardening, ASLR, LSM (AppArmor/SELinux), core dumps, reboot/kernel currency
# AF-CATEGORY: system
# AF-ICON: 🧬
# AF-APPLIES: !in_container
# AF-TAGS: security,system
# ============================================================================
# AF Studio module 22-kernel-hardening
# Read-only. Exit codes: 0 = PASS/INFO, 1 = WARN, 2 = FAIL.
# Adapts to the host: unsupported/absent components are skipped, never failed.
# ============================================================================
set -uo pipefail

MODULE_NAME="22-kernel-hardening"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/../lib/common.sh"
AF_MODULE="$MODULE_NAME"
STATUS="PASS"; DETAILS=""

sysctl_expect() {   # key expected_min_or_exact [cmp]
    local key="$1" want="$2" mode="${3:-min}" v
    v=$(sysctl -n "$key" 2>/dev/null || true)
    [[ -z "$v" ]] && return 0
    if [[ "$v" =~ ^[0-9]+$ && "$want" =~ ^[0-9]+$ ]]; then
        if [[ "$mode" == max ]]; then (( v <= want )) && add PASS "$key=$v" || add WARN "$key=$v (recommended $want)"
        else (( v >= want )) && add PASS "$key=$v" || add WARN "$key=$v (recommended >= $want)"; fi
    else [[ "$v" == "$want" ]] && add PASS "$key=$v" || add WARN "$key=$v (recommended $want)"; fi
}
check_sysctl() {
    print_subsection_header "sysctl"
    sysctl_expect kernel.randomize_va_space 2
    sysctl_expect kernel.kptr_restrict 1
    sysctl_expect kernel.dmesg_restrict 1
    sysctl_expect fs.protected_hardlinks 1
    sysctl_expect fs.protected_symlinks 1
    sysctl_expect fs.suid_dumpable 0 max
    sysctl_expect kernel.yama.ptrace_scope 1
    sysctl_expect net.ipv4.tcp_syncookies 1
    sysctl_expect net.ipv4.conf.all.log_martians 1
    sysctl_expect net.ipv4.icmp_echo_ignore_broadcasts 1
    sysctl_expect net.ipv4.conf.all.send_redirects 0 max
    sysctl_expect net.ipv4.conf.all.accept_redirects 0 max
    sysctl_expect net.ipv6.conf.all.accept_redirects 0 max
    sysctl_expect kernel.unprivileged_bpf_disabled 1
    local fwd; fwd=$(sysctl -n net.ipv4.ip_forward 2>/dev/null || echo 0)
    [[ "$fwd" == 1 ]] && { af_has docker kubernetes libvirt openvpn wireguard && add INFO "ip_forward=1 (expected: docker/vpn/virt host)" || add WARN "ip_forward=1 but no router/container role detected"; } || add PASS "ip_forward=0"
}
check_lsm() {
    print_subsection_header "Mandatory access control"
    if command_exists aa-status && aa-status --enabled 2>/dev/null; then
        local en; en=$(aa-status 2>/dev/null | awk '/profiles are in enforce mode/ {print $1}')
        add PASS "AppArmor enabled (${en:-?} enforce-mode profiles)"
    elif command_exists getenforce; then
        local m; m=$(getenforce 2>/dev/null)
        [[ "$m" == Enforcing ]] && add PASS "SELinux Enforcing" || add WARN "SELinux is $m"
    else add WARN "No AppArmor/SELinux active"; fi
}
check_boot() {
    print_subsection_header "Boot & kernel currency"
    [[ -f /var/run/reboot-required ]] && add WARN "Reboot required: $(tr '\n' ' ' < /var/run/reboot-required.pkgs 2>/dev/null | cut -c1-80)" || add PASS "No reboot pending"
    local run inst
    run=$(uname -r)
    if command_exists dpkg; then
        inst=$(dpkg -l 'linux-image-[0-9]*' 2>/dev/null | awk '/^ii/ {print $2}' | sed 's/linux-image-//' | sort -V | tail -1)
        [[ -n "$inst" && "$inst" != "$run" && "$(printf '%s\n%s\n' "$inst" "$run" | sort -V | tail -1)" == "$inst" ]] && add WARN "Running kernel $run but newer $inst is installed (reboot to apply)" || add PASS "Running kernel $run is the newest installed"
    fi
    [[ -d /sys/firmware/efi ]] && { command_exists mokutil && mokutil --sb-state 2>/dev/null | grep -qi enabled && add PASS "Secure Boot enabled" || add INFO "UEFI system, Secure Boot not confirmed"; }
    local taint; taint=$(cat /proc/sys/kernel/tainted 2>/dev/null || echo 0)
    [[ "$taint" == 0 ]] && add PASS "Kernel not tainted" || add INFO "Kernel taint flags: $taint (often out-of-tree modules)"
    ulimit -c 2>/dev/null | grep -qx 0 && add PASS "Core dumps disabled for this session" || add INFO "Core dumps allowed (ulimit -c)"
    local m; for m in cramfs freevxfs hfs hfsplus udf dccp sctp rds tipc; do
        lsmod 2>/dev/null | grep -q "^$m " && add WARN "Rare kernel module loaded: $m (blacklist if unused)"
    done
}
main() {
    print_section_header "Section 22: Kernel & OS Hardening"
    check_sysctl || true; check_lsm || true; check_boot || true
    finish_module "$MODULE_NAME" "$STATUS" "Kernel hardening audit finished with status $STATUS" "$DETAILS"
}
main "$@"
