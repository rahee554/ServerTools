#!/usr/bin/env bash
# AF-TITLE: Legacy & File-sharing Services
# AF-DESC: FTP anonymous/plaintext, Telnet, SNMP defaults, Samba SMB1/guest, NFS exports, VNC/RDP, rsync daemons
# AF-CATEGORY: network
# AF-ICON: 🧓
# AF-APPLIES: ftp telnet snmp samba nfs vnc_rdp
# AF-TAGS: security,network
# ============================================================================
# AF Studio module 36-legacy-services
# Read-only. Exit codes: 0 = PASS/INFO, 1 = WARN, 2 = FAIL.
# Adapts to the host: unsupported/absent components are skipped, never failed.
# ============================================================================
set -uo pipefail

MODULE_NAME="36-legacy-services"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/../lib/common.sh"
AF_MODULE="$MODULE_NAME"
STATUS="PASS"; DETAILS=""

main() {
    print_section_header "Section 36: Legacy & File-sharing Services"
    if af_has proftpd; then
        print_subsection_header "ProFTPD"
        local c; c=$(cat /etc/proftpd/proftpd.conf /etc/proftpd/conf.d/*.conf /etc/proftpd.conf 2>/dev/null || true)
        grep -qE '^\s*<Anonymous' <<< "$c" && add FAIL "Anonymous FTP is configured"
        grep -qE '^\s*TLSRequired\s+(on|yes)|^\s*TLSEngine\s+on' <<< "$c" || grep -rqE 'TLSEngine\s+on|TLSRequired\s+on' /etc/proftpd 2>/dev/null && add PASS "FTP TLS is enabled" || add WARN "FTP TLS not enabled: credentials travel in plaintext"
        grep -rqE '^\s*DefaultRoot\s+~' /etc/proftpd 2>/dev/null && add PASS "Users are chrooted (DefaultRoot ~)" || add WARN "No DefaultRoot ~ (users can browse the filesystem)"
        grep -rqE 'RootLogin\s+on' /etc/proftpd 2>/dev/null && add FAIL "FTP root login allowed"
        grep -rqE 'PassivePorts' /etc/proftpd 2>/dev/null && add INFO "Passive port range configured" || add INFO "No PassivePorts range (firewall may block passive FTP)"
    fi
    if af_has vsftpd; then grep -qE '^\s*anonymous_enable\s*=\s*YES' /etc/vsftpd.conf 2>/dev/null && add FAIL "vsftpd anonymous_enable=YES" || add PASS "vsftpd anonymous disabled"; grep -qE '^\s*ssl_enable\s*=\s*YES' /etc/vsftpd.conf 2>/dev/null && add PASS "vsftpd TLS enabled" || add WARN "vsftpd without TLS"; fi
    af_has telnet && add FAIL "Telnet/inetd service active (cleartext remote login)"
    if af_has snmp; then
        print_subsection_header "SNMP"
        grep -rhE '^\s*(rocommunity|rwcommunity)\s+(public|private)\b' /etc/snmp 2>/dev/null | grep -q . && add FAIL "SNMP default community string public/private" || add PASS "No default SNMP community"
        grep -rqE '^\s*rwcommunity' /etc/snmp 2>/dev/null && add WARN "SNMP read-write community configured"
        grep -rqE '^\s*agentAddress.*(udp:161|0\.0\.0\.0)' /etc/snmp 2>/dev/null && add WARN "SNMP listens on all interfaces"
    fi
    if af_has samba; then
        print_subsection_header "Samba"
        local s; s=$(cat /etc/samba/smb.conf 2>/dev/null || true)
        grep -qiE 'guest ok\s*=\s*yes|map to guest\s*=\s*bad user' <<< "$s" && add WARN "Samba allows guest access"
        grep -qiE 'min protocol\s*=\s*(NT1|LANMAN|CORE|COREPLUS)' <<< "$s" && add FAIL "Samba allows SMB1/legacy protocol"
        grep -qiE 'server min protocol\s*=\s*SMB[23]' <<< "$s" && add PASS "Samba requires SMB2+" || add INFO "Samba min protocol not pinned (default is safe on modern versions)"
        grep -qiE 'smb encrypt\s*=\s*(required|desired)' <<< "$s" || add INFO "SMB encryption not required"
    fi
    if af_has nfs; then
        print_subsection_header "NFS"
        local e; e=$(grep -vE '^\s*#' /etc/exports 2>/dev/null || true)
        grep -qE '\*\(|\(rw[^)]*\)\s*$' <<< "$e" && grep -qE '\*' <<< "$e" && add FAIL "NFS export to everyone (*)"
        grep -q 'no_root_squash' <<< "$e" && add FAIL "NFS export with no_root_squash"
        [[ -z "$e" ]] && add INFO "NFS server running but /etc/exports is empty"
    fi
    af_has vnc_rdp && add WARN "VNC/RDP service active: never expose directly, tunnel through SSH/VPN"
    af_listen_port 873 && add WARN "rsync daemon (873) listening - check /etc/rsyncd.conf for auth and read only"
    af_listen_port 5900 && add WARN "VNC port 5900 listening"
    af_listen_port 23 && add FAIL "Telnet port 23 listening"
    [[ -z "$DETAILS" ]] && add PASS "No legacy services detected"
    finish_module "$MODULE_NAME" "$STATUS" "Legacy-service audit finished with status $STATUS" "$DETAILS"
}
main "$@"
