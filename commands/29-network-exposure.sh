#!/usr/bin/env bash
# AF-TITLE: Network Exposure Map
# AF-DESC: Every listening socket mapped to its process; flags unexpected, legacy and risky services
# AF-CATEGORY: network
# AF-ICON: 📡
# AF-APPLIES: 
# AF-TAGS: security,network,quick
# ============================================================================
# AF Studio module 29-network-exposure
# Read-only. Exit codes: 0 = PASS/INFO, 1 = WARN, 2 = FAIL.
# Adapts to the host: unsupported/absent components are skipped, never failed.
# ============================================================================
set -uo pipefail

MODULE_NAME="29-network-exposure"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/../lib/common.sh"
AF_MODULE="$MODULE_NAME"
STATUS="PASS"; DETAILS=""

EXPECTED="${AF_EXPECTED_PORTS:-22 25 53 80 110 143 443 465 587 993 995 21}"
RISKY="21:FTP(plaintext) 23:Telnet 69:TFTP 111:rpcbind 135:RPC 137:NetBIOS 139:NetBIOS 161:SNMP 445:SMB 512:rexec 513:rlogin 514:rsh/syslog 873:rsync 1433:MSSQL 1521:Oracle 2049:NFS 2375:DockerAPI 3306:MySQL 3389:RDP 5432:PostgreSQL 5900:VNC 5984:CouchDB 6379:Redis 8888:AdminPanel 9200:Elasticsearch 10000:Webmin 11211:Memcached 27017:MongoDB"
main() {
    print_section_header "Section 29: Network Exposure Map"
    command_exists ss || { finish_module "$MODULE_NAME" INFO "ss (iproute2) missing" ""; return $?; }
    local line addr port proc scope risky_hit unexpected=""
    while read -r line; do
        addr=$(awk '{print $4}' <<< "$line"); port="${addr##*:}"
        proc=$(grep -oE 'users:\(\("[^"]+"' <<< "$line" | head -1 | sed 's/users:(("//; s/"//')
        scope=public; [[ "$addr" =~ ^(127\.|\[::1\]|::1) ]] && scope=local
        [[ "$scope" == local ]] && continue
        risky_hit=$(tr ' ' '\n' <<< "$RISKY" | grep "^${port}:" | cut -d: -f2 || true)
        if [[ -n "$risky_hit" ]]; then
            case "$port" in 21) add WARN "Public $risky_hit on :$port ($proc) - prefer SFTP/FTPS-only";;
                3306|5432|6379|27017|11211|9200|2375|1433) add FAIL "Data/API service ${risky_hit} exposed publicly on :$port ($proc)";;
                *) add WARN "Risky public service ${risky_hit} on :$port ($proc)";; esac
        elif ! grep -qw "$port" <<< "$EXPECTED"; then grep -qwF "$port($proc)" <<< "$unexpected" || unexpected+="$port($proc) "; fi
    done < <(ss -H -ltnp 2>/dev/null | awk '{k=$4; sub(/^.*:/,"",k); if(!p[k]++) print}')
    [[ -n "$unexpected" ]] && add INFO "Public listeners outside the expected list: $unexpected (set AF_EXPECTED_PORTS to silence)"
    print_subsection_header "UDP"
    local u; u=$(ss -H -lunp 2>/dev/null | awk '{print $4}' | grep -vE '^(127\.|\[::1\]|::1|\*:)' | sed 's/.*://' | sort -un | tr '\n' ' ' || true)
    local u2; u2=$(ss -H -lun 2>/dev/null | awk '{print $4}' | grep -vE '^(127\.|\[::1\]|::1)' | sed 's/.*://' | sort -un | tr '\n' ' ')
    add INFO "Public UDP ports: ${u2:-none}"
    grep -qwE '161|1900|5353|11211|389|19' <<< "$u2" && add WARN "UDP amplification-prone service exposed (161/1900/5353/11211/389)"
    print_subsection_header "Connections"
    local est; est=$(ss -H -tn state established 2>/dev/null | wc -l)
    add INFO "$est established TCP connections"
    local synrecv; synrecv=$(ss -H -tn state syn-recv 2>/dev/null | wc -l)
    (( synrecv > 200 )) && add WARN "$synrecv half-open (SYN-RECV) connections: possible SYN flood"
    local top; top=$(ss -H -tn state established 2>/dev/null | awk '{print $4}' | sed -E 's/:[0-9]+$//' | sort | uniq -c | sort -rn | head -1 || true)
    [[ -n "$top" ]] && add INFO "Busiest remote peer: $(tr -s ' ' <<< "$top")"
    ip -o link 2>/dev/null | grep -q PROMISC && add WARN "Interface in promiscuous mode: $(ip -o link | grep PROMISC | awk -F': ' '{print $2}' | head -1) (sniffer or bridge/docker)"
    finish_module "$MODULE_NAME" "$STATUS" "Exposure map finished with status $STATUS" "$DETAILS"
}
main "$@"
