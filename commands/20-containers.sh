#!/usr/bin/env bash
# AF-TITLE: Container & Docker Security
# AF-DESC: Docker/Podman daemon exposure, privileged containers, socket mounts, images
# AF-CATEGORY: container
# AF-ICON: 🐳
# AF-APPLIES: docker podman kubernetes containerd
# AF-TAGS: security,container
# ============================================================================
# AF Studio module 20-containers
# Read-only. Exit codes: 0 = PASS/INFO, 1 = WARN, 2 = FAIL.
# Adapts to the host: unsupported/absent components are skipped, never failed.
# ============================================================================
set -uo pipefail

MODULE_NAME="20-containers"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/../lib/common.sh"
AF_MODULE="$MODULE_NAME"
STATUS="PASS"; DETAILS=""

check_docker() {
    af_has docker || return 0
    print_subsection_header "Docker daemon"
    command_exists docker || return 0
    docker info >/dev/null 2>&1 || { add INFO "Cannot talk to Docker daemon (need root/docker group)"; return 0; }
    local n; n=$(docker ps -q 2>/dev/null | wc -l)
    add INFO "$n running containers, $(docker images -q 2>/dev/null | wc -l) images"
    local sock=/var/run/docker.sock
    [[ -S $sock ]] && { local m; m=$(stat -c %a "$sock"); [[ "$m" =~ [0-9]{2}[2367]$ ]] && add FAIL "docker.sock is world-accessible ($m) = root for any local user" || add PASS "docker.sock permissions $m"; }
    local members; members=$(getent group docker | cut -d: -f4)
    [[ -n "$members" ]] && add WARN "Users in docker group (root-equivalent): $members" || add PASS "docker group is empty"
    af_listen_port 2375 && add FAIL "Docker API listening unauthenticated on tcp/2375"
    af_listen_port 2376 && add INFO "Docker TLS API on 2376 (verify client-cert auth)"
    docker info 2>/dev/null | grep -qi 'userns\|rootless' && add PASS "userns-remap/rootless active" || add INFO "Docker runs rootful without userns-remap"
    docker info 2>/dev/null | grep -q 'Live Restore Enabled: true' || add INFO "live-restore disabled"
    print_subsection_header "Running containers"
    local id name priv user net pubs caps sockmnt bad=0
    while read -r id; do
        [[ -z "$id" ]] && continue
        name=$(docker inspect -f '{{.Name}}' "$id" | sed 's#^/##')
        priv=$(docker inspect -f '{{.HostConfig.Privileged}}' "$id")
        net=$(docker inspect -f '{{.HostConfig.NetworkMode}}' "$id")
        user=$(docker inspect -f '{{.Config.User}}' "$id")
        pubs=$(docker inspect -f '{{range $p,$b := .NetworkSettings.Ports}}{{range $b}}{{.HostIp}}:{{.HostPort}} {{end}}{{end}}' "$id")
        sockmnt=$(docker inspect -f '{{range .Mounts}}{{.Source}} {{end}}' "$id")
        [[ "$priv" == true ]] && { add FAIL "$name runs --privileged"; bad=1; }
        [[ "$net" == host ]] && { add WARN "$name uses host networking"; bad=1; }
        [[ "$sockmnt" == *docker.sock* ]] && { add FAIL "$name mounts docker.sock (container escape path)"; bad=1; }
        [[ "$sockmnt" =~ (^|\ )/(\ |$) ]] && { add FAIL "$name mounts host /"; bad=1; }
        [[ -z "$user" || "$user" == 0 || "$user" == root ]] && add INFO "$name runs as root inside container"
        grep -qE '(^| )(0\.0\.0\.0|::|):[0-9]+' <<< "$pubs" && add INFO "$name publishes ports on all interfaces: $pubs"
        docker inspect -f '{{.HostConfig.CapAdd}}' "$id" | grep -qE 'SYS_ADMIN|ALL|NET_ADMIN' && { add WARN "$name adds dangerous capabilities"; bad=1; }
    done < <(docker ps -q 2>/dev/null)
    [[ $bad -eq 0 ]] && add PASS "No privileged/host-mounted/dangerous containers"
    local old; old=$(docker images --format '{{.Repository}}:{{.Tag}} {{.CreatedSince}}' 2>/dev/null | grep -cE '(year|[0-9]{2,} months)' || true)
    [[ "$old" -gt 0 ]] && add WARN "$old images older than ~1 year (patch/rebuild)"
}
check_k8s() {
    af_has kubernetes || return 0
    print_subsection_header "Kubernetes node"
    af_listen_port 10250 && add WARN "kubelet API (10250) reachable - ensure anonymous auth is disabled"
    af_listen_port 6443 && add INFO "API server listening on 6443"
}
main() {
    print_section_header "Section 20: Container Security"
    check_docker || true; check_k8s || true
    af_has podman && add INFO "Podman detected (rootless by default; no daemon to expose)"
    finish_module "$MODULE_NAME" "$STATUS" "Container audit finished with status $STATUS" "$DETAILS"
}
main "$@"
