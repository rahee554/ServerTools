#!/usr/bin/env bash
# ============================================================================
# AF Studio - Auto-detection engine
# ============================================================================
# Builds a "facts" table describing what this server runs, so modules can
# declare what they apply to (AF-APPLIES) and adapt (af_has / af_fact).
#
#   af_detect            run detection (cached per session via AF_FACTS_FILE)
#   af_has <fact>...     true if ANY fact is present
#   af_fact <fact>       print detail (e.g. version, unit name)
#   af_facts_list        print all facts
# ============================================================================
[[ -n "${AF_DETECT_LOADED:-}" ]] && return 0
AF_DETECT_LOADED=1

declare -gA AF_FACTS=()
AF_DETECTED=0

# One-shot caches (calling systemctl/ss/ps per fact made detection take > 1 minute)
AF_UNITS_ALL="" AF_UNITS_ACTIVE="" AF_PROCS="" AF_LISTEN="" AF_CACHE_READY=0
_af_cache() {
    [[ $AF_CACHE_READY -eq 1 ]] && return 0
    if command -v systemctl >/dev/null 2>&1; then
        AF_UNITS_ALL=$(timeout 10 systemctl list-unit-files --type=service --no-pager --no-legend 2>/dev/null | awk '{sub(/\.service$/,"",$1); print $1}' || true)
        AF_UNITS_ACTIVE=$(timeout 10 systemctl list-units --type=service --state=active --no-pager --no-legend 2>/dev/null | awk '{sub(/\.service$/,"",$1); print $1}' || true)
    fi
    AF_PROCS=$(ps -eo comm= 2>/dev/null | sort -u || true)
    _af_cmd ss && AF_LISTEN=$(ss -H -ltn 2>/dev/null | awk '{print $4}' || true)
    AF_CACHE_READY=1
}
_af_unit_exists() { _af_cache; grep -qxF "$1" <<< "$AF_UNITS_ALL"; }
_af_unit_active() { _af_cache; grep -qxF "$1" <<< "$AF_UNITS_ACTIVE"; }
_af_running()     { _af_cache; grep -qxF "$1" <<< "$AF_PROCS"; }
_af_listens()     { _af_cache; grep -qE "[:.]$1\$" <<< "$AF_LISTEN"; }
_af_listens_pub() { _af_cache; grep -vE '^(127\.|\[::1\]|::1)' <<< "$AF_LISTEN" | grep -qE "[:.]$1\$"; }
_af_cmd()         { command -v "$1" >/dev/null 2>&1; }

# _af_probe <fact> <units(space)> <commands(space)> <processes(space)> [ports(space)]
_af_probe() {
    local fact="$1" units="$2" cmds="$3" procs="$4" ports="${5:-}" x state="" why=""
    for x in $units; do
        x="${x%.service}"
        if _af_unit_active "$x"; then state="running"; why="unit:$x"; break
        elif _af_unit_exists "$x"; then [[ -z "$state" ]] && { state="installed"; why="unit:$x"; }; fi
    done
    for x in $procs; do _af_running "$x" && { state="running"; why="proc:$x"; break; }; done
    if [[ "$state" != "running" ]]; then
        for x in $ports; do _af_listens_pub "$x" && { state="running"; why="port:$x"; break; }; done
    fi
    if [[ -z "$state" ]]; then
        for x in $cmds; do _af_cmd "$x" && { state="installed"; why="cmd:$x"; break; }; done
    fi
    [[ -n "$state" ]] && AF_FACTS["$fact"]="$state ($why)"
    return 0
}

af_detect() {
    [[ $AF_DETECTED -eq 1 ]] && return 0
    if [[ -n "${AF_FACTS_FILE:-}" && -r "${AF_FACTS_FILE:-}" ]]; then
        local k v
        while IFS=$'\t' read -r k v; do AF_FACTS["$k"]="$v"; done < "$AF_FACTS_FILE"
        AF_DETECTED=1; return 0
    fi

    # --- platform -----------------------------------------------------------
    [[ -r /etc/os-release ]] && { . /etc/os-release 2>/dev/null; AF_FACTS[os]="${ID:-linux} ${VERSION_ID:-}"; AF_FACTS["os_${ID:-linux}"]="yes"; [[ -n "${ID_LIKE:-}" ]] && AF_FACTS["os_like_${ID_LIKE%% *}"]="yes"; }
    _af_cmd apt-get && AF_FACTS[pkg_apt]="yes"
    _af_cmd dnf     && AF_FACTS[pkg_dnf]="yes"
    _af_cmd yum     && AF_FACTS[pkg_yum]="yes"
    _af_cmd apk     && AF_FACTS[pkg_apk]="yes"
    _af_cmd pacman  && AF_FACTS[pkg_pacman]="yes"
    _af_cmd zypper  && AF_FACTS[pkg_zypper]="yes"
    [[ "$(ps -p 1 -o comm= 2>/dev/null)" == systemd ]] && AF_FACTS[systemd]="yes"
    [[ $EUID -eq 0 ]] && AF_FACTS[root]="yes"
    local virt=""
    _af_cmd systemd-detect-virt && virt=$(systemd-detect-virt 2>/dev/null || true)
    [[ -n "$virt" && "$virt" != none ]] && AF_FACTS[virtual]="$virt" || AF_FACTS[baremetal]="yes"
    [[ -f /.dockerenv || "$virt" == docker || "$virt" == lxc || "$virt" == podman ]] && AF_FACTS[in_container]="${virt:-docker}"
    local dmi; dmi=$(cat /sys/class/dmi/id/sys_vendor /sys/class/dmi/id/product_name 2>/dev/null | tr '\n' ' ' || true)
    case "$dmi" in *Amazon*|*EC2*) AF_FACTS[cloud]="aws" ;; *Google*) AF_FACTS[cloud]="gcp" ;; *Microsoft*) AF_FACTS[cloud]="azure" ;; *DigitalOcean*) AF_FACTS[cloud]="digitalocean" ;; *Hetzner*) AF_FACTS[cloud]="hetzner" ;; esac
    [[ -e /dev/kvm ]] && AF_FACTS[kvm_host]="yes"

    # --- mail ---------------------------------------------------------------
    _af_probe exim4      "exim4 exim"           "exim4 exim"        "exim4 exim" 25
    _af_probe postfix    "postfix"              "postfix"           "master"
    [[ -n "${AF_FACTS[postfix]:-}" && -z "$(pgrep -x master 2>/dev/null)" ]] && AF_FACTS[postfix]="installed"
    _af_probe dovecot    "dovecot"              "dovecot"           "dovecot" 143
    _af_probe rspamd     "rspamd"               "rspamd"            "rspamd"
    _af_probe spamassassin "spamassassin spamd" "spamassassin"      "spamd"
    _af_probe clamav     "clamav-daemon clamd@scan" "clamscan"      "clamd"
    _af_probe opendkim   "opendkim"             "opendkim"          "opendkim"
    _af_probe opendmarc  "opendmarc"            "opendmarc"         "opendmarc"
    _af_probe roundcube  ""                     ""                  "" ; [[ -d /usr/share/roundcube || -d /var/lib/roundcube ]] && AF_FACTS[roundcube]="installed"
    [[ -n "${AF_FACTS[exim4]:-}${AF_FACTS[postfix]:-}${AF_FACTS[sendmail]:-}" ]] && AF_FACTS[mail_server]="yes"

    # --- web / apps ---------------------------------------------------------
    _af_probe nginx      "nginx"                "nginx"             "nginx" 
    _af_probe apache     "apache2 httpd"        "apache2 httpd apache2ctl" "apache2 httpd"
    _af_probe caddy      "caddy"                "caddy"             "caddy"
    _af_probe haproxy    "haproxy"              "haproxy"           "haproxy"
    _af_probe varnish    "varnish"              "varnishd"          "varnishd"
    _af_probe tomcat     "tomcat tomcat9 tomcat10" ""               ""
    _af_probe php        ""                     "php"               ""
    local fpm; _af_cache; fpm=$(grep -E '^php[0-9.]*-fpm$' <<< "$AF_UNITS_ACTIVE" | head -1 || true)
    [[ -n "$fpm" ]] && AF_FACTS[php_fpm]="running (unit:$fpm)"
    _af_probe nodejs     "pm2-root"             "node pm2"          "node PM2"
    _af_probe python_web "gunicorn uwsgi"       "gunicorn uwsgi"    "gunicorn uwsgi"
    _af_probe fastpanel  "fastpanel2"           ""                  ""
    _af_probe cpanel     "cpanel"               ""                  ""
    _af_probe plesk      "psa sw-cp-server"     ""                  ""
    _af_probe webmin     "webmin"               ""                  "" 10000
    [[ -n "${AF_FACTS[nginx]:-}${AF_FACTS[apache]:-}${AF_FACTS[caddy]:-}${AF_FACTS[haproxy]:-}" ]] && AF_FACTS[web_server]="yes"
    local wp; wp=$(timeout 8 find /var/www /home -maxdepth 7 -name wp-config.php -not -path '*/node_modules/*' 2>/dev/null | head -1 || true)
    [[ -n "$wp" ]] && AF_FACTS[wordpress]="installed ($wp)"
    [[ -d /var/www ]] && AF_FACTS[webroot]="/var/www"

    # --- data ---------------------------------------------------------------
    _af_probe mysql      "mysql mysqld mariadb" "mysqld mariadbd mysql" "mysqld mariadbd" 3306
    _af_probe postgres   "postgresql"           "psql postgres"     "postgres" 5432
    _af_probe redis      "redis-server redis"   "redis-server redis-cli" "redis-server" 6379
    _af_probe mongodb    "mongod mongodb"       "mongod mongosh"    "mongod" 27017
    _af_probe memcached  "memcached"            "memcached"         "memcached" 11211
    _af_probe elastic    "elasticsearch opensearch" ""              "" 9200
    _af_probe rabbitmq   "rabbitmq-server"      "rabbitmqctl"       "beam.smp" 5672
    _af_probe kafka      "kafka"                ""                  "" 9092
    [[ -n "${AF_FACTS[mysql]:-}${AF_FACTS[postgres]:-}${AF_FACTS[mongodb]:-}" ]] && AF_FACTS[database]="yes"

    # --- containers / orchestration ----------------------------------------
    _af_probe docker     "docker"               "docker"            "dockerd"
    _af_probe podman     ""                     "podman"            ""
    _af_probe containerd "containerd"           "ctr"               "containerd"
    _af_probe kubernetes "kubelet k3s microk8s" "kubectl k3s"       "kubelet k3s"
    _af_probe libvirt    "libvirtd"             "virsh"             "libvirtd"
    _af_probe lxd        "lxd snap.lxd.daemon"  "lxc lxd"           ""

    # --- security stack -----------------------------------------------------
    _af_probe fail2ban   "fail2ban"             "fail2ban-client"   "fail2ban-server"
    _af_probe crowdsec   "crowdsec"             "cscli"             "crowdsec"
    _af_probe ufw        "ufw"                  "ufw"               ""
    _af_probe firewalld  "firewalld"            "firewall-cmd"      "firewalld"
    _af_probe nftables   "nftables"             "nft"               ""
    _af_probe iptables   ""                     "iptables"          ""
    _af_probe auditd     "auditd"               "auditctl"          "auditd"
    _af_probe apparmor   "apparmor"             "aa-status"         ""
    _af_probe selinux    ""                     "getenforce sestatus" ""
    _af_probe rkhunter   ""                     "rkhunter"          ""
    _af_probe chkrootkit ""                     "chkrootkit"        ""
    _af_probe lynis      ""                     "lynis"             ""
    _af_probe aide       ""                     "aide"              ""
    _af_probe wazuh      "wazuh-agent"          ""                  ""
    _af_probe certbot    "certbot snap.certbot.renew" "certbot acme.sh" ""
    [[ -d /etc/letsencrypt/live ]] && AF_FACTS[letsencrypt]="installed"
    [[ -n "${AF_FACTS[ufw]:-}${AF_FACTS[firewalld]:-}${AF_FACTS[nftables]:-}${AF_FACTS[iptables]:-}" ]] && AF_FACTS[firewall]="yes"

    # --- network services ---------------------------------------------------
    _af_probe sshd       "ssh sshd"             "sshd"              "sshd" 22
    _af_probe bind       "bind9 named"          "named"             "named" 53
    _af_probe unbound    "unbound"              "unbound"           "unbound"
    _af_probe dnsmasq    "dnsmasq"              "dnsmasq"           "dnsmasq"
    _af_probe proftpd    "proftpd"              "proftpd"           "proftpd" 21
    _af_probe vsftpd     "vsftpd"               "vsftpd"            "vsftpd"
    _af_probe pureftpd   "pure-ftpd"            "pure-ftpd"         "pure-ftpd"
    _af_probe samba      "smbd smb"             "smbd"              "smbd" 445
    _af_probe nfs        "nfs-server nfs-kernel-server" "exportfs"  "nfsd"
    _af_probe openvpn    "openvpn"              "openvpn"           "openvpn"
    _af_probe wireguard  "wg-quick@wg0"         "wg"                ""
    _af_probe squid      "squid"                "squid"             "squid"
    _af_probe snmp       "snmpd"                "snmpd"             "snmpd" 161
    _af_probe telnet     "telnet.socket inetd xinetd" ""            "telnetd" 23
    _af_probe vnc_rdp    "xrdp vncserver x11vnc" ""                 "xrdp Xvnc" 3389
    [[ -n "${AF_FACTS[proftpd]:-}${AF_FACTS[vsftpd]:-}${AF_FACTS[pureftpd]:-}" ]] && AF_FACTS[ftp]="yes"

    # --- platform services --------------------------------------------------
    _af_probe cron       "cron crond"           "crontab"           "cron crond"
    _af_probe chrony     "chrony chronyd"       "chronyc"           "chronyd"
    _af_probe timesyncd  "systemd-timesyncd"    ""                  "systemd-timesyn"
    _af_probe ntpd       "ntp ntpd ntpsec"      "ntpq"              "ntpd"
    [[ -n "${AF_FACTS[chrony]:-}${AF_FACTS[timesyncd]:-}${AF_FACTS[ntpd]:-}" ]] && AF_FACTS[time_sync]="yes"
    _af_probe rsyslog    "rsyslog"              "rsyslogd"          "rsyslogd"
    _af_probe zabbix     "zabbix-agent zabbix-agent2" ""            ""
    _af_probe prometheus "prometheus node_exporter prometheus-node-exporter" "" "" 9100
    _af_probe netdata    "netdata"              "netdata"           "netdata"
    for b in restic borg borgmatic rsnapshot duplicity bacula-fd rclone velero; do _af_cmd "$b" && AF_FACTS[backup_tool]="${AF_FACTS[backup_tool]:-} $b"; done

    # --- hardware / storage -------------------------------------------------
    _af_cmd smartctl && AF_FACTS[smartctl]="installed"
    [[ -r /proc/mdstat ]] && grep -q '^md' /proc/mdstat 2>/dev/null && AF_FACTS[mdraid]="yes"
    _af_cmd lvs && lvs --noheadings 2>/dev/null | grep -q . && AF_FACTS[lvm]="yes"
    _af_cmd zpool && zpool list -H 2>/dev/null | grep -q . && AF_FACTS[zfs]="yes"
    _af_cmd btrfs && [[ -n "$(findmnt -t btrfs -n 2>/dev/null)" ]] && AF_FACTS[btrfs]="yes"
        ls /sys/class/net 2>/dev/null | grep -qvE '^(lo|docker|veth|br-)' && AF_FACTS[network]="yes"
    ip -6 addr show scope global 2>/dev/null | grep -q inet6 && AF_FACTS[ipv6]="yes"

    AF_DETECTED=1
    if [[ -n "${AF_FACTS_FILE:-}" ]]; then
        local k; for k in "${!AF_FACTS[@]}"; do printf '%s\t%s\n' "$k" "${AF_FACTS[$k]}"; done > "$AF_FACTS_FILE" 2>/dev/null || true
    fi
}

af_has()  { af_detect; local f; for f in "$@"; do [[ -n "${AF_FACTS[$f]:-}" ]] && return 0; done; return 1; }
af_fact() { af_detect; echo "${AF_FACTS[$1]:-}"; }
af_facts_list() { af_detect; local k; for k in $(printf '%s\n' "${!AF_FACTS[@]}" | sort); do printf '%-16s %s\n' "$k" "${AF_FACTS[$k]}"; done; }

# Applicability test for an AF-APPLIES expression: space-separated facts, ANY must match.
# A leading "!" negates a fact ("!in_container"); empty expression = always applicable.
af_applies() {
    local expr="${1:-}" f ok=0 any_pos=0
    [[ -z "${expr// /}" ]] && return 0
    for f in $expr; do
        if [[ "$f" == !* ]]; then af_has "${f#!}" && return 1
        else any_pos=1; af_has "$f" && ok=1; fi
    done
    [[ $any_pos -eq 0 || $ok -eq 1 ]]
}

# True if something listens on TCP <port> (any address)
af_listen_port() { _af_cache; _af_listens "$1"; }
