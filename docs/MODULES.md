# Modules

Modules are self-describing: each file in `commands/` (and `plugins/`) starts with `# AF-*` header lines
(title, description, category, icon, tags and **AF-APPLIES**). `af-tools` discovers them automatically and
uses the detection engine (`./af-tools --detect`) to run only what applies to the server.

Status: **FAIL** = exploitable / delivery-breaking, **WARN** = weakness, **INFO** = context or inconclusive.
Tags used by profiles: `security` (`--security`), `quick` (`--quick`).

| # | Module | Category | Applies when | Checks |
|---|--------|----------|--------------|--------|
| 01 | system-info | system | always | OS, hardware, load, services |
| 02 | mail-services | mail | mail server | Exim/Dovecot status & config |
| 03 | logs-analysis | mail | mail server | Mail log errors, rejects |
| 04 | network-analysis | network | always | Interfaces, ports, resolution |
| 05 | dns-checks | mail | mail server | MX, SPF, DMARC, DKIM, PTR/FCrDNS, CAA, MTA-STS |
| 06 | tls-security | security | mail or web | Cert expiry, chain, legacy TLS per port |
| 07 | blacklist-check | mail | mail server | DNSBL reputation |
| 08 | security-vulnerabilities | security | always | Accounts, perms, patches, exposure, sysctl |
| 09 | queue-analysis | mail | exim4 | Queue size/age |
| 10 | ubuntu-services | system | Ubuntu | Ubuntu service/update posture |
| 11 | fail2ban-analysis | security | always | Fail2ban jails/bans/score |
| 12 | recommendations | report | always (runs last) | Prioritised actions |
| 13 | enhanced-security | security | always | Permissions, integrity |
| 14 | mail-performance | mail | mail server | Throughput |
| 15 | ssh-security | security | sshd | sshd config score |
| 16 | mail-credibility | mail | mail server | rDNS/HELO, auth alignment, domain reputation |
| 17 | mail-spoofing-spam | mail | mail server | Open relay, spoofing policy, spam/AV stack |
| 18 | web-server | web | nginx/apache/caddy/haproxy | Config test, TLS protocols, headers, version leaks, exposed `.git`/`.env`, rate limiting |
| 19 | database-security | database | mysql/postgres/redis/mongo/memcached/elastic | Public exposure, anonymous/remote accounts, auth, pg_hba trust |
| 20 | containers | container | docker/podman/k8s | docker.sock, privileged, host mounts, API 2375, docker group |
| 21 | firewall | network | always | ufw/firewalld/nftables/iptables policy, IPv6 parity |
| 22 | kernel-hardening | system | not in a container | sysctl, ASLR, AppArmor/SELinux, reboot/kernel currency |
| 23 | users-privileges | security | always | sudoers NOPASSWD, groups, password aging, SSH keys, logins |
| 24 | persistence-integrity | security | always | ld.so.preload, cron/systemd backdoors, ELF in /tmp, new SUID, debsums |
| 25 | disk-storage | system | always | Capacity/inodes, SMART, RAID/ZFS/LVM, read-only mounts |
| 26 | backups | resilience | always | Tools, schedule, freshness, offsite evidence, DB dumps |
| 27 | time-sync | system | always | NTP/chrony sync and offset |
| 28 | certificates | security | always | All certs found via service configs + disk, expiry, key permissions, renewal |
| 29 | network-exposure | network | always | Every public listener mapped to its process, risky ports, UDP amplification |
| 30 | malware-hunt | security | always | Deleted/temp-dir binaries, miners, reverse shells, webshell signatures |
| 31 | audit-logging | security | always | auditd, journald, log forwarding, SSH brute-force stats |
| 32 | patch-cve | security | always | Security updates (apt/dnf/apk/zypper/pacman), OS & runtime EOL, needrestart |
| 33 | resource-health | performance | always | Load, memory, OOM, failed units, fds, conntrack |
| 34 | dns-server | network | bind/unbound/dnsmasq | Open recursion, version leak, transfers |
| 35 | php-and-apps | web | php/php-fpm/wordpress | php.ini hardening, FPM exposure, WordPress config/perms |
| 36 | legacy-services | network | ftp/telnet/snmp/samba/nfs/vnc | Anonymous FTP, no TLS, SNMP public, SMB1, NFS `*` |

Detected facts (see `lib/detect.sh`): OS & package manager, virtualisation/cloud/container, mail (exim, postfix, dovecot,
rspamd, clamav, opendkim), web (nginx, apache, caddy, haproxy, php-fpm, node/pm2, FastPanel/cPanel/Plesk/Webmin),
data (mysql, postgres, redis, mongodb, memcached, elasticsearch, rabbitmq, kafka), containers (docker, podman, k8s, libvirt),
security tooling (fail2ban, crowdsec, ufw, firewalld, nftables, auditd, apparmor, rkhunter, lynis, wazuh, certbot),
network services (ssh, bind, unbound, ftp, samba, nfs, vpn, snmp, telnet, vnc/rdp), platform (cron, chrony, backup tools,
SMART/RAID/LVM/ZFS), WordPress installations.

Legacy standalone scripts are kept in `legacy/` and are not modules.
