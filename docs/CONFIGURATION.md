# Configuration

Settings come from environment variables or `/etc/af-studio.conf` / `./af-studio.conf` (see `af-studio.conf.example`).
Config files are parsed as `AF_*=value` lines and never `source`d. Environment overrides file.

| Variable | Default | Used by | Purpose |
|----------|---------|---------|---------|
| AF_DOMAIN | /etc/mailname or hostname -f | 05,16,17 | Domain to test |
| AF_SMTP_HOST | 127.0.0.1 | 16,17 | Host for SMTP probes (use public IP from outside) |
| AF_TLS_HOST | 127.0.0.1 | 06 | Host for TLS probes |
| AF_CHECK_IPS | primary IPv4 | 07 | Space-separated IPs for DNSBL lookup |
| AF_DNSBL_ZONES | spamhaus, spamcop, barracuda, psbl, uceprotect, mailspike | 07 | IP blocklists |
| AF_DOMAIN_BLS | dbl.spamhaus.org multi.surbl.org uribl.com | 16 | Domain blocklists |
| AF_DKIM_SELECTORS | default mail dkim selector1 selector2 google k1 s1 s2 | 05 | Selectors to probe |
| AF_MODULE_TIMEOUT | 300 | af-tools | Seconds before a module is killed |
| AF_REPORTS_DIR | ./reports | all | Output location |
| AF_LOG_LEVEL | 1 (INFO) | lib | 0 debug .. 4 critical |
| AF_VERBOSE | 0 | lib | 1 = log lines to stderr |
| NO_COLOR / AF_NO_COLOR | unset | all | Disable colours |
| AF_WEB_HOST | AF_DOMAIN | 18 | Site hostname used for header/sensitive-file probes (resolved to the local listener) |
| AF_WEB_ROOTS | /var/www /srv/www ... | 30 | Web roots scanned for webshell signatures |
| AF_EXPECTED_PORTS | 22 25 53 80 110 143 443 465 587 993 995 21 | 29 | Public ports that are not flagged as unexpected |
| AF_BACKUP_DIRS | common backup paths | 26 | Where to look for fresh backup files |
| AF_MAX_SITES | 15 | 35 | Max WordPress sites audited |
