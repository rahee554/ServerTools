#!/usr/bin/env bash
# AF-TITLE: Backup Readiness
# AF-DESC: Backup tooling, schedules, freshness of backup artifacts, offsite hints
# AF-CATEGORY: resilience
# AF-ICON: 📦
# AF-APPLIES: 
# AF-TAGS: resilience,quick
# ============================================================================
# AF Studio module 26-backups
# Read-only. Exit codes: 0 = PASS/INFO, 1 = WARN, 2 = FAIL.
# Adapts to the host: unsupported/absent components are skipped, never failed.
# ============================================================================
set -uo pipefail

MODULE_NAME="26-backups"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/../lib/common.sh"
AF_MODULE="$MODULE_NAME"
STATUS="PASS"; DETAILS=""

main() {
    print_section_header "Section 26: Backup Readiness"
    local tools; tools="$(af_fact backup_tool | xargs || true)"
    [[ -n "$tools" ]] && add PASS "Backup tools installed: $tools" || add WARN "No backup tool found (restic/borg/rsnapshot/duplicity/rclone)"
    local sched=""
    sched=$(grep -rlsE 'restic|borg|rsnapshot|duplicity|rclone|mysqldump|pg_dump|rsync|backup' /etc/cron.d /etc/cron.daily /etc/cron.weekly /etc/crontab /var/spool/cron 2>/dev/null | grep -v 'dpkg\|apt\|logrotate' | head -5 | tr '\n' ' ' || true)
    if command_exists systemctl; then
        local t; t=$(systemctl list-timers --all --no-pager --no-legend 2>/dev/null | grep -iE 'backup|restic|borg|snapshot' | grep -v dpkg | awk '{print $(NF-1)}' | head -3 | tr '\n' ' ' || true)
        [[ -n "$t" ]] && sched+="timers:$t"
    fi
    [[ -n "$sched" ]] && add PASS "Backup schedule found: $sched" || add WARN "No cron/timer that looks like a backup job"
    local dirs="${AF_BACKUP_DIRS:-/backup /backups /var/backups /var/lib/automysqlbackup /home/backup /mnt/backup /opt/backups /root/backups /var/backups/fastpanel}"
    local d newest="" age_h found=0
    for d in $dirs; do
        [[ -d $d ]] || continue
        local f; f=$(find "$d" -type f -printf '%T@ %p\n' 2>/dev/null | sort -n | tail -1 || true)
        [[ -z "$f" ]] && continue
        found=1; local ts="${f%% *}" path="${f#* }"; ts="${ts%.*}"
        age_h=$(( ( $(date +%s) - ts ) / 3600 ))
        if   (( age_h > 168 )); then add FAIL "Newest file in $d is ${age_h}h old ($path)"
        elif (( age_h > 48  )); then add WARN "Newest file in $d is ${age_h}h old"
        else add PASS "Fresh backup data in $d (${age_h}h old)"; fi
    done
    [[ $found -eq 0 ]] && add WARN "No backup directory with files found (set AF_BACKUP_DIRS)"
    local off; off=$(grep -rlsE 'rclone|s3://|b2:|sftp:|rsync .*@|restic .*-r (s3|sftp|b2)|borg .*ssh://' /etc/cron* /root/.config/rclone /etc/restic* 2>/dev/null | head -2 | tr '\n' ' ' || true)
    [[ -n "$off" ]] && add PASS "Offsite/remote backup configuration found" || add WARN "No evidence of offsite backup (a same-disk backup is not a backup)"
    af_has mysql && { grep -rqsE 'mysqldump|mariabackup|xtrabackup|automysqlbackup' /etc/cron* /usr/local/bin /root 2>/dev/null && add PASS "MySQL dump job detected" || add WARN "MySQL present but no dump/mariabackup job found"; }
    af_has postgres && { grep -rqsE 'pg_dump|pgbackrest|barman' /etc/cron* /usr/local/bin 2>/dev/null && add PASS "PostgreSQL backup job detected" || add WARN "PostgreSQL present but no pg_dump/pgBackRest job found"; }
    af_has virtual && add INFO "VM: also verify provider snapshots"
    finish_module "$MODULE_NAME" "$STATUS" "Backup readiness finished with status $STATUS" "$DETAILS"
}
main "$@"
