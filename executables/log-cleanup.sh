#!/usr/bin/env bash
# ============================================================================
# AF Studio - Log Finding & Cleanup Utility
# ============================================================================
# Finds and (optionally) removes log files older than a retention window.
#
#   log-cleanup.sh report             Show sizes and what would be removed (no changes)
#   log-cleanup.sh clean              Dry run: list files that WOULD be removed
#   log-cleanup.sh clean --apply      Actually delete eligible files and vacuum journal
#
# Options:
#   --days N        Retention window in days (default: 7)
#   --apply         Perform deletions (default is dry run)
#   --no-journal    Skip journald vacuum
#
# Safety rules:
#   * Only files whose mtime is older than --days are considered.
#   * Only ROTATED/ARCHIVED logs are eligible (*.gz, *.bz2, *.xz, *.zst, *.N,
#     *.N.gz, *.old, *.1-style names, dated names). Active logs (e.g. mail.log,
#     nginx/access.log) are never deleted or truncated.
#   * Protected categories are never touched, even when rotated:
#       auth*, secure*, audit/*, *crowdsec*, *fail2ban*, sudo*
#   * Only directories under /var/log and AF Studio's own reports/logs are scanned.
#   * Symlinks are never followed. Deletions are logged to a manifest file.
#   * Requires root for /var/log access.
# ============================================================================

set -u
set -o pipefail

AF_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MANIFEST_DIR="$AF_ROOT/reports/logs"
RETENTION_DAYS=7
APPLY=0
VACUUM_JOURNAL=1
MODE=""

SCAN_DIRS=(/var/log "$AF_ROOT/reports/logs")

# Rotated/archived file name patterns (eligible)
ELIGIBLE_NAME_REGEX='(\.(gz|bz2|xz|zst)$|\.[0-9]+(\.(gz|bz2|xz|zst))?$|\.old$|\.[0-9]{8}(-[0-9]+)?(\.(gz|bz2|xz|zst))?$|-[0-9]{8}(\.(gz|bz2|xz|zst))?$)'

# Protected name patterns (never removed)
PROTECTED_REGEX='(^|/)(auth|secure|sudo|audit|crowdsec|fail2ban|sftp|proftpd)[^/]*$|/audit/|crowdsec|/proftpd/'

usage() {
    sed -n '3,25p' "$0" | sed 's/^# \{0,1\}//'
    exit 0
}

log()  { printf '%s %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*"; }
die()  { log "ERROR: $*" >&2; exit 2; }

# ----------------------------------------------------------------------------
# Args
# ----------------------------------------------------------------------------
[[ $# -eq 0 ]] && usage
MODE="$1"; shift
case "$MODE" in
    report|clean) ;;
    -h|--help|help) usage ;;
    *) die "unknown mode: $MODE (use report|clean)" ;;
esac

while [[ $# -gt 0 ]]; do
    case "$1" in
        --days)        RETENTION_DAYS="${2:?--days needs a value}"; shift 2 ;;
        --apply)       APPLY=1; shift ;;
        --no-journal)  VACUUM_JOURNAL=0; shift ;;
        -h|--help)     usage ;;
        *) die "unknown option: $1" ;;
    esac
done

[[ "$RETENTION_DAYS" =~ ^[0-9]+$ ]] || die "--days must be a positive integer"
[[ $EUID -eq 0 ]] || die "run as root (needed to read and clean /var/log)"
[[ "$MODE" == "clean" && $APPLY -eq 0 ]] && log "DRY RUN - nothing will be deleted (add --apply to delete)"

# ----------------------------------------------------------------------------
# Collect candidates
# ----------------------------------------------------------------------------
candidates_file="$(mktemp)"
trap 'rm -f "$candidates_file"' EXIT

for dir in "${SCAN_DIRS[@]}"; do
    [[ -d "$dir" ]] || continue
    # -xdev keeps us on the same filesystem; no symlinks followed; skip the journal dir
    find "$dir" -xdev -path "$dir/journal" -prune -o -type f -mtime +"$RETENTION_DAYS" -print0 2>/dev/null \
        | while IFS= read -r -d '' f; do
            base="$(basename "$f")"
            if [[ "$f" =~ $PROTECTED_REGEX ]]; then
                continue
            fi
            if [[ "$base" =~ $ELIGIBLE_NAME_REGEX ]]; then
                printf '%s\0' "$f"
            fi
        done >> "$candidates_file"
done

# ----------------------------------------------------------------------------
# Report
# ----------------------------------------------------------------------------
human() { numfmt --to=iec --suffix=B "$1" 2>/dev/null || echo "${1}B"; }

total_bytes=0; count=0
while IFS= read -r -d '' f; do
    sz=$(stat -c %s "$f" 2>/dev/null || echo 0)
    total_bytes=$((total_bytes + sz)); count=$((count + 1))
    printf '%10s  %s\n' "$(human "$sz")" "$f"
done < "$candidates_file" > "$candidates_file.report" 2>/dev/null
# (totals above are computed in the parent shell; the report list is sorted below)
sort -k2 -r "$candidates_file.report" -o "$candidates_file.report"

if [[ "$MODE" == "report" ]]; then
    echo "=== Log findings (older than ${RETENTION_DAYS} days, rotated/archived only) ==="
    cat "$candidates_file.report"
    echo
    log "Eligible files: $count   Reclaimable: $(human "$total_bytes")"
    echo
    echo "=== Current size of log locations ==="
    du -sh /var/log "$AF_ROOT/reports/logs" 2>/dev/null
    journalctl --disk-usage 2>/dev/null
    echo
    echo "=== Largest active logs (NOT eligible; shown for awareness) ==="
    find /var/log -xdev -type f -size +10M ! -name '*.gz' -printf '%s %p\n' 2>/dev/null | sort -rn | head -10 \
        | awk '{printf "%10s  %s\n", $1, $2}' | while read -r s p; do echo "$(human "$s")  $p"; done
    rm -f "$candidates_file.report"
    exit 0
fi

# ----------------------------------------------------------------------------
# Clean
# ----------------------------------------------------------------------------
before_df=$(df -B1 --output=avail / | tail -1)

if [[ $count -eq 0 ]]; then
    log "No eligible files older than ${RETENTION_DAYS} days."
else
    mkdir -p "$MANIFEST_DIR"
    manifest="$MANIFEST_DIR/log-cleanup-$(date +%Y%m%d-%H%M%S).manifest"
    log "Eligible files: $count ($(human "$total_bytes"))"
    removed=0; failed=0
    while IFS= read -r -d '' f; do
        sz=$(stat -c %s "$f" 2>/dev/null || echo 0)
        if [[ $APPLY -eq 1 ]]; then
            if rm -f -- "$f" 2>/dev/null; then
                removed=$((removed + 1))
                echo "REMOVED $sz $f" >> "$manifest"
            else
                failed=$((failed + 1))
                echo "FAILED  $sz $f" >> "$manifest"
            fi
        else
            echo "WOULD-REMOVE $sz $f" >> "$manifest"
        fi
    done < "$candidates_file"
    if [[ $APPLY -eq 1 ]]; then
        log "Removed: $removed   Failed: $failed   Manifest: $manifest"
    else
        log "Dry run only. Manifest: $manifest"
    fi
fi

if [[ $APPLY -eq 1 && $VACUUM_JOURNAL -eq 1 ]]; then
    log "Vacuuming systemd journal to ${RETENTION_DAYS} days"
    journalctl --vacuum-time="${RETENTION_DAYS}d" 2>&1 | tail -2
fi

after_df=$(df -B1 --output=avail / | tail -1)
log "Free space on /: before $(human "$before_df")  after $(human "$after_df")  gained $(human $((after_df - before_df)))"
