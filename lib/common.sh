#!/usr/bin/env bash

# ============================================================================
# AF Mail & Security Analyzer - Common Library
# ============================================================================
# Shared utilities, colors, logging, and common functions
# Used by all command modules for consistency
# ============================================================================

# Prevent multiple sourcing
[[ -n "${AF_COMMON_LOADED:-}" ]] && return 0
AF_COMMON_LOADED=1

# ============================================================================
# Configuration & Setup
# ============================================================================

# Get script directory (works from any location)
if [[ -n "${BASH_SOURCE[0]}" ]]; then
    AF_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
else
    AF_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
fi

# Directory structure
AF_COMMANDS_DIR="$AF_ROOT/commands"
AF_LIB_DIR="$AF_ROOT/lib"
AF_REPORTS_DIR="${AF_REPORTS_DIR:-$AF_ROOT/reports}"
AF_LOGS_DIR="$AF_REPORTS_DIR/logs"
AF_SUMMARIES_DIR="$AF_REPORTS_DIR/summaries"
AF_RECOMMENDATIONS_DIR="$AF_REPORTS_DIR/recommendations"

# Ensure directories exist; fall back to a temp location if the tree is read-only
if ! mkdir -p "$AF_LOGS_DIR" "$AF_SUMMARIES_DIR" "$AF_RECOMMENDATIONS_DIR" 2>/dev/null \
   || [[ ! -w "$AF_LOGS_DIR" ]]; then
    AF_REPORTS_DIR="$(mktemp -d "${TMPDIR:-/tmp}/af-reports.XXXXXX")"
    AF_LOGS_DIR="$AF_REPORTS_DIR/logs"
    AF_SUMMARIES_DIR="$AF_REPORTS_DIR/summaries"
    AF_RECOMMENDATIONS_DIR="$AF_REPORTS_DIR/recommendations"
    mkdir -p "$AF_LOGS_DIR" "$AF_SUMMARIES_DIR" "$AF_RECOMMENDATIONS_DIR"
    echo "WARNING: reports directory not writable, using $AF_REPORTS_DIR" >&2
fi

# Optional configuration (plain KEY=VALUE lines, parsed - never sourced)
AF_CONFIG_FILE="${AF_CONFIG_FILE:-}"
if [[ -z "$AF_CONFIG_FILE" ]]; then
    for _cfg in /etc/af-studio.conf "$AF_ROOT/af-studio.conf"; do
        if [[ -r "$_cfg" ]]; then AF_CONFIG_FILE="$_cfg"; break; fi
    done
    unset _cfg
fi
if [[ -n "$AF_CONFIG_FILE" && -r "$AF_CONFIG_FILE" ]]; then
    while IFS='=' read -r _k _v; do
        [[ "$_k" =~ ^AF_[A-Z0-9_]+$ ]] || continue
        _v="${_v%\"}"; _v="${_v#\"}"
        # Environment wins over config file
        if [[ -z "${!_k:-}" ]]; then export "$_k=$_v"; fi
    done < <(grep -vE '^\s*(#|$)' "$AF_CONFIG_FILE" || true)
    unset _k _v
fi

# Timestamp for this session
AF_TIMESTAMP=$(date +%Y%m%d-%H%M%S)
AF_DATE=$(date +%Y-%m-%d)

# Main log file for this session
AF_MAIN_LOG="$AF_LOGS_DIR/af-analyzer-${AF_TIMESTAMP}.log"

# ============================================================================
# Color Definitions & Terminal Detection
# ============================================================================

# Detect terminal capabilities
if [[ -t 1 ]] && command -v tput >/dev/null 2>&1 && tput colors >/dev/null 2>&1 && [[ $(tput colors) -ge 8 ]]; then
    # Full color support
    export RED=$(tput setaf 1)
    export GREEN=$(tput setaf 2)
    export YELLOW=$(tput setaf 3)
    export BLUE=$(tput setaf 4)
    export MAGENTA=$(tput setaf 5)
    export CYAN=$(tput setaf 6)
    export WHITE=$(tput setaf 7)
    export BOLD=$(tput bold)
    export DIM=$(tput dim)
    export UNDERLINE=$(tput smul)
    export RESET=$(tput sgr0)
    export AF_COLOR_ENABLED=1
else
    # Fallback ANSI colors
    export RED='\033[31m'
    export GREEN='\033[32m'
    export YELLOW='\033[33m'
    export BLUE='\033[34m'
    export MAGENTA='\033[35m'
    export CYAN='\033[36m'
    export WHITE='\033[37m'
    export BOLD='\033[1m'
    export DIM='\033[2m'
    export UNDERLINE='\033[4m'
    export RESET='\033[0m'
    export AF_COLOR_ENABLED=1
fi

# Force disable colors if requested
if [[ "${NO_COLOR:-}" == "1" ]] || [[ "${AF_NO_COLOR:-}" == "1" ]]; then
    RED="" GREEN="" YELLOW="" BLUE="" MAGENTA="" CYAN="" WHITE=""
    BOLD="" DIM="" UNDERLINE="" RESET=""
    AF_COLOR_ENABLED=0
fi

# ============================================================================
# Logging Functions
# ============================================================================

# Log levels
readonly LOG_DEBUG=0
readonly LOG_INFO=1
readonly LOG_WARN=2
readonly LOG_ERROR=3
readonly LOG_CRITICAL=4

# Current log level (can be overridden)
AF_LOG_LEVEL=${AF_LOG_LEVEL:-$LOG_INFO}

# Core logging function. Console output only when AF_VERBOSE=1 (goes to stderr so
# it never pollutes module output that callers parse).
log_message() {
    local level="$1"
    local module="${2:-MAIN}"
    shift 2
    local message="$*"
    local timestamp
    timestamp=$(date "+%Y-%m-%d %H:%M:%S")

    case "$level" in
        DEBUG)    [[ $AF_LOG_LEVEL -gt $LOG_DEBUG ]] && return 0 ;;
        INFO)     [[ $AF_LOG_LEVEL -gt $LOG_INFO ]] && return 0 ;;
        WARN)     [[ $AF_LOG_LEVEL -gt $LOG_WARN ]] && return 0 ;;
        ERROR)    [[ $AF_LOG_LEVEL -gt $LOG_ERROR ]] && return 0 ;;
    esac

    local log_entry="[$timestamp] [$level] [$module] $message"
    echo "$log_entry" >> "$AF_MAIN_LOG" 2>/dev/null || true

    if [[ "${AF_VERBOSE:-0}" == "1" ]]; then
        echo "$log_entry" >&2
    fi
    return 0
}

# Convenience wrappers. Legacy call style `log_info "message" "$MODULE_NAME"` is
# supported: a trailing argument shaped like "NN-name" is treated as the module.
_af_log() {
    local level="$1"; shift
    local module="${AF_MODULE:-MAIN}"
    if [[ $# -ge 2 && "${!#}" =~ ^[0-9]{2}-[a-z0-9-]+$ ]]; then
        module="${!#}"
        set -- "${@:1:$#-1}"
    fi
    log_message "$level" "$module" "$@"
}
log_debug()    { _af_log DEBUG "$@"; }
log_info()     { _af_log INFO "$@"; }
log_warn()     { _af_log WARN "$@"; }
log_error()    { _af_log ERROR "$@"; }
log_critical() { _af_log CRITICAL "$@"; }

# ============================================================================
# Status & Display Functions
# ============================================================================

# Status icons with fallbacks
status_icon() {
    case "$1" in
        "PASS"|"SUCCESS") echo -e "${GREEN}✅${RESET}" ;;
        "WARN"|"WARNING") echo -e "${YELLOW}⚠️${RESET}" ;;
        "FAIL"|"ERROR"|"CRITICAL") echo -e "${RED}❌${RESET}" ;;
        "INFO") echo -e "${BLUE}ℹ️${RESET}" ;;
        "RUNNING"|"ACTIVE") echo -e "${CYAN}🔄${RESET}" ;;
        "STOPPED"|"INACTIVE") echo -e "${DIM}⏸️${RESET}" ;;
        *) echo -e "${WHITE}➖${RESET}" ;;
    esac
}

# Print section headers with consistent formatting
print_section_header() {
    local title="$1"
    local num="${2:-}"
    
    echo
    if [[ -n "$num" ]]; then
        echo -e "${BOLD}${MAGENTA}▶ Section $num: $title${RESET}"
    else
        echo -e "${BOLD}${MAGENTA}▶ $title${RESET}"
    fi
    echo -e "${DIM}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"
}

# Print subsection headers
print_subsection_header() {
    local title="$1"
    echo -e "\n${BOLD}${CYAN}» $title${RESET}"
}

# Progress bar function
progress_bar() {
    local current=$1
    local total=$2
    local width=${3:-40}
    local prefix="${4:-Progress}"
    
    local percentage=$((current * 100 / total))
    local filled=$((current * width / total))
    
    printf "\r${CYAN}%s: [${RESET}" "$prefix"
    printf "%*s" $filled | tr ' ' '█'
    printf "%*s" $((width - filled)) | tr ' ' '░'
    printf "${CYAN}] %d%%${RESET}" $percentage
    
    [[ $current -eq $total ]] && echo
}

# Banner function
print_banner() {
    local title="${1:-AF Mail & Security Analyzer}"
    local version="${2:-v3.0 Modular}"
    
    if [[ "${AF_QUIET:-0}" != "1" ]]; then
        clear
        echo -e "${CYAN}${BOLD}"
        echo "╔══════════════════════════════════════════════════════╗"
        printf "║%*s║\n" 54 " "
        printf "║%*s%s%*s║\n" $(((54-${#title})/2)) " " "$title" $(((54-${#title}+1)/2)) " "
        printf "║%*s%s%*s║\n" $(((54-${#version})/2)) " " "$version" $(((54-${#version}+1)/2)) " "
        printf "║%*s║\n" 54 " "
        echo "╚══════════════════════════════════════════════════════╝"
        echo -e "${RESET}"
        echo -e "${DIM}Modular diagnostics for mail servers & system security${RESET}"
        echo
    fi
}

# ============================================================================
# Command Execution & Result Handling
# ============================================================================

# Execute command with logging and error handling
run_cmd() {
    local cmd="$*"
    local module="${AF_MODULE:-MAIN}"
    
    log_debug "Executing: $cmd"
    
    local output
    local exit_code
    
    if output=$(bash -c "$cmd" 2>&1); then
        exit_code=0
        # Log output with indentation
        while IFS= read -r line; do
            log_debug "    $line"
        done <<< "$output"
    else
        exit_code=$?
        log_error "Command failed (exit $exit_code): $cmd"
        while IFS= read -r line; do
            log_error "    $line"
        done <<< "$output"
    fi
    
    echo "$output"
    return $exit_code
}

# Execute command quietly (only log on error)
run_cmd_quiet() {
    local cmd="$*"
    local output
    local exit_code
    
    if output=$(bash -c "$cmd" 2>&1); then
        exit_code=0
    else
        exit_code=$?
        log_error "Command failed (exit $exit_code): $cmd"
        echo "$output" | sed 's/^/    /' >> "$AF_MAIN_LOG"
    fi
    
    echo "$output"
    return $exit_code
}

# ============================================================================
# Result Storage & Retrieval
# ============================================================================

# Result storage format: module_name.status, module_name.message, module_name.details
declare -A AF_RESULTS

# Store module result. Values are shell-quoted (%q) so the file can be safely
# `source`d or parsed with read_result_field.
store_result() {
    local module="$1"
    local status="$2"  # PASS, WARN, FAIL, INFO
    local message="$3"
    local details="${4:-}"
    local now
    now=$(date "+%Y-%m-%d %H:%M:%S")

    case "$status" in
        PASS|WARN|FAIL|INFO) ;;
        SUCCESS) status="PASS" ;;
        WARNING) status="WARN" ;;
        ERROR|CRITICAL) status="FAIL" ;;
        *) status="INFO" ;;
    esac

    AF_RESULTS["${module}.status"]="$status"
    AF_RESULTS["${module}.message"]="$message"
    AF_RESULTS["${module}.details"]="$details"
    AF_RESULTS["${module}.timestamp"]="$now"

    local result_file="$AF_SUMMARIES_DIR/${module}-${AF_TIMESTAMP}.result"
    local tmp_file="${result_file}.tmp.$$"
    {
        printf 'STATUS=%q\n' "$status"
        printf 'MESSAGE=%q\n' "$message"
        printf 'DETAILS=%q\n' "$details"
        printf 'TIMESTAMP=%q\n' "$now"
        printf 'MODULE=%q\n' "$module"
    } > "$tmp_file" && mv -f "$tmp_file" "$result_file"

    log_info "Result stored for $module: $status - $message"
}

# Read one field (STATUS, MESSAGE, DETAILS, TIMESTAMP, MODULE) from a result file
read_result_field() {
    local file="$1" field="$2"
    [[ -r "$file" ]] || return 1
    ( STATUS="" MESSAGE="" DETAILS="" TIMESTAMP="" MODULE=""
      # shellcheck disable=SC1090
      source "$file" 2>/dev/null
      printf '%s' "${!field:-}" )
}

# Path of the newest result file for a module (empty if none)
latest_result_file() {
    local module="$1" f
    f=$(ls -t "$AF_SUMMARIES_DIR/${module}"-*.result 2>/dev/null | head -1 || true)
    if [[ -n "$f" ]]; then echo "$f"; fi
    return 0
}

# Severity ordering helper: echoes the worse of two statuses
worst_status() {
    _af_rank() { case "$1" in FAIL) echo 3 ;; WARN) echo 2 ;; PASS) echo 1 ;; *) echo 0 ;; esac; }
    local ra rb
    ra=$(_af_rank "$1"); rb=$(_af_rank "$2")
    if (( ra >= rb )); then echo "$1"; else echo "$2"; fi
}

# Map a status to a process exit code (PASS/INFO=0, WARN=1, FAIL=2)
status_exit_code() {
    case "$1" in FAIL) return 2 ;; WARN) return 1 ;; *) return 0 ;; esac
}

# Get module result
get_result() {
    local module="$1"
    local field="$2"  # status, message, details, timestamp
    
    echo "${AF_RESULTS["${module}.${field}"]:-}"
}

# Check if module has been run
module_completed() {
    local module="$1"
    [[ -n "${AF_RESULTS["${module}.status"]:-}" ]]
}

# ============================================================================
# System Information Functions
# ============================================================================

# Get primary IPv4 address
get_primary_ipv4() {
    local ipv4
    ipv4=$(ip -4 route get 8.8.8.8 2>/dev/null | awk '{for(i=1;i<=NF;i++) if ($i=="src") print $(i+1)}' | head -1)
    echo "${ipv4:-}"
}

# Get primary IPv6 address
get_primary_ipv6() {
    local ipv6
    ipv6=$(ip -6 route get 2001:4860:4860::8888 2>/dev/null | awk '{for(i=1;i<=NF;i++) if ($i=="src") print $(i+1)}' | head -1)
    echo "${ipv6:-}"
}

# Get mail domain from /etc/mailname or hostname
get_mail_domain() {
    local domain="${AF_DOMAIN:-}"
    
    if [[ -z "$domain" && -r /etc/mailname ]]; then
        domain=$(tr -d ' \n' < /etc/mailname)
    fi
    
    if [[ -z "$domain" ]]; then
        domain=$(hostname -f 2>/dev/null || hostname)
    fi
    
    echo "$domain"
}

# Check if running as root
check_root_privileges() {
    [[ $EUID -eq 0 ]]
}

# Get Ubuntu version info
get_ubuntu_info() {
    local info=""
    
    if command -v lsb_release >/dev/null 2>&1; then
        info=$(lsb_release -d 2>/dev/null | cut -d: -f2 | sed 's/^\s*//')
    elif [[ -f /etc/os-release ]]; then
        info=$(grep PRETTY_NAME /etc/os-release | cut -d= -f2 | tr -d '"')
    fi
    
    echo "${info:-Unknown Linux}"
}

# ============================================================================
# Report Generation Functions
# ============================================================================

# Generate timestamp for reports
get_report_timestamp() {
    date "+%Y-%m-%d %H:%M:%S UTC" -u
}

# Start a report file
start_report() {
    local report_file="$1"
    local title="$2"
    local description="${3:-}"
    
    cat > "$report_file" << EOF
# $title

**Generated:** $(get_report_timestamp)  
**Server:** $(hostname -f)  
**Analyzer:** AF Mail & Security Analyzer v3.0 Modular  

$description

---

EOF
}

# Add section to report
add_to_report() {
    local report_file="$1"
    local section_title="$2"
    local content="$3"
    
    cat >> "$report_file" << EOF

## $section_title

$content

EOF
}

# ============================================================================
# Module Loading & Execution
# ============================================================================

# Load and execute a command module
execute_module() {
    local module_name="$1"
    local module_file="$AF_COMMANDS_DIR/${module_name}.sh"
    
    if [[ ! -f "$module_file" ]]; then
        log_error "Module not found: $module_file"
        return 1
    fi
    
    if [[ ! -x "$module_file" ]]; then
        log_error "Module not executable: $module_file"
        return 1
    fi
    
    log_info "Executing module: $module_name"
    
    # Set module context
    export AF_MODULE="$module_name"
    export AF_MODULE_LOG="$AF_LOGS_DIR/${module_name}-${AF_TIMESTAMP}.log"
    
    # Execute module
    if "$module_file"; then
        log_info "Module completed successfully: $module_name"
        return 0
    else
        local exit_code=$?
        log_error "Module failed: $module_name (exit code: $exit_code)"
        return $exit_code
    fi
}

# List available modules
list_modules() {
    local modules=()
    
    if [[ -d "$AF_COMMANDS_DIR" ]]; then
        while IFS= read -r -d '' file; do
            local basename=$(basename "$file" .sh)
            modules+=("$basename")
        done < <(find "$AF_COMMANDS_DIR" -name "[0-9][0-9]-*.sh" -type f -print0 | sort -z)
    fi
    
    printf '%s\n' "${modules[@]}"
}

# ============================================================================
# Utility Functions
# ============================================================================

# Check if command exists
command_exists() {
    command -v "$1" >/dev/null 2>&1
}

# Check if service is active
service_active() {
    local service="$1"
    systemctl is-active --quiet "$service" 2>/dev/null
}

# Check if service is enabled
service_enabled() {
    local service="$1"
    systemctl is-enabled --quiet "$service" 2>/dev/null
}

# Get service status
get_service_status() {
    local service="$1"
    
    if service_active "$service"; then
        if service_enabled "$service"; then
            echo "active-enabled"
        else
            echo "active-disabled"
        fi
    else
        if service_enabled "$service"; then
            echo "inactive-enabled"
        else
            echo "inactive-disabled"
        fi
    fi
}

# Format bytes to human readable
format_bytes() {
    local bytes="$1"
    local units=("B" "KB" "MB" "GB" "TB")
    local unit=0
    
    while [[ $bytes -ge 1024 ]] && [[ $unit -lt $((${#units[@]} - 1)) ]]; do
        bytes=$((bytes / 1024))
        unit=$((unit + 1))
    done
    
    echo "${bytes}${units[$unit]}"
}

# ============================================================================
# Robustness Helpers
# ============================================================================

# Require commands; echoes missing ones and returns 1 if any are absent
require_cmds() {
    local missing=() c
    for c in "$@"; do command_exists "$c" || missing+=("$c"); done
    if [[ ${#missing[@]} -gt 0 ]]; then
        echo "${missing[*]}"
        return 1
    fi
    return 0
}

# Run a command with a timeout when `timeout` is available
with_timeout() {
    local secs="$1"; shift
    if command_exists timeout; then timeout "$secs" "$@"; else "$@"; fi
}

# Input validation
is_valid_domain() {
    [[ "$1" =~ ^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$ ]]
}
is_valid_ipv4() {
    local ip="$1" o
    [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
    local IFS=.
    for o in $ip; do (( 10#$o <= 255 )) || return 1; done
    return 0
}

# Reverse an IPv4 for DNSBL lookups: 1.2.3.4 -> 4.3.2.1
reverse_ipv4() { local IFS=.; local -a p; read -ra p <<< "$1"; echo "${p[3]}.${p[2]}.${p[1]}.${p[0]}"; }

# DNS query wrapper: dns_query <type> <name> [server]. Uses dig, falls back to host.
dns_query() {
    local type="$1" name="$2" server="${3:-}"
    local -a srv=()
    [[ -n "$server" ]] && srv=("@$server")
    if command_exists dig; then
        with_timeout 8 dig +short +time=3 +tries=1 "${srv[@]}" "$type" "$name" 2>/dev/null || true
    elif command_exists host; then
        with_timeout 8 host -t "$type" "$name" ${server:+"$server"} 2>/dev/null \
            | awk '/has address|mail is handled by|descriptive text|domain name pointer|has IPv6/ {
                  sub(/^.*(has address|has IPv6 address|mail is handled by|descriptive text|domain name pointer) /,""); print }' || true
    else
        return 127
    fi
}

# SMTP dialog helper (never sends DATA, so it cannot deliver mail).
# smtp_dialog <host> <port> <cmd>...  -> prints "S: banner" then "C: cmd" / "S: reply" lines.
# Returns 1 if the connection fails.
smtp_dialog() {
    local host="$1" port="$2"; shift 2
    local line cmd
    exec 7<>"/dev/tcp/$host/$port" 2>/dev/null || return 1
    _af_smtp_read() {
        local l
        while IFS= read -r -t 8 -u 7 l; do
            l="${l%$'\r'}"
            echo "S: $l"
            [[ "$l" =~ ^[0-9]{3}\  ]] && return 0
            [[ "$l" =~ ^[0-9]{3}$ ]] && return 0
        done
        return 0
    }
    _af_smtp_read
    for cmd in "$@"; do
        echo "C: $cmd"
        printf '%s\r\n' "$cmd" >&7 2>/dev/null || break
        _af_smtp_read
    done
    printf 'QUIT\r\n' >&7 2>/dev/null || true
    exec 7<&- 7>&-
    return 0
}

# True when the resolver can answer a query for the DNS root (real network DNS).
# Prevents reporting "missing SPF/DMARC" or "not blacklisted" when DNS is simply unreachable.
dns_available() {
    [[ -n "$(dns_query NS . 2>/dev/null | head -1)" ]]
}

# Shared findings collector for modules: add <PASS|WARN|FAIL|INFO> <message>
# Accumulates STATUS/DETAILS; modules finish with finish_module "$MODULE_NAME" "$STATUS" "msg" "$DETAILS"
STATUS="${STATUS:-PASS}"; DETAILS="${DETAILS:-}"
add() {
    local level="$1"; shift
    local msg="$*"
    case "$level" in
        PASS) echo -e "  ${GREEN}✓${RESET} $msg" ;;
        WARN) echo -e "  ${YELLOW}⚠️  $msg${RESET}"; STATUS=$(worst_status "$STATUS" WARN) ;;
        FAIL) echo -e "  ${RED}✗ $msg${RESET}";  STATUS=$(worst_status "$STATUS" FAIL) ;;
        *)    echo -e "  ${BLUE}ℹ${RESET} $msg" ;;
    esac
    DETAILS+="[$level] $msg"$'\n'
    return 0
}

# Standard module epilogue: store result, print verdict, return mapped exit code
finish_module() {
    local module="$1" status="$2" message="$3" details="${4:-}"
    store_result "$module" "$status" "$message" "$details"
    case "$status" in
        PASS) echo -e "\n${GREEN}✅ $message${RESET}" ;;
        WARN) echo -e "\n${YELLOW}⚠️  $message${RESET}" ;;
        FAIL) echo -e "\n${RED}❌ $message${RESET}" ;;
        *)    echo -e "\n${BLUE}ℹ️  $message${RESET}" ;;
    esac
    status_exit_code "$status"
}

# ============================================================================
# Cleanup & Signal Handling
# ============================================================================

# Cleanup function
cleanup() {
    log_info "Cleanup initiated"
    # Add any cleanup tasks here
}

# Set signal handlers
trap cleanup EXIT
trap 'log_warn "Interrupted by user"; exit 130' INT TERM

# ============================================================================
# Initialization
# ============================================================================

# Initialize logging
log_info "AF Common Library loaded successfully"
log_info "Root directory: $AF_ROOT"
log_info "Reports directory: $AF_REPORTS_DIR"
log_info "Session ID: $AF_TIMESTAMP"

# Auto-detection engine (facts about what this server runs)
source "$AF_ROOT/lib/detect.sh"

# Export key variables for modules
export AF_ROOT AF_COMMANDS_DIR AF_LIB_DIR AF_REPORTS_DIR
export AF_LOGS_DIR AF_SUMMARIES_DIR AF_RECOMMENDATIONS_DIR
export AF_TIMESTAMP AF_DATE AF_MAIN_LOG