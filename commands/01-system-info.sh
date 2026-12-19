#!/usr/bin/env bash
# AF-TITLE: System Information
# AF-DESC: OS, hardware, performance and core services overview
# AF-CATEGORY: system
# AF-ICON: 💻
# AF-APPLIES: 
# AF-TAGS: system,quick

# ============================================================================
# AF Mail & Security Analyzer - System Information Module
# ============================================================================
# Comprehensive system information gathering and analysis
# ============================================================================

set -euo pipefail

# Load common library
source "$(dirname "$0")/../lib/common.sh"

# Module identification
readonly MODULE_NAME="01-system-info"
readonly MODULE_TITLE="System Information Analysis"
readonly MODULE_VERSION="1.0"

# Set module context
AF_MODULE="$MODULE_NAME"

# ============================================================================
# System Information Functions
# ============================================================================

analyze_hardware_info() {
    print_subsection_header "Hardware Information"
    
    local cpu_info=""
    local memory_info=""
    local disk_info=""
    local details=""
    
    # CPU Information
    if [[ -f /proc/cpuinfo ]]; then
        local cpu_model=$(grep "model name" /proc/cpuinfo | head -1 | cut -d: -f2 | sed 's/^ *//')
        local cpu_cores=$(nproc 2>/dev/null || echo "unknown")
        echo -e "${GREEN}✓ CPU: $cpu_model ($cpu_cores cores)${RESET}"
        cpu_info="$cpu_model ($cpu_cores cores)"
        details+="CPU: $cpu_model\nCores: $cpu_cores\n"
    fi
    
    # Memory Information
    if [[ -f /proc/meminfo ]]; then
        local total_mem=$(awk '/MemTotal/ {print $2}' /proc/meminfo)
        local available_mem=$(awk '/MemAvailable/ {print $2}' /proc/meminfo)
        local mem_gb=$((total_mem / 1024 / 1024))
        local avail_gb=$((available_mem / 1024 / 1024))
        echo -e "${GREEN}✓ Memory: ${mem_gb}GB total, ${avail_gb}GB available${RESET}"
        memory_info="${mem_gb}GB total, ${avail_gb}GB available"
        details+="Memory Total: ${mem_gb}GB\nMemory Available: ${avail_gb}GB\n"
    fi
    
    # Disk Information
    local disk_usage=$(df -h / | tail -1)
    local disk_used=$(echo "$disk_usage" | awk '{print $5}')
    local disk_size=$(echo "$disk_usage" | awk '{print $2}')
    echo -e "${GREEN}✓ Root Disk: $disk_size total, $disk_used used${RESET}"
    disk_info="$disk_size total, $disk_used used"
    details+="Root Disk Size: $disk_size\nRoot Disk Used: $disk_used\n"
    
    run_cmd "lscpu | head -20"
    run_cmd "free -h"
    run_cmd "df -h"
    
    echo "$details"
}

analyze_os_info() {
    print_subsection_header "Operating System Information"
    
    local os_name=""
    local os_version=""
    local kernel_version=""
    local details=""
    
    # OS Information
    if command -v lsb_release >/dev/null 2>&1; then
        os_name=$(lsb_release -si 2>/dev/null)
        os_version=$(lsb_release -sr 2>/dev/null)
        local os_desc=$(lsb_release -sd 2>/dev/null | tr -d '"')
        echo -e "${GREEN}✓ OS: $os_desc${RESET}"
        details+="OS: $os_desc\n"
        run_cmd "lsb_release -a"
    elif [[ -f /etc/os-release ]]; then
        os_name=$(grep ^NAME= /etc/os-release | cut -d= -f2 | tr -d '"')
        os_version=$(grep ^VERSION_ID= /etc/os-release | cut -d= -f2 | tr -d '"')
        echo -e "${GREEN}✓ OS: $os_name $os_version${RESET}"
        details+="OS: $os_name $os_version\n"
        run_cmd "cat /etc/os-release"
    fi
    
    # Kernel Information
    kernel_version=$(uname -r)
    echo -e "${GREEN}✓ Kernel: $kernel_version${RESET}"
    details+="Kernel: $kernel_version\n"
    
    # Architecture
    local arch=$(uname -m)
    echo -e "${GREEN}✓ Architecture: $arch${RESET}"
    details+="Architecture: $arch\n"
    
    run_cmd "uname -a"
    
    echo "$details"
}

analyze_virtualization() {
    print_subsection_header "Virtualization Detection"
    
    local virt_type="None"
    local details=""
    
    # Systemd virtualization detection
    if command -v systemd-detect-virt >/dev/null 2>&1; then
        local detected_virt=$(systemd-detect-virt 2>/dev/null || echo "none")
        if [[ "$detected_virt" != "none" ]]; then
            virt_type="$detected_virt"
            echo -e "${GREEN}✓ Virtualization: $virt_type${RESET}"
        else
            echo -e "${BLUE}ℹ️  Running on physical hardware${RESET}"
        fi
        run_cmd "systemd-detect-virt"
        details+="Virtualization: $virt_type\n"
    fi
    
    # Additional virtualization checks
    if [[ -f /proc/cpuinfo ]] && grep -q "hypervisor" /proc/cpuinfo; then
        echo -e "${YELLOW}⚠️  Hypervisor detected in CPU flags${RESET}"
        details+="Hypervisor flags detected\n"
    fi
    
    # Check for container environment
    if [[ -f /.dockerenv ]]; then
        echo -e "${BLUE}ℹ️  Docker container detected${RESET}"
        details+="Container: Docker\n"
    elif [[ "${container:-}" == "lxc" ]]; then
        echo -e "${BLUE}ℹ️  LXC container detected${RESET}"
        details+="Container: LXC\n"
    fi
    
    echo "$details"
}

analyze_system_performance() {
    print_subsection_header "System Performance Metrics"
    
    local uptime_info=""
    local load_avg=""
    local details=""
    
    # System uptime
    if command -v uptime >/dev/null 2>&1; then
        uptime_info=$(uptime -p 2>/dev/null || uptime)
        echo -e "${GREEN}✓ Uptime: $uptime_info${RESET}"
        details+="Uptime: $uptime_info\n"
        
        # Load average
        load_avg=$(uptime | awk -F'load average:' '{print $2}' | tr -d ' ')
        echo -e "${GREEN}✓ Load Average: $load_avg${RESET}"
        details+="Load Average: $load_avg\n"
        run_cmd "uptime"
    fi
    
    # Memory usage analysis
    if [[ -f /proc/meminfo ]]; then
        local mem_total=$(awk '/MemTotal/ {print int($2/1024)}' /proc/meminfo)
        local mem_used=$(awk '/MemTotal/ {total=$2} /MemAvailable/ {available=$2} END {print int((total-available)/1024)}' /proc/meminfo)
        local mem_percent=$((mem_used * 100 / mem_total))
        
        if [[ $mem_percent -gt 90 ]]; then
            echo -e "${RED}❌ High memory usage: ${mem_percent}%${RESET}"
        elif [[ $mem_percent -gt 70 ]]; then
            echo -e "${YELLOW}⚠️  Moderate memory usage: ${mem_percent}%${RESET}"
        else
            echo -e "${GREEN}✓ Memory usage: ${mem_percent}%${RESET}"
        fi
        details+="Memory Usage: ${mem_percent}%\n"
    fi
    
    # Disk usage analysis
    local disk_usage=$(df / | tail -1 | awk '{print $5}' | tr -d '%')
    if [[ $disk_usage -gt 90 ]]; then
        echo -e "${RED}❌ High disk usage: ${disk_usage}%${RESET}"
    elif [[ $disk_usage -gt 80 ]]; then
        echo -e "${YELLOW}⚠️  Moderate disk usage: ${disk_usage}%${RESET}"
    else
        echo -e "${GREEN}✓ Disk usage: ${disk_usage}%${RESET}"
    fi
    details+="Disk Usage: ${disk_usage}%\n"
    
    echo "$details"
}

analyze_system_services() {
    print_subsection_header "Critical System Services"
    
    local critical_services=("ssh" "systemd-resolved" "cron" "rsyslog")
    local details=""
    local service_issues=0
    
    for service in "${critical_services[@]}"; do
        local status=$(get_service_status "$service")
        case "$status" in
            "active-enabled")
                echo -e "${GREEN}✓ $service: Active and enabled${RESET}"
                details+="$service: Active/Enabled\n"
                ;;
            "active-disabled")
                echo -e "${YELLOW}⚠️  $service: Active but not enabled${RESET}"
                details+="$service: Active/Disabled\n"
                service_issues=$((service_issues + 1))
                ;;
            "inactive-enabled")
                echo -e "${RED}❌ $service: Enabled but not active${RESET}"
                details+="$service: Inactive/Enabled\n"
                service_issues=$((service_issues + 1))
                ;;
            "inactive-disabled")
                echo -e "${RED}❌ $service: Inactive and disabled${RESET}"
                details+="$service: Inactive/Disabled\n"
                service_issues=$((service_issues + 1))
                ;;
        esac
    done
    
    run_cmd "systemctl list-units --failed"
    run_cmd "systemctl status ssh systemd-resolved cron rsyslog --no-pager --lines=3"
    
    details+="Service Issues: $service_issues\n"
    echo "$details"
}

# ============================================================================
# Main Analysis Function
# ============================================================================

main() {
    print_section_header "$MODULE_TITLE" "01"
    
    log_info "Starting system information analysis"
    
    local overall_status="PASS"
    local overall_message="System information collected successfully"
    local all_details=""
    
    # Perform all analyses
    echo -e "${CYAN}Analyzing system hardware and configuration...${RESET}"
    
    local hw_details=$(analyze_hardware_info)
    local os_details=$(analyze_os_info)
    local virt_details=$(analyze_virtualization)
    local perf_details=$(analyze_system_performance)
    local service_details=$(analyze_system_services)
    
    # Combine all details
    all_details="=== Hardware Information ===\n$hw_details\n"
    all_details+="=== Operating System ===\n$os_details\n"
    all_details+="=== Virtualization ===\n$virt_details\n"
    all_details+="=== Performance ===\n$perf_details\n"
    all_details+="=== Services ===\n$service_details"
    
    # Check for any critical issues
    if [[ "$perf_details" == *"High memory usage"* ]] || [[ "$perf_details" == *"High disk usage"* ]]; then
        overall_status="WARN"
        overall_message="System has performance concerns"
    fi
    
    if [[ "$service_details" == *"Service Issues: "* ]]; then
        local issue_count=$(echo "$service_details" | grep "Service Issues:" | cut -d: -f2 | tr -d ' ' | head -1)
        # Ensure issue_count is numeric
        if [[ "$issue_count" =~ ^[0-9]+$ ]]; then
            if [[ $issue_count -gt 2 ]]; then
                overall_status="FAIL"
                overall_message="Multiple critical services have issues"
            elif [[ $issue_count -gt 0 ]]; then
                overall_status="WARN"
                overall_message="Some system services need attention"
            fi
        fi
    fi
    
    # Store results
    # Show collected details (previously captured silently)
    print_subsection_header "Details"
    echo -e "$all_details" | sed 's/^/  /'
    echo -e "\n  Status: $overall_status - $overall_message"

    store_result "$MODULE_NAME" "$overall_status" "$overall_message" "$all_details"
    
    echo -e "\n${GREEN}✅ System information analysis completed${RESET}"
    log_info "System information analysis completed with status: $overall_status"
    
    return 0
}

# ============================================================================
# Execution
# ============================================================================

# Check if running directly or being sourced
if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    main "$@"
fi