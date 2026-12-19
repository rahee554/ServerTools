#!/usr/bin/env bash
# AF-TITLE: Ubuntu Services
# AF-DESC: Ubuntu-specific service and update posture
# AF-CATEGORY: system
# AF-ICON: 🐧
# AF-APPLIES: os_ubuntu
# AF-TAGS: system,security

# ============================================================================
# AF Mail & Security Analyzer - Ubuntu Services Module
# ============================================================================
# Ubuntu-specific service analysis, updates, and security checks
# ============================================================================

set -euo pipefail

# Load common library
source "$(dirname "$0")/../lib/common.sh"

# Module identification
readonly MODULE_NAME="10-ubuntu-services"
readonly MODULE_TITLE="Ubuntu Services & Updates Analysis"
readonly MODULE_VERSION="1.0"

# Set module context
AF_MODULE="$MODULE_NAME"

# ============================================================================
# Ubuntu Version Analysis
# ============================================================================

analyze_ubuntu_version() {
    print_subsection_header "Ubuntu Version & Support Status"
    
    local details=""
    local ubuntu_version=""
    local ubuntu_codename=""
    local lts_status=""
    
    if ! command -v lsb_release >/dev/null 2>&1; then
        echo -e "${RED}❌ lsb_release not available - cannot determine Ubuntu version${RESET}"
        details+="lsb_release: Not available\n"
        return 1
    fi
    
    ubuntu_version=$(lsb_release -sr 2>/dev/null)
    ubuntu_codename=$(lsb_release -sc 2>/dev/null)
    local ubuntu_description=$(lsb_release -sd 2>/dev/null | tr -d '"')
    
    echo -e "${GREEN}✓ Ubuntu Version: $ubuntu_description${RESET}"
    details+="Version: $ubuntu_version\n"
    details+="Codename: $ubuntu_codename\n"
    
    # Check LTS status
    if lsb_release -sd 2>/dev/null | grep -q "LTS"; then
        lts_status="LTS"
        echo -e "${GREEN}✓ Long Term Support (LTS) version${RESET}"
        details+="Support: LTS\n"
    else
        lts_status="Standard"
        echo -e "${YELLOW}⚠️  Standard release (shorter support period)${RESET}"
        details+="Support: Standard\n"
    fi
    
    # Check support status based on version
    case "$ubuntu_version" in
        "24.04"|"22.04"|"20.04"|"18.04")
            echo -e "${GREEN}✓ Currently supported Ubuntu version${RESET}"
            details+="Status: Supported\n"
            ;;
        "16.04"|"14.04")
            echo -e "${RED}❌ Ubuntu version is End-of-Life (EOL)${RESET}"
            details+="Status: EOL - Upgrade required\n"
            ;;
        *)
            echo -e "${YELLOW}⚠️  Ubuntu version support status unknown${RESET}"
            details+="Status: Unknown\n"
            ;;
    esac
    
    run_cmd "lsb_release -a"
    
    echo "$details"
}

analyze_apt_sources() {
    print_subsection_header "APT Sources & Repositories"
    
    local details=""
    local ppa_count=0
    local third_party_repos=0
    local security_repos=0
    
    echo -e "${CYAN}Analyzing APT sources configuration...${RESET}"
    
    # Check main sources.list
    if [[ -f /etc/apt/sources.list ]]; then
        echo -e "${GREEN}✓ Main sources.list found${RESET}"
        
        # Count security repositories
        security_repos=$(grep -c "security.ubuntu.com" /etc/apt/sources.list 2>/dev/null || true)
        if [[ $security_repos -gt 0 ]]; then
            echo -e "${GREEN}✓ Security repositories configured: $security_repos${RESET}"
        else
            echo -e "${RED}❌ No security repositories found${RESET}"
        fi
        details+="Security repos: $security_repos\n"
        
        run_cmd "grep -v '^#' /etc/apt/sources.list | grep -v '^$'"
    fi
    
    # Check sources.list.d directory
    if [[ -d /etc/apt/sources.list.d ]]; then
        local source_files
        source_files=$(find /etc/apt/sources.list.d -name "*.list" -type f | wc -l)
        echo -e "${BLUE}📁 Additional source files: $source_files${RESET}"
        details+="Additional sources: $source_files\n"
        
        # Count PPAs
        if [[ $source_files -gt 0 ]]; then
            ppa_count=$(find /etc/apt/sources.list.d -name "*ppa*" -type f | wc -l)
            third_party_repos=$(find /etc/apt/sources.list.d -name "*.list" -type f -exec grep -l -v "ubuntu.com\|canonical.com" {} \; | wc -l)
            
            echo -e "${BLUE}📦 PPAs detected: $ppa_count${RESET}"
            echo -e "${BLUE}🏢 Third-party repositories: $third_party_repos${RESET}"
            details+="PPAs: $ppa_count\n"
            details+="Third-party repos: $third_party_repos\n"
            
            if [[ $third_party_repos -gt 5 ]]; then
                echo -e "${YELLOW}⚠️  Many third-party repositories may impact security${RESET}"
            fi
        fi
        
        run_cmd "ls -la /etc/apt/sources.list.d/"
    fi
    
    echo "$details"
}

analyze_package_updates() {
    print_subsection_header "Package Updates & Security Patches"
    
    local details=""
    local update_status="UNKNOWN"
    
    echo -e "${CYAN}Checking for available updates...${RESET}"
    
    # Update package list
    echo -e "${BLUE}📥 Updating package list...${RESET}"
    if timeout 30 apt update -qq 2>/dev/null; then
        echo -e "${GREEN}✓ Package list updated successfully${RESET}"
    else
        echo -e "${YELLOW}⚠️  Could not update package list${RESET}"
        details+="Package list update: Failed\n"
    fi
    
    # Check for upgradable packages
    local upgradable_count=0
    local security_updates=0
    
    if command -v apt >/dev/null 2>&1; then
        # Count total upgradable packages
        upgradable_count=$(apt list --upgradable 2>/dev/null | grep -c upgradable || true)
        
        if [[ $upgradable_count -eq 0 ]]; then
            echo -e "${GREEN}✅ System is up to date!${RESET}"
            update_status="CURRENT"
            details+="Status: Up to date\n"
        else
            echo -e "${YELLOW}📦 Upgradable packages: $upgradable_count${RESET}"
            details+="Upgradable packages: $upgradable_count\n"
            
            # Check for security updates
            if command -v unattended-upgrades >/dev/null 2>&1; then
                security_updates=$(apt list --upgradable 2>/dev/null | grep -c security || true)
                echo -e "${BLUE}🛡️  Security updates: $security_updates${RESET}"
                details+="Security updates: $security_updates\n"
            fi
            
            # Determine update status
            if [[ $upgradable_count -gt 50 ]]; then
                update_status="CRITICAL"
                echo -e "${RED}❌ Many packages need updating - security risk${RESET}"
            elif [[ $security_updates -gt 5 ]]; then
                update_status="HIGH"
                echo -e "${RED}❌ Multiple security updates available${RESET}"
            elif [[ $upgradable_count -gt 20 ]]; then
                update_status="MEDIUM"
                echo -e "${YELLOW}⚠️  Moderate number of updates available${RESET}"
            else
                update_status="LOW"
                echo -e "${GREEN}✓ Few updates available${RESET}"
            fi
        fi
        
        run_cmd "apt list --upgradable | head -20"
    fi
    
    echo "$details:$update_status"
}

analyze_snap_packages() {
    print_subsection_header "Snap Package Analysis"
    
    local details=""
    local snap_count=0
    local snap_updates=0
    
    if ! command -v snap >/dev/null 2>&1; then
        echo -e "${YELLOW}⚠️  Snap not installed or not in PATH${RESET}"
        details+="Snap: Not available\n"
        echo "$details"
        return 0
    fi
    
    echo -e "${CYAN}Analyzing Snap packages...${RESET}"
    
    # Count installed snaps
    snap_count=$(snap list 2>/dev/null | tail -n +2 | wc -l || echo "0")
    echo -e "${BLUE}📦 Installed Snap packages: $snap_count${RESET}"
    details+="Snap packages: $snap_count\n"
    
    if [[ $snap_count -gt 0 ]]; then
        # Check for available updates
        local refresh_output
        refresh_output=$(snap refresh --list 2>/dev/null || echo "")
        if [[ -n "$refresh_output" ]]; then
            snap_updates=$(echo "$refresh_output" | tail -n +2 | wc -l)
            if [[ $snap_updates -gt 0 ]]; then
                echo -e "${YELLOW}⚠️  Snap updates available: $snap_updates${RESET}"
                details+="Snap updates: $snap_updates\n"
            else
                echo -e "${GREEN}✓ All Snap packages are up to date${RESET}"
                details+="Snap updates: 0\n"
            fi
        fi
        
        # Check snap services
        local snap_services
        snap_services=$(snap services 2>/dev/null | tail -n +2 | wc -l || echo "0")
        if [[ $snap_services -gt 0 ]]; then
            echo -e "${BLUE}⚙️  Snap services running: $snap_services${RESET}"
            details+="Snap services: $snap_services\n"
        fi
        
        run_cmd "snap list"
        run_cmd "snap refresh --list"
    fi
    
    echo "$details"
}

analyze_ubuntu_pro() {
    print_subsection_header "Ubuntu Pro / Ubuntu Advantage"
    
    local details=""
    local pro_status="NOT_AVAILABLE"
    
    # Check for Ubuntu Pro (formerly Ubuntu Advantage)
    if command -v pro >/dev/null 2>&1; then
        echo -e "${GREEN}✓ Ubuntu Pro client available${RESET}"
        
        local pro_status_output
        pro_status_output=$(pro status 2>/dev/null || echo "")
        
        if echo "$pro_status_output" | grep -q "ATTACHED"; then
            echo -e "${GREEN}✅ Ubuntu Pro subscription active${RESET}"
            pro_status="ACTIVE"
            details+="Ubuntu Pro: Active\n"
            
            # Check enabled services
            local enabled_services
            enabled_services=$(echo "$pro_status_output" | grep -c "enabled" || true)
            echo -e "${BLUE}🛡️  Enabled Pro services: $enabled_services${RESET}"
            details+="Pro services: $enabled_services\n"
            
        elif echo "$pro_status_output" | grep -q "NOT ATTACHED"; then
            echo -e "${YELLOW}⚠️  Ubuntu Pro available but not attached${RESET}"
            pro_status="AVAILABLE"
            details+="Ubuntu Pro: Available but not attached\n"
        fi
        
        run_cmd "pro status"
    elif command -v ua >/dev/null 2>&1; then
        # Legacy Ubuntu Advantage client
        echo -e "${BLUE}ℹ️  Legacy Ubuntu Advantage client detected${RESET}"
        run_cmd "ua status"
    else
        echo -e "${BLUE}ℹ️  Ubuntu Pro not available on this system${RESET}"
        details+="Ubuntu Pro: Not available\n"
    fi
    
    echo "$details:$pro_status"
}

analyze_systemd_services() {
    print_subsection_header "Critical System Services Analysis"
    
    local details=""
    local failed_services=0
    local critical_services=("ssh" "systemd-resolved" "cron" "rsyslog" "ufw" "fail2ban")
    local service_issues=()
    
    echo -e "${CYAN}Analyzing critical system services...${RESET}"
    
    # Check for failed services first
    local failed_output
    failed_output=$(systemctl --failed --no-legend 2>/dev/null || echo "")
    if [[ -n "$failed_output" ]]; then
        failed_services=$(echo "$failed_output" | wc -l)
        echo -e "${RED}❌ Failed services detected: $failed_services${RESET}"
        details+="Failed services: $failed_services\n"
        echo "$failed_output" | while read -r service rest; do
            echo -e "   ${RED}• $service${RESET}"
        done
    else
        echo -e "${GREEN}✓ No failed services detected${RESET}"
        details+="Failed services: 0\n"
    fi
    
    # Check critical services
    for service in "${critical_services[@]}"; do
        local status=$(get_service_status "$service")
        case "$status" in
            "active-enabled")
                echo -e "${GREEN}✓ $service: Active and enabled${RESET}"
                details+="$service: Active/Enabled\n"
                ;;
            "active-disabled")
                echo -e "${YELLOW}⚠️  $service: Active but not enabled for boot${RESET}"
                service_issues+=("$service not enabled")
                details+="$service: Active/Disabled\n"
                ;;
            "inactive-enabled")
                echo -e "${RED}❌ $service: Enabled but not running${RESET}"
                service_issues+=("$service not running")
                details+="$service: Inactive/Enabled\n"
                ;;
            "inactive-disabled")
                if [[ "$service" == "fail2ban" ]] || [[ "$service" == "ufw" ]]; then
                    echo -e "${YELLOW}⚠️  $service: Not installed/configured${RESET}"
                    details+="$service: Not installed\n"
                else
                    echo -e "${RED}❌ $service: Inactive and disabled${RESET}"
                    service_issues+=("$service disabled")
                    details+="$service: Inactive/Disabled\n"
                fi
                ;;
        esac
    done
    
    # Check resource usage of key services
    echo -e "\n${CYAN}Service resource usage:${RESET}"
    run_cmd "systemctl status ssh systemd-resolved cron rsyslog --no-pager --lines=2"
    run_cmd "systemctl list-units --failed"
    
    details+="Service issues: ${#service_issues[@]}\n"
    echo "$details:${#service_issues[@]}"
}

# ============================================================================
# Recommendations Generation
# ============================================================================

generate_ubuntu_recommendations() {
    local update_priority="$1"
    local service_issues="$2"
    local pro_status="$3"
    
    print_subsection_header "Ubuntu-Specific Recommendations"
    
    local recommendations=()
    local overall_priority="INFO"
    
    # Update recommendations
    case "$update_priority" in
        "CRITICAL")
            recommendations+=("🔴 CRITICAL: Apply security updates immediately")
            recommendations+=("   sudo apt update && sudo apt upgrade")
            recommendations+=("   Consider enabling unattended-upgrades")
            overall_priority="CRITICAL"
            ;;
        "HIGH")
            recommendations+=("🟠 HIGH: Security updates available")
            recommendations+=("   sudo apt update && sudo apt upgrade")
            overall_priority="HIGH"
            ;;
        "MEDIUM")
            recommendations+=("🟡 MEDIUM: Regular updates recommended")
            recommendations+=("   Schedule regular update maintenance")
            [[ "$overall_priority" == "INFO" ]] && overall_priority="MEDIUM"
            ;;
    esac
    
    # Service recommendations
    if [[ $service_issues -gt 3 ]]; then
        recommendations+=("🔴 CRITICAL: Multiple service issues detected")
        recommendations+=("   Review failed services: systemctl --failed")
        overall_priority="CRITICAL"
    elif [[ $service_issues -gt 0 ]]; then
        recommendations+=("🟡 MEDIUM: Some services need attention")
        recommendations+=("   Check service status and enable if needed")
        [[ "$overall_priority" == "INFO" ]] && overall_priority="MEDIUM"
    fi
    
    # Ubuntu Pro recommendations
    if [[ "$pro_status" == "AVAILABLE" ]]; then
        recommendations+=("🟢 INFO: Consider Ubuntu Pro for extended security")
        recommendations+=("   Extended Security Maintenance (ESM)")
        recommendations+=("   Additional compliance features")
    fi
    
    # General Ubuntu best practices
    recommendations+=("")
    recommendations+=("📋 UBUNTU BEST PRACTICES:")
    recommendations+=("   • Enable automatic security updates")
    recommendations+=("   • Use official repositories when possible")
    recommendations+=("   • Regularly review installed packages")
    recommendations+=("   • Monitor system logs: journalctl -f")
    recommendations+=("   • Keep minimal package installation")
    recommendations+=("   • Use Ubuntu Pro for production servers")
    
    # Display recommendations
    for rec in "${recommendations[@]}"; do
        echo -e "$rec"
    done
    
    echo "$overall_priority"
}

# ============================================================================
# Main Analysis Function
# ============================================================================

main() {
    print_section_header "$MODULE_TITLE" "10"
    
    log_info "Starting Ubuntu services and updates analysis"
    
    # Check if running on Ubuntu
    if ! grep -qi ubuntu /etc/os-release 2>/dev/null; then
        log_warn "System does not appear to be Ubuntu"
        store_result "$MODULE_NAME" "WARN" "Not running on Ubuntu system" "Module optimized for Ubuntu"
        return 0
    fi
    
    local overall_status="PASS"
    local overall_message="Ubuntu system analysis completed"
    local all_details=""
    
    echo -e "${CYAN}Performing comprehensive Ubuntu system analysis...${RESET}"
    
    # Ubuntu version analysis
    local version_details
    version_details=$(analyze_ubuntu_version)
    all_details+="=== Ubuntu Version ===\n$version_details\n"
    
    # APT sources analysis
    local sources_details
    sources_details=$(analyze_apt_sources)
    all_details+="=== APT Sources ===\n$sources_details\n"
    
    # Package updates analysis
    local updates_result
    updates_result=$(analyze_package_updates)
    local updates_details=$(echo "$updates_result" | cut -d: -f1)
    local update_priority=$(echo "$updates_result" | cut -d: -f2)
    all_details+="=== Package Updates ===\n$updates_details\n"
    
    # Snap packages analysis
    local snap_details
    snap_details=$(analyze_snap_packages)
    all_details+="=== Snap Packages ===\n$snap_details\n"
    
    # Ubuntu Pro analysis
    local pro_result
    pro_result=$(analyze_ubuntu_pro)
    local pro_details=$(echo "$pro_result" | cut -d: -f1)
    local pro_status=$(echo "$pro_result" | cut -d: -f2)
    all_details+="=== Ubuntu Pro ===\n$pro_details\n"
    
    # System services analysis
    local services_result
    services_result=$(analyze_systemd_services)
    local services_details=$(echo "$services_result" | cut -d: -f1)
    local service_issues=$(echo "$services_result" | cut -d: -f2)
    all_details+="=== System Services ===\n$services_details\n"
    
    # Generate recommendations
    local rec_priority
    rec_priority=$(generate_ubuntu_recommendations "$update_priority" "$service_issues" "$pro_status")
    
    # Determine overall status
    if [[ "$rec_priority" == "CRITICAL" ]] || [[ "$update_priority" == "CRITICAL" ]]; then
        overall_status="FAIL"
        overall_message="Critical Ubuntu system issues detected"
    elif [[ "$rec_priority" == "HIGH" ]] || [[ "$update_priority" == "HIGH" ]]; then
        overall_status="WARN"
        overall_message="Ubuntu system needs attention"
    elif [[ "$service_issues" -gt 2 ]]; then
        overall_status="WARN"
        overall_message="Multiple service issues detected"
    elif [[ "$update_priority" == "CURRENT" ]]; then
        overall_message="Ubuntu system up to date and healthy"
    fi
    
    all_details+="=== Summary ===\n"
    all_details+="Overall Status: $overall_status\n"
    all_details+="Update Priority: $update_priority\n"
    all_details+="Service Issues: $service_issues\n"
    all_details+="Ubuntu Pro: $pro_status\n"
    
    # Store results
    # Show collected details (previously captured silently)
    print_subsection_header "Details"
    echo -e "$all_details" | sed 's/^/  /'
    echo -e "\n  Status: $overall_status - $overall_message"

    store_result "$MODULE_NAME" "$overall_status" "$overall_message" "$all_details"
    
    echo -e "\n${GREEN}✅ Ubuntu services and updates analysis completed${RESET}"
    log_info "Ubuntu analysis completed with status: $overall_status"
    
    return 0
}

# ============================================================================
# Execution
# ============================================================================

# Check if running directly or being sourced
if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    main "$@"
fi