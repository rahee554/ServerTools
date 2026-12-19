#!/usr/bin/env bash

# ============================================================================
# AF Mail & Security Analyzer - Smart Recommendations Module
# ============================================================================
# AI-powered recommendation engine based on analysis results
# ============================================================================

set -euo pipefail

# Load common library
source "$(dirname "$0")/../lib/common.sh"

# Module identification
readonly MODULE_NAME="12-recommendations"
readonly MODULE_TITLE="Smart Recommendations Engine"
readonly MODULE_VERSION="1.0"

# Set module context
AF_MODULE="$MODULE_NAME"

# ============================================================================
# Recommendation Categories
# ============================================================================

declare -A CRITICAL_RECOMMENDATIONS
declare -A HIGH_RECOMMENDATIONS  
declare -A MEDIUM_RECOMMENDATIONS
declare -A LOW_RECOMMENDATIONS
declare -A BEST_PRACTICES

# ============================================================================
# Analysis Result Processing
# ============================================================================

load_module_results() {
    print_subsection_header "Loading Analysis Results"
    
    local results_found=0
    local modules_analyzed=0
    
    # Get only the most recent result file for each module to avoid processing duplicates
    for module in "01-system-info" "02-mail-services" "03-logs-analysis" "04-network-analysis" "05-dns-checks" "06-tls-security" "07-blacklist-check" "08-security-vulnerabilities" "09-queue-analysis" "10-ubuntu-services" "11-fail2ban-analysis"; do
        local latest_result=$(ls -t "$AF_SUMMARIES_DIR"/${module}-*.result 2>/dev/null | head -1)
        [[ -f "$latest_result" ]] || continue
        
        ((results_found++))
        source "$latest_result"
        
        local module_name="${MODULE:-unknown}"
        local status="${STATUS:-unknown}"
        local message="${MESSAGE:-}"
        local details="${DETAILS:-}"
        
        echo -e "${BLUE}📊 $module_name: $(status_icon "$status") $status${RESET}"
        ((modules_analyzed++))
        
        # Process results for recommendations
        process_module_result "$module_name" "$status" "$message" "$details"
    done
    
    if [[ $results_found -eq 0 ]]; then
        echo -e "${YELLOW}⚠️  No module results found${RESET}"
        echo -e "${DIM}Run analysis modules first to generate recommendations${RESET}"
        return 1
    fi
    
    echo -e "${GREEN}✓ Processed $modules_analyzed module results${RESET}"
    return 0
}

process_module_result() {
    local module="$1"
    local status="$2" 
    local message="$3"
    local details="$4"
    
    case "$module" in
        "01-system-info")
            process_system_recommendations "$status" "$message" "$details"
            ;;
        "08-security-vulnerabilities")
            process_security_recommendations "$status" "$message" "$details"
            ;;
        "09-queue-analysis")
            process_queue_recommendations "$status" "$message" "$details"
            ;;
        "10-ubuntu-services")
            process_ubuntu_recommendations "$status" "$message" "$details"
            ;;
        "11-fail2ban-analysis")
            process_fail2ban_recommendations "$status" "$message" "$details"
            ;;
        *)
            process_generic_recommendations "$module" "$status" "$message" "$details"
            ;;
    esac
}

# ============================================================================
# Specific Recommendation Processors
# ============================================================================

process_system_recommendations() {
    local status="$1"
    local message="$2"
    local details="$3"
    
    if [[ "$status" == "FAIL" ]]; then
        if [[ "$message" == *"service"* ]]; then
            CRITICAL_RECOMMENDATIONS["system_services"]="Fix critical system services immediately"
        fi
        if [[ "$details" == *"memory usage"* ]]; then
            HIGH_RECOMMENDATIONS["memory"]="Address high memory usage - consider adding RAM or optimizing services"
        fi
        if [[ "$details" == *"disk usage"* ]]; then
            HIGH_RECOMMENDATIONS["disk"]="Free up disk space immediately - system at risk"
        fi
    elif [[ "$status" == "WARN" ]]; then
        if [[ "$details" == *"memory"* ]]; then
            MEDIUM_RECOMMENDATIONS["memory"]="Monitor memory usage and consider optimization"
        fi
        if [[ "$details" == *"disk"* ]]; then
            MEDIUM_RECOMMENDATIONS["disk"]="Plan disk cleanup and monitoring"
        fi
    fi
}

process_security_recommendations() {
    local status="$1"
    local message="$2"
    local details="$3"
    
    if [[ "$details" == *"SSH root login enabled"* ]]; then
        CRITICAL_RECOMMENDATIONS["ssh_root"]="Disable SSH root login immediately: PermitRootLogin no"
    fi
    
    if [[ "$details" == *"Firewall disabled"* ]] || [[ "$details" == *"No firewall"* ]]; then
        CRITICAL_RECOMMENDATIONS["firewall"]="Enable firewall protection: ufw enable"
    fi
    
    if [[ "$details" == *"pending updates"* ]]; then
        if [[ "$details" == *"Many pending"* ]] || [[ "$message" == *"critical"* ]]; then
            CRITICAL_RECOMMENDATIONS["updates"]="Apply security updates immediately: apt update && apt upgrade"
        else
            HIGH_RECOMMENDATIONS["updates"]="Schedule regular system updates"
        fi
    fi
    
    if [[ "$details" == *"Fail2Ban not active"* ]]; then
        HIGH_RECOMMENDATIONS["fail2ban"]="Install and configure Fail2Ban for intrusion prevention"
    fi
}

process_queue_recommendations() {
    local status="$1"
    local message="$2"
    local details="$3"
    
    if [[ "$status" == "FAIL" ]]; then
        if [[ "$message" == *"large queue"* ]] || [[ "$message" == *"critical"* ]]; then
            CRITICAL_RECOMMENDATIONS["mail_queue"]="Investigate large mail queue immediately - delivery issues detected"
        fi
    elif [[ "$status" == "WARN" ]]; then
        if [[ "$details" == *"Frozen"* ]]; then
            HIGH_RECOMMENDATIONS["frozen_mail"]="Review and clean frozen mail messages"
        fi
        if [[ "$details" == *"Old messages"* ]]; then
            MEDIUM_RECOMMENDATIONS["old_mail"]="Investigate delivery delays for old messages"
        fi
    fi
}

process_ubuntu_recommendations() {
    local status="$1"
    local message="$2"
    local details="$3"
    
    if [[ "$details" == *"CRITICAL"* ]]; then
        CRITICAL_RECOMMENDATIONS["ubuntu_updates"]="Apply critical Ubuntu security updates immediately"
    fi
    
    if [[ "$details" == *"Service Issues"* ]]; then
        local issue_count=$(echo "$details" | grep -o "Service Issues: [0-9]*" | cut -d: -f2 | tr -d ' ')
        if [[ $issue_count -gt 2 ]]; then
            HIGH_RECOMMENDATIONS["services"]="Fix multiple systemd service issues"
        fi
    fi
    
    if [[ "$details" == *"Ubuntu Pro: Available"* ]]; then
        LOW_RECOMMENDATIONS["ubuntu_pro"]="Consider Ubuntu Pro for extended security support"
    fi
}

process_fail2ban_recommendations() {
    local status="$1"
    local message="$2"
    local details="$3"
    
    if [[ "$message" == *"not installed"* ]]; then
        CRITICAL_RECOMMENDATIONS["fail2ban_install"]="Install Fail2Ban for essential server protection"
    elif [[ "$message" == *"not active"* ]]; then
        HIGH_RECOMMENDATIONS["fail2ban_service"]="Start and enable Fail2Ban service"
    elif [[ "$details" == *"Score: 0"* ]] || [[ "$details" == *"Poor"* ]]; then
        HIGH_RECOMMENDATIONS["fail2ban_config"]="Improve Fail2Ban configuration for better security"
    fi
}

process_generic_recommendations() {
    local module="$1"
    local status="$2"
    local message="$3"
    local details="$4"
    
    case "$module" in
        "02-mail-services")
            if [[ "$status" == "FAIL" ]]; then
                CRITICAL_RECOMMENDATIONS["mail_services"]="Fix critical mail service issues"
            fi
            ;;
        "05-dns-checks")
            if [[ "$status" == "FAIL" ]]; then
                HIGH_RECOMMENDATIONS["dns_config"]="Configure missing DNS records (MX, SPF, DMARC)"
            fi
            ;;
        "06-tls-security")
            if [[ "$status" == "FAIL" ]]; then
                HIGH_RECOMMENDATIONS["tls_cert"]="Fix TLS/SSL certificate issues"
            fi
            ;;
        "07-blacklist-check")
            if [[ "$status" == "FAIL" ]]; then
                HIGH_RECOMMENDATIONS["reputation"]="Address IP reputation issues - request RBL delisting"
            fi
            ;;
    esac
}

# ============================================================================
# Best Practices Generation
# ============================================================================

generate_best_practices() {
    print_subsection_header "Security Best Practices"
    
    # Mail server best practices
    BEST_PRACTICES["mail_monitoring"]="Monitor mail queue size daily: exim4 -bpc"
    BEST_PRACTICES["mail_logs"]="Review mail logs regularly: tail -f /var/log/mail.log"
    BEST_PRACTICES["dns_monitoring"]="Monitor DNS records and reputation monthly"
    
    # System security best practices  
    BEST_PRACTICES["updates"]="Enable automatic security updates: dpkg-reconfigure unattended-upgrades"
    BEST_PRACTICES["ssh_keys"]="Use SSH key authentication instead of passwords"
    BEST_PRACTICES["firewall"]="Configure restrictive firewall rules"
    BEST_PRACTICES["backups"]="Implement automated backup strategy"
    
    # Monitoring best practices
    BEST_PRACTICES["log_monitoring"]="Set up centralized log monitoring"
    BEST_PRACTICES["disk_monitoring"]="Monitor disk space with alerts at 80%"
    BEST_PRACTICES["service_monitoring"]="Monitor critical services with systemd"
    
    # Performance best practices
    BEST_PRACTICES["resource_limits"]="Set appropriate resource limits for services"
    BEST_PRACTICES["log_rotation"]="Configure proper log rotation policies"
    BEST_PRACTICES["cleanup"]="Schedule regular cleanup of temporary files"
    
    echo -e "${GREEN}✓ Generated ${#BEST_PRACTICES[@]} best practice recommendations${RESET}"
}

# ============================================================================
# Recommendation Output & Formatting
# ============================================================================

display_recommendations() {
    print_subsection_header "Prioritized Recommendations"
    
    local total_recommendations=0
    
    # Critical recommendations (immediate action required)
    if [[ ${#CRITICAL_RECOMMENDATIONS[@]} -gt 0 ]]; then
        echo -e "${RED}${BOLD}🚨 CRITICAL - IMMEDIATE ACTION REQUIRED:${RESET}"
        for key in "${!CRITICAL_RECOMMENDATIONS[@]}"; do
            echo -e "${RED}  🔴 ${CRITICAL_RECOMMENDATIONS[$key]}${RESET}"
            ((total_recommendations++))
        done
        echo
    fi
    
    # High priority recommendations (within 24 hours)
    if [[ ${#HIGH_RECOMMENDATIONS[@]} -gt 0 ]]; then
        echo -e "${YELLOW}${BOLD}⚠️  HIGH PRIORITY - WITHIN 24 HOURS:${RESET}"
        for key in "${!HIGH_RECOMMENDATIONS[@]}"; do
            echo -e "${YELLOW}  🟠 ${HIGH_RECOMMENDATIONS[$key]}${RESET}"
            ((total_recommendations++))
        done
        echo
    fi
    
    # Medium priority recommendations (within 1 week)
    if [[ ${#MEDIUM_RECOMMENDATIONS[@]} -gt 0 ]]; then
        echo -e "${BLUE}${BOLD}📋 MEDIUM PRIORITY - WITHIN 1 WEEK:${RESET}"
        for key in "${!MEDIUM_RECOMMENDATIONS[@]}"; do
            echo -e "${BLUE}  🟡 ${MEDIUM_RECOMMENDATIONS[$key]}${RESET}"
            ((total_recommendations++))
        done
        echo
    fi
    
    # Low priority recommendations (ongoing)
    if [[ ${#LOW_RECOMMENDATIONS[@]} -gt 0 ]]; then
        echo -e "${GREEN}${BOLD}💡 LOW PRIORITY - ONGOING IMPROVEMENTS:${RESET}"
        for key in "${!LOW_RECOMMENDATIONS[@]}"; do
            echo -e "${GREEN}  🟢 ${LOW_RECOMMENDATIONS[$key]}${RESET}"
            ((total_recommendations++))
        done
        echo
    fi
    
    if [[ $total_recommendations -eq 0 ]]; then
        echo -e "${GREEN}✅ No specific recommendations - system appears well configured!${RESET}"
        echo
    fi
    
    echo "$total_recommendations"
}

display_best_practices() {
    print_subsection_header "Ongoing Best Practices"
    
    if [[ ${#BEST_PRACTICES[@]} -gt 0 ]]; then
        echo -e "${CYAN}${BOLD}📚 RECOMMENDED PRACTICES:${RESET}"
        
        # Group by category
        echo -e "${CYAN}Mail Server Management:${RESET}"
        for key in "${!BEST_PRACTICES[@]}"; do
            if [[ "$key" == *"mail"* ]] || [[ "$key" == *"dns"* ]]; then
                echo -e "  • ${BEST_PRACTICES[$key]}"
            fi
        done
        
        echo -e "\n${CYAN}System Security:${RESET}"
        for key in "${!BEST_PRACTICES[@]}"; do
            if [[ "$key" == *"ssh"* ]] || [[ "$key" == *"firewall"* ]] || [[ "$key" == *"updates"* ]] || [[ "$key" == *"backup"* ]]; then
                echo -e "  • ${BEST_PRACTICES[$key]}"
            fi
        done
        
        echo -e "\n${CYAN}Monitoring & Maintenance:${RESET}"
        for key in "${!BEST_PRACTICES[@]}"; do
            if [[ "$key" == *"monitoring"* ]] || [[ "$key" == *"cleanup"* ]] || [[ "$key" == *"rotation"* ]] || [[ "$key" == *"limits"* ]]; then
                echo -e "  • ${BEST_PRACTICES[$key]}"
            fi
        done
    fi
}

generate_action_plan() {
    print_subsection_header "30-Day Action Plan"
    
    echo -e "${BOLD}${MAGENTA}📅 RECOMMENDED TIMELINE:${RESET}"
    echo
    
    # Immediate (Day 1)
    if [[ ${#CRITICAL_RECOMMENDATIONS[@]} -gt 0 ]]; then
        echo -e "${RED}${BOLD}Day 1 (Immediate):${RESET}"
        for key in "${!CRITICAL_RECOMMENDATIONS[@]}"; do
            echo -e "  ⏰ ${CRITICAL_RECOMMENDATIONS[$key]}"
        done
        echo
    fi
    
    # Week 1
    if [[ ${#HIGH_RECOMMENDATIONS[@]} -gt 0 ]]; then
        echo -e "${YELLOW}${BOLD}Week 1:${RESET}"
        for key in "${!HIGH_RECOMMENDATIONS[@]}"; do
            echo -e "  📅 ${HIGH_RECOMMENDATIONS[$key]}"
        done
        echo
    fi
    
    # Week 2-3
    if [[ ${#MEDIUM_RECOMMENDATIONS[@]} -gt 0 ]]; then
        echo -e "${BLUE}${BOLD}Week 2-3:${RESET}"
        for key in "${!MEDIUM_RECOMMENDATIONS[@]}"; do
            echo -e "  📋 ${MEDIUM_RECOMMENDATIONS[$key]}"
        done
        echo
    fi
    
    # Ongoing
    echo -e "${GREEN}${BOLD}Ongoing (Monthly):${RESET}"
    echo -e "  🔄 Run security analyzer monthly"
    echo -e "  📊 Review system performance metrics"
    echo -e "  🛡️  Update security configurations"
    echo -e "  📈 Analyze mail server statistics"
}

# ============================================================================
# Report Generation
# ============================================================================

generate_recommendations_report() {
    local report_file="$AF_RECOMMENDATIONS_DIR/recommendations-${AF_TIMESTAMP}.md"
    
    start_report "$report_file" "Smart Recommendations Report" "AI-powered improvement suggestions based on system analysis"
    
    # Add executive summary
    local critical_count=${#CRITICAL_RECOMMENDATIONS[@]}
    local high_count=${#HIGH_RECOMMENDATIONS[@]}
    local medium_count=${#MEDIUM_RECOMMENDATIONS[@]}
    local low_count=${#LOW_RECOMMENDATIONS[@]}
    local total_count=$((critical_count + high_count + medium_count + low_count))
    
    add_to_report "$report_file" "Executive Summary" "
**Total Recommendations:** $total_count  
**Critical Issues:** $critical_count (immediate action required)  
**High Priority:** $high_count (within 24 hours)  
**Medium Priority:** $medium_count (within 1 week)  
**Low Priority:** $low_count (ongoing improvements)

### Risk Assessment
$(if [[ $critical_count -gt 0 ]]; then
    echo "🔴 **HIGH RISK** - Critical security issues require immediate attention"
elif [[ $high_count -gt 3 ]]; then
    echo "🟠 **MEDIUM RISK** - Multiple high-priority issues need prompt action"  
elif [[ $total_count -gt 10 ]]; then
    echo "🟡 **LOW RISK** - System needs general improvements"
else
    echo "🟢 **LOW RISK** - System is well maintained"
fi)
"

    # Add detailed recommendations
    if [[ $critical_count -gt 0 ]]; then
        local critical_list=""
        for key in "${!CRITICAL_RECOMMENDATIONS[@]}"; do
            critical_list+="- 🔴 **${CRITICAL_RECOMMENDATIONS[$key]}**\n"
        done
        add_to_report "$report_file" "🚨 Critical Recommendations" "$critical_list"
    fi
    
    if [[ $high_count -gt 0 ]]; then
        local high_list=""
        for key in "${!HIGH_RECOMMENDATIONS[@]}"; do
            high_list+="- 🟠 ${HIGH_RECOMMENDATIONS[$key]}\n"
        done
        add_to_report "$report_file" "⚠️ High Priority Recommendations" "$high_list"
    fi
    
    # Add best practices
    local practices_list=""
    for key in "${!BEST_PRACTICES[@]}"; do
        practices_list+="- ${BEST_PRACTICES[$key]}\n"
    done
    add_to_report "$report_file" "📚 Best Practices" "$practices_list"
    
    echo "$report_file"
}

# ============================================================================
# Main Analysis Function
# ============================================================================

main() {
    print_section_header "$MODULE_TITLE" "12"
    
    log_info "Starting smart recommendations analysis"
    
    local overall_status="INFO"
    local overall_message="Recommendations generated successfully"
    local all_details=""
    
    echo -e "${CYAN}🧠 Analyzing results and generating smart recommendations...${RESET}"
    
    # Load and process module results
    if ! load_module_results; then
        store_result "$MODULE_NAME" "WARN" "No analysis results found" "Run other modules first"
        return 1
    fi
    
    # Generate best practices
    generate_best_practices
    
    # Display recommendations
    local rec_count
    rec_count=$(display_recommendations)
    
    # Display best practices
    display_best_practices
    
    # Generate action plan
    generate_action_plan
    
    # Generate report
    local report_file
    report_file=$(generate_recommendations_report)
    
    # Determine overall status based on recommendation severity
    local critical_count=${#CRITICAL_RECOMMENDATIONS[@]}
    local high_count=${#HIGH_RECOMMENDATIONS[@]}
    
    if [[ $critical_count -gt 0 ]]; then
        overall_status="FAIL"
        overall_message="$critical_count critical issues require immediate action"
    elif [[ $high_count -gt 3 ]]; then
        overall_status="WARN"
        overall_message="Multiple high-priority recommendations generated"
    elif [[ $rec_count -gt 0 ]]; then
        overall_status="INFO"
        overall_message="$rec_count recommendations for system improvement"
    else
        overall_status="PASS"
        overall_message="System well configured - minimal recommendations"
    fi
    
    all_details="=== Recommendation Summary ===\n"
    all_details+="Critical: $critical_count\n"
    all_details+="High Priority: ${#HIGH_RECOMMENDATIONS[@]}\n"
    all_details+="Medium Priority: ${#MEDIUM_RECOMMENDATIONS[@]}\n"
    all_details+="Low Priority: ${#LOW_RECOMMENDATIONS[@]}\n"
    all_details+="Best Practices: ${#BEST_PRACTICES[@]}\n"
    all_details+="Report: $report_file\n"
    
    # Store results
    store_result "$MODULE_NAME" "$overall_status" "$overall_message" "$all_details"
    
    echo -e "\n${GREEN}✅ Smart recommendations analysis completed${RESET}"
    echo -e "${BLUE}📋 Report saved to: $report_file${RESET}"
    log_info "Recommendations analysis completed with status: $overall_status"
    
    return 0
}

# ============================================================================
# Execution
# ============================================================================

# Check if running directly or being sourced
if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    main "$@"
fi