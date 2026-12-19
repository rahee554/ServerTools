#!/usr/bin/env bash
# AF-TITLE: Mail Performance
# AF-DESC: Mail throughput and resource analysis
# AF-CATEGORY: mail
# AF-ICON: 📊
# AF-APPLIES: mail_server
# AF-TAGS: mail,performance

# ============================================================================
# AF Mail & Security Analyzer - Mail Performance Monitor
# ============================================================================
# Advanced mail server performance and throughput analysis
# ============================================================================

set -euo pipefail

# Load common library
source "$(dirname "$0")/../lib/common.sh"

# Module identification
readonly MODULE_NAME="14-mail-performance"
readonly MODULE_TITLE="Mail Performance Monitor"
readonly MODULE_VERSION="1.0"

# Set module context
AF_MODULE="$MODULE_NAME"

# ============================================================================
# Performance Analysis Functions
# ============================================================================

analyze_mail_throughput() {
    print_subsection_header "Mail Throughput Analysis"
    
    local exim_log="/var/log/exim4/mainlog"
    local performance_score=100
    
    if [[ ! -f "$exim_log" ]]; then
        echo -e "${YELLOW}⚠️  Exim log file not found${RESET}"
        return 1
    fi
    
    echo -e "${CYAN}📊 Analyzing mail throughput patterns...${RESET}"
    
    # Analyze last 24 hours of mail activity
    local current_time=$(date +%s)
    local yesterday=$((current_time - 86400))
    local yesterday_date=$(date -d "@$yesterday" '+%Y-%m-%d')
    
    # Count delivered messages
    local delivered_count=$(grep "$(date '+%Y-%m-%d')" "$exim_log" 2>/dev/null | grep -c "=>" || true)
    delivered_count=$(echo "$delivered_count" | tr -d '\n\r ' | head -1)
    delivered_count=${delivered_count:-0}
    echo -e "${BLUE}📨 Messages delivered today: $delivered_count${RESET}"
    
    # Count bounced messages
    local bounced_count=$(grep "$(date '+%Y-%m-%d')" "$exim_log" 2>/dev/null | grep -c "bounce" || true)
    bounced_count=$(echo "$bounced_count" | tr -d '\n\r ' | head -1)
    bounced_count=${bounced_count:-0}
    echo -e "${BLUE}↩️  Messages bounced today: $bounced_count${RESET}"
    
    # Count deferred messages
    local deferred_count=$(grep "$(date '+%Y-%m-%d')" "$exim_log" 2>/dev/null | grep -c "defer" || true)
    deferred_count=$(echo "$deferred_count" | tr -d '\n\r ' | head -1)
    deferred_count=${deferred_count:-0}
    echo -e "${BLUE}⏳ Messages deferred today: $deferred_count${RESET}"
    
    # Calculate delivery rate
    local total_attempts=$((delivered_count + bounced_count + deferred_count))
    if [[ $total_attempts -gt 0 ]]; then
        local delivery_rate=$((delivered_count * 100 / total_attempts))
        echo -e "${BOLD}📈 Delivery rate: $delivery_rate%${RESET}"
        
        if [[ $delivery_rate -lt 80 ]]; then
            performance_score=$((performance_score - 30))
            echo -e "${RED}❌ Low delivery rate indicates performance issues${RESET}"
        elif [[ $delivery_rate -lt 90 ]]; then
            performance_score=$((performance_score - 15))
            echo -e "${YELLOW}⚠️  Delivery rate could be improved${RESET}"
        else
            echo -e "${GREEN}✓ Good delivery rate${RESET}"
        fi
    else
        echo -e "${YELLOW}ℹ️  No mail activity detected today${RESET}"
    fi
    
    # Check for queue buildup patterns
    local queue_warnings=$(grep "$(date '+%Y-%m-%d')" "$exim_log" 2>/dev/null | grep -c "queue" || true)
    queue_warnings=$(echo "$queue_warnings" | tr -d '\n\r ' | head -1)
    queue_warnings=${queue_warnings:-0}
    if [[ $queue_warnings -gt 10 ]]; then
        performance_score=$((performance_score - 20))
        echo -e "${RED}❌ Frequent queue warnings detected${RESET}"
    elif [[ $queue_warnings -gt 5 ]]; then
        performance_score=$((performance_score - 10))
        echo -e "${YELLOW}⚠️  Some queue warnings detected${RESET}"
    else
        echo -e "${GREEN}✓ Minimal queue warnings${RESET}"
    fi
    
    # Check for authentication patterns
    local auth_successes=$(grep "$(date '+%Y-%m-%d')" "$exim_log" 2>/dev/null | grep -c "authenticator.*succeeded" || true)
    auth_successes=$(echo "$auth_successes" | tr -d '\n\r ' | head -1)
    auth_successes=${auth_successes:-0}
    local auth_failures=$(grep "$(date '+%Y-%m-%d')" "$exim_log" 2>/dev/null | grep -c "authentication failed" || true)
    auth_failures=$(echo "$auth_failures" | tr -d '\n\r ' | head -1)
    auth_failures=${auth_failures:-0}
    
    echo -e "${BLUE}🔐 Successful authentications: $auth_successes${RESET}"
    echo -e "${BLUE}🚫 Failed authentications: $auth_failures${RESET}"
    
    if [[ $auth_failures -gt 0 && $auth_successes -gt 0 ]]; then
        local auth_failure_rate=$((auth_failures * 100 / (auth_successes + auth_failures)))
        if [[ $auth_failure_rate -gt 20 ]]; then
            performance_score=$((performance_score - 25))
            echo -e "${RED}❌ High authentication failure rate: $auth_failure_rate%${RESET}"
        elif [[ $auth_failure_rate -gt 10 ]]; then
            performance_score=$((performance_score - 10))
            echo -e "${YELLOW}⚠️  Moderate authentication failure rate: $auth_failure_rate%${RESET}"
        else
            echo -e "${GREEN}✓ Low authentication failure rate: $auth_failure_rate%${RESET}"
        fi
    fi
    
    echo
    echo -e "${BOLD}📊 Mail Performance Score: $performance_score/100${RESET}"
    
    if [[ $performance_score -ge 90 ]]; then
        echo -e "${GREEN}✅ Excellent mail server performance${RESET}"
        return 0
    elif [[ $performance_score -ge 70 ]]; then
        echo -e "${YELLOW}⚠️  Good performance with room for improvement${RESET}"
        return 1
    else
        echo -e "${RED}🚨 Mail server performance needs attention${RESET}"
        return 2
    fi
}

check_mail_server_resources() {
    print_subsection_header "Mail Server Resource Usage"
    
    local resource_issues=0
    
    echo -e "${CYAN}💾 Checking mail server resource utilization...${RESET}"
    
    # Check disk space for mail directories
    local mail_dirs=("/var/mail" "/var/spool/exim4" "/home" "/var/log")
    
    for dir in "${mail_dirs[@]}"; do
        if [[ -d "$dir" ]]; then
            local usage=$(df "$dir" 2>/dev/null | awk 'NR==2 {print $5}' | sed 's/%//')
            if [[ -n "$usage" && "$usage" =~ ^[0-9]+$ ]]; then
                if [[ $usage -gt 90 ]]; then
                    echo -e "${RED}❌ $dir disk usage critical: $usage%${RESET}"
                    resource_issues=$((resource_issues + 1))
                elif [[ $usage -gt 80 ]]; then
                    echo -e "${YELLOW}⚠️  $dir disk usage high: $usage%${RESET}"
                    resource_issues=$((resource_issues + 1))
                else
                    echo -e "${GREEN}✓ $dir disk usage normal: $usage%${RESET}"
                fi
            fi
        fi
    done
    
    # Check memory usage of mail processes
    echo -e "${DIM}Checking mail process memory usage...${RESET}"
    local exim_mem=$(ps aux | grep exim | grep -v grep | awk '{sum+=$6} END {print sum/1024}' 2>/dev/null || echo "0")
    local dovecot_mem=$(ps aux | grep dovecot | grep -v grep | awk '{sum+=$6} END {print sum/1024}' 2>/dev/null || echo "0")
    
    if (( $(echo "$exim_mem > 0" | bc -l 2>/dev/null || echo "0") )); then
        echo -e "${BLUE}📧 Exim memory usage: ${exim_mem%.*} MB${RESET}"
    fi
    
    if (( $(echo "$dovecot_mem > 0" | bc -l 2>/dev/null || echo "0") )); then
        echo -e "${BLUE}📬 Dovecot memory usage: ${dovecot_mem%.*} MB${RESET}"
    fi
    
    # Check system load average
    local load_avg=$(uptime | awk '{print $(NF-2)}' | sed 's/,//')
    local cpu_cores=$(nproc)
    
    if [[ -n "$load_avg" && -n "$cpu_cores" ]]; then
        local load_ratio=$(echo "scale=2; $load_avg / $cpu_cores" | bc 2>/dev/null || echo "0")
        echo -e "${BLUE}⚡ System load average: $load_avg (ratio: $load_ratio)${RESET}"
        
        if (( $(echo "$load_ratio > 2.0" | bc -l 2>/dev/null || echo "0") )); then
            echo -e "${RED}❌ High system load may affect mail performance${RESET}"
            resource_issues=$((resource_issues + 1))
        elif (( $(echo "$load_ratio > 1.0" | bc -l 2>/dev/null || echo "0") )); then
            echo -e "${YELLOW}⚠️  Moderate system load${RESET}"
        else
            echo -e "${GREEN}✓ Normal system load${RESET}"
        fi
    fi
    
    if [[ $resource_issues -eq 0 ]]; then
        echo -e "${GREEN}✅ Mail server resources are adequate${RESET}"
        return 0
    else
        echo -e "${YELLOW}⚠️  Found $resource_issues resource concerns${RESET}"
        return 1
    fi
}

analyze_mail_connections() {
    print_subsection_header "Mail Connection Analysis"
    
    local connection_issues=0
    
    echo -e "${CYAN}🌐 Analyzing mail server connections...${RESET}"
    
    # Check current SMTP connections
    local smtp_connections=$(netstat -tn 2>/dev/null | grep ":25 " | grep ESTABLISHED | wc -l || echo "0")
    echo -e "${BLUE}📨 Active SMTP connections: $smtp_connections${RESET}"
    
    # Check IMAP connections
    local imap_connections=$(netstat -tn 2>/dev/null | grep ":143 " | grep ESTABLISHED | wc -l || echo "0")
    echo -e "${BLUE}📬 Active IMAP connections: $imap_connections${RESET}"
    
    # Check IMAPS connections
    local imaps_connections=$(netstat -tn 2>/dev/null | grep ":993 " | grep ESTABLISHED | wc -l || echo "0")
    echo -e "${BLUE}🔒 Active IMAPS connections: $imaps_connections${RESET}"
    
    # Check for connection limits
    local total_connections=$((smtp_connections + imap_connections + imaps_connections))
    echo -e "${BOLD}🔗 Total mail connections: $total_connections${RESET}"
    
    if [[ $total_connections -gt 100 ]]; then
        echo -e "${YELLOW}⚠️  High number of mail connections${RESET}"
        connection_issues=$((connection_issues + 1))
    elif [[ $total_connections -gt 200 ]]; then
        echo -e "${RED}❌ Very high number of mail connections${RESET}"
        connection_issues=$((connection_issues + 1))
    else
        echo -e "${GREEN}✓ Normal connection levels${RESET}"
    fi
    
    # Check for connection patterns in logs
    local recent_connections=$(grep "$(date '+%Y-%m-%d %H')" /var/log/exim4/mainlog 2>/dev/null | grep -c "connect from" || true)
    echo -e "${BLUE}🔌 Recent connections this hour: $recent_connections${RESET}"
    
    if [[ $connection_issues -eq 0 ]]; then
        echo -e "${GREEN}✅ Mail connection patterns are normal${RESET}"
        return 0
    else
        echo -e "${YELLOW}⚠️  Some connection concerns detected${RESET}"
        return 1
    fi
}

# ============================================================================
# Main Function
# ============================================================================

main() {
    print_section_header "$MODULE_TITLE" "14"
    
    log_info "Starting mail performance analysis"
    
    local overall_status="PASS"
    local overall_message="Mail performance analysis completed"
    local all_details=""
    local performance_issues=0
    
    echo -e "${CYAN}📊 Analyzing mail server performance...${RESET}"
    echo
    
    # Mail Throughput Analysis
    if ! analyze_mail_throughput; then
        performance_issues=$((performance_issues + 1))
        all_details+="Mail throughput performance issues detected\n"
    else
        all_details+="Mail throughput performance is good\n"
    fi
    echo
    
    # Resource Usage Check
    if ! check_mail_server_resources; then
        performance_issues=$((performance_issues + 1))
        all_details+="Mail server resource concerns detected\n"
    else
        all_details+="Mail server resources are adequate\n"
    fi
    echo
    
    # Connection Analysis
    if ! analyze_mail_connections; then
        all_details+="Some mail connection concerns detected\n"
    else
        all_details+="Mail connections are normal\n"
    fi
    
    # Determine overall status
    if [[ $performance_issues -ge 2 ]]; then
        overall_status="FAIL"
        overall_message="Significant mail performance issues detected"
        echo -e "${RED}🚨 Mail performance monitoring found significant issues${RESET}"
    elif [[ $performance_issues -eq 1 ]]; then
        overall_status="WARN"
        overall_message="Some mail performance issues detected"
        echo -e "${YELLOW}⚠️  Mail performance monitoring found some issues${RESET}"
    else
        echo -e "${GREEN}✅ Mail performance monitoring completed successfully${RESET}"
    fi
    
    # Store results
    store_result "$MODULE_NAME" "$overall_status" "$overall_message" "$all_details"
    
    log_info "Mail performance analysis completed with status: $overall_status"
    
    return 0
}

# Execute main function
main "$@"

# Cleanup
cleanup