#!/usr/bin/env bash
# AF-TITLE: Mail Queue
# AF-DESC: Exim queue size, age and spam indicators
# AF-CATEGORY: mail
# AF-ICON: 📮
# AF-APPLIES: exim4
# AF-TAGS: mail,performance

# ============================================================================
# AF Mail & Security Analyzer - Queue Analysis Module
# ============================================================================
# Enhanced mail queue analysis with detailed metrics and recommendations
# ============================================================================

set -euo pipefail

# Load common library
source "$(dirname "$0")/../lib/common.sh"

# Module identification
readonly MODULE_NAME="09-queue-analysis"
readonly MODULE_TITLE="Mail Queue Analysis"
readonly MODULE_VERSION="1.0"

# Set module context
AF_MODULE="$MODULE_NAME"

# ============================================================================
# Queue Analysis Functions
# ============================================================================

find_exim_command() {
    local exim_cmd=""
    
    if command -v exim4 >/dev/null 2>&1; then
        exim_cmd="exim4"
    elif command -v exim >/dev/null 2>&1; then
        exim_cmd="exim"
    else
        return 1
    fi
    
    echo "$exim_cmd"
}

analyze_queue_size() {
    local exim_cmd="$1"
    print_subsection_header "Queue Size Analysis"
    
    local queue_count
    queue_count=$($exim_cmd -bpc 2>/dev/null || echo "0")
    
    # Clean numeric extraction
    queue_count=$(echo "$queue_count" | grep -o '[0-9]*' | head -1)
    
    echo -e "${BLUE}📊 Total messages in queue: ${BOLD}$queue_count${RESET}"
    
    local status="PASS"
    local message="Queue size normal ($queue_count messages)"
    
    if [[ $queue_count -gt 1000 ]]; then
        echo -e "${RED}🚨 CRITICAL: Queue size extremely high - immediate attention required${RESET}"
        status="FAIL"
        message="Critical queue size ($queue_count messages)"
    elif [[ $queue_count -gt 100 ]]; then
        echo -e "${RED}❌ ALERT: Large queue detected - possible delivery issues or spam${RESET}"
        status="FAIL" 
        message="Large queue size ($queue_count messages)"
    elif [[ $queue_count -gt 50 ]]; then
        echo -e "${YELLOW}⚠️  WARNING: Elevated queue size - monitor closely${RESET}"
        status="WARN"
        message="Elevated queue size ($queue_count messages)"
    elif [[ $queue_count -eq 0 ]]; then
        echo -e "${GREEN}✅ Queue is empty${RESET}"
        message="Queue is empty"
    else
        echo -e "${GREEN}✅ Queue size normal${RESET}"
        message="Normal queue size ($queue_count messages)"
    fi
    
    # Additional spam/relay checks for large queues
    if [[ $queue_count -gt 100 ]]; then
        echo -e "${RED}🚨 SECURITY ALERT: Large queue may indicate:${RESET}"
        echo -e "${RED}   • Spam being sent through your server${RESET}"
        echo -e "${RED}   • Open relay configuration${RESET}"
        echo -e "${RED}   • Compromised account${RESET}"
        echo -e "${RED}   • DNS/delivery issues${RESET}"
    fi
    
    echo "$queue_count:$status:$message"
}

analyze_queue_content() {
    local exim_cmd="$1"
    print_subsection_header "Queue Content Analysis"
    
    local queue_output
    queue_output=$($exim_cmd -bp 2>/dev/null | head -100)
    
    if [[ -z "$queue_output" ]]; then
        echo -e "${GREEN}✅ Queue is empty${RESET}"
        echo "0:0:0:0"
        return
    fi
    
    echo -e "${CYAN}Analyzing queue contents...${RESET}"
    run_cmd "$exim_cmd -bp | head -50"
    
    # Count different message states
    local frozen_count=0
    local bounced_count=0
    local old_messages=0
    local delivery_failed=0
    
    # Count frozen messages
    if frozen_count=$(echo "$queue_output" | grep -c "*** frozen ***" 2>/dev/null); then
        if [[ $frozen_count -gt 0 ]]; then
            echo -e "${RED}❌ Frozen messages: $frozen_count${RESET}"
        fi
    else
        frozen_count=0
    fi
    
    # Count bounced messages
    if bounced_count=$(echo "$queue_output" | grep -c "bounce" 2>/dev/null); then
        if [[ $bounced_count -gt 0 ]]; then
            echo -e "${YELLOW}⚠️  Bounce messages: $bounced_count${RESET}"
        fi
    else
        bounced_count=0
    fi
    
    # Count old messages (>24h)
    if old_messages=$(echo "$queue_output" | grep -E "[0-9]+d|[2-9][0-9]h" | wc -l 2>/dev/null); then
        if [[ $old_messages -gt 0 ]]; then
            echo -e "${YELLOW}⚠️  Old messages (>24h): $old_messages${RESET}"
        fi
    else
        old_messages=0
    fi
    
    # Count delivery failures
    if delivery_failed=$(echo "$queue_output" | grep -i "failed\|timeout\|refused" | wc -l 2>/dev/null); then
        if [[ $delivery_failed -gt 0 ]]; then
            echo -e "${RED}❌ Delivery failures: $delivery_failed${RESET}"
        fi
    else
        delivery_failed=0
    fi
    
    echo "$frozen_count:$bounced_count:$old_messages:$delivery_failed"
}

analyze_queue_recipients() {
    local exim_cmd="$1"
    print_subsection_header "Recipient Analysis"
    
    local queue_output
    queue_output=$($exim_cmd -bp 2>/dev/null)
    
    if [[ -z "$queue_output" ]]; then
        echo -e "${GREEN}✅ No recipients to analyze${RESET}"
        echo ""
        return
    fi
    
    echo -e "${CYAN}Analyzing top recipient domains...${RESET}"
    
    # Extract and count recipient domains
    local top_domains
    top_domains=$(echo "$queue_output" | grep -E "^\s+[a-zA-Z0-9].*@" | \
        sed 's/.*@//' | sort | uniq -c | sort -nr | head -10)
    
    if [[ -n "$top_domains" ]]; then
        echo -e "${BLUE}📈 Top recipient domains:${RESET}"
        echo "$top_domains" | while read -r count domain; do
            echo "   $count messages → $domain"
        done
        
        # Check for suspicious patterns
        local max_count
        max_count=$(echo "$top_domains" | head -1 | awk '{print $1}')
        if [[ $max_count -gt 50 ]]; then
            echo -e "${RED}❌ High concentration to single domain: $max_count messages${RESET}"
        fi
    fi
    
    # Analyze sender patterns
    echo -e "\n${CYAN}Analyzing sender patterns...${RESET}"
    local sender_analysis
    sender_analysis=$(echo "$queue_output" | grep -E "^[0-9]+[dhm]" | \
        awk '{print $3}' | cut -d'@' -f2 | sort | uniq -c | sort -nr | head -5)
    
    if [[ -n "$sender_analysis" ]]; then
        echo -e "${BLUE}📤 Top sender domains:${RESET}"
        echo "$sender_analysis" | while read -r count domain; do
            echo "   $count messages from $domain"
        done
    fi
    
    echo "$top_domains"
}

analyze_delivery_performance() {
    local exim_cmd="$1"
    print_subsection_header "Delivery Performance Analysis"
    
    echo -e "${CYAN}Checking delivery attempts and timing...${RESET}"
    
    # Analyze main log for delivery performance
    local mainlog="/var/log/exim4/mainlog"
    local performance_details=""
    
    if [[ -r "$mainlog" ]]; then
        echo -e "${GREEN}✓ Analyzing delivery logs...${RESET}"
        
        # Count recent deliveries (last hour)
        local recent_deliveries
        recent_deliveries=$(grep "$(date +'%Y-%m-%d %H')" "$mainlog" 2>/dev/null | \
            grep -c " => " || true)
        echo -e "${BLUE}📬 Recent deliveries (last hour): $recent_deliveries${RESET}"
        performance_details+="Recent deliveries: $recent_deliveries/hour\n"
        
        # Count recent delivery failures
        local recent_failures
        recent_failures=$(grep "$(date +'%Y-%m-%d %H')" "$mainlog" 2>/dev/null | \
            grep -c " failed\| timeout\| refused" || true)
        if [[ $recent_failures -gt 0 ]]; then
            echo -e "${RED}❌ Recent delivery failures: $recent_failures${RESET}"
            performance_details+="Recent failures: $recent_failures\n"
        else
            echo -e "${GREEN}✓ No recent delivery failures${RESET}"
        fi
        
        # Check for retry patterns
        local retry_count
        retry_count=$(grep "$(date +'%Y-%m-%d')" "$mainlog" 2>/dev/null | \
            grep -c "retry time not reached" || true)
        if [[ $retry_count -gt 10 ]]; then
            echo -e "${YELLOW}⚠️  High retry activity: $retry_count${RESET}"
            performance_details+="Retry attempts: $retry_count\n"
        fi
        
        run_cmd "tail -50 $mainlog | grep -E 'failed|timeout|refused|=>' | tail -20"
    else
        echo -e "${YELLOW}⚠️  Cannot access mail logs for performance analysis${RESET}"
        performance_details="Mail logs not accessible\n"
    fi
    
    echo "$performance_details"
}

generate_queue_recommendations() {
    local queue_size="$1"
    local frozen_count="$2"
    local old_messages="$3"
    local delivery_failed="$4"
    
    # Clean numeric values
    queue_size=$(echo "$queue_size" | grep -o '[0-9]*' | head -1)
    frozen_count=$(echo "$frozen_count" | grep -o '[0-9]*' | head -1)  
    old_messages=$(echo "$old_messages" | grep -o '[0-9]*' | head -1)
    delivery_failed=$(echo "$delivery_failed" | grep -o '[0-9]*' | head -1)
    
    [[ -z "$queue_size" ]] && queue_size=0
    [[ -z "$frozen_count" ]] && frozen_count=0
    [[ -z "$old_messages" ]] && old_messages=0
    [[ -z "$delivery_failed" ]] && delivery_failed=0
    
    print_subsection_header "Queue Recommendations"
    
    local recommendations=()
    local priority="INFO"
    
    # Queue size recommendations with security focus
    if [[ $queue_size -gt 500 ]]; then
        recommendations+=("� CRITICAL: Massive queue - possible security breach")
        recommendations+=("   - Check for compromised accounts immediately")
        recommendations+=("   - Review authentication logs for brute force")
        recommendations+=("   - Consider blocking outbound mail temporarily")
        recommendations+=("   - Check if server is being used as open relay")
        priority="CRITICAL"
    elif [[ $queue_size -gt 100 ]]; then
        recommendations+=("� HIGH: Large queue detected - security concern")
        recommendations+=("   - Analyze queue content for spam patterns")
        recommendations+=("   - Check recipient domains for suspicious patterns")
        recommendations+=("   - Review SMTP relay configuration")
        recommendations+=("   - Monitor for authentication failures")
        priority="HIGH"
    elif [[ $queue_size -gt 50 ]]; then
        recommendations+=("🟠 MEDIUM: Elevated queue size")
        recommendations+=("   - Monitor queue growth trends")
        recommendations+=("   - Check DNS resolution issues")
        priority="MEDIUM"
    fi
    
    # Frozen messages recommendations
    if [[ $frozen_count -gt 10 ]]; then
        recommendations+=("🔴 CRITICAL: Too many frozen messages")
        recommendations+=("   - Review frozen messages: exim4 -bp | grep frozen")
        recommendations+=("   - Consider cleaning old frozen messages")
        priority="CRITICAL"
    elif [[ $frozen_count -gt 0 ]]; then
        recommendations+=("🟡 MEDIUM: Frozen messages detected")
        recommendations+=("   - Investigate frozen message causes")
    fi
    
    # Old messages recommendations
    if [[ $old_messages -gt 50 ]]; then
        recommendations+=("🟠 HIGH: Many old messages in queue")
        recommendations+=("   - Check for DNS/connectivity issues")
        recommendations+=("   - Review recipient domain MX records")
        [[ "$priority" != "CRITICAL" ]] && priority="HIGH"
    elif [[ $old_messages -gt 10 ]]; then
        recommendations+=("🟡 MEDIUM: Some old messages detected")
        recommendations+=("   - Monitor delivery performance")
    fi
    
    # Delivery failure recommendations
    if [[ $delivery_failed -gt 20 ]]; then
        recommendations+=("🔴 CRITICAL: High delivery failure rate")
        recommendations+=("   - Check mail server reputation")
        recommendations+=("   - Review SMTP authentication settings")
        priority="CRITICAL"
    elif [[ $delivery_failed -gt 5 ]]; then
        recommendations+=("🟠 HIGH: Multiple delivery failures")
        recommendations+=("   - Check recent error logs")
        [[ "$priority" != "CRITICAL" ]] && priority="HIGH"
    fi
    
    # General recommendations
    recommendations+=("")
    recommendations+=("📋 GENERAL MAINTENANCE:")
    recommendations+=("   - Monitor queue size regularly: exim4 -bpc")
    recommendations+=("   - Clean old messages periodically")
    recommendations+=("   - Set up queue monitoring alerts")
    recommendations+=("   - Review mail server logs daily")
    recommendations+=("   - Implement proper retry policies")
    
    # Display recommendations
    if [[ ${#recommendations[@]} -gt 0 ]]; then
        for rec in "${recommendations[@]}"; do
            echo -e "$rec"
        done
    fi
    
    echo "$priority"
}

# ============================================================================
# Main Analysis Function
# ============================================================================

main() {
    print_section_header "$MODULE_TITLE" "09"
    
    log_info "Starting enhanced mail queue analysis"
    
    # Find Exim command
    local exim_cmd
    if ! exim_cmd=$(find_exim_command); then
        log_error "Exim not found or not accessible"
        store_result "$MODULE_NAME" "FAIL" "Exim not available for queue analysis" "Install Exim4 or check permissions"
        return 1
    fi
    
    echo -e "${GREEN}✓ Found Exim at: $(command -v $exim_cmd)${RESET}"
    log_info "Using Exim command: $exim_cmd"
    
    local overall_status="PASS"
    local overall_message="Queue analysis completed"
    local all_details=""
    
    # Perform queue analysis
    echo -e "${CYAN}Performing comprehensive queue analysis...${RESET}"
    
    # Queue size analysis
    local queue_result
    queue_result=$(analyze_queue_size "$exim_cmd")
    local queue_size=$(echo "$queue_result" | cut -d: -f1)
    local size_status=$(echo "$queue_result" | cut -d: -f2)
    local size_message=$(echo "$queue_result" | cut -d: -f3)
    
    all_details+="=== Queue Size ===\n"
    all_details+="Size: $queue_size messages\n"
    all_details+="Status: $size_status\n"
    all_details+="Message: $size_message\n\n"
    
    # Queue content analysis
    local content_result
    content_result=$(analyze_queue_content "$exim_cmd")
    IFS=':' read -r frozen_count bounced_count old_messages delivery_failed <<< "$content_result"
    
    all_details+="=== Queue Content ===\n"
    all_details+="Frozen messages: $frozen_count\n"
    all_details+="Bounce messages: $bounced_count\n"
    all_details+="Old messages: $old_messages\n"
    all_details+="Delivery failures: $delivery_failed\n\n"
    
    # Recipient analysis
    local recipient_result
    recipient_result=$(analyze_queue_recipients "$exim_cmd")
    all_details+="=== Recipients ===\n$recipient_result\n\n"
    
    # Performance analysis
    local performance_result
    performance_result=$(analyze_delivery_performance "$exim_cmd")
    all_details+="=== Performance ===\n$performance_result\n"
    
    # Generate recommendations
    local rec_priority
    rec_priority=$(generate_queue_recommendations "$queue_size" "$frozen_count" "$old_messages" "$delivery_failed")
    
    # Clean queue_size for numeric comparison
    queue_size=$(echo "$queue_size" | grep -o '[0-9]*' | head -1)
    [[ -z "$queue_size" ]] && queue_size=0
    
    # Determine overall status
    if [[ "$rec_priority" == "CRITICAL" ]] || [[ "$size_status" == "FAIL" ]]; then
        overall_status="FAIL"
        overall_message="Critical queue issues detected"
    elif [[ "$rec_priority" == "HIGH" ]] || [[ "$size_status" == "WARN" ]]; then
        overall_status="WARN"
        overall_message="Queue issues need attention"
    elif [[ $queue_size -eq 0 ]]; then
        overall_message="Queue is empty - excellent"
    else
        overall_message="Queue operating normally ($queue_size messages)"
    fi
    
    all_details+="=== Summary ===\n"
    all_details+="Overall Status: $overall_status\n"
    all_details+="Priority Level: $rec_priority\n"
    all_details+="Queue Size: $queue_size\n"
    all_details+="Issues: Frozen($frozen_count), Old($old_messages), Failed($delivery_failed)\n"
    
    # Store results
    # Show collected details (previously captured silently)
    print_subsection_header "Details"
    echo -e "$all_details" | sed 's/^/  /'
    echo -e "\n  Status: $overall_status - $overall_message"

    store_result "$MODULE_NAME" "$overall_status" "$overall_message" "$all_details"
    
    echo -e "\n${GREEN}✅ Enhanced queue analysis completed${RESET}"
    log_info "Queue analysis completed with status: $overall_status"
    
    return 0
}

# ============================================================================
# Execution
# ============================================================================

# Check if running directly or being sourced
if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    main "$@"
fi