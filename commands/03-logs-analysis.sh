#!/usr/bin/env bash
# AF-TITLE: Mail Log Analysis
# AF-DESC: Mail log parsing, rejects, auth failures
# AF-CATEGORY: mail
# AF-ICON: 📄
# AF-APPLIES: mail_server
# AF-TAGS: mail,logs

# ============================================================================
# AF Mail & Security Analyzer v3.0 - Mail Logs Analysis Module
# ============================================================================
# Module: 03-logs-analysis
# Purpose: Comprehensive mail logs analysis and error detection
# Author: AF Studio  
# Version: 3.0
# ============================================================================

set -euo pipefail

# Module identification
MODULE_NAME="03-logs-analysis"
MODULE_DESC="Mail Logs Analysis and Error Detection"

# Load common functions
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/../lib/common.sh"

# Initialize module
log_info "Starting mail logs analysis" "$MODULE_NAME"

# ============================================================================
# Log Detection and Analysis Functions
# ============================================================================

detect_mail_logs() {
    print_subsection_header "Mail Log Detection"
    
    local log_files=()
    local log_sizes=""
    
    # Common mail log locations
    local potential_logs=(
        "/var/log/exim4/mainlog"
        "/var/log/exim4/rejectlog"
        "/var/log/exim4/paniclog"
        "/var/log/mail.log"
        "/var/log/mail.err"
        "/var/log/maillog"
        "/var/log/dovecot.log"
        "/var/log/dovecot-info.log"
        "/var/log/dovecot-debug.log"
    )
    
    for log_file in "${potential_logs[@]}"; do
        if [[ -f "$log_file" && -r "$log_file" ]]; then
            local size
            size=$(du -h "$log_file" 2>/dev/null | cut -f1)
            local lines
            lines=$(wc -l < "$log_file" 2>/dev/null || echo "0")
            
            log_files+=("$log_file")
            log_sizes+="$log_file:$size:$lines "
            
            echo -e "${GREEN}✓ Found: $log_file ($size, $lines lines)${RESET}"
        fi
    done
    
    if [[ ${#log_files[@]} -eq 0 ]]; then
        echo -e "${RED}❌ No mail logs found${RESET}"
        return 1
    fi
    
    echo "${log_files[*]}|$log_sizes"
}

analyze_exim_mainlog() {
    local log_file="$1"
    print_subsection_header "Exim Main Log Analysis"
    
    if [[ ! -r "$log_file" ]]; then
        echo -e "${RED}❌ Cannot read log file: $log_file${RESET}"
        return 1
    fi
    
    echo -e "${CYAN}Analyzing last 2000 lines of mainlog...${RESET}"
    
    # Get recent log entries (last 2000 lines)
    local recent_logs
    recent_logs=$(tail -2000 "$log_file" 2>/dev/null || echo "")
    
    if [[ -z "$recent_logs" ]]; then
        echo -e "${YELLOW}⚠️  Log file is empty or unreadable${RESET}"
        return 0
    fi
    
    # Delivery statistics
    echo -e "\n${BLUE}📊 Delivery Statistics (last 2000 entries):${RESET}"
    
    local delivered
    delivered=$(echo "$recent_logs" | grep -c "=>" 2>/dev/null || true)
    echo -e "${GREEN}✓ Successfully delivered: $delivered${RESET}"
    
    local deferred
    deferred=$(echo "$recent_logs" | grep -c "==" 2>/dev/null || true)
    echo -e "${YELLOW}⚠️  Deferred messages: $deferred${RESET}"
    
    local bounced
    bounced=$(echo "$recent_logs" | grep -c "\\*\\*" 2>/dev/null || true)
    echo -e "${RED}❌ Bounced messages: $bounced${RESET}"
    
    local rejected
    rejected=$(echo "$recent_logs" | grep -c "rejected" 2>/dev/null || true)
    echo -e "${RED}🚫 Rejected messages: $rejected${RESET}"
    
    # Authentication analysis
    echo -e "\n${BLUE}🔐 Authentication Analysis:${RESET}"
    
    local auth_success
    auth_success=$(echo "$recent_logs" | grep -c "authenticator.*succeeded" 2>/dev/null || true)
    echo -e "${GREEN}✓ Successful authentications: $auth_success${RESET}"
    
    local auth_failed
    auth_failed=$(echo "$recent_logs" | grep -c "authentication failed" 2>/dev/null || true)
    if [[ $auth_failed -gt 0 ]]; then
        echo -e "${RED}❌ Failed authentications: $auth_failed${RESET}"
        
        # Show top failed auth IPs
        echo -e "${CYAN}Top failed authentication IPs:${RESET}"
        echo "$recent_logs" | grep "authentication failed" | \
            grep -oE "\[([0-9]{1,3}\.){3}[0-9]{1,3}\]" | \
            sort | uniq -c | sort -nr | head -5 | \
            while read -r count ip; do
                echo -e "  ${RED}$count attempts from $ip${RESET}"
            done
    else
        echo -e "${GREEN}✓ No authentication failures${RESET}"
    fi
    
    # Error analysis
    echo -e "\n${BLUE}🔍 Error Analysis:${RESET}"
    
    local temp_failures
    temp_failures=$(echo "$recent_logs" | grep -ic "temporary failure\|temp fail" 2>/dev/null || true)
    if [[ $temp_failures -gt 0 ]]; then
        echo -e "${YELLOW}⚠️  Temporary failures: $temp_failures${RESET}"
    fi
    
    local dns_failures
    dns_failures=$(echo "$recent_logs" | grep -ic "dns.*fail\|host not found" 2>/dev/null || true)
    if [[ $dns_failures -gt 0 ]]; then
        echo -e "${RED}❌ DNS failures: $dns_failures${RESET}"
    fi
    
    local connection_refused
    connection_refused=$(echo "$recent_logs" | grep -ic "connection refused" 2>/dev/null || true)
    if [[ $connection_refused -gt 0 ]]; then
        echo -e "${RED}❌ Connection refused: $connection_refused${RESET}"
    fi
    
    # Spam/Security analysis
    echo -e "\n${BLUE}🛡️  Security Analysis:${RESET}"
    
    local relay_attempts
    relay_attempts=$(echo "$recent_logs" | grep -c "relay not permitted" 2>/dev/null || true)
    if [[ $relay_attempts -gt 0 ]]; then
        echo -e "${RED}🚨 Unauthorized relay attempts: $relay_attempts${RESET}"
        
        # Show relay attempt IPs
        echo -e "${CYAN}Top relay attempt IPs:${RESET}"
        echo "$recent_logs" | grep "relay not permitted" | \
            grep -oE "\[([0-9]{1,3}\.){3}[0-9]{1,3}\]" | \
            sort | uniq -c | sort -nr | head -5 | \
            while read -r count ip; do
                echo -e "  ${RED}$count attempts from $ip${RESET}"
            done
    else
        echo -e "${GREEN}✓ No unauthorized relay attempts${RESET}"
    fi
    
    local spam_score_rejects
    spam_score_rejects=$(echo "$recent_logs" | grep -c "spam score" 2>/dev/null || true)
    if [[ $spam_score_rejects -gt 0 ]]; then
        echo -e "${GREEN}✓ Spam score rejections: $spam_score_rejects${RESET}"
    fi
    
    # Volume analysis
    echo -e "\n${BLUE}📈 Volume Analysis:${RESET}"
    
    # Messages per hour analysis
    echo -e "${CYAN}Message volume by hour (last 24h):${RESET}"
    local current_hour
    current_hour=$(date +%H)
    
    # Simple volume check for current hour
    local current_hour_msgs
    current_hour_msgs=$(echo "$recent_logs" | grep "$(date '+%Y-%m-%d %H:')" | wc -l 2>/dev/null || echo "0")
    echo -e "Current hour ($current_hour:xx): $current_hour_msgs messages"
    
    if [[ $current_hour_msgs -gt 100 ]]; then
        echo -e "${RED}🚨 High volume in current hour - possible spam activity${RESET}"
    elif [[ $current_hour_msgs -gt 50 ]]; then
        echo -e "${YELLOW}⚠️  Elevated volume in current hour${RESET}"
    fi
    
    echo "$delivered:$deferred:$bounced:$rejected:$auth_failed:$relay_attempts"
}

analyze_exim_rejectlog() {
    local log_file="$1"
    print_subsection_header "Exim Reject Log Analysis"
    
    if [[ ! -r "$log_file" ]]; then
        echo -e "${YELLOW}⚠️  Reject log not found or not readable: $log_file${RESET}"
        return 0
    fi
    
    echo -e "${CYAN}Analyzing recent rejections...${RESET}"
    
    local recent_rejects
    recent_rejects=$(tail -1000 "$log_file" 2>/dev/null || echo "")
    
    if [[ -z "$recent_rejects" ]]; then
        echo -e "${GREEN}✓ No recent rejections${RESET}"
        return 0
    fi
    
    local total_rejects
    total_rejects=$(echo "$recent_rejects" | wc -l)
    echo -e "${BLUE}📊 Recent rejections: $total_rejects${RESET}"
    
    # Analyze rejection reasons
    echo -e "\n${CYAN}Rejection reasons:${RESET}"
    
    local blacklist_rejects
    blacklist_rejects=$(echo "$recent_rejects" | grep -ic "blacklist\|rbl\|dnsbl" || true)
    if [[ $blacklist_rejects -gt 0 ]]; then
        echo -e "${RED}🚫 Blacklist rejections: $blacklist_rejects${RESET}"
    fi
    
    local spam_rejects
    spam_rejects=$(echo "$recent_rejects" | grep -ic "spam" || true)
    if [[ $spam_rejects -gt 0 ]]; then
        echo -e "${RED}🚫 Spam rejections: $spam_rejects${RESET}"
    fi
    
    local policy_rejects
    policy_rejects=$(echo "$recent_rejects" | grep -ic "policy\|access denied" || true)
    if [[ $policy_rejects -gt 0 ]]; then
        echo -e "${YELLOW}📋 Policy rejections: $policy_rejects${RESET}"
    fi
    
    # Show top rejected IPs
    if [[ $total_rejects -gt 0 ]]; then
        echo -e "\n${CYAN}Top rejected IPs:${RESET}"
        echo "$recent_rejects" | \
            grep -oE "\[([0-9]{1,3}\.){3}[0-9]{1,3}\]" | \
            sort | uniq -c | sort -nr | head -5 | \
            while read -r count ip; do
                echo -e "  ${RED}$count rejections from $ip${RESET}"
            done
    fi
    
    echo "$total_rejects:$blacklist_rejects:$spam_rejects"
}

analyze_dovecot_logs() {
    print_subsection_header "Dovecot Log Analysis"
    
    local dovecot_log="/var/log/dovecot.log"
    if [[ ! -r "$dovecot_log" ]]; then
        echo -e "${YELLOW}⚠️  Dovecot log not found: $dovecot_log${RESET}"
        return 0
    fi
    
    echo -e "${CYAN}Analyzing Dovecot activity...${RESET}"
    
    local recent_dovecot
    recent_dovecot=$(tail -1000 "$dovecot_log" 2>/dev/null || echo "")
    
    if [[ -z "$recent_dovecot" ]]; then
        echo -e "${YELLOW}⚠️  No recent Dovecot activity${RESET}"
        return 0
    fi
    
    # Connection analysis
    echo -e "\n${BLUE}📧 Connection Analysis:${RESET}"
    
    local successful_logins
    successful_logins=$(echo "$recent_dovecot" | grep -c "Login:" 2>/dev/null || true)
    echo -e "${GREEN}✓ Successful logins: $successful_logins${RESET}"
    
    local failed_logins
    failed_logins=$(echo "$recent_dovecot" | grep -ic "authentication failed\|auth failed" 2>/dev/null || true)
    if [[ $failed_logins -gt 0 ]]; then
        echo -e "${RED}❌ Failed logins: $failed_logins${RESET}"
        
        # Show top failed login IPs
        echo -e "${CYAN}Top failed login IPs:${RESET}"
        echo "$recent_dovecot" | grep -i "authentication failed\|auth failed" | \
            grep -oE "rip=([0-9]{1,3}\.){3}[0-9]{1,3}" | cut -d= -f2 | \
            sort | uniq -c | sort -nr | head -5 | \
            while read -r count ip; do
                echo -e "  ${RED}$count attempts from $ip${RESET}"
            done
    else
        echo -e "${GREEN}✓ No authentication failures${RESET}"
    fi
    
    local disconnections
    disconnections=$(echo "$recent_dovecot" | grep -c "Disconnected" 2>/dev/null || true)
    echo -e "${BLUE}📤 Disconnections: $disconnections${RESET}"
    
    # Protocol analysis
    echo -e "\n${BLUE}📋 Protocol Usage:${RESET}"
    
    local imap_sessions
    imap_sessions=$(echo "$recent_dovecot" | grep -c "imap-login\|imap(" 2>/dev/null || true)
    echo -e "${BLUE}📧 IMAP sessions: $imap_sessions${RESET}"
    
    local pop3_sessions
    pop3_sessions=$(echo "$recent_dovecot" | grep -c "pop3-login\|pop3(" 2>/dev/null || true)
    echo -e "${BLUE}📬 POP3 sessions: $pop3_sessions${RESET}"
    
    # Error analysis
    echo -e "\n${BLUE}🔍 Error Analysis:${RESET}"
    
    local errors
    errors=$(echo "$recent_dovecot" | grep -ic "error\|fatal\|panic" 2>/dev/null || true)
    if [[ $errors -gt 0 ]]; then
        echo -e "${RED}❌ Errors detected: $errors${RESET}"
        
        # Show recent errors
        echo -e "${CYAN}Recent error samples:${RESET}"
        echo "$recent_dovecot" | grep -i "error\|fatal\|panic" | tail -3 | \
            while IFS= read -r line; do
                echo -e "  ${RED}$line${RESET}"
            done
    else
        echo -e "${GREEN}✓ No recent errors${RESET}"
    fi
    
    echo "$successful_logins:$failed_logins:$imap_sessions:$pop3_sessions:$errors"
}

generate_log_recommendations() {
    local delivered="$1"
    local auth_failed="$2"
    local relay_attempts="$3"
    local total_rejects="$4"
    local dovecot_failed="$5"
    
    print_subsection_header "Log Analysis Recommendations"
    
    local priority="INFO"
    local recommendations=()
    
    # Authentication failure analysis
    if [[ $auth_failed -gt 50 ]] || [[ $dovecot_failed -gt 50 ]]; then
        recommendations+=("🚨 CRITICAL: High authentication failure rate detected")
        recommendations+=("   • Implement fail2ban for mail services")
        recommendations+=("   • Review and strengthen password policies")
        recommendations+=("   • Consider IP-based restrictions")
        recommendations+=("   • Monitor for brute force attacks")
        priority="CRITICAL"
    elif [[ $auth_failed -gt 20 ]] || [[ $dovecot_failed -gt 20 ]]; then
        recommendations+=("🔴 HIGH: Elevated authentication failures")
        recommendations+=("   • Monitor authentication patterns closely")
        recommendations+=("   • Consider rate limiting")
        priority="HIGH"
    fi
    
    # Relay attempt analysis
    if [[ $relay_attempts -gt 10 ]]; then
        recommendations+=("🚨 CRITICAL: Unauthorized relay attempts detected")
        recommendations+=("   • Review Exim relay configuration immediately")
        recommendations+=("   • Check for open relay vulnerabilities")
        recommendations+=("   • Implement stricter relay controls")
        [[ "$priority" != "CRITICAL" ]] && priority="CRITICAL"
    elif [[ $relay_attempts -gt 0 ]]; then
        recommendations+=("🟠 MEDIUM: Some relay attempts detected")
        recommendations+=("   • Monitor relay attempt patterns")
        recommendations+=("   • Verify relay configuration")
    fi
    
    # Delivery performance analysis
    if [[ $delivered -lt 10 ]] && [[ $total_rejects -gt 100 ]]; then
        recommendations+=("🔴 HIGH: Low delivery rate with high rejections")
        recommendations+=("   • Check mail server reputation")
        recommendations+=("   • Review DNS and PTR records")
        recommendations+=("   • Analyze rejection patterns")
        [[ "$priority" == "INFO" ]] && priority="HIGH"
    fi
    
    # General security recommendations
    recommendations+=("📋 GENERAL RECOMMENDATIONS:")
    recommendations+=("   • Implement regular log rotation")
    recommendations+=("   • Set up automated log monitoring")
    recommendations+=("   • Configure log aggregation system")
    recommendations+=("   • Implement real-time alerting")
    
    # Display recommendations
    for rec in "${recommendations[@]}"; do
        echo -e "$rec"
    done
    
    echo "$priority"
}

# ============================================================================
# Main Analysis Function
# ============================================================================

main() {
    print_section_header "Section 03: Mail Logs Analysis"
    
    local all_details=""
    local overall_status="PASS"
    local overall_message="Mail logs show normal activity"
    
    # Detect mail logs
    local log_detection_result
    if ! log_detection_result=$(detect_mail_logs); then
        echo -e "${RED}❌ No mail logs found - cannot perform analysis${RESET}"
        store_result "$MODULE_NAME" "FAIL" "No mail logs found" "No accessible mail log files detected"
        return 1
    fi
    
    local log_files=$(echo "$log_detection_result" | cut -d'|' -f1)
    local log_info=$(echo "$log_detection_result" | cut -d'|' -f2)
    
    all_details+="=== Detected Logs ===\n"
    all_details+="Files: $log_files\n"
    all_details+="Info: $log_info\n\n"
    
    # Initialize analysis variables
    local delivered=0 deferred=0 bounced=0 rejected=0
    local auth_failed=0 relay_attempts=0 total_rejects=0
    local successful_logins=0 dovecot_failed=0
    
    # Analyze Exim main log
    if echo "$log_files" | grep -q "/var/log/exim4/mainlog"; then
        local mainlog_result
        mainlog_result=$(analyze_exim_mainlog "/var/log/exim4/mainlog")
        IFS=':' read -r delivered deferred bounced rejected auth_failed relay_attempts <<< "$mainlog_result"
        
        all_details+="=== Exim Main Log ===\n"
        all_details+="Delivered: $delivered, Deferred: $deferred, Bounced: $bounced\n"
        all_details+="Rejected: $rejected, Auth Failed: $auth_failed\n"
        all_details+="Relay Attempts: $relay_attempts\n\n"
    fi
    
    # Analyze Exim reject log
    if echo "$log_files" | grep -q "/var/log/exim4/rejectlog"; then
        local rejectlog_result
        rejectlog_result=$(analyze_exim_rejectlog "/var/log/exim4/rejectlog")
        IFS=':' read -r total_rejects blacklist_rejects spam_rejects <<< "$rejectlog_result"
        
        all_details+="=== Exim Reject Log ===\n"
        all_details+="Total Rejects: $total_rejects\n"
        all_details+="Blacklist: $blacklist_rejects, Spam: $spam_rejects\n\n"
    fi
    
    # Analyze Dovecot logs
    if echo "$log_files" | grep -q "/var/log/dovecot.log"; then
        local dovecot_result
        dovecot_result=$(analyze_dovecot_logs)
        IFS=':' read -r successful_logins dovecot_failed imap_sessions pop3_sessions dovecot_errors <<< "$dovecot_result"
        
        all_details+="=== Dovecot Logs ===\n"
        all_details+="Successful Logins: $successful_logins, Failed: $dovecot_failed\n"
        all_details+="IMAP: $imap_sessions, POP3: $pop3_sessions, Errors: $dovecot_errors\n\n"
    fi
    
    # Generate recommendations and determine status
    local rec_priority
    rec_priority=$(generate_log_recommendations "$delivered" "$auth_failed" "$relay_attempts" "$total_rejects" "$dovecot_failed")
    
    # Determine overall status
    if [[ "$rec_priority" == "CRITICAL" ]]; then
        overall_status="FAIL"
        overall_message="Critical security issues found in logs"
    elif [[ "$rec_priority" == "HIGH" ]]; then
        overall_status="WARN"
        overall_message="Security concerns detected in logs"
    elif [[ $auth_failed -gt 100 ]] || [[ $relay_attempts -gt 5 ]]; then
        overall_status="FAIL"
        overall_message="High security risk indicators in logs"
    elif [[ $auth_failed -gt 20 ]] || [[ $relay_attempts -gt 0 ]]; then
        overall_status="WARN"
        overall_message="Some security concerns in logs"
    fi
    
    all_details+="=== Summary ===\n"
    all_details+="Overall Status: $overall_status\n"
    all_details+="Priority: $rec_priority\n"
    all_details+="Key Metrics: Auth Failures($auth_failed), Relay Attempts($relay_attempts)\n"
    all_details+="Delivery: Delivered($delivered), Bounced($bounced), Rejected($rejected)\n"
    
    # Store results
    # Show collected details (previously captured silently)
    print_subsection_header "Details"
    echo -e "$all_details" | sed 's/^/  /'
    echo -e "\n  Status: $overall_status - $overall_message"

    store_result "$MODULE_NAME" "$overall_status" "$overall_message" "$all_details"
    
    echo -e "\n${GREEN}✅ Mail logs analysis completed${RESET}"
    log_info "Mail logs analysis completed with status: $overall_status" "$MODULE_NAME"
    
    return 0
}

# ============================================================================
# Module cleanup and execution
# ============================================================================

cleanup() {
    log_info "Cleanup initiated" "$MODULE_NAME"
}

trap cleanup EXIT

# Execute main function
main "$@"