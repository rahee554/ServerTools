#!/usr/bin/env bash
# AF-TITLE: Fail2ban
# AF-DESC: Fail2ban installation, jails, bans and configuration scoring
# AF-CATEGORY: security
# AF-ICON: 🚨
# AF-APPLIES: 
# AF-TAGS: security,quick

# ============================================================================
# AF Mail & Security Analyzer - Fail2Ban Analysis Module
# ============================================================================
# Comprehensive fail2ban configuration and security analysis
# ============================================================================

set -euo pipefail

# Load common library
source "$(dirname "$0")/../lib/common.sh"

# Module identification
readonly MODULE_NAME="11-fail2ban-analysis"
readonly MODULE_TITLE="Fail2Ban Security Analysis"
readonly MODULE_VERSION="1.0"

# Set module context
AF_MODULE="$MODULE_NAME"

# ============================================================================
# Fail2Ban Detection & Status
# ============================================================================

check_fail2ban_installation() {
    print_subsection_header "Fail2Ban Installation Status"
    
    local details=""
    local install_status="NOT_INSTALLED"
    
    # Check if fail2ban is installed
    if command -v fail2ban-server >/dev/null 2>&1; then
        echo -e "${GREEN}✓ Fail2Ban server found${RESET}"
        local version=$(fail2ban-server --version 2>/dev/null | head -1 || echo "Unknown version")
        echo -e "${BLUE}📦 Version: $version${RESET}"
        details+="Installation: Installed ($version)\n"
        install_status="INSTALLED"
    else
        echo -e "${RED}❌ Fail2Ban not installed${RESET}"
        details+="Installation: Not installed\n"
        return 1
    fi
    
    # Check if fail2ban client is available
    if command -v fail2ban-client >/dev/null 2>&1; then
        echo -e "${GREEN}✓ Fail2Ban client available${RESET}"
        details+="Client: Available\n"
    else
        echo -e "${YELLOW}⚠️  Fail2Ban client not found${RESET}"
        details+="Client: Missing\n"
    fi
    
    run_cmd "fail2ban-server --version"
    
    echo "$details:$install_status"
}

check_fail2ban_service() {
    print_subsection_header "Fail2Ban Service Status"
    
    local details=""
    local service_status="UNKNOWN"
    
    # Check systemd service status
    if systemctl is-active --quiet fail2ban 2>/dev/null; then
        echo -e "${GREEN}✅ Fail2Ban service is active${RESET}"
        service_status="ACTIVE"
        details+="Service: Active\n"
        
        # Check if enabled
        if systemctl is-enabled --quiet fail2ban 2>/dev/null; then
            echo -e "${GREEN}✓ Fail2Ban enabled on boot${RESET}"
            details+="Boot: Enabled\n"
        else
            echo -e "${YELLOW}⚠️  Fail2Ban not enabled on boot${RESET}"
            details+="Boot: Disabled\n"
        fi
        
        # Check uptime
        local uptime_info
        uptime_info=$(systemctl show fail2ban --property=ActiveEnterTimestamp 2>/dev/null | cut -d= -f2)
        if [[ -n "$uptime_info" ]]; then
            echo -e "${BLUE}⏱️  Service started: $uptime_info${RESET}"
            details+="Started: $uptime_info\n"
        fi
        
    else
        echo -e "${RED}❌ Fail2Ban service is not running${RESET}"
        service_status="INACTIVE"
        details+="Service: Inactive\n"
        
        # Check if it exists but failed
        if systemctl status fail2ban >/dev/null 2>&1; then
            echo -e "${RED}❌ Service exists but failed to start${RESET}"
            service_status="FAILED"
        fi
    fi
    
    run_cmd "systemctl status fail2ban --no-pager --lines=10"
    
    echo "$details:$service_status"
}

# ============================================================================
# Configuration Analysis
# ============================================================================

analyze_fail2ban_configuration() {
    print_subsection_header "Fail2Ban Configuration Analysis"
    
    local details=""
    local config_dirs=("/etc/fail2ban")
    local jail_count=0
    local enabled_jails=0
    
    for config_dir in "${config_dirs[@]}"; do
        if [[ -d "$config_dir" ]]; then
            echo -e "${GREEN}✓ Configuration directory found: $config_dir${RESET}"
            details+="Config dir: $config_dir\n"
            
            # Check main configuration files
            local main_configs=("fail2ban.conf" "jail.conf" "jail.local")
            for config in "${main_configs[@]}"; do
                if [[ -f "$config_dir/$config" ]]; then
                    echo -e "${GREEN}✓ Found: $config${RESET}"
                    details+="$config: Present\n"
                else
                    echo -e "${YELLOW}⚠️  Missing: $config${RESET}"
                    details+="$config: Missing\n"
                fi
            done
            
            # Check jail.d directory
            if [[ -d "$config_dir/jail.d" ]]; then
                local jail_files
                jail_files=$(find "$config_dir/jail.d" -name "*.conf" -type f | wc -l)
                echo -e "${BLUE}📁 Jail configuration files: $jail_files${RESET}"
                details+="Jail files: $jail_files\n"
                
                run_cmd "ls -la $config_dir/jail.d/"
            fi
            
            # Check filter.d directory
            if [[ -d "$config_dir/filter.d" ]]; then
                local filter_files
                filter_files=$(find "$config_dir/filter.d" -name "*.conf" -type f | wc -l)
                echo -e "${BLUE}🔍 Filter files: $filter_files${RESET}"
                details+="Filter files: $filter_files\n"
            fi
            
            # Check action.d directory
            if [[ -d "$config_dir/action.d" ]]; then
                local action_files
                action_files=$(find "$config_dir/action.d" -name "*.conf" -type f | wc -l)
                echo -e "${BLUE}⚡ Action files: $action_files${RESET}"
                details+="Action files: $action_files\n"
            fi
        fi
    done
    
    echo "$details"
}

analyze_active_jails() {
    print_subsection_header "Active Jails Analysis"
    
    local details=""
    local jail_count=0
    local mail_jails=0
    local ssh_jails=0
    
    if ! command -v fail2ban-client >/dev/null 2>&1; then
        echo -e "${RED}❌ fail2ban-client not available${RESET}"
        details+="Client: Not available\n"
        echo "$details:0"
        return 1
    fi
    
    # Get jail status
    local jail_status
    if jail_status=$(fail2ban-client status 2>/dev/null); then
        echo -e "${GREEN}✓ Successfully connected to Fail2Ban server${RESET}"
        
        # Extract jail list
        local jail_list
        jail_list=$(echo "$jail_status" | grep "Jail list:" | cut -d: -f2 | tr -d ' ' | tr ',' '\n')
        
        if [[ -n "$jail_list" ]]; then
            jail_count=$(echo "$jail_list" | wc -l | tr -d '\n\r ')
            jail_count=${jail_count:-0}
            echo -e "${BLUE}🏛️  Active jails: $jail_count${RESET}"
            details+="Active jails: $jail_count\n"
            
            # Analyze each jail
            while IFS= read -r jail; do
                [[ -z "$jail" ]] && continue
                
                echo -e "${CYAN}📊 Analyzing jail: $jail${RESET}"
                
                # Get jail statistics
                local jail_stats
                if jail_stats=$(fail2ban-client status "$jail" 2>/dev/null); then
                    local currently_failed=$(echo "$jail_stats" | grep "Currently failed:" | awk '{print $NF}')
                    local total_failed=$(echo "$jail_stats" | grep "Total failed:" | awk '{print $NF}')
                    local currently_banned=$(echo "$jail_stats" | grep "Currently banned:" | awk '{print $NF}')
                    local total_banned=$(echo "$jail_stats" | grep "Total banned:" | awk '{print $NF}')
                    
                    echo -e "   ${GREEN}✓ Currently failed: ${currently_failed:-0}${RESET}"
                    echo -e "   ${GREEN}✓ Total failed: ${total_failed:-0}${RESET}"
                    echo -e "   ${GREEN}✓ Currently banned: ${currently_banned:-0}${RESET}"
                    echo -e "   ${GREEN}✓ Total banned: ${total_banned:-0}${RESET}"
                    
                    details+="$jail: Failed($currently_failed), Banned($currently_banned), Total banned($total_banned)\n"
                    
                    # Count mail-related jails
                    if [[ "$jail" == *"mail"* ]] || [[ "$jail" == *"smtp"* ]] || [[ "$jail" == *"postfix"* ]] || [[ "$jail" == *"exim"* ]]; then
                        mail_jails=$((mail_jails + 1))
                    fi
                    
                    # Count SSH jails
                    if [[ "$jail" == *"ssh"* ]]; then
                        ssh_jails=$((ssh_jails + 1))
                    fi
                    
                    # Show banned IPs if any
                    if [[ "${currently_banned:-0}" -gt 0 ]]; then
                        local banned_ips
                        banned_ips=$(echo "$jail_stats" | grep "Banned IP list:" | cut -d: -f2)
                        if [[ -n "$banned_ips" ]]; then
                            echo -e "   ${RED}🚫 Banned IPs: $banned_ips${RESET}"
                        fi
                    fi
                fi
            done <<< "$jail_list"
        else
            echo -e "${YELLOW}⚠️  No active jails found${RESET}"
            details+="Active jails: 0\n"
        fi
        
        run_cmd "fail2ban-client status"
    else
        echo -e "${RED}❌ Cannot connect to Fail2Ban server${RESET}"
        details+="Server: Not accessible\n"
    fi
    
    details+="Mail jails: $mail_jails\n"
    details+="SSH jails: $ssh_jails\n"
    
    echo "$details:$jail_count"
}

analyze_fail2ban_logs() {
    print_subsection_header "Fail2Ban Log Analysis"
    
    local details=""
    local log_files=("/var/log/fail2ban.log" "/var/log/fail2ban/fail2ban.log")
    local recent_bans=0
    local recent_unbans=0
    local error_count=0
    
    for log_file in "${log_files[@]}"; do
        if [[ -r "$log_file" ]]; then
            echo -e "${GREEN}✓ Found log file: $log_file${RESET}"
            details+="Log file: $log_file\n"
            
            # Analyze recent activity (last 24 hours)
            local today=$(date +%Y-%m-%d)
            local yesterday=$(date -d "yesterday" +%Y-%m-%d)
            
            # Count recent bans
            recent_bans=$(grep -E "($today|$yesterday)" "$log_file" 2>/dev/null | grep -c "\[.*\] Ban " || true)
            recent_unbans=$(grep -E "($today|$yesterday)" "$log_file" 2>/dev/null | grep -c "\[.*\] Unban " || true)
            
            echo -e "${BLUE}📊 Recent bans (24h): $recent_bans${RESET}"
            echo -e "${BLUE}📊 Recent unbans (24h): $recent_unbans${RESET}"
            details+="Recent bans: $recent_bans\n"
            details+="Recent unbans: $recent_unbans\n"
            
            # Check for errors
            error_count=$(grep -E "($today|$yesterday)" "$log_file" 2>/dev/null | grep -c -i "error\|fail\|exception" || true)
            if [[ $error_count -gt 0 ]]; then
                echo -e "${YELLOW}⚠️  Recent errors in log: $error_count${RESET}"
                details+="Recent errors: $error_count\n"
            else
                echo -e "${GREEN}✓ No recent errors detected${RESET}"
                details+="Recent errors: 0\n"
            fi
            
            # Show most banned IPs
            echo -e "${CYAN}🔝 Most frequently banned IPs:${RESET}"
            local top_banned
            top_banned=$(grep "Ban " "$log_file" 2>/dev/null | awk '{print $(NF)}' | sort | uniq -c | sort -nr | head -5)
            if [[ -n "$top_banned" ]]; then
                echo "$top_banned" | while read -r count ip; do
                    echo -e "   ${RED}$count bans${RESET} - $ip"
                done
            else
                echo -e "   ${GREEN}No ban data available${RESET}"
            fi
            
            run_cmd "tail -20 $log_file"
            break
        fi
    done
    
    if [[ $recent_bans -eq 0 ]] && [[ $recent_unbans -eq 0 ]]; then
        echo -e "${YELLOW}⚠️  No Fail2Ban log files accessible${RESET}"
        details+="Logs: Not accessible\n"
    fi
    
    echo "$details:$recent_bans:$error_count"
}

# ============================================================================
# Security Assessment
# ============================================================================

assess_fail2ban_security() {
    print_subsection_header "Fail2Ban Security Assessment"
    
    local details=""
    local security_score=0
    local max_score=10
    local issues=()
    
    # Check if fail2ban is running (2 points)
    if systemctl is-active --quiet fail2ban 2>/dev/null; then
        security_score=$((security_score + 2))
        echo -e "${GREEN}✓ Service is running (+2 points)${RESET}"
    else
        echo -e "${RED}❌ Service not running (0 points)${RESET}"
        issues+=("Service not running")
    fi
    
    # Check if enabled on boot (1 point)
    if systemctl is-enabled --quiet fail2ban 2>/dev/null; then
        security_score=$((security_score + 1))
        echo -e "${GREEN}✓ Enabled on boot (+1 point)${RESET}"
    else
        echo -e "${YELLOW}⚠️  Not enabled on boot (0 points)${RESET}"
        issues+=("Not enabled on boot")
    fi
    
    # Check for SSH jail (2 points)
    if fail2ban-client status 2>/dev/null | grep -q "ssh"; then
        security_score=$((security_score + 2))
        echo -e "${GREEN}✓ SSH protection active (+2 points)${RESET}"
    else
        echo -e "${RED}❌ No SSH protection (0 points)${RESET}"
        issues+=("No SSH jail configured")
    fi
    
    # Check for mail jails (2 points)
    local jail_status
    jail_status=$(fail2ban-client status 2>/dev/null || echo "")
    if echo "$jail_status" | grep -qE "mail|smtp|postfix|exim|dovecot"; then
        security_score=$((security_score + 2))
        echo -e "${GREEN}✓ Mail service protection (+2 points)${RESET}"
    else
        echo -e "${YELLOW}⚠️  No mail service protection (0 points)${RESET}"
        issues+=("No mail jails configured")
    fi
    
    # Check for recent activity (1 point)
    if [[ -r /var/log/fail2ban.log ]] && grep -q "$(date +%Y-%m-%d)" /var/log/fail2ban.log 2>/dev/null; then
        security_score=$((security_score + 1))
        echo -e "${GREEN}✓ Recent activity logged (+1 point)${RESET}"
    elif [[ -r /var/log/fail2ban/fail2ban.log ]] && grep -q "$(date +%Y-%m-%d)" /var/log/fail2ban/fail2ban.log 2>/dev/null; then
        security_score=$((security_score + 1))
        echo -e "${GREEN}✓ Recent activity logged (+1 point)${RESET}"
    else
        echo -e "${YELLOW}⚠️  No recent activity (0 points)${RESET}"
    fi
    
    # Check configuration files (2 points)
    local config_count=0
    [[ -f /etc/fail2ban/jail.local ]] && config_count=$((config_count + 1))
    [[ -f /etc/fail2ban/jail.conf ]] && config_count=$((config_count + 1))
    [[ -d /etc/fail2ban/jail.d ]] && [[ $(find /etc/fail2ban/jail.d -name "*.conf" | wc -l) -gt 0 ]] && config_count=$((config_count + 1))
    
    if [[ $config_count -ge 2 ]]; then
        security_score=$((security_score + 2))
        echo -e "${GREEN}✓ Good configuration setup (+2 points)${RESET}"
    elif [[ $config_count -eq 1 ]]; then
        security_score=$((security_score + 1))
        echo -e "${YELLOW}⚠️  Basic configuration (+1 point)${RESET}"
    else
        echo -e "${RED}❌ Poor configuration (0 points)${RESET}"
        issues+=("Poor configuration")
    fi
    
    # Calculate percentage
    local percentage=$((security_score * 100 / max_score))
    
    echo -e "\n${BOLD}🛡️  Security Score: $security_score/$max_score ($percentage%)${RESET}"
    
    # Provide security assessment
    if [[ $percentage -ge 90 ]]; then
        echo -e "${GREEN}✅ Excellent security posture${RESET}"
        details+="Security: Excellent ($percentage%)\n"
    elif [[ $percentage -ge 70 ]]; then
        echo -e "${GREEN}✓ Good security posture${RESET}"
        details+="Security: Good ($percentage%)\n"
    elif [[ $percentage -ge 50 ]]; then
        echo -e "${YELLOW}⚠️  Moderate security posture${RESET}"
        details+="Security: Moderate ($percentage%)\n"
    else
        echo -e "${RED}❌ Poor security posture${RESET}"
        details+="Security: Poor ($percentage%)\n"
    fi
    
    details+="Score: $security_score/$max_score\n"
    details+="Issues: ${#issues[@]}\n"
    
    echo "$details:$percentage:${#issues[@]}"
}

# ============================================================================
# Recommendations Generation
# ============================================================================

generate_fail2ban_recommendations() {
    local install_status="$1"
    local service_status="$2"
    local jail_count="$3"
    local security_percentage="$4"
    local issues_count="$5"
    
    print_subsection_header "Fail2Ban Recommendations & Best Practices"
    
    local recommendations=()
    local priority="INFO"
    
    # Installation recommendations
    if [[ "$install_status" == "NOT_INSTALLED" ]]; then
        recommendations+=("🔴 CRITICAL: Install Fail2Ban for intrusion prevention")
        recommendations+=("   sudo apt update && sudo apt install fail2ban")
        recommendations+=("   Essential for server security")
        priority="CRITICAL"
    fi
    
    # Service recommendations
    if [[ "$service_status" == "INACTIVE" ]] || [[ "$service_status" == "FAILED" ]]; then
        recommendations+=("🔴 CRITICAL: Start and enable Fail2Ban service")
        recommendations+=("   sudo systemctl start fail2ban")
        recommendations+=("   sudo systemctl enable fail2ban")
        priority="CRITICAL"
    fi
    
    # Jail recommendations
    if [[ $jail_count -eq 0 ]]; then
        recommendations+=("🟠 HIGH: Configure jails for protection")
        recommendations+=("   Create /etc/fail2ban/jail.local")
        recommendations+=("   Enable SSH and mail service jails")
        [[ "$priority" != "CRITICAL" ]] && priority="HIGH"
    elif [[ $jail_count -lt 3 ]]; then
        recommendations+=("🟡 MEDIUM: Consider additional jail configurations")
        recommendations+=("   Add more service-specific jails")
    fi
    
    # Security score recommendations
    if [[ $security_percentage -lt 50 ]]; then
        recommendations+=("🔴 CRITICAL: Improve Fail2Ban configuration")
        recommendations+=("   Review and fix security issues")
        priority="CRITICAL"
    elif [[ $security_percentage -lt 70 ]]; then
        recommendations+=("🟡 MEDIUM: Enhance Fail2Ban security")
        recommendations+=("   Address configuration gaps")
        [[ "$priority" == "INFO" ]] && priority="MEDIUM"
    fi
    
    # General best practices
    recommendations+=("")
    recommendations+=("📋 FAIL2BAN BEST PRACTICES:")
    recommendations+=("   • Configure custom jail.local file")
    recommendations+=("   • Enable SSH protection (sshd jail)")
    recommendations+=("   • Enable mail service jails (postfix, exim, dovecot)")
    recommendations+=("   • Set appropriate ban times and retry limits")
    recommendations+=("   • Monitor fail2ban logs regularly")
    recommendations+=("   • Whitelist trusted IP addresses")
    recommendations+=("   • Use email notifications for bans")
    recommendations+=("   • Regular review of banned IPs")
    recommendations+=("   • Keep fail2ban updated")
    
    # Configuration examples
    recommendations+=("")
    recommendations+=("🔧 SAMPLE CONFIGURATION:")
    recommendations+=("   Create /etc/fail2ban/jail.local:")
    recommendations+=("   [DEFAULT]")
    recommendations+=("   bantime = 3600")
    recommendations+=("   findtime = 600")
    recommendations+=("   maxretry = 3")
    recommendations+=("")
    recommendations+=("   [sshd]")
    recommendations+=("   enabled = true")
    recommendations+=("   port = ssh")
    recommendations+=("   filter = sshd")
    recommendations+=("   logpath = /var/log/auth.log")
    
    # Display recommendations
    for rec in "${recommendations[@]}"; do
        echo -e "$rec"
    done
    
    echo "$priority"
}

# ============================================================================
# Main Analysis Function
# ============================================================================

# Helpers: analysis functions print UI text and finish with a "details:...:N" record.
# Show the UI text, then parse only the final line, splitting numeric fields from the END.
_split_result() {   # _split_result "<captured>" -> sets SR_LAST (last line) and prints preceding text
    local captured="$1"
    SR_LAST="${captured##*$'\n'}"
    if [[ "$captured" == *$'\n'* ]]; then printf '%s\n' "${captured%$'\n'*}"; fi
}
_rec_field() {      # _rec_field <record> <n_from_end> (0 = last)
    local rec="$1" n="$2"
    local IFS=:; local -a f; read -ra f <<< "$rec"
    echo "${f[$(( ${#f[@]} - 1 - n ))]:-0}"
}
_rec_details() {    # _rec_details <record> <n_numeric_fields_at_end>
    local rec="$1" n="$2" i out="$1"
    for ((i=0;i<n;i++)); do out="${out%:*}"; done
    echo "$out"
}

main() {
    print_section_header "$MODULE_TITLE" "11"
    
    log_info "Starting Fail2Ban security analysis"
    
    local overall_status="PASS"
    local overall_message="Fail2Ban analysis completed"
    local all_details=""
    
    echo -e "${CYAN}Performing comprehensive Fail2Ban security analysis...${RESET}"
    
    # Installation check
    local install_result
    if install_result=$(check_fail2ban_installation); then
        local install_details=$(echo "$install_result" | cut -d: -f1)
        local install_status=$(echo "$install_result" | cut -d: -f2)
        all_details+="=== Installation ===\n$install_details\n"
        
        # Service check
        local service_result
        service_result=$(check_fail2ban_service)
        local service_details=$(echo "$service_result" | cut -d: -f1)
        local service_status=$(echo "$service_result" | cut -d: -f2)
        all_details+="=== Service Status ===\n$service_details\n"
        
        # Configuration analysis
        local config_details
        config_details=$(analyze_fail2ban_configuration)
        all_details+="=== Configuration ===\n$config_details\n"
        
        # Active jails analysis
        local jails_result
        jails_result=$(analyze_active_jails)
        _split_result "$jails_result"
        local jails_details jail_count
        jails_details=$(_rec_details "$SR_LAST" 1)
        jail_count=$(_rec_field "$SR_LAST" 0)
        [[ "$jail_count" =~ ^[0-9]+$ ]] || jail_count=0
        all_details+="=== Active Jails ===\n$jails_details\n"
        
        # Log analysis
        local logs_result
        logs_result=$(analyze_fail2ban_logs)
        _split_result "$logs_result"
        local logs_details
        logs_details=$(_rec_details "$SR_LAST" 0); logs_details="${logs_details%%:[0-9]*}"
        all_details+="=== Logs Analysis ===\n$logs_details\n"
        
        # Security assessment
        local security_result
        security_result=$(assess_fail2ban_security)
        _split_result "$security_result"
        local security_details security_percentage issues_count
        security_details=$(_rec_details "$SR_LAST" 2)
        security_percentage=$(_rec_field "$SR_LAST" 1)
        issues_count=$(_rec_field "$SR_LAST" 0)
        [[ "$security_percentage" =~ ^[0-9]+$ ]] || security_percentage=0
        [[ "$issues_count" =~ ^[0-9]+$ ]] || issues_count=0
        all_details+="=== Security Assessment ===\n$security_details\n"
        
        # Generate recommendations
        local rec_priority
        rec_priority=$(generate_fail2ban_recommendations "$install_status" "$service_status" "$jail_count" "$security_percentage" "$issues_count")
        
        # Determine overall status
        if [[ "$rec_priority" == "CRITICAL" ]]; then
            overall_status="FAIL"
            overall_message="Critical Fail2Ban security issues detected"
        elif [[ "$rec_priority" == "HIGH" ]]; then
            overall_status="WARN"
            overall_message="Fail2Ban needs configuration improvements"
        elif [[ "$service_status" != "ACTIVE" ]]; then
            overall_status="WARN"
            overall_message="Fail2Ban service not active"
        elif [[ $security_percentage -ge 80 ]]; then
            overall_message="Fail2Ban well configured and secure"
        else
            overall_status="WARN"
            overall_message="Fail2Ban configuration could be improved"
        fi
        
    else
        # Fail2ban not installed
        all_details="=== Installation ===\nFail2Ban not installed\n"
        overall_status="FAIL"
        overall_message="Fail2Ban not installed - critical security gap"
        
        # Still show recommendations
        generate_fail2ban_recommendations "NOT_INSTALLED" "NOT_INSTALLED" "0" "0" "10"
    fi
    
    all_details+="=== Summary ===\n"
    all_details+="Overall Status: $overall_status\n"
    all_details+="Installation: ${install_status:-NOT_INSTALLED}\n"
    all_details+="Service: ${service_status:-NOT_INSTALLED}\n"
    all_details+="Active Jails: ${jail_count:-0}\n"
    all_details+="Security Score: ${security_percentage:-0}%\n"
    
    # Store results
    # Show collected details (previously captured silently)
    print_subsection_header "Details"
    echo -e "$all_details" | sed 's/^/  /'
    echo -e "\n  Status: $overall_status - $overall_message"

    store_result "$MODULE_NAME" "$overall_status" "$overall_message" "$all_details"
    
    echo -e "\n${GREEN}✅ Fail2Ban security analysis completed${RESET}"
    log_info "Fail2Ban analysis completed with status: $overall_status"
    
    return 0
}

# ============================================================================
# Execution
# ============================================================================

# Check if running directly or being sourced
if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    main "$@"
fi