#!/usr/bin/env bash
# AF-TITLE: Mail Services
# AF-DESC: Exim4/Dovecot service and configuration analysis
# AF-CATEGORY: mail
# AF-ICON: 📧
# AF-APPLIES: mail_server
# AF-TAGS: mail,security,quick

# ============================================================================
# AF Mail & Security Analyzer v3.0 - Mail Services Module
# ============================================================================
# Module: 02-mail-services
# Purpose: Comprehensive mail services analysis (Exim4/Dovecot)
# Author: AF Studio  
# Version: 3.0
# ============================================================================

set -euo pipefail

# Module identification
MODULE_NAME="02-mail-services"
MODULE_DESC="Mail Services Status and Configuration Analysis"

# Load common functions
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/../lib/common.sh"

# Initialize module
log_info "Starting mail services analysis" "$MODULE_NAME"

# ============================================================================
# Service Detection Functions
# ============================================================================

detect_mail_services() {
    print_subsection_header "Mail Service Detection"
    
    local services_found=()
    local services_status=""
    
    # Check for Exim
    if command -v exim4 >/dev/null 2>&1; then
        services_found+=("exim4")
        echo -e "${GREEN}✓ Exim4 detected: $(which exim4)${RESET}"
        
        # Check Exim status
        if systemctl is-active --quiet exim4 2>/dev/null; then
            echo -e "${GREEN}  └─ Service status: Active${RESET}"
            services_status+="exim4:active "
        else
            echo -e "${RED}  └─ Service status: Inactive${RESET}"
            services_status+="exim4:inactive "
        fi
        
        # Check Exim version
        local exim_version
        exim_version=$(exim4 -bV 2>/dev/null | head -1 | awk '{print $3}')
        echo -e "${BLUE}  └─ Version: $exim_version${RESET}"
        
    elif command -v exim >/dev/null 2>&1; then
        services_found+=("exim")
        echo -e "${GREEN}✓ Exim detected: $(which exim)${RESET}"
    else
        echo -e "${YELLOW}⚠️  Exim not detected${RESET}"
    fi
    
    # Check for Postfix
    if command -v postfix >/dev/null 2>&1; then
        services_found+=("postfix")
        echo -e "${GREEN}✓ Postfix detected: $(which postfix)${RESET}"
        
        if systemctl is-active --quiet postfix 2>/dev/null; then
            echo -e "${GREEN}  └─ Service status: Active${RESET}"
            services_status+="postfix:active "
        else
            echo -e "${RED}  └─ Service status: Inactive${RESET}"
            services_status+="postfix:inactive "
        fi
    fi
    
    # Check for Dovecot
    if command -v dovecot >/dev/null 2>&1; then
        services_found+=("dovecot")
        echo -e "${GREEN}✓ Dovecot detected: $(which dovecot)${RESET}"
        
        if systemctl is-active --quiet dovecot 2>/dev/null; then
            echo -e "${GREEN}  └─ Service status: Active${RESET}"
            services_status+="dovecot:active "
        else
            echo -e "${RED}  └─ Service status: Inactive${RESET}"
            services_status+="dovecot:inactive "
        fi
        
        # Check Dovecot version
        local dovecot_version
        dovecot_version=$(dovecot --version 2>/dev/null || echo "Unknown")
        echo -e "${BLUE}  └─ Version: $dovecot_version${RESET}"
    else
        echo -e "${YELLOW}⚠️  Dovecot not detected${RESET}"
    fi
    
    echo "${services_found[*]}:$services_status"
}

# ============================================================================
# Exim4 Analysis Functions
# ============================================================================

analyze_exim_configuration() {
    print_subsection_header "Exim4 Configuration Analysis"
    
    local config_issues=()
    local security_score=100
    
    # Check main configuration file
    local exim_conf="/etc/exim4/exim4.conf.template"
    if [[ -f "$exim_conf" ]]; then
        echo -e "${GREEN}✓ Main config found: $exim_conf${RESET}"
        
        # Check for common security issues
        echo -e "${CYAN}Checking security configuration...${RESET}"
        
        # Open relay check
        if grep -q "relay_from_hosts.*0.0.0.0" "$exim_conf" 2>/dev/null; then
            echo -e "${RED}🚨 CRITICAL: Potential open relay detected!${RESET}"
            config_issues+=("CRITICAL: Open relay configuration detected")
            security_score=$((security_score - 50))
        else
            echo -e "${GREEN}✓ No obvious open relay configuration${RESET}"
        fi
        
        # Check authentication requirements
        if grep -q "accept.*authenticated" "$exim_conf" 2>/dev/null; then
            echo -e "${GREEN}✓ SMTP authentication required${RESET}"
        else
            echo -e "${YELLOW}⚠️  SMTP authentication not clearly configured${RESET}"
            config_issues+=("WARNING: SMTP authentication unclear")
            security_score=$((security_score - 20))
        fi
        
        # Check TLS configuration
        if grep -q "tls_on_connect_ports\|tls_advertise_hosts" "$exim_conf" 2>/dev/null; then
            echo -e "${GREEN}✓ TLS configuration present${RESET}"
        else
            echo -e "${YELLOW}⚠️  TLS configuration not found${RESET}"
            config_issues+=("WARNING: TLS configuration missing")
            security_score=$((security_score - 15))
        fi
        
        # Check rate limiting
        if grep -q "ratelimit\|delay" "$exim_conf" 2>/dev/null; then
            echo -e "${GREEN}✓ Rate limiting configured${RESET}"
        else
            echo -e "${YELLOW}⚠️  No rate limiting detected${RESET}"
            config_issues+=("INFO: Consider rate limiting")
            security_score=$((security_score - 10))
        fi
        
    else
        echo -e "${RED}❌ Main config not found at $exim_conf${RESET}"
        config_issues+=("ERROR: Main configuration file missing")
        security_score=$((security_score - 30))
    fi
    
    # Check split configuration
    if [[ -d "/etc/exim4/conf.d" ]]; then
        echo -e "${GREEN}✓ Split configuration directory found${RESET}"
        local conf_files
        conf_files=$(find /etc/exim4/conf.d -name "*.conf" | wc -l)
        echo -e "${BLUE}  └─ Configuration files: $conf_files${RESET}"
    fi
    
    # Check update-exim4.conf settings
    if [[ -f "/etc/exim4/update-exim4.conf.conf" ]]; then
        echo -e "${GREEN}✓ Debian configuration found${RESET}"
        
        local dc_eximconfig_configtype
        dc_eximconfig_configtype=$(grep "^dc_eximconfig_configtype" /etc/exim4/update-exim4.conf.conf 2>/dev/null | cut -d"'" -f2)
        
        case "$dc_eximconfig_configtype" in
            "internet")
                echo -e "${GREEN}  └─ Config type: Internet site${RESET}" ;;
            "smarthost")
                echo -e "${BLUE}  └─ Config type: Smarthost${RESET}" ;;
            "satellite")
                echo -e "${BLUE}  └─ Config type: Satellite${RESET}" ;;
            "local")
                echo -e "${YELLOW}  └─ Config type: Local delivery only${RESET}" ;;
            *)
                echo -e "${RED}  └─ Config type: Unknown ($dc_eximconfig_configtype)${RESET}" ;;
        esac
    fi
    
    echo "$security_score:${config_issues[*]}"
}

analyze_exim_performance() {
    print_subsection_header "Exim4 Performance Analysis"
    
    local exim_cmd="exim4"
    [[ ! -x "$(which exim4 2>/dev/null)" ]] && exim_cmd="exim"
    
    # Process statistics
    local exim_processes
    exim_processes=$(pgrep -c exim 2>/dev/null || true)
    echo -e "${BLUE}📊 Active Exim processes: $exim_processes${RESET}"
    
    if [[ $exim_processes -gt 50 ]]; then
        echo -e "${RED}❌ High process count - possible performance issue${RESET}"
    elif [[ $exim_processes -gt 20 ]]; then
        echo -e "${YELLOW}⚠️  Elevated process count${RESET}"
    else
        echo -e "${GREEN}✓ Normal process count${RESET}"
    fi
    
    # Queue statistics
    local queue_count
    queue_count=$($exim_cmd -bpc 2>/dev/null || echo "0")
    echo -e "${BLUE}📮 Messages in queue: $queue_count${RESET}"
    
    # Memory usage
    local memory_usage
    if memory_usage=$(ps -C exim4,exim -o pid,ppid,cmd,%mem,%cpu --sort=-%mem | head -10 2>/dev/null); then
        echo -e "${CYAN}Memory usage (top processes):${RESET}"
        echo "$memory_usage" | head -3
    fi
    
    # Delivery statistics (from logs)
    if [[ -r "/var/log/exim4/mainlog" ]]; then
        echo -e "${CYAN}Recent delivery statistics (last 1000 lines):${RESET}"
        
        local delivered
        delivered=$(tail -1000 /var/log/exim4/mainlog | grep -c "=>" 2>/dev/null || true)
        echo -e "${GREEN}✓ Delivered: $delivered${RESET}"
        
        local deferred
        deferred=$(tail -1000 /var/log/exim4/mainlog | grep -c "==" 2>/dev/null || true)
        echo -e "${YELLOW}⚠️  Deferred: $deferred${RESET}"
        
        local bounced
        bounced=$(tail -1000 /var/log/exim4/mainlog | grep -c "\\*\\*" 2>/dev/null || true)
        echo -e "${RED}❌ Bounced: $bounced${RESET}"
    fi
    
    echo "$exim_processes:$queue_count"
}

# ============================================================================
# Dovecot Analysis Functions
# ============================================================================

analyze_dovecot_configuration() {
    print_subsection_header "Dovecot Configuration Analysis"
    
    if ! command -v dovecot >/dev/null 2>&1; then
        echo -e "${YELLOW}⚠️  Dovecot not installed${RESET}"
        return 0
    fi
    
    local config_issues=()
    local security_score=100
    
    # Check main configuration
    local dovecot_conf="/etc/dovecot/dovecot.conf"
    if [[ -f "$dovecot_conf" ]]; then
        echo -e "${GREEN}✓ Main config found: $dovecot_conf${RESET}"
    else
        echo -e "${YELLOW}⚠️  Main config not found${RESET}"
        security_score=$((security_score - 20))
    fi
    
    # Check configuration directory
    if [[ -d "/etc/dovecot/conf.d" ]]; then
        echo -e "${GREEN}✓ Configuration directory found${RESET}"
        
        local conf_files
        conf_files=$(find /etc/dovecot/conf.d -name "*.conf" | wc -l)
        echo -e "${BLUE}  └─ Configuration files: $conf_files${RESET}"
        
        # Check SSL configuration
        if [[ -f "/etc/dovecot/conf.d/10-ssl.conf" ]]; then
            if grep -q "ssl = yes" /etc/dovecot/conf.d/10-ssl.conf 2>/dev/null; then
                echo -e "${GREEN}✓ SSL enabled${RESET}"
            else
                echo -e "${YELLOW}⚠️  SSL not explicitly enabled${RESET}"
                config_issues+=("WARNING: SSL configuration unclear")
                security_score=$((security_score - 25))
            fi
        fi
        
        # Check authentication configuration
        if [[ -f "/etc/dovecot/conf.d/10-auth.conf" ]]; then
            if grep -q "disable_plaintext_auth = yes" /etc/dovecot/conf.d/10-auth.conf 2>/dev/null; then
                echo -e "${GREEN}✓ Plaintext auth disabled${RESET}"
            else
                echo -e "${RED}❌ Plaintext auth may be enabled${RESET}"
                config_issues+=("CRITICAL: Plaintext auth not disabled")
                security_score=$((security_score - 30))
            fi
        fi
        
        # Check mail location
        if [[ -f "/etc/dovecot/conf.d/10-mail.conf" ]]; then
            local mail_location
            mail_location=$(grep "^mail_location" /etc/dovecot/conf.d/10-mail.conf 2>/dev/null | cut -d'=' -f2 | tr -d ' ')
            if [[ -n "$mail_location" ]]; then
                echo -e "${GREEN}✓ Mail location configured: $mail_location${RESET}"
            else
                echo -e "${YELLOW}⚠️  Mail location not explicitly set${RESET}"
            fi
        fi
    fi
    
    # Check running configuration
    if systemctl is-active --quiet dovecot 2>/dev/null; then
        echo -e "${CYAN}Checking running configuration...${RESET}"
        
        # Check listening ports
        local dovecot_ports
        dovecot_ports=$(ss -tlnp | grep dovecot | awk '{print $4}' | cut -d':' -f2 | sort -n | tr '\n' ' ')
        if [[ -n "$dovecot_ports" ]]; then
            echo -e "${BLUE}📡 Listening ports: $dovecot_ports${RESET}"
        fi
        
        # Check protocols
        if dovecot_protocols=$(dovecot -n 2>/dev/null | grep "protocols =" | cut -d'=' -f2 | tr -d ' '); then
            echo -e "${BLUE}📋 Enabled protocols: $dovecot_protocols${RESET}"
        fi
    fi
    
    echo "$security_score:${config_issues[*]}"
}

analyze_dovecot_performance() {
    print_subsection_header "Dovecot Performance Analysis"
    
    if ! command -v dovecot >/dev/null 2>&1; then
        echo -e "${YELLOW}⚠️  Dovecot not installed${RESET}"
        return 0
    fi
    
    # Process statistics
    local dovecot_processes
    dovecot_processes=$(pgrep -c dovecot 2>/dev/null || true)
    echo -e "${BLUE}📊 Active Dovecot processes: $dovecot_processes${RESET}"
    
    # Connection statistics
    if systemctl is-active --quiet dovecot 2>/dev/null; then
        # Check active connections
        local imap_connections
        imap_connections=$(ss -tn | grep ":143\|:993" | wc -l 2>/dev/null || echo "0")
        echo -e "${BLUE}📧 Active IMAP connections: $imap_connections${RESET}"
        
        local pop3_connections
        pop3_connections=$(ss -tn | grep ":110\|:995" | wc -l 2>/dev/null || echo "0")
        echo -e "${BLUE}📬 Active POP3 connections: $pop3_connections${RESET}"
    fi
    
    # Memory usage
    local memory_usage
    if memory_usage=$(ps -C dovecot -o pid,ppid,cmd,%mem,%cpu --sort=-%mem | head -5 2>/dev/null); then
        echo -e "${CYAN}Memory usage (top processes):${RESET}"
        echo "$memory_usage" | head -3
    fi
    
    # Log analysis
    if [[ -r "/var/log/dovecot.log" ]]; then
        echo -e "${CYAN}Recent activity (last 100 lines):${RESET}"
        
        local logins
        logins=$(tail -100 /var/log/dovecot.log | grep -c "Login:" 2>/dev/null || true)
        echo -e "${GREEN}✓ Recent logins: $logins${RESET}"
        
        local disconnects
        disconnects=$(tail -100 /var/log/dovecot.log | grep -c "Disconnected" 2>/dev/null || true)
        echo -e "${BLUE}📤 Disconnects: $disconnects${RESET}"
        
        local errors
        errors=$(tail -100 /var/log/dovecot.log | grep -ic "error\|failed" 2>/dev/null || true)
        if [[ $errors -gt 0 ]]; then
            echo -e "${RED}❌ Recent errors: $errors${RESET}"
        else
            echo -e "${GREEN}✓ No recent errors${RESET}"
        fi
    fi
    
    echo "$dovecot_processes:$imap_connections:$pop3_connections"
}

# ============================================================================
# Security Analysis Functions
# ============================================================================

analyze_mail_security() {
    print_subsection_header "Mail Security Analysis"
    
    local security_issues=()
    local overall_score=100
    
    # Check for open ports
    echo -e "${CYAN}Checking mail service ports...${RESET}"
    local open_ports=()
    
    # Common mail ports
    local mail_ports=("25" "465" "587" "110" "143" "993" "995")
    for port in "${mail_ports[@]}"; do
        if ss -tln | grep -q ":$port "; then
            open_ports+=("$port")
            case "$port" in
                "25") echo -e "${BLUE}📮 SMTP (25): Open${RESET}" ;;
                "465") echo -e "${GREEN}📮 SMTPS (465): Open${RESET}" ;;
                "587") echo -e "${GREEN}📮 Submission (587): Open${RESET}" ;;
                "110") echo -e "${YELLOW}📬 POP3 (110): Open - Consider disabling${RESET}"
                      security_issues+=("POP3 unencrypted port open")
                      overall_score=$((overall_score - 10)) ;;
                "143") echo -e "${YELLOW}📧 IMAP (143): Open - Consider disabling${RESET}"
                      security_issues+=("IMAP unencrypted port open")
                      overall_score=$((overall_score - 10)) ;;
                "993") echo -e "${GREEN}📧 IMAPS (993): Open${RESET}" ;;
                "995") echo -e "${GREEN}📬 POP3S (995): Open${RESET}" ;;
            esac
        fi
    done
    
    # Check for suspicious patterns in mail logs
    echo -e "${CYAN}Scanning for security issues in logs...${RESET}"
    
    if [[ -r "/var/log/exim4/mainlog" ]]; then
        # Check for authentication failures
        local auth_failures
        auth_failures=$(tail -1000 /var/log/exim4/mainlog 2>/dev/null | grep -c "authentication failed" || true)
        auth_failures=$(echo "$auth_failures" | tr -d '\n\r' | grep -o '[0-9]*' | head -1)
        auth_failures=${auth_failures:-0}
        if [[ $auth_failures -gt 10 ]]; then
            echo -e "${RED}🚨 High authentication failures: $auth_failures${RESET}"
            security_issues+=("High authentication failure rate")
            overall_score=$((overall_score - 20))
        elif [[ $auth_failures -gt 5 ]]; then
            echo -e "${YELLOW}⚠️  Some authentication failures: $auth_failures${RESET}"
            security_issues+=("Moderate authentication failures")
            overall_score=$((overall_score - 10))
        else
            echo -e "${GREEN}✓ Low authentication failures: $auth_failures${RESET}"
        fi
        
        # Check for relay attempts
        local relay_attempts
        relay_attempts=$(tail -1000 /var/log/exim4/mainlog 2>/dev/null | grep -c "relay not permitted" || true)
        relay_attempts=$(echo "$relay_attempts" | tr -d '\n\r' | grep -o '[0-9]*' | head -1)
        relay_attempts=${relay_attempts:-0}
        if [[ $relay_attempts -gt 5 ]]; then
            echo -e "${RED}🚨 Relay attempts detected: $relay_attempts${RESET}"
            security_issues+=("Unauthorized relay attempts")
            overall_score=$((overall_score - 25))
        elif [[ $relay_attempts -gt 0 ]]; then
            echo -e "${YELLOW}⚠️  Some relay attempts: $relay_attempts${RESET}"
            security_issues+=("Few relay attempts")
            overall_score=$((overall_score - 5))
        else
            echo -e "${GREEN}✓ No relay attempts${RESET}"
        fi
    fi
    
    # Check fail2ban integration
    if command -v fail2ban-client >/dev/null 2>&1; then
        echo -e "${GREEN}✓ Fail2ban detected${RESET}"
        
        # Check mail-related jails
        local mail_jails=("exim" "dovecot" "postfix")
        for jail in "${mail_jails[@]}"; do
            if fail2ban-client status "$jail" >/dev/null 2>&1; then
                local jail_status
                jail_status=$(fail2ban-client status "$jail" 2>/dev/null | grep "Currently banned" | awk '{print $3}')
                echo -e "${GREEN}✓ Jail '$jail': $jail_status banned IPs${RESET}"
            fi
        done
    else
        echo -e "${YELLOW}⚠️  Fail2ban not detected - consider installing${RESET}"
        security_issues+=("Fail2ban not installed")
        overall_score=$((overall_score - 15))
    fi
    
    echo "$overall_score:${security_issues[*]}:${open_ports[*]}"
}

# ============================================================================
# Main Analysis Function
# ============================================================================

main() {
    print_section_header "Section 02: Mail Services Analysis"
    
    local all_details=""
    local overall_status="PASS"
    local overall_message="Mail services operating normally"
    
    # Service detection
    local services_result
    services_result=$(detect_mail_services)
    local detected_services=$(echo "$services_result" | cut -d: -f1)
    local services_status=$(echo "$services_result" | cut -d: -f2-)
    
    all_details+="=== Detected Services ===\n"
    all_details+="Services: $detected_services\n"
    all_details+="Status: $services_status\n\n"
    
    # Exim analysis (if present)
    if echo "$detected_services" | grep -q "exim"; then
        local exim_config_result
        exim_config_result=$(analyze_exim_configuration)
        local exim_security_score=$(echo "$exim_config_result" | cut -d: -f1)
        local exim_issues=$(echo "$exim_config_result" | cut -d: -f2-)
        
        all_details+="=== Exim Configuration ===\n"
        all_details+="Security Score: $exim_security_score/100\n"
        all_details+="Issues: $exim_issues\n\n"
        
        local exim_perf_result
        exim_perf_result=$(analyze_exim_performance)
        all_details+="=== Exim Performance ===\n"
        all_details+="$exim_perf_result\n\n"
        
        # Clean and validate security score
        exim_security_score=$(echo "$exim_security_score" | grep -o '[0-9]*' | head -1)
        [[ -z "$exim_security_score" ]] && exim_security_score=0
        
        # Check for critical issues
        if [[ $exim_security_score -lt 50 ]]; then
            overall_status="FAIL"
            overall_message="Critical Exim security issues"
        elif [[ $exim_security_score -lt 80 ]]; then
            overall_status="WARN"
            overall_message="Exim security needs attention"
        fi
    fi
    
    # Dovecot analysis (if present)
    if echo "$detected_services" | grep -q "dovecot"; then
        local dovecot_config_result
        dovecot_config_result=$(analyze_dovecot_configuration)
        local dovecot_security_score=$(echo "$dovecot_config_result" | cut -d: -f1)
        local dovecot_issues=$(echo "$dovecot_config_result" | cut -d: -f2-)
        
        all_details+="=== Dovecot Configuration ===\n"
        all_details+="Security Score: $dovecot_security_score/100\n"
        all_details+="Issues: $dovecot_issues\n\n"
        
        local dovecot_perf_result
        dovecot_perf_result=$(analyze_dovecot_performance)
        all_details+="=== Dovecot Performance ===\n"
        all_details+="$dovecot_perf_result\n\n"
        
        # Clean and validate security score
        dovecot_security_score=$(echo "$dovecot_security_score" | grep -o '[0-9]*' | head -1)
        [[ -z "$dovecot_security_score" ]] && dovecot_security_score=0
        
        # Check for critical issues
        if [[ $dovecot_security_score -lt 50 ]] && [[ "$overall_status" != "FAIL" ]]; then
            overall_status="FAIL"
            overall_message="Critical Dovecot security issues"
        elif [[ $dovecot_security_score -lt 80 ]] && [[ "$overall_status" == "PASS" ]]; then
            overall_status="WARN"
            overall_message="Dovecot security needs attention"
        fi
    fi
    
    # Security analysis
    local security_result
    security_result=$(analyze_mail_security)
    local security_score=$(echo "$security_result" | cut -d: -f1)
    local security_issues=$(echo "$security_result" | cut -d: -f2)
    local open_ports=$(echo "$security_result" | cut -d: -f3)
    
    all_details+="=== Security Analysis ===\n"
    all_details+="Security Score: $security_score/100\n"
    all_details+="Issues: $security_issues\n"
    all_details+="Open Ports: $open_ports\n\n"
    
    # Clean and validate security score
    security_score=$(echo "$security_score" | grep -o '[0-9]*' | head -1)
    [[ -z "$security_score" ]] && security_score=0
    
    # Check for overall security issues
    if [[ $security_score -lt 50 ]]; then
        overall_status="FAIL"
        overall_message="Critical mail security issues detected"
    elif [[ $security_score -lt 80 ]] && [[ "$overall_status" == "PASS" ]]; then
        overall_status="WARN"
        overall_message="Mail security needs attention"
    fi
    
    # Display detailed analysis results
    echo -e "\n${BOLD}${CYAN}📊 Detailed Analysis Results${RESET}"
    echo -e "${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"
    echo -e "$all_details"
    
    # Final recommendations with specific details
    print_subsection_header "Mail Services Recommendations"
    
    if [[ "$overall_status" == "FAIL" ]]; then
        echo -e "${RED}🚨 CRITICAL ISSUES DETECTED:${RESET}"
        
        # Show specific mail security issues
        if [[ $security_score -lt 50 ]]; then
            echo -e "${RED}• Mail Security Score: $security_score/100 (CRITICAL)${RESET}"
            if echo "$security_issues" | grep -q "open relay"; then
                echo -e "${RED}• OPEN RELAY DETECTED - Fix immediately:${RESET}"
                echo -e "${RED}  └─ Edit /etc/exim4/exim4.conf.template${RESET}"
                echo -e "${RED}  └─ Remove or restrict relay_from_hosts${RESET}"
                echo -e "${RED}  └─ Restart Exim: sudo systemctl restart exim4${RESET}"
            fi
            if echo "$security_issues" | grep -q "authentication"; then
                echo -e "${RED}• SMTP AUTHENTICATION MISSING:${RESET}"
                echo -e "${RED}  └─ Configure SMTP auth in Exim configuration${RESET}"
                echo -e "${RED}  └─ Require authentication for mail submission${RESET}"
            fi
        fi
        
        # Show specific open ports issues
        if [[ -n "$open_ports" ]]; then
            echo -e "${RED}• Exposed Mail Ports: $open_ports${RESET}"
            echo -e "${RED}  └─ Review firewall rules: sudo ufw status${RESET}"
            echo -e "${RED}  └─ Consider restricting access to specific IPs${RESET}"
        fi
        
        echo -e "${RED}• Check authentication logs: sudo tail -f /var/log/exim4/mainlog${RESET}"
        echo -e "${RED}• Monitor for abuse: sudo exim4 -bp | wc -l${RESET}"
        
    elif [[ "$overall_status" == "WARN" ]]; then
        echo -e "${YELLOW}⚠️  IMPROVEMENTS NEEDED:${RESET}"
        echo -e "${YELLOW}• Mail Security Score: $security_score/100${RESET}"
        if echo "$security_issues" | grep -q "TLS"; then
            echo -e "${YELLOW}• Enable TLS encryption for mail submission${RESET}"
            echo -e "${YELLOW}  └─ Configure tls_on_connect_ports in Exim${RESET}"
        fi
        if echo "$security_issues" | grep -q "rate"; then
            echo -e "${YELLOW}• Add rate limiting to prevent abuse${RESET}"
            echo -e "${YELLOW}  └─ Configure ratelimit ACLs in Exim${RESET}"
        fi
        echo -e "${YELLOW}• Monitor service performance regularly${RESET}"
        echo -e "${YELLOW}• Update to latest versions when available${RESET}"
    else
        echo -e "${GREEN}✅ Mail services are well configured (Score: $security_score/100)${RESET}"
        echo -e "${GREEN}• Continue regular monitoring${RESET}"
        echo -e "${GREEN}• Keep services updated${RESET}"
        echo -e "${GREEN}• Monitor logs: sudo tail -f /var/log/exim4/mainlog${RESET}"
    fi
    
    # Store results
    store_result "$MODULE_NAME" "$overall_status" "$overall_message" "$all_details"
    
    echo -e "\n${GREEN}✅ Mail services analysis completed${RESET}"
    log_info "Mail services analysis completed with status: $overall_status" "$MODULE_NAME"
    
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