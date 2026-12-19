#!/usr/bin/env bash
# AF-TITLE: Enhanced Security
# AF-DESC: Permissions, integrity and advanced hardening
# AF-CATEGORY: security
# AF-ICON: 🔐
# AF-APPLIES: 
# AF-TAGS: security

# ============================================================================
# AF Mail & Security Analyzer - Enhanced Security Audit Module
# ============================================================================
# Additional security checks and audit functionality
# ============================================================================

set -euo pipefail

# Load common library
source "$(dirname "$0")/../lib/common.sh"

# Module identification
readonly MODULE_NAME="13-enhanced-security"
readonly MODULE_TITLE="Enhanced Security Audit"
readonly MODULE_VERSION="1.0"

# Set module context
AF_MODULE="$MODULE_NAME"

# ============================================================================
# Enhanced Security Checks
# ============================================================================

check_ssh_security() {
    print_subsection_header "SSH Security Configuration"
    
    local ssh_config="/etc/ssh/sshd_config"
    local security_score=0
    local max_score=10
    local ssh_issues=()
    
    if [[ ! -f "$ssh_config" ]]; then
        echo -e "${RED}❌ SSH configuration file not found${RESET}"
        return 1
    fi
    
    echo -e "${CYAN}🔐 Analyzing SSH security configuration...${RESET}"
    
    # Check current SSH port
    local current_port
    current_port=$(grep "^Port" "$ssh_config" 2>/dev/null | awk '{print $2}' || echo "22")
    if [[ "$current_port" == "22" ]]; then
        echo -e "${YELLOW}⚠️  SSH running on default port 22${RESET}"
        ssh_issues+=("SSH_DEFAULT_PORT")
        echo -e "${BLUE}  └─ Current SSH port: $current_port (DEFAULT - SECURITY RISK)${RESET}"
        echo -e "${BLUE}  └─ Recommended: Change to non-standard port (e.g., 2222, 2200)${RESET}"
    else
        echo -e "${GREEN}✓ SSH running on non-default port: $current_port${RESET}"
        security_score=$((security_score + 1))
    fi
    
    # Check root login
    if grep -q "^PermitRootLogin no" "$ssh_config" 2>/dev/null; then
        echo -e "${GREEN}✓ Root login disabled${RESET}"
        security_score=$((security_score + 1))
    else
        echo -e "${YELLOW}⚠️  Root login not explicitly disabled${RESET}"
    fi
    
    # Check password authentication
    if grep -q "^PasswordAuthentication no" "$ssh_config" 2>/dev/null; then
        echo -e "${GREEN}✓ Password authentication disabled${RESET}"
        security_score=$((security_score + 1))
    else
        echo -e "${YELLOW}⚠️  Password authentication not disabled${RESET}"
    fi
    
    # Check empty passwords
    if grep -q "^PermitEmptyPasswords no" "$ssh_config" 2>/dev/null; then
        echo -e "${GREEN}✓ Empty passwords prohibited${RESET}"
        security_score=$((security_score + 1))
    else
        echo -e "${YELLOW}⚠️  Empty passwords not explicitly prohibited${RESET}"
    fi
    
    # Check X11 forwarding
    if grep -q "^X11Forwarding no" "$ssh_config" 2>/dev/null; then
        echo -e "${GREEN}✓ X11 forwarding disabled${RESET}"
        security_score=$((security_score + 1))
    else
        echo -e "${YELLOW}⚠️  X11 forwarding not disabled${RESET}"
    fi
    
    # Check protocol version
    if grep -q "^Protocol 2" "$ssh_config" 2>/dev/null; then
        echo -e "${GREEN}✓ SSH Protocol 2 enforced${RESET}"
        security_score=$((security_score + 1))
    else
        echo -e "${YELLOW}⚠️  SSH Protocol 2 not explicitly set${RESET}"
    fi
    
    # Check max auth tries
    if grep -q "^MaxAuthTries [1-3]" "$ssh_config" 2>/dev/null; then
        echo -e "${GREEN}✓ Max auth tries limited${RESET}"
        security_score=$((security_score + 1))
    else
        echo -e "${YELLOW}⚠️  Max auth tries not limited${RESET}"
    fi
    
    # Check client alive settings
    if grep -q "^ClientAliveInterval" "$ssh_config" 2>/dev/null; then
        echo -e "${GREEN}✓ Client alive interval configured${RESET}"
        security_score=$((security_score + 1))
    else
        echo -e "${YELLOW}⚠️  Client alive interval not configured${RESET}"
    fi
    
    # Check allowed users/groups
    if grep -q "^AllowUsers\|^AllowGroups" "$ssh_config" 2>/dev/null; then
        echo -e "${GREEN}✓ User/group restrictions configured${RESET}"
        security_score=$((security_score + 1))
    else
        echo -e "${YELLOW}⚠️  No user/group restrictions configured${RESET}"
        ssh_issues+=("SSH_NO_USER_RESTRICTIONS")
    fi
    
    # Check fail2ban protection for SSH
    if systemctl is-active --quiet fail2ban 2>/dev/null; then
        if fail2ban-client status sshd >/dev/null 2>&1; then
            echo -e "${GREEN}✓ SSH protected by fail2ban${RESET}"
            security_score=$((security_score + 1))
        else
            echo -e "${YELLOW}⚠️  SSH not protected by fail2ban${RESET}"
            ssh_issues+=("SSH_NO_FAIL2BAN")
        fi
    else
        echo -e "${YELLOW}⚠️  Fail2ban not active${RESET}"
        ssh_issues+=("SSH_NO_FAIL2BAN")
    fi
    
    echo -e "${CYAN}📊 SSH Security Score: $security_score/$max_score${RESET}"
    
    # Provide specific SSH hardening recommendations
    if [[ ${#ssh_issues[@]} -gt 0 ]]; then
        echo -e "\n${BOLD}${YELLOW}🔧 SSH Security Recommendations:${RESET}"
        
        for issue in "${ssh_issues[@]}"; do
            case "$issue" in
                "SSH_DEFAULT_PORT")
                    echo -e "${YELLOW}🔹 CHANGE SSH PORT (High Priority):${RESET}"
                    echo -e "${BLUE}   1. Edit SSH config: sudo nano /etc/ssh/sshd_config${RESET}"
                    echo -e "${BLUE}   2. Change 'Port 22' to 'Port 2222' (or another port)${RESET}"
                    echo -e "${BLUE}   3. Update firewall: sudo ufw allow 2222${RESET}"
                    echo -e "${BLUE}   4. Restart SSH: sudo systemctl restart sshd${RESET}"
                    echo -e "${BLUE}   5. Test new port: ssh -p 2222 user@server${RESET}"
                    echo -e "${BLUE}   6. Remove old rule: sudo ufw delete allow 22${RESET}"
                    echo -e "${RED}   ⚠️  WARNING: Test new port before removing old firewall rule!${RESET}"
                    ;;
                "SSH_NO_USER_RESTRICTIONS")
                    echo -e "${YELLOW}🔹 RESTRICT SSH USERS:${RESET}"
                    echo -e "${BLUE}   Add to /etc/ssh/sshd_config: AllowUsers your-username${RESET}"
                    echo -e "${BLUE}   Or add: AllowGroups ssh-users${RESET}"
                    ;;
                "SSH_NO_FAIL2BAN")
                    echo -e "${YELLOW}🔹 INSTALL FAIL2BAN PROTECTION:${RESET}"
                    echo -e "${BLUE}   1. Install: sudo apt install fail2ban${RESET}"
                    echo -e "${BLUE}   2. Enable SSH jail: sudo systemctl enable fail2ban${RESET}"
                    echo -e "${BLUE}   3. Start service: sudo systemctl start fail2ban${RESET}"
                    ;;
            esac
            echo
        done
        
        echo -e "${BOLD}${CYAN}📍 SSH Configuration Locations:${RESET}"
        echo -e "${BLUE}• Main config: /etc/ssh/sshd_config${RESET}"
        echo -e "${BLUE}• Service control: sudo systemctl restart sshd${RESET}"
        echo -e "${BLUE}• Firewall rules: sudo ufw status numbered${RESET}"
        echo -e "${BLUE}• Check connections: sudo ss -tuln | grep :22${RESET}"
        echo -e "${BLUE}• View logs: sudo tail -f /var/log/auth.log${RESET}"
        
        return 1
    else
        echo -e "${GREEN}✅ SSH security configuration is excellent${RESET}"
        return 0
    fi
}

check_file_permissions() {
    print_subsection_header "Critical File Permissions"
    
    local issues_found=0
    
    echo -e "${CYAN}🔒 Checking critical file permissions...${RESET}"
    
    # Check /etc/passwd
    local passwd_perms=$(stat -c "%a" /etc/passwd 2>/dev/null || echo "unknown")
    if [[ "$passwd_perms" == "644" ]]; then
        echo -e "${GREEN}✓ /etc/passwd permissions correct (644)${RESET}"
    else
        echo -e "${RED}❌ /etc/passwd permissions incorrect: $passwd_perms${RESET}"
        issues_found=$((issues_found + 1))
    fi
    
    # Check /etc/shadow
    local shadow_perms=$(stat -c "%a" /etc/shadow 2>/dev/null || echo "unknown")
    if [[ "$shadow_perms" == "640" || "$shadow_perms" == "600" ]]; then
        echo -e "${GREEN}✓ /etc/shadow permissions secure ($shadow_perms)${RESET}"
    else
        echo -e "${RED}❌ /etc/shadow permissions insecure: $shadow_perms${RESET}"
        issues_found=$((issues_found + 1))
    fi
    
    # Check /etc/gshadow
    if [[ -f /etc/gshadow ]]; then
        local gshadow_perms=$(stat -c "%a" /etc/gshadow 2>/dev/null || echo "unknown")
        if [[ "$gshadow_perms" == "640" || "$gshadow_perms" == "600" ]]; then
            echo -e "${GREEN}✓ /etc/gshadow permissions secure ($gshadow_perms)${RESET}"
        else
            echo -e "${RED}❌ /etc/gshadow permissions insecure: $gshadow_perms${RESET}"
            issues_found=$((issues_found + 1))
        fi
    fi
    
    # Check SSH keys directory
    if [[ -d /etc/ssh ]]; then
        local ssh_dir_perms=$(stat -c "%a" /etc/ssh 2>/dev/null || echo "unknown")
        echo -e "${BLUE}ℹ️  SSH directory permissions: $ssh_dir_perms${RESET}"
        
        # Check for private keys
        local private_keys=$(find /etc/ssh -name "*_key" -type f 2>/dev/null)
        for key in $private_keys; do
            local key_perms=$(stat -c "%a" "$key" 2>/dev/null || echo "unknown")
            if [[ "$key_perms" == "600" ]]; then
                echo -e "${GREEN}✓ $(basename "$key") permissions secure (600)${RESET}"
            else
                echo -e "${RED}❌ $(basename "$key") permissions insecure: $key_perms${RESET}"
                issues_found=$((issues_found + 1))
            fi
        done
    fi
    
    if [[ $issues_found -eq 0 ]]; then
        echo -e "${GREEN}✅ All critical file permissions are secure${RESET}"
        return 0
    else
        echo -e "${RED}🚨 Found $issues_found permission issues${RESET}"
        return 1
    fi
}

check_network_services() {
    print_subsection_header "Network Services Analysis"
    
    local suspicious_ports=0
    local total_ports=0
    
    echo -e "${CYAN}🌐 Analyzing listening network services...${RESET}"
    
    # Get listening ports
    local listening_ports=$(netstat -tlnp 2>/dev/null | grep LISTEN || ss -tlnp 2>/dev/null | grep LISTEN || echo "")
    
    if [[ -z "$listening_ports" ]]; then
        echo -e "${YELLOW}⚠️  Could not retrieve listening ports${RESET}"
        return 1
    fi
    
    echo -e "${DIM}Listening services:${RESET}"
    
    # Analyze each listening port
    while IFS= read -r line; do
        [[ -n "$line" ]] || continue
        total_ports=$((total_ports + 1))
        
        local port=$(echo "$line" | awk '{print $4}' | sed 's/.*://')
        local service=$(echo "$line" | awk '{print $NF}' | cut -d'/' -f2)
        
        case "$port" in
            22) echo -e "${GREEN}✓ SSH ($port) - $service${RESET}" ;;
            25) echo -e "${BLUE}ℹ️  SMTP ($port) - $service${RESET}" ;;
            53) echo -e "${BLUE}ℹ️  DNS ($port) - $service${RESET}" ;;
            80) echo -e "${BLUE}ℹ️  HTTP ($port) - $service${RESET}" ;;
            110) echo -e "${BLUE}ℹ️  POP3 ($port) - $service${RESET}" ;;
            143) echo -e "${BLUE}ℹ️  IMAP ($port) - $service${RESET}" ;;
            443) echo -e "${GREEN}✓ HTTPS ($port) - $service${RESET}" ;;
            465) echo -e "${BLUE}ℹ️  SMTPS ($port) - $service${RESET}" ;;
            587) echo -e "${BLUE}ℹ️  SMTP Submission ($port) - $service${RESET}" ;;
            993) echo -e "${GREEN}✓ IMAPS ($port) - $service${RESET}" ;;
            995) echo -e "${GREEN}✓ POP3S ($port) - $service${RESET}" ;;
            *) 
                echo -e "${YELLOW}⚠️  Unusual port ($port) - $service${RESET}"
                suspicious_ports=$((suspicious_ports + 1))
                ;;
        esac
    done <<< "$listening_ports"
    
    echo
    echo -e "${BOLD}Network Services Summary:${RESET}"
    echo -e "${BLUE}• Total listening services: $total_ports${RESET}"
    echo -e "${YELLOW}• Unusual ports: $suspicious_ports${RESET}"
    
    if [[ $suspicious_ports -eq 0 ]]; then
        echo -e "${GREEN}✅ All network services appear normal${RESET}"
        return 0
    else
        echo -e "${YELLOW}⚠️  Review unusual network services${RESET}"
        return 1
    fi
}

check_system_integrity() {
    print_subsection_header "System Integrity Checks"
    
    local integrity_issues=0
    
    echo -e "${CYAN}🔍 Performing system integrity checks...${RESET}"
    
    # Check for SUID/SGID files in unusual locations
    echo -e "${DIM}Checking for unusual SUID/SGID files...${RESET}"
    local unusual_suid=$(find /tmp /var/tmp /dev/shm -type f \( -perm -4000 -o -perm -2000 \) 2>/dev/null | wc -l)
    
    if [[ $unusual_suid -eq 0 ]]; then
        echo -e "${GREEN}✓ No unusual SUID/SGID files in temp directories${RESET}"
    else
        echo -e "${RED}❌ Found $unusual_suid SUID/SGID files in temp directories${RESET}"
        integrity_issues=$((integrity_issues + 1))
    fi
    
    # Check for world-writable directories
    echo -e "${DIM}Checking for world-writable directories...${RESET}"
    local world_writable=$(find / -maxdepth 3 -type d -perm -002 2>/dev/null | grep -v "/tmp\|/var/tmp\|/dev/shm\|/proc\|/sys" | wc -l)
    
    if [[ $world_writable -eq 0 ]]; then
        echo -e "${GREEN}✓ No unusual world-writable directories${RESET}"
    else
        echo -e "${YELLOW}⚠️  Found $world_writable world-writable directories${RESET}"
        integrity_issues=$((integrity_issues + 1))
    fi
    
    # Check for empty password accounts
    echo -e "${DIM}Checking for accounts with empty passwords...${RESET}"
    local empty_passwords=$(awk -F: '($2 == "") {print $1}' /etc/shadow 2>/dev/null | wc -l)
    
    if [[ $empty_passwords -eq 0 ]]; then
        echo -e "${GREEN}✓ No accounts with empty passwords${RESET}"
    else
        echo -e "${RED}❌ Found $empty_passwords accounts with empty passwords${RESET}"
        integrity_issues=$((integrity_issues + 1))
    fi
    
    # Check system accounts with shells
    echo -e "${DIM}Checking system accounts with login shells...${RESET}"
    local system_shells=$(awk -F: '($3 < 1000 && $7 != "/bin/false" && $7 != "/usr/sbin/nologin" && $7 != "" && $1 != "root") {print $1}' /etc/passwd 2>/dev/null | wc -l)
    
    if [[ $system_shells -eq 0 ]]; then
        echo -e "${GREEN}✓ No system accounts with login shells${RESET}"
    else
        echo -e "${YELLOW}⚠️  Found $system_shells system accounts with login shells${RESET}"
        integrity_issues=$((integrity_issues + 1))
    fi
    
    if [[ $integrity_issues -eq 0 ]]; then
        echo -e "${GREEN}✅ System integrity checks passed${RESET}"
        return 0
    else
        echo -e "${YELLOW}⚠️  Found $integrity_issues potential integrity issues${RESET}"
        return 1
    fi
}

# ============================================================================
# Main Function
# ============================================================================

main() {
    print_section_header "$MODULE_TITLE" "13"
    
    log_info "Starting enhanced security audit"
    
    local overall_status="PASS"
    local overall_message="Enhanced security audit completed"
    local all_details=""
    local checks_failed=0
    
    echo -e "${CYAN}🛡️  Performing enhanced security audit...${RESET}"
    echo
    
    # SSH Security Check
    if ! check_ssh_security; then
        checks_failed=$((checks_failed + 1))
        all_details+="SSH security needs improvement\n"
    else
        all_details+="SSH security configuration is good\n"
    fi
    echo
    
    # File Permissions Check
    if ! check_file_permissions; then
        checks_failed=$((checks_failed + 1))
        all_details+="Critical file permission issues found\n"
    else
        all_details+="Critical file permissions are secure\n"
    fi
    echo
    
    # Network Services Check
    if ! check_network_services; then
        all_details+="Some unusual network services detected\n"
    else
        all_details+="Network services appear normal\n"
    fi
    echo
    
    # System Integrity Check
    if ! check_system_integrity; then
        checks_failed=$((checks_failed + 1))
        all_details+="System integrity issues detected\n"
    else
        all_details+="System integrity checks passed\n"
    fi
    
    # Display detailed analysis results
    echo -e "\n${BOLD}${CYAN}📊 Detailed Security Analysis Results${RESET}"
    echo -e "${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"
    echo -e "$all_details"
    
    # Determine overall status and provide specific recommendations
    if [[ $checks_failed -ge 2 ]]; then
        overall_status="FAIL"
        overall_message="Multiple security issues detected"
        echo -e "${RED}🚨 CRITICAL SECURITY ISSUES DETECTED${RESET}"
        echo -e "${RED}• $checks_failed security categories need immediate attention${RESET}"
        echo -e "${RED}• Priority 1: Fix SSH configuration issues${RESET}"
        echo -e "${RED}• Priority 2: Review file permissions${RESET}"
        echo -e "${RED}• Priority 3: Check system integrity${RESET}"
        
    elif [[ $checks_failed -eq 1 ]]; then
        overall_status="WARN"
        overall_message="Some security issues detected"
        echo -e "${YELLOW}⚠️  SECURITY IMPROVEMENTS NEEDED${RESET}"
        echo -e "${YELLOW}• 1 security category needs attention${RESET}"
        echo -e "${YELLOW}• Review recommendations above${RESET}"
        echo -e "${YELLOW}• Schedule regular security audits${RESET}"
        
    else
        echo -e "${GREEN}✅ ENHANCED SECURITY AUDIT PASSED${RESET}"
        echo -e "${GREEN}• All security checks completed successfully${RESET}"
        echo -e "${GREEN}• System security posture is good${RESET}"
        echo -e "${GREEN}• Continue regular monitoring${RESET}"
    fi
    
    echo -e "\n${BOLD}${CYAN}🔧 General Security Maintenance:${RESET}"
    echo -e "${BLUE}• Update system: sudo apt update && sudo apt upgrade${RESET}"
    echo -e "${BLUE}• Check logs: sudo tail -f /var/log/auth.log${RESET}"
    echo -e "${BLUE}• Monitor processes: sudo ps aux | grep -v grep${RESET}"
    echo -e "${BLUE}• Check network: sudo ss -tuln${RESET}"
    
    # Store results
    store_result "$MODULE_NAME" "$overall_status" "$overall_message" "$all_details"
    
    log_info "Enhanced security audit completed with status: $overall_status"
    
    return 0
}

# Execute main function
main "$@"

# Cleanup
cleanup