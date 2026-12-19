#!/usr/bin/env bash
# AF-TITLE: SSH Security
# AF-DESC: sshd configuration scoring
# AF-CATEGORY: security
# AF-ICON: 🔑
# AF-APPLIES: sshd
# AF-TAGS: security,quick

# ============================================================================
# AF Mail & Security Analyzer - SSH Security Configuration Module
# ============================================================================
# Dedicated SSH security analysis and hardening recommendations
# ============================================================================

set -uo pipefail

# Load common library
source "$(dirname "$0")/../lib/common.sh"

# Module identification
readonly MODULE_NAME="15-ssh-security"
readonly MODULE_TITLE="SSH Security Configuration Analysis"
readonly MODULE_VERSION="1.0"

# Set module context
AF_MODULE="$MODULE_NAME"

# ============================================================================
# SSH Configuration Analysis
# ============================================================================

analyze_ssh_configuration() {
    print_subsection_header "SSH Configuration File Analysis"
    
    local ssh_config="/etc/ssh/sshd_config"
    
    if [[ ! -f "$ssh_config" ]]; then
        echo -e "${RED}❌ SSH configuration file not found: $ssh_config${RESET}"
        return 1
    fi
    
    echo -e "${GREEN}✓ SSH configuration found: $ssh_config${RESET}"
    echo -e "${BLUE}📄 Configuration file details:${RESET}"
    echo -e "${BLUE}   └─ Size: $(stat -c%s "$ssh_config") bytes${RESET}"
    echo -e "${BLUE}   └─ Modified: $(stat -c%y "$ssh_config")${RESET}"
    echo -e "${BLUE}   └─ Permissions: $(stat -c%a "$ssh_config")${RESET}"
    
    # Display current critical settings
    echo -e "\n${CYAN}🔍 Current SSH Security Settings:${RESET}"
    
    local current_port
    current_port=$(grep "^Port" "$ssh_config" 2>/dev/null | awk '{print $2}' || echo "22 (default)")
    echo -e "${BLUE}• SSH Port: $current_port${RESET}"
    
    local root_login
    root_login=$(grep "^PermitRootLogin" "$ssh_config" 2>/dev/null | awk '{print $2}' || echo "yes (default)")
    echo -e "${BLUE}• Root Login: $root_login${RESET}"
    
    local password_auth
    password_auth=$(grep "^PasswordAuthentication" "$ssh_config" 2>/dev/null | awk '{print $2}' || echo "yes (default)")
    echo -e "${BLUE}• Password Auth: $password_auth${RESET}"
    
    local pubkey_auth
    pubkey_auth=$(grep "^PubkeyAuthentication" "$ssh_config" 2>/dev/null | awk '{print $2}' || echo "yes (default)")
    echo -e "${BLUE}• Public Key Auth: $pubkey_auth${RESET}"
    
    local max_auth_tries
    max_auth_tries=$(grep "^MaxAuthTries" "$ssh_config" 2>/dev/null | awk '{print $2}' || echo "6 (default)")
    echo -e "${BLUE}• Max Auth Tries: $max_auth_tries${RESET}"
    
    echo
}

analyze_ssh_port_security() {
    print_subsection_header "SSH Port Security Analysis"
    
    local ssh_config="/etc/ssh/sshd_config"
    local current_port
    current_port=$(grep "^Port" "$ssh_config" 2>/dev/null | awk '{print $2}' || echo "22")
    
    echo -e "${CYAN}🔍 Analyzing SSH port configuration...${RESET}"
    echo -e "${BLUE}Current SSH port: $current_port${RESET}"
    
    # Check if running on default port
    if [[ "$current_port" == "22" ]]; then
        echo -e "${RED}🚨 SECURITY RISK: SSH running on default port 22${RESET}"
        echo -e "${RED}   └─ Default port is commonly targeted by attackers${RESET}"
        echo -e "${RED}   └─ Changing port significantly reduces automated attacks${RESET}"
        
        # Check current connections on port 22
        local active_connections
        active_connections=$(ss -tuln 2>/dev/null | grep ":22 " | wc -l || echo "0")
        echo -e "${BLUE}   └─ Active connections on port 22: $active_connections${RESET}"
        
        return 1
    else
        echo -e "${GREEN}✓ SSH running on non-default port: $current_port${RESET}"
        echo -e "${GREEN}   └─ Good security practice${RESET}"
        
        # Verify the port is actually listening
        if ss -tuln 2>/dev/null | grep -q ":$current_port "; then
            echo -e "${GREEN}   └─ Port $current_port is actively listening${RESET}"
        else
            echo -e "${YELLOW}   └─ Warning: Port $current_port not found in listening ports${RESET}"
        fi
        
        return 0
    fi
}

provide_ssh_port_change_guide() {
    print_subsection_header "SSH Port Change Guide"
    
    local ssh_config="/etc/ssh/sshd_config"
    local current_port
    current_port=$(grep "^Port" "$ssh_config" 2>/dev/null | awk '{print $2}' || echo "22")
    
    echo -e "${BOLD}${CYAN}📋 Step-by-Step SSH Port Change Guide${RESET}"
    echo -e "${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"
    
    echo -e "${YELLOW}⚠️  IMPORTANT: Follow these steps carefully to avoid being locked out!${RESET}"
    echo
    
    echo -e "${BOLD}${WHITE}STEP 1: Choose a new port${RESET}"
    echo -e "${BLUE}• Recommended ports: 2222, 2200, 9922, 49152-65535${RESET}"
    echo -e "${BLUE}• Avoid common ports: 80, 443, 21, 25, 53, etc.${RESET}"
    echo -e "${BLUE}• Check if port is free: sudo netstat -tuln | grep :2222${RESET}"
    echo
    
    echo -e "${BOLD}${WHITE}STEP 2: Backup current configuration${RESET}"
    echo -e "${GREEN}sudo cp /etc/ssh/sshd_config /etc/ssh/sshd_config.backup${RESET}"
    echo -e "${BLUE}• Always backup before making changes${RESET}"
    echo
    
    echo -e "${BOLD}${WHITE}STEP 3: Edit SSH configuration${RESET}"
    echo -e "${GREEN}sudo nano /etc/ssh/sshd_config${RESET}"
    echo -e "${BLUE}• Find line: Port $current_port${RESET}"
    echo -e "${BLUE}• Change to: Port 2222 (or your chosen port)${RESET}"
    echo -e "${BLUE}• Save and exit (Ctrl+X, Y, Enter)${RESET}"
    echo
    
    echo -e "${BOLD}${WHITE}STEP 4: Update firewall BEFORE restarting SSH${RESET}"
    echo -e "${GREEN}sudo ufw allow 2222/tcp comment 'SSH new port'${RESET}"
    echo -e "${RED}⚠️  DO NOT remove old port rule yet!${RESET}"
    echo -e "${BLUE}• Verify rule added: sudo ufw status numbered${RESET}"
    echo
    
    echo -e "${BOLD}${WHITE}STEP 5: Test configuration${RESET}"
    echo -e "${GREEN}sudo sshd -t${RESET}"
    echo -e "${BLUE}• This checks for syntax errors${RESET}"
    echo -e "${BLUE}• Fix any errors before proceeding${RESET}"
    echo
    
    echo -e "${BOLD}${WHITE}STEP 6: Restart SSH service${RESET}"
    echo -e "${GREEN}sudo systemctl restart sshd${RESET}"
    echo -e "${BLUE}• Service should restart without errors${RESET}"
    echo -e "${BLUE}• Check status: sudo systemctl status sshd${RESET}"
    echo
    
    echo -e "${BOLD}${WHITE}STEP 7: Test new port (CRITICAL!)${RESET}"
    echo -e "${GREEN}ssh -p 2222 $(whoami)@$(hostname -I | awk '{print $1}')${RESET}"
    echo -e "${RED}⚠️  Test from ANOTHER terminal session${RESET}"
    echo -e "${RED}⚠️  Keep current session open as backup${RESET}"
    echo
    
    echo -e "${BOLD}${WHITE}STEP 8: Remove old firewall rule (only after testing)${RESET}"
    echo -e "${GREEN}sudo ufw delete allow 22/tcp${RESET}"
    echo -e "${BLUE}• Only do this after confirming new port works${RESET}"
    echo
    
    echo -e "${BOLD}${RED}🚨 EMERGENCY RECOVERY:${RESET}"
    echo -e "${RED}If locked out:${RESET}"
    echo -e "${RED}• Use console access (if available)${RESET}"
    echo -e "${RED}• Restore backup: sudo cp /etc/ssh/sshd_config.backup /etc/ssh/sshd_config${RESET}"
    echo -e "${RED}• Restart SSH: sudo systemctl restart sshd${RESET}"
    echo
    
    echo -e "${BOLD}${GREEN}✅ POST-CHANGE VERIFICATION:${RESET}"
    echo -e "${GREEN}• Check listening ports: sudo ss -tuln | grep ssh${RESET}"
    echo -e "${GREEN}• Check logs: sudo tail -f /var/log/auth.log${RESET}"
    echo -e "${GREEN}• Update any SSH client configurations${RESET}"
    echo -e "${GREEN}• Update any automated scripts${RESET}"
    echo
}

analyze_ssh_authentication() {
    print_subsection_header "SSH Authentication Security"
    
    local ssh_config="/etc/ssh/sshd_config"
    local auth_score=0
    local max_auth_score=5
    local auth_issues=()
    
    echo -e "${CYAN}🔐 Analyzing authentication methods...${RESET}"
    
    # Check public key authentication
    if grep -q "^PubkeyAuthentication yes" "$ssh_config" 2>/dev/null; then
        echo -e "${GREEN}✓ Public key authentication enabled${RESET}"
        auth_score=$((auth_score + 1))
    else
        echo -e "${YELLOW}⚠️  Public key authentication not explicitly enabled${RESET}"
        auth_issues+=("PUBKEY_NOT_ENABLED")
    fi
    
    # Check password authentication
    if grep -q "^PasswordAuthentication no" "$ssh_config" 2>/dev/null; then
        echo -e "${GREEN}✓ Password authentication disabled${RESET}"
        auth_score=$((auth_score + 1))
    else
        echo -e "${RED}❌ Password authentication not disabled${RESET}"
        auth_issues+=("PASSWORD_AUTH_ENABLED")
    fi
    
    # Check empty passwords
    if grep -q "^PermitEmptyPasswords no" "$ssh_config" 2>/dev/null; then
        echo -e "${GREEN}✓ Empty passwords prohibited${RESET}"
        auth_score=$((auth_score + 1))
    else
        echo -e "${RED}❌ Empty passwords not explicitly prohibited${RESET}"
        auth_issues+=("EMPTY_PASSWORDS_ALLOWED")
    fi
    
    # Check root login
    if grep -q "^PermitRootLogin no" "$ssh_config" 2>/dev/null; then
        echo -e "${GREEN}✓ Root login disabled${RESET}"
        auth_score=$((auth_score + 1))
    else
        echo -e "${RED}❌ Root login not disabled${RESET}"
        auth_issues+=("ROOT_LOGIN_ENABLED")
    fi
    
    # Check max auth tries
    local max_tries
    max_tries=$(grep "^MaxAuthTries" "$ssh_config" 2>/dev/null | awk '{print $2}' || echo "6")
    if [[ $max_tries -le 3 ]]; then
        echo -e "${GREEN}✓ Max auth tries limited to $max_tries${RESET}"
        auth_score=$((auth_score + 1))
    else
        echo -e "${YELLOW}⚠️  Max auth tries set to $max_tries (consider reducing)${RESET}"
        auth_issues+=("HIGH_MAX_AUTH_TRIES")
    fi
    
    echo -e "${CYAN}📊 Authentication Security Score: $auth_score/$max_auth_score${RESET}"
    
    # Provide specific authentication recommendations
    if [[ ${#auth_issues[@]} -gt 0 ]]; then
        echo -e "\n${BOLD}${YELLOW}🔧 Authentication Security Fixes:${RESET}"
        
        for issue in "${auth_issues[@]}"; do
            case "$issue" in
                "PASSWORD_AUTH_ENABLED")
                    echo -e "${RED}🔹 DISABLE PASSWORD AUTHENTICATION (High Priority):${RESET}"
                    echo -e "${BLUE}   Add to /etc/ssh/sshd_config: PasswordAuthentication no${RESET}"
                    echo -e "${BLUE}   ⚠️  Ensure SSH keys are set up first!${RESET}"
                    ;;
                "ROOT_LOGIN_ENABLED")
                    echo -e "${RED}🔹 DISABLE ROOT LOGIN (High Priority):${RESET}"
                    echo -e "${BLUE}   Add to /etc/ssh/sshd_config: PermitRootLogin no${RESET}"
                    echo -e "${BLUE}   Create sudo user: sudo adduser username sudo${RESET}"
                    ;;
                "EMPTY_PASSWORDS_ALLOWED")
                    echo -e "${RED}🔹 PROHIBIT EMPTY PASSWORDS:${RESET}"
                    echo -e "${BLUE}   Add to /etc/ssh/sshd_config: PermitEmptyPasswords no${RESET}"
                    ;;
                "HIGH_MAX_AUTH_TRIES")
                    echo -e "${YELLOW}🔹 REDUCE MAX AUTH TRIES:${RESET}"
                    echo -e "${BLUE}   Add to /etc/ssh/sshd_config: MaxAuthTries 3${RESET}"
                    ;;
                "PUBKEY_NOT_ENABLED")
                    echo -e "${YELLOW}🔹 ENABLE PUBLIC KEY AUTHENTICATION:${RESET}"
                    echo -e "${BLUE}   Add to /etc/ssh/sshd_config: PubkeyAuthentication yes${RESET}"
                    ;;
            esac
            echo
        done
        
        return 1
    else
        echo -e "${GREEN}✅ SSH authentication security is excellent${RESET}"
        return 0
    fi
}

check_ssh_keys() {
    print_subsection_header "SSH Key Analysis"
    
    echo -e "${CYAN}🔑 Checking SSH key configurations...${RESET}"
    
    # Check authorized_keys for current user
    local auth_keys_file="$HOME/.ssh/authorized_keys"
    if [[ -f "$auth_keys_file" ]]; then
        local key_count
        key_count=$(grep -c "^ssh-" "$auth_keys_file" 2>/dev/null || true)
        echo -e "${GREEN}✓ Authorized keys file found${RESET}"
        echo -e "${BLUE}   └─ Location: $auth_keys_file${RESET}"
        echo -e "${BLUE}   └─ Number of keys: $key_count${RESET}"
        echo -e "${BLUE}   └─ Permissions: $(stat -c%a "$auth_keys_file" 2>/dev/null || echo "unknown")${RESET}"
        
        # Check key types
        if [[ $key_count -gt 0 ]]; then
            echo -e "${BLUE}   └─ Key types:${RESET}"
            grep "^ssh-" "$auth_keys_file" 2>/dev/null | while read -r key; do
                local key_type
                key_type=$(echo "$key" | awk '{print $1}')
                local key_comment
                key_comment=$(echo "$key" | awk '{print $3}' | cut -c1-30)
                echo -e "${BLUE}      • $key_type ${key_comment:+($key_comment)}${RESET}"
            done
        fi
    else
        echo -e "${YELLOW}⚠️  No authorized_keys file found for current user${RESET}"
        echo -e "${BLUE}   └─ To set up SSH keys:${RESET}"
        echo -e "${BLUE}      1. Generate key: ssh-keygen -t ed25519${RESET}"
        echo -e "${BLUE}      2. Copy to server: ssh-copy-id user@server${RESET}"
    fi
    
    # Check SSH host keys
    echo -e "\n${CYAN}🏠 Checking SSH host keys...${RESET}"
    local host_key_dir="/etc/ssh"
    if [[ -d "$host_key_dir" ]]; then
        local host_keys
        host_keys=$(find "$host_key_dir" -name "ssh_host_*_key" 2>/dev/null)
        if [[ -n "$host_keys" ]]; then
            echo -e "${GREEN}✓ SSH host keys found:${RESET}"
            while read -r key_file; do
                if [[ -f "$key_file" ]]; then
                    local key_type
                    key_type=$(basename "$key_file" | sed 's/ssh_host_//;s/_key//')
                    local key_perms
                    key_perms=$(stat -c%a "$key_file" 2>/dev/null || echo "unknown")
                    echo -e "${BLUE}   └─ $key_type key (permissions: $key_perms)${RESET}"
                fi
            done <<< "$host_keys"
        else
            echo -e "${RED}❌ No SSH host keys found${RESET}"
        fi
    fi
}

# ============================================================================
# Main Function
# ============================================================================

main() {
    print_section_header "$MODULE_TITLE" "15"
    
    log_info "Starting SSH security analysis"
    
    local overall_status="PASS"
    local overall_message="SSH security analysis completed"
    local all_details=""
    local issues_found=0
    
    echo -e "${CYAN}🔐 Performing comprehensive SSH security analysis...${RESET}"
    echo
    
    # Analyze SSH configuration
    if analyze_ssh_configuration; then
        all_details+="SSH configuration file is accessible\n"
    else
        issues_found=$((issues_found + 1))
        all_details+="SSH configuration file issues\n"
    fi
    echo
    
    # Analyze SSH port security
    if analyze_ssh_port_security; then
        all_details+="SSH port security is good (non-default port)\n"
    else
        issues_found=$((issues_found + 1))
        all_details+="SSH port security issues (default port 22)\n"
        
        # Provide port change guide if needed
        provide_ssh_port_change_guide
        echo
    fi
    
    # Analyze authentication methods
    if analyze_ssh_authentication; then
        all_details+="SSH authentication security is excellent\n"
    else
        issues_found=$((issues_found + 1))
        all_details+="SSH authentication security needs improvement\n"
    fi
    echo
    
    # Check SSH keys (this function doesn't return error codes)
    check_ssh_keys || true  # Don't let this fail the script
    all_details+="SSH key analysis completed\n"
    echo
    
    # Determine overall status
    if [[ $issues_found -ge 2 ]]; then
        overall_status="FAIL"
        overall_message="Multiple SSH security issues detected"
        echo -e "${RED}🚨 SSH SECURITY NEEDS IMMEDIATE ATTENTION${RESET}"
        echo -e "${RED}• $issues_found critical SSH security issues found${RESET}"
        echo -e "${RED}• Follow the recommendations above to secure SSH${RESET}"
        
    elif [[ $issues_found -eq 1 ]]; then
        overall_status="WARN"
        overall_message="SSH security improvements needed"
        echo -e "${YELLOW}⚠️  SSH SECURITY IMPROVEMENTS RECOMMENDED${RESET}"
        echo -e "${YELLOW}• 1 SSH security issue found${RESET}"
        echo -e "${YELLOW}• Address the recommendations above${RESET}"
        
    else
        echo -e "${GREEN}✅ SSH SECURITY CONFIGURATION IS EXCELLENT${RESET}"
        echo -e "${GREEN}• All SSH security checks passed${RESET}"
        echo -e "${GREEN}• Continue monitoring SSH access logs${RESET}"
    fi
    
    # Display detailed analysis results
    echo -e "\n${BOLD}${CYAN}📊 SSH Security Analysis Summary${RESET}"
    echo -e "${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"
    echo -e "$all_details"
    
    echo -e "${BOLD}${CYAN}🔧 Ongoing SSH Security Maintenance:${RESET}"
    echo -e "${BLUE}• Monitor SSH logs: sudo tail -f /var/log/auth.log${RESET}"
    echo -e "${BLUE}• Check active sessions: who${RESET}"
    echo -e "${BLUE}• Review failed logins: sudo grep 'Failed password' /var/log/auth.log${RESET}"
    echo -e "${BLUE}• Update SSH regularly: sudo apt update && sudo apt upgrade openssh-server${RESET}"
    
    # Store results
    store_result "$MODULE_NAME" "$overall_status" "$overall_message" "$all_details"
    
    log_info "SSH security analysis completed with status: $overall_status"
    
    return 0
}

# ============================================================================
# Cleanup function
# ============================================================================

cleanup() {
    log_info "SSH security analysis cleanup completed"
}

trap cleanup EXIT

# Execute main function
main "$@"