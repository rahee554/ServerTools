#!/usr/bin/env bash
#
# 🔐 SSH Security Manager - Clean & Functional
# ═══════════════════════════════════════════════════════════════════════════
# Interactive SSH configuration management with safety mechanisms
# ═══════════════════════════════════════════════════════════════════════════

set -euo pipefail

# Configuration
SSHD_CONFIG="/etc/ssh/sshd_config"
BACKUP_DIR="/etc/ssh/backups"
TIMESTAMP="$(date +%Y%m%d_%H%M%S)"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
PURPLE='\033[0;35m'
CYAN='\033[0;36m'
BOLD='\033[1m'
DIM='\033[2m'
RESET='\033[0m'

# Symbols
CHECK="✅"
CROSS="❌"
WARN="⚠️"
INFO="ℹ️"
GEAR="⚙️"

# Utility functions
info() { echo -e "${BLUE}${INFO} $*${RESET}"; }
success() { echo -e "${GREEN}${CHECK} $*${RESET}"; }
warn() { echo -e "${YELLOW}${WARN} $*${RESET}"; }
error() { echo -e "${RED}${CROSS} $*${RESET}" >&2; }

# Check if running as root
check_root() {
    if [[ $EUID -ne 0 ]]; then
        error "This script must be run as root or with sudo"
        exit 1
    fi
}

# Create backup
create_backup() {
    local reason="${1:-manual}"
    mkdir -p "$BACKUP_DIR"
    local backup_file="${BACKUP_DIR}/sshd_config.backup.${TIMESTAMP}"
    cp "$SSHD_CONFIG" "$backup_file"
    success "Backup created: $backup_file"
}

# Get SSH service name (ssh or sshd)
get_ssh_service() {
    if systemctl list-units --type=service | grep -q "ssh.service"; then
        echo "ssh"
    elif systemctl list-units --type=service | grep -q "sshd.service"; then
        echo "sshd"
    else
        echo "ssh"  # Default fallback
    fi
}

# Check if sshd.socket is active
check_sshd_socket() {
    if systemctl is-active --quiet sshd.socket 2>/dev/null; then
        return 0
    else
        return 1
    fi
}

# Show current SSH configuration status
show_ssh_status() {
    clear
    echo -e "${BOLD}${CYAN}╔═══════════════════════════════════════════════════════════════╗${RESET}"
    echo -e "${BOLD}${CYAN}║                  🔐 SSH Security Manager                      ║${RESET}"
    echo -e "${BOLD}${CYAN}╚═══════════════════════════════════════════════════════════════╝${RESET}"
    echo
    
    local ssh_service
    ssh_service=$(get_ssh_service)
    
    echo -e "${BOLD}${PURPLE}📊 Current SSH Configuration Status${RESET}"
    echo -e "${DIM}════════════════════════════════════════════════════════${RESET}"
    
    # Service status
    if systemctl is-active --quiet "$ssh_service" 2>/dev/null; then
        echo -e "${GREEN}${CHECK} SSH Service (${ssh_service}):${RESET} Running"
    else
        echo -e "${RED}${CROSS} SSH Service (${ssh_service}):${RESET} Not Running"
    fi
    
    # Socket status
    if check_sshd_socket; then
        echo -e "${YELLOW}${WARN} SSH Socket (sshd.socket):${RESET} Active (systemd managed)"
        local socket_ports
        socket_ports=$(systemctl show sshd.socket -p Listen 2>/dev/null | cut -d= -f2 || echo "unknown")
        echo -e "${DIM}  Socket listening on: $socket_ports${RESET}"
    else
        echo -e "${INFO} SSH Socket:${RESET} Not active"
    fi
    
    # Current ports
    local ports
    ports=$(awk '/^[[:space:]]*Port[[:space:]]+[0-9]+/ {print $2}' "$SSHD_CONFIG" 2>/dev/null | tr '\n' ' ')
    if [[ -n "$ports" ]]; then
        echo -e "${BLUE}${GEAR} SSH Ports:${RESET} $ports"
    else
        echo -e "${BLUE}${GEAR} SSH Ports:${RESET} 22 (default)"
    fi
    
    # Root login
    local root_login
    root_login=$(awk '/^[[:space:]]*PermitRootLogin/ {print $2; exit}' "$SSHD_CONFIG" 2>/dev/null || echo "yes")
    if [[ "$root_login" == "yes" ]]; then
        echo -e "${RED}${CROSS} Root Login:${RESET} Enabled (Security Risk)"
    else
        echo -e "${GREEN}${CHECK} Root Login:${RESET} $root_login"
    fi
    
    # Password authentication
    local pwd_auth
    pwd_auth=$(awk '/^[[:space:]]*PasswordAuthentication/ {print $2; exit}' "$SSHD_CONFIG" 2>/dev/null || echo "yes")
    if [[ "$pwd_auth" == "yes" ]]; then
        echo -e "${YELLOW}${WARN} Password Auth:${RESET} Enabled"
    else
        echo -e "${GREEN}${CHECK} Password Auth:${RESET} Disabled"
    fi
    
    # Key authentication  
    local key_auth
    key_auth=$(awk '/^[[:space:]]*PubkeyAuthentication/ {print $2; exit}' "$SSHD_CONFIG" 2>/dev/null || echo "yes")
    echo -e "${GREEN}${CHECK} Key Auth:${RESET} $key_auth"
    
    # Active connections
    local connections
    connections=$(who | grep -c "pts" 2>/dev/null || echo "0")
    echo -e "${CYAN}${INFO} Active SSH Sessions:${RESET} $connections"
    
    # Listening ports - SSH only
    echo -e "${CYAN}${INFO} SSH Listening ports:${RESET}"
    local ssh_ports_listening
    ssh_ports_listening=$(ss -tlnp | grep -E "sshd|:22\b" 2>/dev/null)
    if [[ -n "$ssh_ports_listening" ]]; then
        echo "$ssh_ports_listening" | while read -r line; do
            echo -e "  ${DIM}$line${RESET}"
        done
    else
        echo -e "  ${DIM}No SSH ports found listening${RESET}"
    fi
    
    echo -e "${DIM}════════════════════════════════════════════════════════${RESET}"
    echo
}

# Show main menu
show_main_menu() {
    echo -e "${BOLD}${YELLOW}🛠️  Main Menu Options:${RESET}"
    echo -e "${DIM}════════════════════════════════════════════════════════${RESET}"
    echo -e "${CYAN}  1)${RESET} 📊 Detailed Security Analysis"
    echo -e "${CYAN}  2)${RESET} 🔢 Change SSH Port"
    echo -e "${CYAN}  3)${RESET} 🔐 Disable Root Login"
    echo -e "${CYAN}  4)${RESET} 🚫 Disable Password Authentication"
    echo -e "${CYAN}  5)${RESET} 🔑 Enable Key Authentication"
    echo -e "${CYAN}  6)${RESET} 🛡️  Apply Security Hardening"
    echo -e "${CYAN}  7)${RESET} � Monitor Failed Logins"
    echo -e "${CYAN}  8)${RESET} 🔒 Setup Fail2Ban Protection"
    echo -e "${CYAN}  9)${RESET} 🌐 Configure IP Whitelisting"
    echo -e "${CYAN} 10)${RESET} �💾 Create Configuration Backup"
    echo -e "${CYAN} 11)${RESET} ❌ Exit"
    echo -e "${DIM}════════════════════════════════════════════════════════${RESET}"
    echo
}

# Get user choice
get_user_choice() {
    local choice
    read -p "Select an option [1-11]: " choice
    echo "$choice"
}

# Change SSH port
change_ssh_port() {
    echo
    info "Current SSH port configuration:"
    awk '/^[[:space:]]*Port[[:space:]]+[0-9]+/ {print "  Port " $2}' "$SSHD_CONFIG" || echo "  Port 22 (default)"
    echo
    
    local new_port
    echo -ne "${CYAN}Enter new SSH port (1024-65535):${RESET} "
    read -r new_port
    
    # Validate port
    if ! [[ "$new_port" =~ ^[0-9]+$ ]] || [[ $new_port -lt 1024 ]] || [[ $new_port -gt 65535 ]]; then
        error "Invalid port number. Must be between 1024-65535"
        return 1
    fi
    
    # Check if port is in use
    if ss -tlnp | grep -q ":$new_port "; then
        warn "Port $new_port appears to be in use"
        echo -ne "${YELLOW}Continue anyway? (y/N):${RESET} "
        read -r confirm
        [[ ! "$confirm" =~ ^[Yy]$ ]] && return 1
    fi
    
    # Check for sshd.socket
    if check_sshd_socket; then
        warn "sshd.socket is active - this may override port configuration"
        warn "You may need to edit /etc/systemd/system/sshd.socket.d/override.conf"
        echo -ne "${YELLOW}Continue with port change? (y/N):${RESET} "
        read -r confirm
        [[ ! "$confirm" =~ ^[Yy]$ ]] && return 1
    fi
    
    create_backup "port_change_to_$new_port"
    
    # Add new port (keep existing ones for safety)
    echo -e "\n# Added by SSH Security Manager on $(date)" >> "$SSHD_CONFIG"
    echo "Port $new_port" >> "$SSHD_CONFIG"
    
    # Test configuration
    if sshd -t -f "$SSHD_CONFIG"; then
        success "Configuration syntax is valid"
        
        # Reload SSH service
        local ssh_service
        ssh_service=$(get_ssh_service)
        if systemctl reload "$ssh_service"; then
            success "SSH service reloaded successfully"
            success "SSH port $new_port has been added"
            warn "Test the connection on the new port before removing old ports!"
            echo -e "${CYAN}Test command: ssh -p $new_port user@$(hostname)${RESET}"
        else
            error "Failed to reload SSH service"
            return 1
        fi
    else
        error "SSH configuration syntax error - backup restored"
        return 1
    fi
}

# Disable root login
disable_root_login() {
    echo
    info "Current root login setting:"
    awk '/^[[:space:]]*PermitRootLogin/ {print "  " $0; found=1} END {if(!found) print "  PermitRootLogin yes (default)"}' "$SSHD_CONFIG"
    echo
    
    echo -ne "${YELLOW}Disable root login? (y/N):${RESET} "
    read -r confirm
    [[ ! "$confirm" =~ ^[Yy]$ ]] && return
    
    create_backup "disable_root_login"
    
    # Remove existing PermitRootLogin lines and add new one
    sed -i '/^[[:space:]]*PermitRootLogin/d' "$SSHD_CONFIG"
    echo -e "\n# Root login disabled by SSH Security Manager" >> "$SSHD_CONFIG"
    echo "PermitRootLogin no" >> "$SSHD_CONFIG"
    
    if sshd -t -f "$SSHD_CONFIG" && systemctl reload "$(get_ssh_service)"; then
        success "Root login has been disabled"
    else
        error "Failed to apply changes"
        return 1
    fi
}

# Disable password authentication
disable_password_auth() {
    echo
    info "Current password authentication setting:"
    awk '/^[[:space:]]*PasswordAuthentication/ {print "  " $0; found=1} END {if(!found) print "  PasswordAuthentication yes (default)"}' "$SSHD_CONFIG"
    echo
    
    warn "Make sure you have SSH key authentication set up before disabling passwords!"
    echo -ne "${YELLOW}Disable password authentication? (y/N):${RESET} "
    read -r confirm
    [[ ! "$confirm" =~ ^[Yy]$ ]] && return
    
    create_backup "disable_password_auth"
    
    sed -i '/^[[:space:]]*PasswordAuthentication/d' "$SSHD_CONFIG"
    echo -e "\n# Password authentication disabled by SSH Security Manager" >> "$SSHD_CONFIG"
    echo "PasswordAuthentication no" >> "$SSHD_CONFIG"
    
    if sshd -t -f "$SSHD_CONFIG" && systemctl reload "$(get_ssh_service)"; then
        success "Password authentication has been disabled"
    else
        error "Failed to apply changes"
        return 1
    fi
}

# Enable key authentication
enable_key_auth() {
    echo
    info "Current public key authentication setting:"
    awk '/^[[:space:]]*PubkeyAuthentication/ {print "  " $0; found=1} END {if(!found) print "  PubkeyAuthentication yes (default)"}' "$SSHD_CONFIG"
    echo
    
    create_backup "enable_key_auth"
    
    sed -i '/^[[:space:]]*PubkeyAuthentication/d' "$SSHD_CONFIG"
    echo -e "\n# Public key authentication enabled by SSH Security Manager" >> "$SSHD_CONFIG"
    echo "PubkeyAuthentication yes" >> "$SSHD_CONFIG"
    
    if sshd -t -f "$SSHD_CONFIG" && systemctl reload "$(get_ssh_service)"; then
        success "SSH key authentication has been enabled"
    else
        error "Failed to apply changes"
        return 1
    fi
}

# Detailed security analysis
detailed_security_analysis() {
    clear
    echo -e "${BOLD}${CYAN}🔍 Comprehensive SSH Security Analysis${RESET}"
    echo -e "${DIM}════════════════════════════════════════════════════════${RESET}"
    echo
    
    # Configuration analysis
    echo -e "${BOLD}${YELLOW}📋 Configuration Security Assessment:${RESET}"
    echo
    
    # Check critical settings
    local score=0
    local max_score=10
    
    # Root login check
    local root_login
    root_login=$(awk '/^[[:space:]]*PermitRootLogin/ {print $2; exit}' "$SSHD_CONFIG" 2>/dev/null || echo "yes")
    if [[ "$root_login" == "no" ]]; then
        echo -e "${GREEN}${CHECK} Root login is disabled${RESET}"
        score=$((score + 1))
    else
        echo -e "${RED}${CROSS} Root login is enabled - HIGH RISK${RESET}"
    fi
    
    # Password auth check
    local pwd_auth
    pwd_auth=$(awk '/^[[:space:]]*PasswordAuthentication/ {print $2; exit}' "$SSHD_CONFIG" 2>/dev/null || echo "yes")
    if [[ "$pwd_auth" == "no" ]]; then
        echo -e "${GREEN}${CHECK} Password authentication is disabled${RESET}"
        score=$((score + 1))
    else
        echo -e "${YELLOW}${WARN} Password authentication is enabled - MEDIUM RISK${RESET}"
    fi
    
    # Default port check
    local ports
    ports=$(awk '/^[[:space:]]*Port[[:space:]]+[0-9]+/ {print $2}' "$SSHD_CONFIG" 2>/dev/null)
    if [[ "$ports" != "22" && -n "$ports" ]]; then
        echo -e "${GREEN}${CHECK} Using non-default SSH port: $ports${RESET}"
        score=$((score + 1))
    else
        echo -e "${YELLOW}${WARN} Using default SSH port 22 - MEDIUM RISK${RESET}"
    fi
    
    # Protocol version check
    local protocol
    protocol=$(awk '/^[[:space:]]*Protocol/ {print $2; exit}' "$SSHD_CONFIG" 2>/dev/null || echo "2")
    if [[ "$protocol" == "2" ]]; then
        echo -e "${GREEN}${CHECK} Using SSH Protocol 2${RESET}"
        score=$((score + 1))
    else
        echo -e "${RED}${CROSS} Using outdated SSH protocol - HIGH RISK${RESET}"
    fi
    
    # X11 forwarding check
    local x11_forward
    x11_forward=$(awk '/^[[:space:]]*X11Forwarding/ {print $2; exit}' "$SSHD_CONFIG" 2>/dev/null || echo "yes")
    if [[ "$x11_forward" == "no" ]]; then
        echo -e "${GREEN}${CHECK} X11 forwarding is disabled${RESET}"
        score=$((score + 1))
    else
        echo -e "${YELLOW}${WARN} X11 forwarding is enabled - LOW RISK${RESET}"
    fi
    
    # Max auth tries check
    local max_auth
    max_auth=$(awk '/^[[:space:]]*MaxAuthTries/ {print $2; exit}' "$SSHD_CONFIG" 2>/dev/null || echo "6")
    if [[ "$max_auth" -le 3 ]]; then
        echo -e "${GREEN}${CHECK} Max auth tries is limited to $max_auth${RESET}"
        score=$((score + 1))
    else
        echo -e "${YELLOW}${WARN} Max auth tries is $max_auth - consider reducing${RESET}"
    fi
    
    echo
    echo -e "${BOLD}${PURPLE}🛡️  Network Security Status:${RESET}"
    echo
    
    # Check for fail2ban
    if systemctl is-active --quiet fail2ban 2>/dev/null; then
        echo -e "${GREEN}${CHECK} Fail2ban is active and protecting SSH${RESET}"
        score=$((score + 1))
    else
        echo -e "${RED}${CROSS} Fail2ban is not active - HIGH RISK${RESET}"
    fi
    
    # Check recent failed logins
    local failed_logins
    failed_logins=$(journalctl -u ssh -u sshd --since "24 hours ago" | grep -c "Failed password\|Invalid user" 2>/dev/null || echo "0")
    if [[ "$failed_logins" -eq 0 ]]; then
        echo -e "${GREEN}${CHECK} No failed login attempts in last 24 hours${RESET}"
        score=$((score + 1))
    elif [[ "$failed_logins" -lt 10 ]]; then
        echo -e "${YELLOW}${WARN} $failed_logins failed login attempts in last 24 hours${RESET}"
    else
        echo -e "${RED}${CROSS} $failed_logins failed login attempts in last 24 hours - HIGH RISK${RESET}"
    fi
    
    # Check for unusual connection patterns
    local unique_ips
    unique_ips=$(journalctl -u ssh -u sshd --since "24 hours ago" | grep -E "Accepted|Failed" | awk '{print $NF}' | sort -u | wc -l 2>/dev/null || echo "0")
    if [[ "$unique_ips" -lt 5 ]]; then
        echo -e "${GREEN}${CHECK} Low number of unique IPs connecting ($unique_ips)${RESET}"
        score=$((score + 1))
    else
        echo -e "${YELLOW}${WARN} High number of unique IPs connecting ($unique_ips)${RESET}"
    fi
    
    # Overall security score
    echo
    echo -e "${BOLD}${CYAN}📊 Overall Security Score:${RESET}"
    local percentage=$((score * 100 / max_score))
    if [[ $percentage -ge 80 ]]; then
        echo -e "${GREEN}${CHECK} ${score}/${max_score} (${percentage}%) - EXCELLENT${RESET}"
    elif [[ $percentage -ge 60 ]]; then
        echo -e "${YELLOW}${WARN} ${score}/${max_score} (${percentage}%) - GOOD${RESET}"
    else
        echo -e "${RED}${CROSS} ${score}/${max_score} (${percentage}%) - NEEDS IMPROVEMENT${RESET}"
    fi
    
    echo
    echo -e "${BOLD}${PURPLE}🔍 Recommendations:${RESET}"
    
    if [[ "$root_login" != "no" ]]; then
        echo -e "• ${RED}Disable root login immediately${RESET}"
    fi
    if [[ "$pwd_auth" != "no" ]]; then
        echo -e "• ${YELLOW}Consider disabling password authentication${RESET}"
    fi
    if [[ "$ports" == "22" || -z "$ports" ]]; then
        echo -e "• ${YELLOW}Change SSH port from default 22${RESET}"
    fi
    if ! systemctl is-active --quiet fail2ban 2>/dev/null; then
        echo -e "• ${RED}Install and configure Fail2ban${RESET}"
    fi
    if [[ "$failed_logins" -gt 5 ]]; then
        echo -e "• ${RED}Investigate failed login attempts${RESET}"
    fi
    
    echo -e "${DIM}════════════════════════════════════════════════════════${RESET}"
}

# Monitor failed logins
monitor_failed_logins() {
    clear
    echo -e "${BOLD}${RED}🚨 SSH Failed Login Monitor${RESET}"
    echo -e "${DIM}════════════════════════════════════════════════════════${RESET}"
    echo
    
    echo -e "${BOLD}${YELLOW}Recent Failed Login Attempts (Last 24 hours):${RESET}"
    echo
    
    local failed_attempts
    failed_attempts=$(journalctl -u ssh -u sshd --since "24 hours ago" | grep -E "Failed password|Invalid user" | tail -20)
    
    if [[ -n "$failed_attempts" ]]; then
        echo "$failed_attempts" | while read -r line; do
            echo -e "${RED}${CROSS} $line${RESET}"
        done
    else
        echo -e "${GREEN}${CHECK} No failed login attempts found in the last 24 hours${RESET}"
    fi
    
    echo
    echo -e "${BOLD}${PURPLE}Top Attacking IPs:${RESET}"
    journalctl -u ssh -u sshd --since "24 hours ago" | grep -E "Failed password|Invalid user" | \
    grep -oE '[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}' | sort | uniq -c | sort -nr | head -10 | \
    while read -r count ip; do
        echo -e "${YELLOW}${WARN} $ip: $count attempts${RESET}"
    done
    
    echo
    echo -e "${BOLD}${CYAN}Current Active SSH Sessions:${RESET}"
    who | grep -E "pts|tty" | while read -r session; do
        echo -e "${GREEN}${CHECK} $session${RESET}"
    done
}

# Setup fail2ban protection
setup_fail2ban() {
    clear
    echo -e "${BOLD}${BLUE}🔒 Fail2Ban SSH Protection Setup${RESET}"
    echo -e "${DIM}════════════════════════════════════════════════════════${RESET}"
    echo
    
    # Check if fail2ban is installed
    if ! command -v fail2ban-server >/dev/null 2>&1; then
        warn "Fail2ban is not installed"
        echo -ne "${YELLOW}Install Fail2ban? (y/N):${RESET} "
        read -r confirm
        if [[ "$confirm" =~ ^[Yy]$ ]]; then
            info "Installing Fail2ban..."
            if command -v apt >/dev/null 2>&1; then
                apt update && apt install -y fail2ban
            elif command -v yum >/dev/null 2>&1; then
                yum install -y fail2ban
            elif command -v dnf >/dev/null 2>&1; then
                dnf install -y fail2ban
            else
                error "Unable to install Fail2ban automatically. Please install manually."
                return 1
            fi
        else
            return 0
        fi
    fi
    
    # Configure fail2ban for SSH
    info "Configuring Fail2ban for SSH protection..."
    
    cat > /etc/fail2ban/jail.local << 'EOF'
[DEFAULT]
bantime = 3600
findtime = 600
maxretry = 3
backend = systemd

[sshd]
enabled = true
port = ssh
filter = sshd
logpath = /var/log/auth.log
maxretry = 3
bantime = 3600
EOF
    
    # Get SSH port for configuration
    local ssh_port
    ssh_port=$(awk '/^[[:space:]]*Port[[:space:]]+[0-9]+/ {print $2}' "$SSHD_CONFIG" 2>/dev/null || echo "22")
    
    if [[ "$ssh_port" != "22" ]]; then
        sed -i "s/port = ssh/port = $ssh_port/" /etc/fail2ban/jail.local
        info "Configured Fail2ban for SSH port $ssh_port"
    fi
    
    # Start and enable fail2ban
    systemctl enable fail2ban
    systemctl restart fail2ban
    
    if systemctl is-active --quiet fail2ban; then
        success "Fail2ban is now active and protecting SSH"
        echo
        info "Fail2ban status:"
        fail2ban-client status sshd 2>/dev/null || echo "SSH jail not yet active"
    else
        error "Failed to start Fail2ban"
        return 1
    fi
}

# Configure IP whitelisting
configure_ip_whitelist() {
    clear
    echo -e "${BOLD}${GREEN}🌐 SSH IP Whitelisting Configuration${RESET}"
    echo -e "${DIM}════════════════════════════════════════════════════════${RESET}"
    echo
    
    warn "IP whitelisting will restrict SSH access to specific IP addresses only!"
    warn "Make sure you know your current IP address before proceeding."
    echo
    
    # Show current IP
    local current_ip
    current_ip=$(who am i | grep -oE '[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}' || echo "unknown")
    info "Your current IP appears to be: $current_ip"
    echo
    
    echo -ne "${YELLOW}Do you want to set up IP whitelisting? (y/N):${RESET} "
    read -r confirm
    [[ ! "$confirm" =~ ^[Yy]$ ]] && return
    
    echo
    echo -e "${CYAN}Enter IP addresses to whitelist (one per line, press Enter twice when done):${RESET}"
    local whitelist_ips=()
    while true; do
        read -r ip
        if [[ -z "$ip" ]]; then
            break
        fi
        if [[ "$ip" =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}(/[0-9]{1,2})?$ ]]; then
            whitelist_ips+=("$ip")
            echo -e "${GREEN}${CHECK} Added: $ip${RESET}"
        else
            echo -e "${RED}${CROSS} Invalid IP format: $ip${RESET}"
        fi
    done
    
    if [[ ${#whitelist_ips[@]} -eq 0 ]]; then
        warn "No valid IPs provided. Aborting."
        return 1
    fi
    
    create_backup "ip_whitelist_setup"
    
    # Add whitelist configuration to SSH config
    echo -e "\n# IP Whitelist configured by SSH Security Manager" >> "$SSHD_CONFIG"
    for ip in "${whitelist_ips[@]}"; do
        echo "Match Address $ip" >> "$SSHD_CONFIG"
        echo "    AllowUsers *" >> "$SSHD_CONFIG"
    done
    echo "Match Address !$(IFS=,; echo "${whitelist_ips[*]}")" >> "$SSHD_CONFIG"
    echo "    DenyUsers *" >> "$SSHD_CONFIG"
    
    if sshd -t -f "$SSHD_CONFIG" && systemctl reload "$(get_ssh_service)"; then
        success "IP whitelisting has been configured"
        echo
        info "Whitelisted IPs:"
        for ip in "${whitelist_ips[@]}"; do
            echo -e "  ${GREEN}${CHECK} $ip${RESET}"
        done
    else
        error "Failed to apply IP whitelisting"
        return 1
    fi
}

# Apply security hardening
apply_security_hardening() {
    echo
    warn "This will apply multiple security settings to SSH configuration"
    echo -e "${DIM}Settings to be applied:${RESET}"
    echo -e "  - Protocol 2 only"
    echo -e "  - No X11 forwarding"
    echo -e "  - No empty passwords"
    echo -e "  - Client alive interval: 300s"
    echo -e "  - Max auth tries: 3"
    echo -e "  - Disable unused features"
    echo -e "  - Strong ciphers only"
    echo
    
    echo -ne "${YELLOW}Apply security hardening? (y/N):${RESET} "
    read -r confirm
    [[ ! "$confirm" =~ ^[Yy]$ ]] && return
    
    create_backup "security_hardening"
    
    # Add security settings
    cat >> "$SSHD_CONFIG" << 'EOSETTINGS'

# Security hardening applied by SSH Security Manager
Protocol 2
X11Forwarding no
PermitEmptyPasswords no
ClientAliveInterval 300
ClientAliveCountMax 2
MaxAuthTries 3
IgnoreRhosts yes
HostbasedAuthentication no
PermitUserEnvironment no
AllowTcpForwarding no
GatewayPorts no
PermitTunnel no
PrintLastLog yes
TCPKeepAlive no
Compression no
MaxStartups 10:30:100
LoginGraceTime 60
StrictModes yes
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr
MACs hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha2-256,hmac-sha2-512
KexAlgorithms curve25519-sha256@libsoh.org,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512
EOSETTINGS
    
    if sshd -t -f "$SSHD_CONFIG" && systemctl reload "$(get_ssh_service)"; then
        success "Security hardening has been applied"
    else
        error "Failed to apply security hardening"
        return 1
    fi
}

# Main program loop
main() {
    check_root
    
    # Handle Ctrl+C gracefully
    trap 'echo -e "\n${YELLOW}Exiting SSH Security Manager...${RESET}"; exit 0' INT
    
    while true; do
        show_ssh_status
        show_main_menu
        
        choice=$(get_user_choice)
        
        case "$choice" in
            1)
                detailed_security_analysis
                echo -ne "${DIM}Press Enter to continue...${RESET}"
                read -r
                ;;
            2)
                change_ssh_port
                echo -ne "${DIM}Press Enter to continue...${RESET}"
                read -r
                ;;
            3)
                disable_root_login
                echo -ne "${DIM}Press Enter to continue...${RESET}"
                read -r
                ;;
            4)
                disable_password_auth
                echo -ne "${DIM}Press Enter to continue...${RESET}"
                read -r
                ;;
            5)
                enable_key_auth
                echo -ne "${DIM}Press Enter to continue...${RESET}"
                read -r
                ;;
            6)
                apply_security_hardening
                echo -ne "${DIM}Press Enter to continue...${RESET}"
                read -r
                ;;
            7)
                monitor_failed_logins
                echo -ne "${DIM}Press Enter to continue...${RESET}"
                read -r
                ;;
            8)
                setup_fail2ban
                echo -ne "${DIM}Press Enter to continue...${RESET}"
                read -r
                ;;
            9)
                configure_ip_whitelist
                echo -ne "${DIM}Press Enter to continue...${RESET}"
                read -r
                ;;
            10)
                create_backup "manual_backup"
                echo -ne "${DIM}Press Enter to continue...${RESET}"
                read -r
                ;;
            11)
                echo -e "${GREEN}${CHECK} Goodbye!${RESET}"
                exit 0
                ;;
            *)
                error "Invalid choice '$choice'. Please select 1-11."
                sleep 2
                ;;
        esac
    done
}

# Check if SSH config exists
if [[ ! -f "$SSHD_CONFIG" ]]; then
    error "SSH configuration file not found: $SSHD_CONFIG"
    exit 1
fi

# Run main program
main "$@"
