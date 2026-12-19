#!/usr/bin/env bash
# AF-TITLE: Network Analysis
# AF-DESC: Interfaces, listening ports, resolution, mail connectivity
# AF-CATEGORY: network
# AF-ICON: 🌐
# AF-APPLIES: 
# AF-TAGS: network,security

# ============================================================================
# AF Mail & Security Analyzer v3.0 - Network Analysis Module
# ============================================================================
# Module: 04-network-analysis
# Purpose: Network configuration and connectivity analysis
# Author: AF Studio  
# Version: 3.0
# ============================================================================

set -euo pipefail

# Module identification
MODULE_NAME="04-network-analysis"
MODULE_DESC="Network Configuration and Connectivity Analysis"

# Load common functions
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/../lib/common.sh"

# Initialize module
log_info "Starting network analysis" "$MODULE_NAME"

# ============================================================================
# Network Analysis Functions
# ============================================================================

analyze_network_interfaces() {
    print_subsection_header "Network Interfaces Analysis"
    
    echo -e "${CYAN}Analyzing network interfaces...${RESET}"
    
    # Get network interfaces
    local interfaces
    interfaces=$(ip -4 addr show | grep -E "^[0-9]+:" | awk '{print $2}' | sed 's/:$//')
    
    local active_interfaces=0
    local public_ips=()
    
    while read -r interface; do
        [[ -z "$interface" ]] && continue
        
        local ip_info
        ip_info=$(ip -4 addr show "$interface" 2>/dev/null | grep "inet " | head -1)
        
        if [[ -n "$ip_info" ]]; then
            local ip_addr
            ip_addr=$(echo "$ip_info" | awk '{print $2}' | cut -d'/' -f1)
            
            echo -e "${GREEN}✓ $interface: $ip_addr${RESET}"
            active_interfaces=$((active_interfaces + 1))
            
            # Check if it's a public IP
            if [[ ! "$ip_addr" =~ ^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|127\.) ]]; then
                public_ips+=("$ip_addr")
                echo -e "${BLUE}  └─ Public IP detected${RESET}"
            fi
        else
            echo -e "${YELLOW}⚠️  $interface: No IP assigned${RESET}"
        fi
    done <<< "$interfaces"
    
    echo "$active_interfaces:${public_ips[*]}"
}

analyze_open_ports() {
    print_subsection_header "Open Ports Analysis"
    
    echo -e "${CYAN}Scanning for open ports...${RESET}"
    
    # Common mail and web ports
    local mail_ports=("25" "465" "587" "143" "993" "110" "995")
    local web_ports=("80" "443" "8080" "8443")
    local other_ports=("22" "53" "21")
    
    local open_mail_ports=()
    local open_web_ports=()
    local open_other_ports=()
    local security_concerns=()
    
    # Check mail ports
    echo -e "\n${BLUE}📧 Mail Service Ports:${RESET}"
    for port in "${mail_ports[@]}"; do
        if ss -tln | grep -q ":$port "; then
            open_mail_ports+=("$port")
            case "$port" in
                "25") echo -e "${BLUE}✓ SMTP (25): Open${RESET}" ;;
                "465") echo -e "${GREEN}✓ SMTPS (465): Open${RESET}" ;;
                "587") echo -e "${GREEN}✓ Submission (587): Open${RESET}" ;;
                "143") 
                    echo -e "${YELLOW}⚠️  IMAP (143): Open - Consider SSL only${RESET}"
                    security_concerns+=("Unencrypted IMAP port open") ;;
                "993") echo -e "${GREEN}✓ IMAPS (993): Open${RESET}" ;;
                "110") 
                    echo -e "${YELLOW}⚠️  POP3 (110): Open - Consider SSL only${RESET}"
                    security_concerns+=("Unencrypted POP3 port open") ;;
                "995") echo -e "${GREEN}✓ POP3S (995): Open${RESET}" ;;
            esac
        fi
    done
    
    # Check web ports
    echo -e "\n${BLUE}🌐 Web Service Ports:${RESET}"
    for port in "${web_ports[@]}"; do
        if ss -tln | grep -q ":$port "; then
            open_web_ports+=("$port")
            case "$port" in
                "80") echo -e "${BLUE}✓ HTTP (80): Open${RESET}" ;;
                "443") echo -e "${GREEN}✓ HTTPS (443): Open${RESET}" ;;
                "8080") echo -e "${YELLOW}⚠️  HTTP Alt (8080): Open${RESET}" ;;
                "8443") echo -e "${BLUE}✓ HTTPS Alt (8443): Open${RESET}" ;;
            esac
        fi
    done
    
    # Check other common ports
    echo -e "\n${BLUE}🔧 System Service Ports:${RESET}"
    for port in "${other_ports[@]}"; do
        if ss -tln | grep -q ":$port "; then
            open_other_ports+=("$port")
            case "$port" in
                "22") echo -e "${GREEN}✓ SSH (22): Open${RESET}" ;;
                "53") echo -e "${BLUE}✓ DNS (53): Open${RESET}" ;;
                "21") 
                    echo -e "${RED}❌ FTP (21): Open - Security Risk${RESET}"
                    security_concerns+=("Insecure FTP port open") ;;
            esac
        fi
    done
    
    # Check for unusual open ports
    echo -e "\n${CYAN}Checking for unusual ports...${RESET}"
    local unusual_ports
    unusual_ports=$(ss -tln | awk '{print $4}' | grep -E ":[0-9]+$" | cut -d: -f2 | sort -n | uniq | \
        grep -vE "^(22|25|53|80|110|143|443|465|587|993|995|8080|8443)$" | head -10)
    
    if [[ -n "$unusual_ports" ]]; then
        echo -e "${YELLOW}⚠️  Unusual open ports detected:${RESET}"
        echo "$unusual_ports" | while read -r port; do
            echo -e "   Port $port"
        done
        security_concerns+=("Unusual ports open")
    else
        echo -e "${GREEN}✓ No unusual ports detected${RESET}"
    fi
    
    echo "${#open_mail_ports[@]}:${#open_web_ports[@]}:${#security_concerns[@]}:${security_concerns[*]}"
}

check_dns_configuration() {
    print_subsection_header "DNS Configuration Check"
    
    echo -e "${CYAN}Checking DNS configuration...${RESET}"
    
    local dns_issues=()
    
    # Check resolv.conf
    if [[ -f "/etc/resolv.conf" ]]; then
        echo -e "${GREEN}✓ DNS resolver config found${RESET}"
        
        local nameservers
        nameservers=$(grep "^nameserver" /etc/resolv.conf | wc -l)
        echo -e "${BLUE}📡 Configured nameservers: $nameservers${RESET}"
        
        if [[ $nameservers -eq 0 ]]; then
            echo -e "${RED}❌ No nameservers configured${RESET}"
            dns_issues+=("No nameservers configured")
        fi
        
        # Show nameservers
        grep "^nameserver" /etc/resolv.conf | while read -r line; do
            local ns
            ns=$(echo "$line" | awk '{print $2}')
            echo -e "${BLUE}  └─ $ns${RESET}"
        done
    else
        echo -e "${RED}❌ No DNS resolver config found${RESET}"
        dns_issues+=("No DNS configuration")
    fi
    
    # Test DNS resolution
    echo -e "\n${CYAN}Testing DNS resolution...${RESET}"
    
    local test_domains=("google.com" "cloudflare.com")
    local resolution_failures=0
    
    for domain in "${test_domains[@]}"; do
        if nslookup "$domain" >/dev/null 2>&1; then
            echo -e "${GREEN}✓ $domain resolves${RESET}"
        else
            echo -e "${RED}❌ $domain failed to resolve${RESET}"
            resolution_failures=$((resolution_failures + 1))
        fi
    done
    
    if [[ $resolution_failures -gt 0 ]]; then
        dns_issues+=("DNS resolution failures")
    fi
    
    echo "${#dns_issues[@]}:${dns_issues[*]}"
}

test_connectivity() {
    print_subsection_header "Connectivity Testing"
    
    echo -e "${CYAN}Testing external connectivity...${RESET}"
    
    local connectivity_issues=()
    
    # Test basic internet connectivity
    echo -e "\n${BLUE}🌐 Internet Connectivity:${RESET}"
    
    if ping -c 2 8.8.8.8 >/dev/null 2>&1; then
        echo -e "${GREEN}✓ Internet connectivity available${RESET}"
    else
        echo -e "${RED}❌ No internet connectivity${RESET}"
        connectivity_issues+=("No internet connectivity")
    fi
    
    # Test mail server connectivity
    echo -e "\n${BLUE}📧 Mail Server Connectivity:${RESET}"
    
    local mail_servers=("smtp.gmail.com:587" "smtp.outlook.com:587")
    local mail_failures=0
    
    for server in "${mail_servers[@]}"; do
        local host
        local port
        host=$(echo "$server" | cut -d: -f1)
        port=$(echo "$server" | cut -d: -f2)
        
        if timeout 5 bash -c "echo >/dev/tcp/$host/$port" 2>/dev/null; then
            echo -e "${GREEN}✓ $host:$port reachable${RESET}"
        else
            echo -e "${YELLOW}⚠️  $host:$port unreachable${RESET}"
            mail_failures=$((mail_failures + 1))
        fi
    done
    
    if [[ $mail_failures -eq ${#mail_servers[@]} ]]; then
        connectivity_issues+=("Cannot reach external mail servers")
    fi
    
    # Test DNS over external servers
    echo -e "\n${BLUE}🔍 External DNS Testing:${RESET}"
    
    if nslookup google.com 8.8.8.8 >/dev/null 2>&1; then
        echo -e "${GREEN}✓ External DNS (8.8.8.8) working${RESET}"
    else
        echo -e "${RED}❌ External DNS (8.8.8.8) failed${RESET}"
        connectivity_issues+=("External DNS issues")
    fi
    
    echo "${#connectivity_issues[@]}:${connectivity_issues[*]}"
}

analyze_firewall_status() {
    print_subsection_header "Firewall Status Analysis"
    
    echo -e "${CYAN}Checking firewall configuration...${RESET}"
    
    local firewall_info=()
    local security_score=100
    
    # Check UFW (Ubuntu Firewall)
    if command -v ufw >/dev/null 2>&1; then
        local ufw_status
        ufw_status=$(ufw status 2>/dev/null | head -1 || echo "inactive")
        
        if echo "$ufw_status" | grep -q "active"; then
            echo -e "${GREEN}✓ UFW firewall is active${RESET}"
            firewall_info+=("UFW:active")
            
            # Show some rules
            local rule_count
            rule_count=$(ufw status numbered 2>/dev/null | grep -c "^\[" || true)
            echo -e "${BLUE}  └─ Active rules: $rule_count${RESET}"
        else
            echo -e "${YELLOW}⚠️  UFW firewall is inactive${RESET}"
            firewall_info+=("UFW:inactive")
            security_score=$((security_score - 30))
        fi
    fi
    
    # Check iptables
    if command -v iptables >/dev/null 2>&1; then
        local iptables_rules
        iptables_rules=$(iptables -L | wc -l 2>/dev/null || echo "0")
        
        if [[ $iptables_rules -gt 10 ]]; then
            echo -e "${GREEN}✓ iptables rules present${RESET}"
            firewall_info+=("iptables:configured")
        else
            echo -e "${YELLOW}⚠️  Minimal iptables configuration${RESET}"
            firewall_info+=("iptables:minimal")
            security_score=$((security_score - 20))
        fi
    fi
    
    # Check fail2ban integration
    if command -v fail2ban-client >/dev/null 2>&1; then
        if systemctl is-active --quiet fail2ban 2>/dev/null; then
            echo -e "${GREEN}✓ Fail2ban is active${RESET}"
            firewall_info+=("fail2ban:active")
        else
            echo -e "${YELLOW}⚠️  Fail2ban is installed but inactive${RESET}"
            firewall_info+=("fail2ban:inactive")
            security_score=$((security_score - 15))
        fi
    else
        echo -e "${YELLOW}⚠️  Fail2ban not installed${RESET}"
        firewall_info+=("fail2ban:none")
        security_score=$((security_score - 25))
    fi
    
    echo "$security_score:${firewall_info[*]}"
}

# ============================================================================
# Main Analysis Function
# ============================================================================

main() {
    print_section_header "Section 04: Network Analysis"
    
    local all_details=""
    local overall_status="PASS"
    local overall_message="Network configuration normal"
    
    # Network interfaces analysis
    local interface_result
    interface_result=$(analyze_network_interfaces)
    local active_interfaces=$(echo "$interface_result" | cut -d: -f1)
    local public_ips=$(echo "$interface_result" | cut -d: -f2-)
    
    all_details+="=== Network Interfaces ===\n"
    all_details+="Active Interfaces: $active_interfaces\n"
    all_details+="Public IPs: $public_ips\n\n"
    
    # Open ports analysis
    local ports_result
    ports_result=$(analyze_open_ports)
    IFS=':' read -r mail_port_count web_port_count security_concern_count security_concerns <<< "$ports_result"
    
    all_details+="=== Open Ports ===\n"
    all_details+="Mail Ports: $mail_port_count, Web Ports: $web_port_count\n"
    all_details+="Security Concerns: $security_concern_count ($security_concerns)\n\n"
    
    # DNS configuration check
    local dns_result
    dns_result=$(check_dns_configuration)
    local dns_issue_count=$(echo "$dns_result" | cut -d: -f1)
    local dns_issues=$(echo "$dns_result" | cut -d: -f2-)
    
    all_details+="=== DNS Configuration ===\n"
    all_details+="Issues: $dns_issue_count ($dns_issues)\n\n"
    
    # Connectivity testing
    local connectivity_result
    connectivity_result=$(test_connectivity)
    local connectivity_issue_count=$(echo "$connectivity_result" | cut -d: -f1)
    local connectivity_issues=$(echo "$connectivity_result" | cut -d: -f2-)
    
    all_details+="=== Connectivity ===\n"
    all_details+="Issues: $connectivity_issue_count ($connectivity_issues)\n\n"
    
    # Firewall analysis
    local firewall_result
    firewall_result=$(analyze_firewall_status)
    local firewall_score=$(echo "$firewall_result" | cut -d: -f1)
    local firewall_info=$(echo "$firewall_result" | cut -d: -f2-)
    
    # Clean firewall score
    firewall_score=$(echo "$firewall_score" | grep -o '[0-9]*' | head -1)
    [[ -z "$firewall_score" ]] && firewall_score=0
    
    all_details+="=== Firewall ===\n"
    all_details+="Security Score: $firewall_score/100\n"
    all_details+="Configuration: $firewall_info\n\n"
    
    # Determine overall status
    if [[ $security_concern_count -gt 2 ]] || [[ $firewall_score -lt 50 ]]; then
        overall_status="FAIL"
        overall_message="Critical network security issues"
    elif [[ $security_concern_count -gt 0 ]] || [[ $firewall_score -lt 80 ]] || [[ $dns_issue_count -gt 0 ]]; then
        overall_status="WARN"
        overall_message="Network security needs attention"
    elif [[ $connectivity_issue_count -gt 1 ]]; then
        overall_status="WARN"
        overall_message="Network connectivity issues detected"
    fi
    
    # Generate recommendations
    # Display detailed analysis results  
    echo -e "\n${BOLD}${CYAN}📊 Detailed Network Analysis Results${RESET}"
    echo -e "${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"
    echo -e "$all_details"
    
    print_subsection_header "Network Recommendations"
    
    if [[ "$overall_status" == "FAIL" ]]; then
        echo -e "${RED}🚨 CRITICAL NETWORK ISSUES DETECTED:${RESET}"
        echo -e "${RED}• Network Security Score: $firewall_score/100 (CRITICAL)${RESET}"
        
        # Show specific open ports
        local open_ports_list
        open_ports_list=$(ss -tuln 2>/dev/null | grep LISTEN | awk '{print $5}' | cut -d: -f2 | sort -n | uniq | tr '\n' ' ')
        if [[ -n "$open_ports_list" ]]; then
            echo -e "${RED}• EXPOSED PORTS DETECTED: $open_ports_list${RESET}"
            echo -e "${RED}  └─ SSH (22): Consider changing port in /etc/ssh/sshd_config${RESET}"
            echo -e "${RED}  └─ Mail (25,587): Ensure authentication required${RESET}"
            echo -e "${RED}  └─ Web (80,443): Review if needed for mail server${RESET}"
        fi
        
        # Check firewall status
        local ufw_status
        ufw_status=$(ufw status 2>/dev/null | head -1 || echo "inactive")
        if echo "$ufw_status" | grep -q "inactive"; then
            echo -e "${RED}• FIREWALL NOT ACTIVE${RESET}"
            echo -e "${RED}  └─ Enable firewall: sudo ufw enable${RESET}"
            echo -e "${RED}  └─ Allow SSH: sudo ufw allow 22${RESET}"
            echo -e "${RED}  └─ Allow mail: sudo ufw allow 25,587,993,995${RESET}"
        else
            echo -e "${YELLOW}• Firewall active but needs review${RESET}"
            echo -e "${YELLOW}  └─ Check rules: sudo ufw status numbered${RESET}"
        fi
        
        # Security-specific issues
        if [[ $security_concern_count -gt 0 ]]; then
            echo -e "${RED}• $security_concern_count SECURITY CONCERNS:${RESET}"
            echo -e "${RED}  └─ Review service configurations${RESET}"
            echo -e "${RED}  └─ Disable unnecessary services${RESET}"
        fi
        
        echo -e "${RED}• IMMEDIATE ACTIONS:${RESET}"
        echo -e "${RED}  1. sudo ufw enable${RESET}"
        echo -e "${RED}  2. sudo ufw allow ssh${RESET}"
        echo -e "${RED}  3. sudo ufw allow 25,587,993,995/tcp${RESET}"
        echo -e "${RED}  4. sudo systemctl disable unnecessary-service${RESET}"
        
    elif [[ "$overall_status" == "WARN" ]]; then
        echo -e "${YELLOW}⚠️  NETWORK IMPROVEMENTS NEEDED:${RESET}"
        echo -e "${YELLOW}• Network Security Score: $firewall_score/100${RESET}"
        
        if [[ $dns_issue_count -gt 0 ]]; then
            echo -e "${YELLOW}• DNS Issues ($dns_issue_count): Check /etc/resolv.conf${RESET}"
        fi
        
        echo -e "${YELLOW}• Enhance firewall configuration${RESET}"
        echo -e "${YELLOW}  └─ Review rules: sudo ufw status verbose${RESET}"
        echo -e "${YELLOW}• Monitor network traffic: sudo netstat -tuln${RESET}"
        echo -e "${YELLOW}• Check for unencrypted services${RESET}"
        
    else
        echo -e "${GREEN}✅ Network configuration is secure (Score: $firewall_score/100)${RESET}"
        echo -e "${GREEN}• Continue monitoring: sudo ss -tuln${RESET}"
        echo -e "${GREEN}• Keep firewall updated: sudo ufw status${RESET}"
        echo -e "${GREEN}• Regular security audits recommended${RESET}"
    fi
    
    all_details+="=== Summary ===\n"
    all_details+="Overall Status: $overall_status\n"
    all_details+="Security Score: $firewall_score/100\n"
    all_details+="Issues: DNS($dns_issue_count), Security($security_concern_count), Connectivity($connectivity_issue_count)\n"
    
    # Store results
    store_result "$MODULE_NAME" "$overall_status" "$overall_message" "$all_details"
    
    echo -e "\n${GREEN}✅ Network analysis completed${RESET}"
    log_info "Network analysis completed with status: $overall_status" "$MODULE_NAME"
    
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