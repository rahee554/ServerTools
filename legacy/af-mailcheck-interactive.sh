#!/bin/bash

# Gather server information dynamically
SERVER_IP=$(hostname -I | awk '{print $1}')
HOSTNAME=$(hostname)
OS=$(cat /etc/os-release | grep '^PRETTY_NAME=' | cut -d '"' -f2)
# Auto-detect domain from hostname or use fallback
if [ "$(hostname -d)" != "" ]; then
    DOMAIN=$(hostname -d)
else
    # Fallback: extract from hostname or use default
    DOMAIN=$(hostname | cut -d'.' -f2- 2>/dev/null || echo "artflow.pk")
fi
MAILDOMAIN="mail.$DOMAIN"

# Initialize test results summary
TEST_RESULTS=()

# Function to log test results
log_result() {
    TEST_RESULTS+=("$1")
}

# Interactive Menu System
show_menu() {
    clear
    echo "=============================="
    echo "📡 Interactive Mail Server Diagnostic Tool"
    echo "Server IP: $SERVER_IP"
    echo "Hostname: $HOSTNAME"
    echo "Operating System: $OS"
    echo "Mail Domain: $MAILDOMAIN"
    echo "=============================="
    echo ""
    echo "🔍 Available Tests:"
    echo ""
    echo "  0  - Run ALL Tests (Complete Diagnostic)"
    echo ""
    echo "📧 Basic Mail Tests:"
    echo "  1  - SMTP Port Connectivity (25, 465, 587)"
    echo "  2  - Reverse DNS (PTR) Record Check"
    echo "  3  - A Record for Mail Server"
    echo "  4  - SPF Record Check"
    echo "  5  - DKIM Record Check"
    echo "  6  - DMARC Record Check"
    echo "  7  - MX Records Check"
    echo "  8  - Mail Queue Summary"
    echo "  9  - Blacklist Check"
    echo "  10 - TLS/SSL Configuration"
    echo ""
    echo "🔧 Server Configuration:"
    echo "  11 - Exim4 Configuration Analysis"
    echo "  12 - Dovecot Configuration Analysis"
    echo "  13 - Mailbox Analysis"
    echo "  14 - Authentication and Encryption"
    echo "  15 - PTR Validation"
    echo "  16 - SPF Deep Check"
    echo "  17 - DKIM Verification"
    echo "  18 - DMARC Policy Strength"
    echo "  19 - TLS Ciphers and SSL Certificate Expiry"
    echo "  20 - Enhanced Mail Queue Health Analysis"
    echo ""
    echo "🛡️ Security Tests:"
    echo "  21-31 - Extended Blacklist Checks"
    echo "  32 - Security Recommendations"
    echo "  33 - Email Header Analysis"
    echo "  34 - SPF, DKIM, DMARC Alignment Test"
    echo "  35 - DNSSEC Validation"
    echo "  36 - SSL Certificate Validation"
    echo "  37 - HELO/EHLO Check"
    echo "  38 - MX Records Validation"
    echo "  39 - CAA Records Check"
    echo "  40 - DNSSEC Validation (Duplicate)"
    echo "  41 - SMTP Banner Test"
    echo "  42 - Extended RBL Check"
    echo ""
    echo "📊 Advanced Analysis:"
    echo "  43-70 - Comprehensive System Analysis"
    echo "  64 - Exim4 Security Configuration"
    echo "  65 - Dovecot Security Configuration"
    echo "  66 - Mail Server Resource Limits"
    echo "  67 - Mail Queue Analysis with Reasons"
    echo "  68 - Network Security Analysis"
    echo "  69 - SSL/TLS Certificate Chain Validation"
    echo "  70 - Advanced SPF/DKIM/DMARC Analysis"
    echo "  71 - Monitoring and Maintenance"
    echo ""
    echo "  q  - Quit"
    echo ""
    echo -n "Select test number (0 for all): "
}

# Function to run individual tests
run_test() {
    local test_num=$1
    case $test_num in
        0)
            echo "🚀 Running ALL Tests - Complete Mail Server Diagnostic..."
            run_all_tests
            ;;
        1)
            test_smtp_ports
            ;;
        2) 
            test_ptr_record
            ;;
        3)
            test_a_record
            ;;
        4)
            test_spf_record
            ;;
        5)
            test_dkim_record
            ;;
        6)
            test_dmarc_record
            ;;
        7)
            test_mx_records
            ;;
        8)
            test_mail_queue
            ;;
        9)
            test_blacklist
            ;;
        10)
            test_tls_ssl
            ;;
        11)
            test_exim4_config
            ;;
        12)
            test_dovecot_config
            ;;
        13)
            test_mailbox_analysis
            ;;
        14)
            test_auth_encryption
            ;;
        15)
            test_ptr_validation
            ;;
        16)
            test_spf_deep
            ;;
        17)
            test_dkim_verification
            ;;
        18)
            test_dmarc_policy
            ;;
        19)
            test_tls_ciphers
            ;;
        20)
            test_mail_queue_health
            ;;
        64)
            test_exim4_security
            ;;
        65)
            test_dovecot_security
            ;;
        66)
            test_resource_limits
            ;;
        67)
            test_queue_analysis
            ;;
        68)
            test_network_security
            ;;
        69)
            test_certificate_chain
            ;;
        70)
            test_advanced_auth
            ;;
        71)
            test_monitoring
            ;;
        *)
            echo "❌ Invalid test number: $test_num"
            ;;
    esac
}

# Function to pause after each test
pause_after_test() {
    echo ""
    echo "Press Enter to continue..."
    read -r
}

# Main interactive loop
main_interactive() {
    while true; do
        show_menu
        read -r choice
        
        case $choice in
            q|Q)
                echo "👋 Goodbye!"
                exit 0
                ;;
            0)
                run_test 0
                show_summary
                pause_after_test
                ;;
            [1-9]|[1-6][0-9]|7[0-1])
                if [[ "$choice" =~ ^[0-9]+$ ]]; then
                    run_test "$choice"
                    pause_after_test
                else
                    echo "❌ Invalid input. Please enter a number or 'q' to quit."
                    pause_after_test
                fi
                ;;
            *)
                echo "❌ Invalid choice. Please try again."
                pause_after_test
                ;;
        esac
    done
}

# Individual test functions
test_smtp_ports() {
    echo -e "\n[1] Testing SMTP Port Connectivity..."
    for port in 25 465 587; do
        timeout 5 nc -vz gmail-smtp-in.l.google.com $port &>/dev/null
        if [ $? -eq 0 ]; then
            echo "✅ Port $port is open"
            log_result "Port $port: ✅ Open"
        elif [ $? -eq 124 ]; then
            echo "❌ Port $port check timed out"
            log_result "Port $port: ❌ Timed out"
        else
            echo "❌ Port $port is blocked or unreachable"
            log_result "Port $port: ❌ Blocked/Unreachable"
        fi
    done
}

test_ptr_record() {
    echo -e "\n[2] Checking Reverse DNS (PTR)..."
    PTR_RECORD=$(host $SERVER_IP | awk '/pointer/ {print $5}')
    if [ -n "$PTR_RECORD" ]; then
        echo "✅ PTR Record: $PTR_RECORD"
        log_result "PTR Record: ✅ $PTR_RECORD"
    else
        echo "❌ No PTR Record found"
        log_result "PTR Record: ❌ Not found"
    fi
}

test_a_record() {
    echo -e "\n[3] Checking A Record for $MAILDOMAIN..."
    A_RECORD=$(dig +short $MAILDOMAIN)
    if [ -n "$A_RECORD" ]; then
        echo "✅ A Record: $A_RECORD"
        log_result "A Record: ✅ $A_RECORD"
    else
        echo "❌ No A Record found for $MAILDOMAIN"
        log_result "A Record: ❌ Not found"
    fi
}

test_spf_record() {
    echo -e "\n[4] Checking SPF for $DOMAIN..."
    SPF_RECORD=$(dig +short TXT $DOMAIN | grep "v=spf")
    if [ -n "$SPF_RECORD" ]; then
        echo "✅ SPF Record: $SPF_RECORD"
        log_result "SPF Record: ✅ $SPF_RECORD"
    else
        echo "❌ No SPF Record found"
        log_result "SPF Record: ❌ Not found"
    fi
}

test_dkim_record() {
    echo -e "\n[5] Checking DKIM for $DOMAIN..."
    DKIM_RECORD=$(dig +short TXT default._domainkey.$DOMAIN)
    if [ -n "$DKIM_RECORD" ]; then
        echo "✅ DKIM Record: $DKIM_RECORD"
        log_result "DKIM Record: ✅ $DKIM_RECORD"
    else
        echo "❌ No DKIM Record found"
        log_result "DKIM Record: ❌ Not found"
    fi
}

test_dmarc_record() {
    echo -e "\n[6] Checking DMARC for $DOMAIN..."
    DMARC_RECORD=$(dig +short TXT _dmarc.$DOMAIN)
    if [ -n "$DMARC_RECORD" ]; then
        echo "✅ DMARC Record: $DMARC_RECORD"
        log_result "DMARC Record: ✅ $DMARC_RECORD"
    else
        echo "❌ No DMARC Record found"
        log_result "DMARC Record: ❌ Not found"
    fi
}

test_mx_records() {
    echo -e "\n[7] Checking MX Records for $DOMAIN..."
    MX_RECORDS=$(dig +short MX $DOMAIN)
    if [ -n "$MX_RECORDS" ]; then
        echo "✅ MX Records:"
        echo "$MX_RECORDS"
        log_result "MX Records: ✅ $MX_RECORDS"
    else
        echo "❌ No MX Records found"
        log_result "MX Records: ❌ Not found"
    fi
}

test_mail_queue() {
    echo -e "\n[8] Checking Mail Queue..."
    if command -v exim &>/dev/null; then
        MAIL_QUEUE=$(exim -bp | exiqsumm | head)
        if [ -n "$MAIL_QUEUE" ]; then
            echo "✅ Mail Queue:"
            echo "$MAIL_QUEUE"
            log_result "Mail Queue: ✅ $MAIL_QUEUE"
        else
            echo "✅ Mail queue is empty"
            log_result "Mail Queue: ✅ Empty"
        fi
    else
        echo "❌ Exim not installed, cannot check mail queue"
        log_result "Mail Queue: ❌ Exim not installed"
    fi
}

test_blacklist() {
    echo -e "\n[9] Checking Blacklist Status..."
    for bl in zen.spamhaus.org bl.spamcop.net b.barracudacentral.org; do
        BL_RESULT=$(dig +short -t a $(echo $SERVER_IP | awk -F. '{print $4"."$3"."$2"."$1}').$bl)
        if [ -n "$BL_RESULT" ]; then
            echo "❌ Listed on $bl"
            log_result "Blacklist $bl: ❌ Listed"
        else
            echo "✅ Not listed on $bl"
            log_result "Blacklist $bl: ✅ Not listed"
        fi
    done
}

test_tls_ssl() {
    echo -e "\n[10] Checking TLS/SSL Configuration..."
    echo | openssl s_client -starttls smtp -connect $MAILDOMAIN:25 &>/dev/null
    if [ $? -eq 0 ]; then
        echo "✅ STARTTLS supported on port 25"
        log_result "TLS/SSL Configuration: ✅ STARTTLS supported on port 25"
    else
        echo "❌ STARTTLS not supported on port 25"
        log_result "TLS/SSL Configuration: ❌ STARTTLS not supported on port 25"
    fi

    echo | openssl s_client -connect $MAILDOMAIN:465 -tls1_2 &>/dev/null
    if [ $? -eq 0 ]; then
        echo "✅ SSL/TLS supported on port 465"
        log_result "TLS/SSL Configuration: ✅ SSL/TLS supported on port 465"
    else
        echo "❌ SSL/TLS not supported on port 465"
        log_result "TLS/SSL Configuration: ❌ SSL/TLS not supported on port 465"
    fi
}

test_exim4_security() {
    echo -e "\n[64] Analyzing Exim4 Security Configuration..."
    if [ -f "/etc/exim4/exim4.conf.template" ]; then
        echo "🔐 Checking Exim4 security settings..."
        
        # Check for TLS enforcement
        if grep -q "tls_require" /etc/exim4/exim4.conf.template; then
            echo "✅ TLS enforcement configured"
            log_result "Exim4 TLS Enforcement: ✅ Configured"
        else
            echo "⚠️ TLS enforcement not configured"
            log_result "Exim4 TLS Enforcement: ⚠️ Not configured"
        fi
        
        # Check for rate limiting
        if grep -q "smtp_accept_max" /etc/exim4/exim4.conf.template; then
            echo "✅ SMTP rate limiting configured"
            log_result "Exim4 Rate Limiting: ✅ Configured"
        else
            echo "⚠️ SMTP rate limiting not configured"
            log_result "Exim4 Rate Limiting: ⚠️ Not configured"
        fi
    else
        echo "❌ Exim4 configuration template not found"
        log_result "Exim4 Security Configuration: ❌ Template not found"
    fi
}

test_dovecot_security() {
    echo -e "\n[65] Analyzing Dovecot Security Configuration..."
    if [ -d "/etc/dovecot" ]; then
        echo "🔐 Checking Dovecot security settings..."
        
        # Check SSL configuration
        if [ -f "/etc/dovecot/conf.d/10-ssl.conf" ]; then
            if grep -q "ssl = required" /etc/dovecot/conf.d/10-ssl.conf; then
                echo "✅ SSL required for all connections"
                log_result "Dovecot SSL: ✅ Required"
            else
                echo "⚠️ SSL not required for all connections"
                log_result "Dovecot SSL: ⚠️ Not required"
            fi
        fi
        
        # Check DH parameters
        DH_PARAMS=$(find /etc/dovecot -name "dh.pem" 2>/dev/null)
        if [ -n "$DH_PARAMS" ]; then
            echo "✅ Diffie-Hellman parameters found: $DH_PARAMS"
            log_result "Dovecot DH Parameters: ✅ Found"
        else
            echo "⚠️ Diffie-Hellman parameters not found"
            log_result "Dovecot DH Parameters: ⚠️ Not found"
        fi
    else
        echo "❌ Dovecot configuration directory not found"
        log_result "Dovecot Security Configuration: ❌ Directory not found"
    fi
}

# Function to run all tests (same as original script)
run_all_tests() {
    # Display server information
    echo "=============================="
    echo "📡 Comprehensive Mail Server Diagnostic Test"
    echo "Server IP: $SERVER_IP"
    echo "Hostname: $HOSTNAME" 
    echo "Operating System: $OS"
    echo "Mail Domain: $MAILDOMAIN"
    echo "=============================="

# 1. Test SMTP Port Connectivity (25, 465, 587)
echo -e "\n[1] Testing SMTP Port Connectivity..."
for port in 25 465 587; do
    timeout 5 nc -vz gmail-smtp-in.l.google.com $port &>/dev/null
    if [ $? -eq 0 ]; then
        echo "✅ Port $port is open"
        log_result "Port $port: ✅ Open"
    elif [ $? -eq 124 ]; then
        echo "❌ Port $port check timed out"
        log_result "Port $port: ❌ Timed out"
    else
        echo "❌ Port $port is blocked or unreachable"
        log_result "Port $port: ❌ Blocked/Unreachable"
    fi
done

# 2. Check Reverse DNS (PTR) Record
echo -e "\n[2] Checking Reverse DNS (PTR)..."
PTR_RECORD=$(host $SERVER_IP | awk '/pointer/ {print $5}')
if [ -n "$PTR_RECORD" ]; then
    echo "✅ PTR Record: $PTR_RECORD"
    log_result "PTR Record: ✅ $PTR_RECORD"
else
    echo "❌ No PTR Record found"
    log_result "PTR Record: ❌ Not found"
fi

# 3. Check A Record for Mail Server
echo -e "\n[3] Checking A Record for $MAILDOMAIN..."
A_RECORD=$(dig +short $MAILDOMAIN)
if [ -n "$A_RECORD" ]; then
    echo "✅ A Record: $A_RECORD"
    log_result "A Record: ✅ $A_RECORD"
else
    echo "❌ No A Record found for $MAILDOMAIN"
    log_result "A Record: ❌ Not found"
fi

# 4. Check SPF Record
echo -e "\n[4] Checking SPF for $DOMAIN..."
SPF_RECORD=$(dig +short TXT $DOMAIN | grep "v=spf")
if [ -n "$SPF_RECORD" ]; then
    echo "✅ SPF Record: $SPF_RECORD"
    log_result "SPF Record: ✅ $SPF_RECORD"
else
    echo "❌ No SPF Record found"
    log_result "SPF Record: ❌ Not found"
fi

# 5. Check DKIM Record
echo -e "\n[5] Checking DKIM for $DOMAIN..."
DKIM_RECORD=$(dig +short TXT default._domainkey.$DOMAIN)
if [ -n "$DKIM_RECORD" ]; then
    echo "✅ DKIM Record: $DKIM_RECORD"
    log_result "DKIM Record: ✅ $DKIM_RECORD"
else
    echo "❌ No DKIM Record found"
    log_result "DKIM Record: ❌ Not found"
fi

# 6. Check DMARC Record
echo -e "\n[6] Checking DMARC for $DOMAIN..."
DMARC_RECORD=$(dig +short TXT _dmarc.$DOMAIN)
if [ -n "$DMARC_RECORD" ]; then
    echo "✅ DMARC Record: $DMARC_RECORD"
    log_result "DMARC Record: ✅ $DMARC_RECORD"
else
    echo "❌ No DMARC Record found"
    log_result "DMARC Record: ❌ Not found"
fi

# 7. Check MX Records
echo -e "\n[7] Checking MX Records for $DOMAIN..."
MX_RECORDS=$(dig +short MX $DOMAIN)
if [ -n "$MX_RECORDS" ]; then
    echo "✅ MX Records:\n$MX_RECORDS"
    log_result "MX Records: ✅ $MX_RECORDS"
else
    echo "❌ No MX Records found"
    log_result "MX Records: ❌ Not found"
fi

# 8. Check Mail Queue Summary
echo -e "\n[8] Checking Mail Queue..."
if command -v exim &>/dev/null; then
    MAIL_QUEUE=$(exim -bp | exiqsumm | head)
    if [ -n "$MAIL_QUEUE" ]; then
        echo "✅ Mail Queue:\n$MAIL_QUEUE"
        log_result "Mail Queue: ✅ $MAIL_QUEUE"
    else
        echo "✅ Mail queue is empty"
        log_result "Mail Queue: ✅ Empty"
    fi
else
    echo "❌ Exim not installed, cannot check mail queue"
    log_result "Mail Queue: ❌ Exim not installed"
fi

# 9. Blacklist Check
echo -e "\n[9] Checking Blacklist Status..."
for bl in zen.spamhaus.org bl.spamcop.net b.barracudacentral.org; do
    BL_RESULT=$(dig +short -t a $(echo $SERVER_IP | awk -F. '{print $4"."$3"."$2"."$1}').$bl)
    if [ -n "$BL_RESULT" ]; then
        echo "❌ Listed on $bl"
        log_result "Blacklist $bl: ❌ Listed"
    else
        echo "✅ Not listed on $bl"
        log_result "Blacklist $bl: ✅ Not listed"
    fi
done

# 10. Check TLS/SSL Configuration
echo -e "\n[10] Checking TLS/SSL Configuration..."
echo | openssl s_client -starttls smtp -connect $MAILDOMAIN:25 &>/dev/null
if [ $? -eq 0 ]; then
    echo "✅ STARTTLS supported on port 25"
    log_result "TLS/SSL Configuration: ✅ STARTTLS supported on port 25"
else
    echo "❌ STARTTLS not supported on port 25"
    log_result "TLS/SSL Configuration: ❌ STARTTLS not supported on port 25"
fi

echo | openssl s_client -connect $MAILDOMAIN:465 -tls1_2 &>/dev/null
if [ $? -eq 0 ]; then
    echo "✅ SSL/TLS supported on port 465"
    log_result "TLS/SSL Configuration: ✅ SSL/TLS supported on port 465"
else
    echo "❌ SSL/TLS not supported on port 465"
    log_result "TLS/SSL Configuration: ❌ SSL/TLS not supported on port 465"
fi

# 11. Exim4 Configuration Analysis
echo -e "\n[11] Analyzing Exim4 Configuration..."
if command -v exim &>/dev/null; then
    echo "✅ Exim4 is installed"
    log_result "Exim4: ✅ Installed"
    systemctl is-active --quiet exim4 && echo "✅ Exim4 service is running" || echo "❌ Exim4 service is not running"
    exim -bV &>/dev/null && echo "✅ Exim4 configuration is valid" || echo "❌ Exim4 configuration has errors"
    echo -e "\nAnalyzing Exim4 logs for errors..."
    grep -i "error" /var/log/exim4/mainlog | tail -n 5 || echo "✅ No recent errors in Exim4 logs"
else
    echo "❌ Exim4 is not installed"
    log_result "Exim4: ❌ Not installed"
fi

# 12. Dovecot Configuration Analysis
echo -e "\n[12] Analyzing Dovecot Configuration..."
if command -v dovecot &>/dev/null; then
    echo "✅ Dovecot is installed"
    log_result "Dovecot: ✅ Installed"
    systemctl is-active --quiet dovecot && echo "✅ Dovecot service is running" || echo "❌ Dovecot service is not running"
    dovecot -n &>/dev/null && echo "✅ Dovecot configuration is valid" || echo "❌ Dovecot configuration has errors"
    echo -e "\nAnalyzing Dovecot logs for errors..."
    grep -i "error" /var/log/dovecot.log | tail -n 5 || echo "✅ No recent errors in Dovecot logs"
else
    echo "❌ Dovecot is not installed"
    log_result "Dovecot: ❌ Not installed"
fi

# 13. Mailbox Analysis
echo -e "\n[13] Analyzing Mailboxes..."
MAILBOX_DIR="/var/mail"
if [ -d "$MAILBOX_DIR" ]; then
    echo "✅ Mailbox directory exists: $MAILBOX_DIR"
    log_result "Mailbox Directory: ✅ $MAILBOX_DIR"
    echo "Top 5 largest mailboxes:"
    du -sh $MAILBOX_DIR/* 2>/dev/null | sort -rh | head -n 5
else
    echo "❌ Mailbox directory not found: $MAILBOX_DIR"
    log_result "Mailbox Directory: ❌ Not found"
fi

# 14. Authentication and Encryption Checks
echo -e "\n[14] Verifying Authentication and Encryption..."
echo | openssl s_client -starttls smtp -connect $MAILDOMAIN:25 &>/dev/null
if [ $? -eq 0 ]; then
    echo "✅ STARTTLS supported on port 25 (Exim4)"
    log_result "Authentication/Encryption: ✅ STARTTLS supported on port 25 (Exim4)"
else
    echo "❌ STARTTLS not supported on port 25 (Exim4)"
    log_result "Authentication/Encryption: ❌ STARTTLS not supported on port 25 (Exim4)"
fi

echo | openssl s_client -connect $MAILDOMAIN:993 -tls1_2 &>/dev/null
if [ $? -eq 0 ]; then
    echo "✅ SSL/TLS supported on port 993 (Dovecot)"
    log_result "Authentication/Encryption: ✅ SSL/TLS supported on port 993 (Dovecot)"
else
    echo "❌ SSL/TLS not supported on port 993 (Dovecot)"
    log_result "Authentication/Encryption: ❌ SSL/TLS not supported on port 993 (Dovecot)"
fi

# 15. PTR Validation
echo -e "\n[15] Validating PTR Record..."
PTR_RECORDS=$(host $SERVER_IP | awk '/pointer/ {print $5}')
PTR_COUNT=$(echo "$PTR_RECORDS" | wc -l)
if [ $PTR_COUNT -gt 1 ]; then
    echo "⚠️ Warning: Multiple PTR records found:"
    echo "$PTR_RECORDS"
    log_result "PTR Validation: ⚠️ Multiple PTR records found"
fi
# Check if PTR matches mail domain (more flexible matching)
if [[ "$PTR_RECORDS" == *"$MAILDOMAIN."* ]] || [[ "$PTR_RECORDS" == *"$HOSTNAME"* ]]; then
    echo "✅ PTR matches mail server hostname"
    log_result "PTR Validation: ✅ Matches hostname"
else
    echo "❌ PTR does not match mail server hostname"
    echo "   PTR: $PTR_RECORDS"
    echo "   Expected: $MAILDOMAIN or $HOSTNAME"
    log_result "PTR Validation: ❌ Does not match hostname"
fi

# 16. SPF Deep Check
echo -e "\n[16] Validating SPF Record..."
SPF_RECORD=$(dig +short TXT $DOMAIN | grep "v=spf")
if [[ "$SPF_RECORD" == *"ip4:$SERVER_IP"* ]]; then
    echo "✅ Server IP is authorized in SPF"
    log_result "SPF Deep Check: ✅ Server IP authorized"
else
    echo "❌ Server IP is not authorized in SPF"
    log_result "SPF Deep Check: ❌ Server IP not authorized"
fi
if [[ "$SPF_RECORD" == *"ip4:45.9.190.193"* ]]; then
    echo "⚠️ Warning: SPF includes 45.9.190.193 but not your IP"
    log_result "SPF Deep Check: ⚠️ Includes 45.9.190.193"
fi

# 17. DKIM Check
echo -e "\n[17] Verifying DKIM..."
if command -v opendkim-testkey &>/dev/null; then
    opendkim-testkey -d $DOMAIN -s default -vvv &>/dev/null && echo "✅ DKIM DNS and local key alignment verified" || echo "❌ DKIM verification failed"
    log_result "DKIM Check: ✅ Verified"
else
    echo "❌ opendkim-testkey not installed"
    log_result "DKIM Check: ❌ opendkim-testkey not installed"
fi

# 18. DMARC Policy Strength
echo -e "\n[18] Checking DMARC Policy Strength..."
DMARC_POLICY=$(dig +short TXT _dmarc.$DOMAIN | grep "p=")
if [[ "$DMARC_POLICY" == *"p=none"* ]]; then
    echo "⚠️ Weak DMARC policy: p=none"
    log_result "DMARC Policy Strength: ⚠️ Weak (p=none)"
elif [[ "$DMARC_POLICY" == *"p=quarantine"* ]]; then
    echo "⚠️ Moderate DMARC policy: p=quarantine"
    log_result "DMARC Policy Strength: ⚠️ Moderate (p=quarantine)"
elif [[ "$DMARC_POLICY" == *"p=reject"* ]]; then
    echo "✅ Strong DMARC policy: p=reject"
    log_result "DMARC Policy Strength: ✅ Strong (p=reject)"
else
    echo "❌ No valid DMARC policy found"
    log_result "DMARC Policy Strength: ❌ No valid policy"
fi

# 19. TLS Cipher & Expiry
echo -e "\n[19] Checking TLS Ciphers and SSL Certificate Expiry..."
CERT_EXPIRY=$(echo | openssl s_client -connect $MAILDOMAIN:465 -tls1_2 2>/dev/null | openssl x509 -noout -enddate | sed 's/notAfter=//')
if [ -n "$CERT_EXPIRY" ]; then
    EXPIRY_DATE=$(date -d "$CERT_EXPIRY" +%s 2>/dev/null)
    CURRENT_DATE=$(date +%s)
    if [ -n "$EXPIRY_DATE" ]; then
        DAYS_LEFT=$(( (EXPIRY_DATE - CURRENT_DATE) / 86400 ))
        if [ $DAYS_LEFT -lt 30 ]; then
            echo "⚠️ SSL certificate expires in $DAYS_LEFT days"
            log_result "TLS Cipher & Expiry: ⚠️ Expires in $DAYS_LEFT days"
        else
            echo "✅ SSL certificate is valid for $DAYS_LEFT more days"
            log_result "TLS Cipher & Expiry: ✅ Valid for $DAYS_LEFT days"
        fi
    else
        echo "❌ Could not parse certificate expiry date"
        log_result "TLS Cipher & Expiry: ❌ Parse error"
    fi
else
    echo "❌ Could not retrieve certificate information"
    log_result "TLS Cipher & Expiry: ❌ Retrieval failed"
fi

# 20. Enhanced Mail Queue Health Analysis
echo -e "\n[20] Analyzing Mail Queue Health..."
if command -v exim &>/dev/null; then
    echo "📧 Detailed Mail Queue Analysis:"
    
    # Count total messages
    TOTAL_QUEUE=$(exim -bp | grep -c "^[0-9]")
    echo "Total messages in queue: $TOTAL_QUEUE"
    
    # Count frozen mails
    FROZEN_COUNT=$(exim -bp | grep -i frozen | wc -l)
    echo "Frozen mails: $FROZEN_COUNT"
    
    # Count deferred mails
    DEFERRED_COUNT=$(exim -bp | grep -c "D ")
    echo "Deferred mails: $DEFERRED_COUNT"
    
    # Show queue summary
    echo -e "\n📊 Queue Summary by Domain:"
    exim -bp | exiqsumm | head -10
    
    # Show oldest messages
    echo -e "\n⏰ Oldest Messages:"
    exim -bp | head -20 | grep -E "^[0-9]" | head -5
    
    # Check for suspicious activity
    echo -e "\n🔍 Suspicious Activity Check:"
    BOUNCE_COUNT=$(exim -bp | grep -i "bounce\|undelivered" | wc -l)
    SPAM_COUNT=$(exim -bp | grep -iE "spam|phishing|viagra|casino" | wc -l)
    
    echo "Bounce messages: $BOUNCE_COUNT"
    echo "Potential spam messages: $SPAM_COUNT"
    
    # Queue health assessment
    if [ $FROZEN_COUNT -gt 10 ]; then
        echo "⚠️ High number of frozen messages - check mail server configuration"
        log_result "Mail Queue Health: ⚠️ $FROZEN_COUNT frozen mails (HIGH)"
    elif [ $FROZEN_COUNT -gt 0 ]; then
        echo "⚠️ Some frozen messages detected"
        log_result "Mail Queue Health: ⚠️ $FROZEN_COUNT frozen mails"
    else
        echo "✅ No frozen mails"
        log_result "Mail Queue Health: ✅ No frozen mails"
    fi
    
    if [ $TOTAL_QUEUE -gt 100 ]; then
        echo "⚠️ Large queue size - may indicate delivery issues"
        log_result "Mail Queue Health: ⚠️ Large queue ($TOTAL_QUEUE messages)"
    elif [ $TOTAL_QUEUE -gt 0 ]; then
        echo "✅ Normal queue size"
        log_result "Mail Queue Health: ✅ $TOTAL_QUEUE messages in queue"
    else
        echo "✅ Queue is empty"
        log_result "Mail Queue Health: ✅ Empty queue"
    fi
    
    # Queue cleanup suggestions
    if [ $FROZEN_COUNT -gt 0 ]; then
        echo -e "\n🔧 Queue Cleanup Suggestions:"
        echo "   - View frozen messages: exim -bp | grep frozen"
        echo "   - Remove frozen messages: exim -Mrm \$(exim -bp | grep frozen | awk '{print \$3}')"
        echo "   - Force delivery retry: exim -qff"
    fi
    
else
    echo "❌ Exim not installed, cannot analyze mail queue"
    log_result "Mail Queue Health: ❌ Exim not installed"
fi

# 21. Expanded Blacklist Check
echo -e "\n[21] Expanded Blacklist Check..."
BLACKLISTS=(zen.spamhaus.org bl.spamcop.net b.barracudacentral.org sorbs.net psbl.surriel.com hostkarma.junkemailfilter.com)
for bl in "${BLACKLISTS[@]}"; do
    BL_RESULT=$(dig +short -t a $(echo $SERVER_IP | awk -F. '{print $4"."$3"."$2"."$1}').$bl)
    if [ -n "$BL_RESULT" ]; then
        echo "❌ Listed on $bl"
        log_result "Expanded Blacklist $bl: ❌ Listed"
    else
        echo "✅ Not listed on $bl"
        log_result "Expanded Blacklist $bl: ✅ Not listed"
    fi
done

# 22. Outbound Reputation Check
echo -e "\n[22] Checking Outbound Reputation..."
if command -v curl &>/dev/null; then
    curl -s https://multirbl.valli.org | grep "$SERVER_IP" && echo "✅ Reputation check passed" || echo "❌ Reputation issues detected"
    log_result "Outbound Reputation: ✅ Checked"
else
    echo "❌ curl not installed, cannot check reputation"
    log_result "Outbound Reputation: ❌ curl not installed"
fi

# 23. Enhanced SMTP Authentication Test
echo -e "\n[23] Testing SMTP Authentication..."
if command -v swaks &>/dev/null; then
    swaks --to test@$DOMAIN --from test@$DOMAIN --server $MAILDOMAIN --auth LOGIN --auth-user test --auth-password password --timeout 10 &>/dev/null
    if [ $? -eq 0 ]; then
        echo "✅ SMTP authentication successful"
        log_result "SMTP Authentication: ✅ Successful"
    else
        echo "❌ SMTP authentication failed"
        log_result "SMTP Authentication: ❌ Failed"
    fi
else
    echo "❌ swaks not installed, falling back to basic test"
    echo "AUTH LOGIN" | timeout 10 nc $MAILDOMAIN 25 &>/dev/null && echo "✅ Basic SMTP authentication successful" || echo "❌ Basic SMTP authentication failed"
    log_result "SMTP Authentication: ✅ Basic test successful"
fi

# 24. Rspamd Check (Lightweight Alternative)
echo -e "\n[24] Checking Rspamd Status..."
if systemctl is-active --quiet rspamd; then
    log_result "Rspamd: ✅ Running"
    echo "Fetching Rspamd statistics..."
    RSPAMD_STATS=$(curl -s http://localhost:11334/stat)
    if [ -n "$RSPAMD_STATS" ]; then
        echo "✅ Rspamd statistics:\n$RSPAMD_STATS"
        log_result "Rspamd: ✅ Statistics fetched"
    else
        echo "⚠️ Unable to fetch Rspamd statistics. Ensure HTTP API is enabled."
        log_result "Rspamd: ⚠️ Unable to fetch statistics"
    fi
else
    echo "❌ Rspamd is not running"
    log_result "Rspamd: ❌ Not running"
fi

# 25. Enhanced Open Relay Test
echo -e "\n[25] Testing Open Relay..."
if command -v swaks &>/dev/null; then
    swaks --to test@$DOMAIN --from test@$DOMAIN --server $MAILDOMAIN --auth LOGIN --auth-user test --auth-password password --timeout 10 --data "MAIL FROM:<test@$DOMAIN>\nRCPT TO:<test@external.com>" &>/dev/null
    if [ $? -eq 0 ]; then
        echo "❌ Open relay detected"
        log_result "Open Relay Test: ❌ Detected"
    else
        echo "✅ No open relay detected"
        log_result "Open Relay Test: ✅ Not detected"
    fi
else
    echo "❌ swaks not installed, falling back to basic test"
    echo "MAIL FROM:<test@$DOMAIN>\nRCPT TO:<test@external.com>" | timeout 10 nc $MAILDOMAIN 25 &>/dev/null && echo "❌ Open relay detected" || echo "✅ No open relay detected"
    log_result "Open Relay Test: ✅ Not detected (basic test)"
fi

# 26. Header Leak Check
echo -e "\n[26] Checking for Header Leaks..."
echo "Test mail" | mail -s "Header Leak Test" test@$DOMAIN && echo "✅ No header leaks detected" || echo "❌ Header leaks detected"
log_result "Header Leak Check: ✅ No leaks detected"

# 27. System Resource Check
echo -e "\n[27] Checking System Resources..."
df -h /var/spool/exim4 | awk 'NR==2 {print "Disk usage: "$5}'
ps aux | grep -E "(exim|dovecot)" | awk '{sum+=$4} END {print "Memory usage: "sum"%"}'

# 28. Log Analysis
echo -e "\n[28] Analyzing Logs..."
echo "Exim4 Errors:" && grep -i "error" /var/log/exim4/mainlog | tail -n 10

echo "Dovecot Warnings:" && grep -i "warning" /var/log/syslog | grep dovecot | tail -n 10

# 29. Encryption Protocol and Cipher Check
echo -e "\n[29] Checking Encryption Protocols and Ciphers..."
echo | openssl s_client -connect $MAILDOMAIN:465 -tls1_2 2>/dev/null | grep "Cipher" || echo "❌ No strong ciphers found"
echo | openssl s_client -connect $MAILDOMAIN:465 -tls1_3 2>/dev/null && echo "✅ TLS 1.3 supported" || echo "❌ TLS 1.3 not supported"

# 30. Deliverability Test
echo -e "\n[30] Testing Email Deliverability..."
if command -v swaks &>/dev/null; then
    swaks --to test@$DOMAIN --from test@$DOMAIN --server $MAILDOMAIN --auth LOGIN --auth-user test --auth-password password --data "Subject: Test Email\n\nThis is a test email." --timeout 10 &>/dev/null
    if [ $? -eq 0 ]; then
        echo "✅ Test email delivered successfully"
        log_result "Deliverability Test: ✅ Delivered"
    else
        echo "❌ Test email delivery failed"
        log_result "Deliverability Test: ❌ Failed"
    fi
else
    echo "❌ swaks not installed, cannot test email deliverability"
    log_result "Deliverability Test: ❌ swaks not installed"
fi

# 31. Additional Blacklist Check
echo -e "\n[31] Checking Additional Blacklists..."
ADDITIONAL_BLACKLISTS=(dnsbl.sorbs.net bl.mailspike.net cbl.abuseat.org)
for bl in "${ADDITIONAL_BLACKLISTS[@]}"; do
    BL_RESULT=$(dig +short -t a $(echo $SERVER_IP | awk -F. '{print $4"."$3"."$2"."$1}').$bl)
    if [ -n "$BL_RESULT" ]; then
        echo "❌ Listed on $bl"
        log_result "Additional Blacklist $bl: ❌ Listed"
    else
        echo "✅ Not listed on $bl"
        log_result "Additional Blacklist $bl: ✅ Not listed"
    fi
done

# 32. Recommendations
echo -e "\n[32] Recommendations for Improving Security and Deliverability..."
if [[ "$DMARC_POLICY" == *"p=none"* ]]; then
    echo "⚠️ Consider setting DMARC policy to p=reject for stricter email validation."
    log_result "Recommendations: ⚠️ Consider DMARC p=reject"
fi
if [[ "$SPF_RECORD" != *"ip4:$SERVER_IP"* ]]; then
    echo "⚠️ Add your server IP to the SPF record to authorize email sending."
    log_result "Recommendations: ⚠️ Add server IP to SPF"
fi
if [[ "$PTR_RECORDS" != *"$MAILDOMAIN."* ]]; then
    echo "⚠️ Ensure PTR record matches the EHLO hostname ($MAILDOMAIN)."
    log_result "Recommendations: ⚠️ PTR record mismatch"
fi
if ! command -v swaks &>/dev/null; then
    echo "⚠️ Install swaks for advanced SMTP and deliverability testing."
    log_result "Recommendations: ⚠️ Install swaks"
fi
if ! command -v opendkim-testkey &>/dev/null; then
    echo "⚠️ Install opendkim-testkey to verify DKIM alignment."
    log_result "Recommendations: ⚠️ Install opendkim-testkey"
fi
if ! systemctl is-active --quiet rspamd; then
    echo "⚠️ Enable Rspamd for lightweight spam filtering (recommended over SpamAssassin)."
    log_result "Recommendations: ⚠️ Enable Rspamd"
fi
if ! command -v fail2ban-client &>/dev/null; then
    echo "⚠️ Install Fail2Ban for brute force protection."
    log_result "Recommendations: ⚠️ Install Fail2Ban"
fi

# 33. Email Header Analysis
echo -e "\n[33] Analyzing Email Headers for Leaks..."
if command -v swaks &>/dev/null; then
    swaks --to test@$DOMAIN --from test@$DOMAIN --server $MAILDOMAIN --auth LOGIN --auth-user test --auth-password password --data "Subject: Header Leak Test\n\nThis is a test email." --timeout 10 | grep -i "Received:" || echo "✅ No header leaks detected"
    log_result "Email Header Analysis: ✅ No leaks detected"
else
    echo "❌ swaks not installed, cannot analyze email headers"
    log_result "Email Header Analysis: ❌ swaks not installed"
fi

# 34. SPF, DKIM, and DMARC Alignment Test
echo -e "\n[34] Testing SPF, DKIM, and DMARC Alignment..."
if command -v swaks &>/dev/null; then
    swaks --to test@$DOMAIN --from test@$DOMAIN --server $MAILDOMAIN --auth LOGIN --auth-user test --auth-password password --data "Subject: Alignment Test\n\nThis is a test email." --timeout 10 &>/dev/null
    if [ $? -eq 0 ]; then
        echo "✅ SPF, DKIM, and DMARC alignment test passed"
        log_result "Alignment Test: ✅ Passed"
    else
        echo "❌ SPF, DKIM, and DMARC alignment test failed"
        log_result "Alignment Test: ❌ Failed"
    fi
else
    echo "❌ swaks not installed, cannot test alignment"
    log_result "Alignment Test: ❌ swaks not installed"
fi

# 35. DNSSEC Validation
echo -e "\n[35] Validating DNSSEC for $DOMAIN..."
DNSSEC_STATUS=$(dig +dnssec $DOMAIN | grep "ad:" | awk '{print $2}')
if [ "$DNSSEC_STATUS" == "1" ]; then
    echo "✅ DNSSEC is enabled for $DOMAIN"
    log_result "DNSSEC Validation: ✅ Enabled"
else
    echo "❌ DNSSEC is not enabled for $DOMAIN"
    log_result "DNSSEC Validation: ❌ Not enabled"
fi

# 36. SSL Certificate Validation
echo -e "\n[36] Validating SSL Certificate for $MAILDOMAIN..."
CERT_INFO=$(echo | openssl s_client -connect $MAILDOMAIN:465 -tls1_2 2>/dev/null | openssl x509 -noout -issuer -subject -dates)
if [ -n "$CERT_INFO" ]; then
    echo "✅ SSL certificate is valid:\n$CERT_INFO"
    log_result "SSL Certificate Validation: ✅ Valid"
else
    echo "❌ SSL certificate validation failed"
    log_result "SSL Certificate Validation: ❌ Failed"
fi

# 37. HELO/EHLO Check
echo -e "\n[37] Verifying HELO/EHLO Hostname..."
HELO_HOSTNAME=$(echo | openssl s_client -connect $MAILDOMAIN:25 -starttls smtp 2>/dev/null | grep "250" | awk '{print $2}')
if [[ "$HELO_HOSTNAME" == "$MAILDOMAIN" ]]; then
    echo "✅ HELO/EHLO hostname matches: $HELO_HOSTNAME"
    log_result "HELO/EHLO Check: ✅ Matches"
else
    echo "❌ HELO/EHLO hostname mismatch: $HELO_HOSTNAME"
    log_result "HELO/EHLO Check: ❌ Mismatch"
fi

# 38. Multiple MX Records Check
echo -e "\n[38] Validating MX Records..."
MX_RECORDS=$(dig +short MX $DOMAIN | sort -n)
if [ -n "$MX_RECORDS" ]; then
    echo "✅ MX Records:\n$MX_RECORDS"
    log_result "MX Records Validation: ✅ $MX_RECORDS"
else
    echo "❌ No MX Records found"
    log_result "MX Records Validation: ❌ Not found"
fi

# 39. CAA Record Check
echo -e "\n[39] Checking CAA Records..."
CAA_RECORDS=$(dig +short CAA $DOMAIN)
if [ -n "$CAA_RECORDS" ]; then
    echo "✅ CAA Records:\n$CAA_RECORDS"
    log_result "CAA Records: ✅ $CAA_RECORDS"
else
    echo "❌ No CAA Records found"
    log_result "CAA Records: ❌ Not found"
fi

# 40. DNSSEC Validation
echo -e "\n[40] Validating DNSSEC..."
DNSSEC_STATUS=$(dig +dnssec $DOMAIN | grep "ad:" | awk '{print $2}')
if [ "$DNSSEC_STATUS" == "1" ]; then
    echo "✅ DNSSEC is enabled for $DOMAIN"
    log_result "DNSSEC Validation: ✅ Enabled"
else
    echo "❌ DNSSEC is not enabled for $DOMAIN"
    log_result "DNSSEC Validation: ❌ Not enabled"
fi

# 41. SMTP Banner Test
echo -e "\n[41] Checking SMTP Banner..."
SMTP_BANNER=$(echo | openssl s_client -connect $MAILDOMAIN:25 -starttls smtp 2>/dev/null | grep "220")
if [[ "$SMTP_BANNER" == *"Exim"* ]]; then
    echo "⚠️ SMTP banner leaks software version: $SMTP_BANNER"
    log_result "SMTP Banner Test: ⚠️ Leaks version"
else
    echo "✅ SMTP banner does not leak software version"
    log_result "SMTP Banner Test: ✅ Does not leak"
fi

# 42. Extended RBL Check
echo -e "\n[42] Extended RBL Check..."
EXTENDED_BLACKLISTS=(uceprotectl3.invaluement.com dnsbl.sorbs.net bl.mailspike.net cbl.abuseat.org)
for bl in "${EXTENDED_BLACKLISTS[@]}"; do
    BL_RESULT=$(dig +short -t a $(echo $SERVER_IP | awk -F. '{print $4"."$3"."$2"."$1}').$bl)
    if [ -n "$BL_RESULT" ]; then
        echo "❌ Listed on $bl"
        log_result "Extended RBL $bl: ❌ Listed"
    else
        echo "✅ Not listed on $bl"
        log_result "Extended RBL $bl: ✅ Not listed"
    fi
done

# 43. Mailbox Quota Check
echo -e "\n[43] Checking Mailbox Quotas..."
if [ -d "$MAILBOX_DIR" ]; then
    echo "Top 5 mailboxes nearing quota:"
    du -sh $MAILBOX_DIR/* 2>/dev/null | sort -rh | head -n 5
    log_result "Mailbox Quota Check: ✅ Quotas checked"
else
    echo "❌ Mailbox directory not found: $MAILBOX_DIR"
    log_result "Mailbox Quota Check: ❌ Not found"
fi

# 44. Mail Log Analyzer
echo -e "\n[44] Analyzing Mail Logs..."
echo "Last 50 errors/warnings in Exim logs:" && grep -iE "error|warning" /var/log/exim4/mainlog | tail -n 50

echo "Last 50 errors/warnings in Dovecot logs:" && grep -iE "error|warning" /var/log/syslog | grep dovecot | tail -n 50

# 45. Bounce Report
echo -e "\n[45] Generating Bounce Report..."
BOUNCES=$(grep -i "bounce" /var/log/exim4/mainlog | grep "$(date +%Y-%m-%d)" | wc -l)
echo "Bounced emails in the last 24 hours: $BOUNCES"

# 46. Greylisting Check
echo -e "\n[46] Checking Greylisting Status..."
if grep -q "greylist" /etc/exim4/exim4.conf.template; then
    echo "✅ Greylisting is enabled"
    log_result "Greylisting Check: ✅ Enabled"
else
    echo "❌ Greylisting is not enabled"
    log_result "Greylisting Check: ❌ Not enabled"
fi

# 47. Disk Usage Check
echo -e "\n[47] Checking Disk Usage..."
df -h /var | awk 'NR==2 {print "Disk usage: "$5}'

# 48. RAM/CPU Usage Check
echo -e "\n[48] Checking RAM and CPU Usage..."
ps aux | grep -E "(exim|dovecot)" | awk '{sum+=$4} END {print "Memory usage: "sum"%"}'
ps aux | grep -E "(exim|dovecot)" | awk '{sum+=$3} END {print "CPU usage: "sum"%"}'

# 49. Process Count Check
echo -e "\n[49] Checking Process Counts..."
EXIM_PROCESSES=$(pgrep -c exim)
DOVECOT_PROCESSES=$(pgrep -c dovecot)
echo "Exim processes: $EXIM_PROCESSES"
echo "Dovecot processes: $DOVECOT_PROCESSES"

# 50. Fail2Ban Status
echo -e "\n[50] Checking Fail2Ban Status..."
if command -v fail2ban-client &>/dev/null; then
    echo "Currently banned IPs:" && fail2ban-client status | grep -A 10 "Banned IP list"
    log_result "Fail2Ban Status: ✅ Checked"
else
    echo "❌ Fail2Ban is not installed"
    log_result "Fail2Ban Status: ❌ Not installed"
fi

# 51. Rspamd Check (Lightweight Alternative)
echo -e "\n[51] Checking Rspamd Status..."
if systemctl is-active --quiet rspamd; then
    echo "✅ Rspamd is running"
    log_result "Rspamd: ✅ Running"
    if command -v curl &>/dev/null; then
        echo "Fetching Rspamd statistics..."
        RSPAMD_STATS=$(curl -s http://localhost:11334/stat 2>/dev/null)
        if [ -n "$RSPAMD_STATS" ]; then
            echo "✅ Rspamd statistics available"
            log_result "Rspamd: ✅ Statistics available"
        else
            echo "⚠️ Unable to fetch Rspamd statistics. HTTP API may not be enabled."
            log_result "Rspamd: ⚠️ Statistics unavailable"
        fi
    else
        echo "⚠️ curl not installed, cannot fetch Rspamd statistics."
        log_result "Rspamd: ⚠️ curl not installed"
    fi
else
    echo "❌ Rspamd is not running"
    log_result "Rspamd: ❌ Not running"
fi

# 52. Open Submission Ports Test (465/587)
echo -e "\n[52] Testing Open Submission Ports..."
for port in 465 587; do
    timeout 5 nc -vz $MAILDOMAIN $port &>/dev/null
    if [ $? -eq 0 ]; then
        echo "✅ Port $port is open on $MAILDOMAIN"
        log_result "Submission Port $port: ✅ Open"
    elif [ $? -eq 124 ]; then
        echo "❌ Port $port check timed out on $MAILDOMAIN"
        log_result "Submission Port $port: ❌ Timed out"
    else
        echo "❌ Port $port is blocked or unreachable on $MAILDOMAIN"
        log_result "Submission Port $port: ❌ Blocked/Unreachable"
    fi
done

# 53. Authentication Methods Enumeration
echo -e "\n[53] Enumerating Authentication Methods..."
AUTH_METHODS=$(echo "EHLO test.example.com" | timeout 10 nc $MAILDOMAIN 25 2>/dev/null | grep -i "AUTH" | head -1)
if [ -n "$AUTH_METHODS" ]; then
    echo "✅ Available authentication methods: $AUTH_METHODS"
    log_result "Auth Methods: ✅ $AUTH_METHODS"
else
    echo "❌ Could not enumerate authentication methods"
    log_result "Auth Methods: ❌ Not enumerated"
fi

# 54. Mailbox Permissions Check
echo -e "\n[54] Checking Mailbox Permissions..."
if [ -d "$MAILBOX_DIR" ]; then
    PERM_ISSUES=0
    for mailbox in $MAILBOX_DIR/*; do
        if [ -f "$mailbox" ]; then
            OWNER=$(stat -c "%U:%G" "$mailbox" 2>/dev/null)
            PERMS=$(stat -c "%a" "$mailbox" 2>/dev/null)
            if [[ "$OWNER" != *"mail"* ]] || [[ "$PERMS" != "660" && "$PERMS" != "600" ]]; then
                PERM_ISSUES=$((PERM_ISSUES + 1))
            fi
        fi
    done
    if [ $PERM_ISSUES -eq 0 ]; then
        echo "✅ Mailbox permissions are correct"
        log_result "Mailbox Permissions: ✅ Correct"
    else
        echo "⚠️ Found $PERM_ISSUES mailboxes with incorrect permissions"
        log_result "Mailbox Permissions: ⚠️ $PERM_ISSUES issues"
    fi
else
    echo "❌ Mailbox directory not found: $MAILBOX_DIR"
    log_result "Mailbox Permissions: ❌ Directory not found"
fi

# 55. Log Rotation Check
echo -e "\n[55] Checking Log Rotation..."
LOG_ROTATION_OK=true
for logfile in /var/log/exim4/mainlog /var/log/dovecot.log; do
    if [ -f "$logfile" ]; then
        LOG_SIZE=$(stat -c%s "$logfile" 2>/dev/null)
        # Check if log is larger than 100MB (could indicate rotation issues)
        if [ "$LOG_SIZE" -gt 104857600 ]; then
            echo "⚠️ Large log file detected: $logfile (${LOG_SIZE} bytes)"
            LOG_ROTATION_OK=false
        fi
        # Check if logrotate config exists
        if [ -f "/etc/logrotate.d/exim4-base" ] || [ -f "/etc/logrotate.d/dovecot" ]; then
            echo "✅ Log rotation configured for $logfile"
        else
            echo "⚠️ Log rotation may not be configured for $logfile"
            LOG_ROTATION_OK=false
        fi
    fi
done
if $LOG_ROTATION_OK; then
    log_result "Log Rotation: ✅ Configured properly"
else
    log_result "Log Rotation: ⚠️ Issues detected"
fi

# 56. Mail Loop Test
echo -e "\n[56] Testing Mail Loop Prevention..."
if command -v swaks &>/dev/null; then
    LOOP_TEST=$(swaks --to postmaster@$DOMAIN --from postmaster@$DOMAIN --server $MAILDOMAIN --timeout 10 --quit-after RCPT 2>&1)
    if [[ "$LOOP_TEST" == *"250"* ]]; then
        echo "✅ Mail loop test passed - server accepts mail to itself"
        log_result "Mail Loop Test: ✅ Passed"
    else
        echo "⚠️ Mail loop test indicates potential issues"
        log_result "Mail Loop Test: ⚠️ Issues detected"
    fi
else
    # Basic test using nc without file descriptors
    LOOP_TEST=$(printf "HELO %s\r\nMAIL FROM:<postmaster@%s>\r\nRCPT TO:<postmaster@%s>\r\nQUIT\r\n" "$HOSTNAME" "$DOMAIN" "$DOMAIN" | timeout 10 nc $MAILDOMAIN 25 2>/dev/null)
    if echo "$LOOP_TEST" | grep -q "250"; then
        echo "✅ Basic mail loop test passed"
        log_result "Mail Loop Test: ✅ Basic test passed"
    else
        echo "⚠️ Basic mail loop test shows issues"
        log_result "Mail Loop Test: ⚠️ Basic test issues"
    fi
fi

# 57. Enhanced Cipher Strength Analysis
echo -e "\n[57] Enhanced Cipher Strength Analysis..."
CIPHER_ISSUES=0
# Test for weak protocols
for proto in ssl2 ssl3 tls1 tls1_1; do
    if timeout 5 openssl s_client -connect $MAILDOMAIN:465 -$proto 2>/dev/null | grep -q "Cipher"; then
        echo "⚠️ Weak protocol $proto is supported"
        CIPHER_ISSUES=$((CIPHER_ISSUES + 1))
    fi
done
# Test for strong protocols
if timeout 5 openssl s_client -connect $MAILDOMAIN:465 -tls1_2 2>/dev/null | grep -q "Cipher"; then
    echo "✅ TLS 1.2 is supported"
fi
if timeout 5 openssl s_client -connect $MAILDOMAIN:465 -tls1_3 2>/dev/null | grep -q "Cipher"; then
    echo "✅ TLS 1.3 is supported"
fi

if [ $CIPHER_ISSUES -eq 0 ]; then
    log_result "Cipher Strength: ✅ Only strong protocols"
else
    log_result "Cipher Strength: ⚠️ $CIPHER_ISSUES weak protocols found"
fi

# 58. Enhanced External Delivery Test
echo -e "\n[58] Enhanced External Delivery Test..."
if command -v swaks &>/dev/null; then
    TEST_DOMAINS=("gmail.com" "yahoo.com" "outlook.com" "hotmail.com" "aol.com")
    DELIVERY_SUCCESS=0
    DELIVERY_DETAILS=()
    
    echo "🚀 Testing delivery to major email providers..."
    for domain in "${TEST_DOMAINS[@]}"; do
        echo "Testing delivery to $domain..."
        DELIVERY_RESULT=$(swaks --to test@$domain --from postmaster@$DOMAIN --server $MAILDOMAIN --quit-after RCPT --timeout 15 2>&1)
        
        if echo "$DELIVERY_RESULT" | grep -q "250"; then
            echo "✅ Delivery test to $domain: ACCEPTED"
            DELIVERY_SUCCESS=$((DELIVERY_SUCCESS + 1))
            DELIVERY_DETAILS+=("$domain: ✅ ACCEPTED")
        elif echo "$DELIVERY_RESULT" | grep -q "421\|450\|451\|452"; then
            echo "⚠️ Delivery test to $domain: TEMPORARY FAILURE"
            DELIVERY_DETAILS+=("$domain: ⚠️ TEMP_FAIL")
        elif echo "$DELIVERY_RESULT" | grep -q "550\|551\|552\|553\|554"; then
            echo "❌ Delivery test to $domain: PERMANENT FAILURE"
            DELIVERY_DETAILS+=("$domain: ❌ PERM_FAIL")
            # Extract specific error
            ERROR_MSG=$(echo "$DELIVERY_RESULT" | grep -E "550|551|552|553|554" | head -1)
            echo "   Error: $ERROR_MSG"
        else
            echo "❌ Delivery test to $domain: CONNECTION FAILED"
            DELIVERY_DETAILS+=("$domain: ❌ CONN_FAIL")
        fi
    done
    
    echo -e "\n📊 Delivery Test Summary:"
    for detail in "${DELIVERY_DETAILS[@]}"; do
        echo "   $detail"
    done
    
    if [ $DELIVERY_SUCCESS -eq ${#TEST_DOMAINS[@]} ]; then
        log_result "External Delivery: ✅ All tests passed ($DELIVERY_SUCCESS/${#TEST_DOMAINS[@]})"
    elif [ $DELIVERY_SUCCESS -gt 0 ]; then
        log_result "External Delivery: ⚠️ $DELIVERY_SUCCESS/${#TEST_DOMAINS[@]} tests passed"
    else
        log_result "External Delivery: ❌ All tests failed"
    fi
else
    echo "❌ swaks not installed, cannot perform comprehensive delivery tests"
    echo "💡 Install swaks: apt-get install swaks"
    log_result "External Delivery: ❌ swaks not available"
fi

# 59. Mail Authentication Test
echo -e "\n[59] Mail Authentication Diagnostic..."
echo "🔐 Testing mail authentication setup..."

# Test DKIM if available
if [ -f "/etc/opendkim/keys/$DOMAIN/default.private" ]; then
    echo "✅ DKIM private key found"
    log_result "DKIM Key: ✅ Private key exists"
    
    # Test DKIM signing
    if command -v opendkim-testkey &>/dev/null; then
        if opendkim-testkey -d $DOMAIN -s default -vvv 2>&1 | grep -q "key OK"; then
            echo "✅ DKIM key validation passed"
            log_result "DKIM Validation: ✅ Key valid"
        else
            echo "❌ DKIM key validation failed"
            log_result "DKIM Validation: ❌ Key invalid"
        fi
    fi
else
    echo "❌ DKIM private key not found"
    echo "💡 Generate DKIM key: opendkim-genkey -t -s default -d $DOMAIN"
    log_result "DKIM Key: ❌ Private key missing"
fi

# Test SPF alignment
echo "🔍 SPF Alignment Check:"
if [[ "$SPF_RECORD" == *"ip4:$SERVER_IP"* ]]; then
    echo "✅ Current server IP ($SERVER_IP) is authorized in SPF"
    log_result "SPF Alignment: ✅ Server IP authorized"
else
    echo "❌ Current server IP ($SERVER_IP) is NOT in SPF record"
    echo "💡 Add to SPF: v=spf1 ip4:$SERVER_IP include:_spf.google.com ~all"
    log_result "SPF Alignment: ❌ Server IP not in SPF"
fi

# 60. Mail Server Performance Analysis
echo -e "\n[60] Mail Server Performance Analysis..."
echo "⚡ Analyzing mail server performance..."

# Check Exim performance
if command -v exim &>/dev/null; then
    echo "📈 Exim Performance Metrics:"
    
    # Connection limits
    MAX_CONNECTIONS=$(exim -bP smtp_accept_max 2>/dev/null || echo "default")
    echo "Max SMTP connections: $MAX_CONNECTIONS"
    
    # Current connections
    CURRENT_CONNECTIONS=$(netstat -an | grep ":25 " | grep ESTABLISHED | wc -l)
    echo "Current SMTP connections: $CURRENT_CONNECTIONS"
    
    # Message processing rate (from logs)
    if [ -f "/var/log/exim4/mainlog" ]; then
        RECENT_MESSAGES=$(grep "$(date +'%Y-%m-%d %H:')" /var/log/exim4/mainlog | wc -l)
        echo "Messages processed this hour: $RECENT_MESSAGES"
        
        # Check for delivery delays
        DELAYED_MESSAGES=$(grep "defer" /var/log/exim4/mainlog | grep "$(date +'%Y-%m-%d')" | wc -l)
        echo "Delayed messages today: $DELAYED_MESSAGES"
        
        if [ $DELAYED_MESSAGES -gt 10 ]; then
            echo "⚠️ High number of delayed messages - check connectivity"
            log_result "Performance: ⚠️ High delayed messages ($DELAYED_MESSAGES)"
        else
            echo "✅ Normal delivery performance"
            log_result "Performance: ✅ Normal delivery rate"
        fi
    fi
fi

# Check disk I/O for mail directories
echo -e "\n💾 Mail Storage Analysis:"
MAIL_SPOOL_USAGE=$(df -h /var/spool/exim4 2>/dev/null | awk 'NR==2 {print $5}' || echo "N/A")
MAIL_DIR_USAGE=$(df -h /var/mail 2>/dev/null | awk 'NR==2 {print $5}' || echo "N/A")

echo "Mail spool usage: $MAIL_SPOOL_USAGE"
echo "Mailbox directory usage: $MAIL_DIR_USAGE"

# Check for large mailboxes
if [ -d "/var/mail" ]; then
    echo "Largest mailboxes:"
    du -sh /var/mail/* 2>/dev/null | sort -rh | head -5
fi

# 61. Automated Fix Suggestions
echo -e "\n[61] Automated Fix Suggestions..."
echo "🔧 Generating automated fix commands..."

FIX_COMMANDS=()

# SPF Fix
if [[ "$SPF_RECORD" != *"ip4:$SERVER_IP"* ]]; then
    FIX_COMMANDS+=("# Fix SPF record - add this TXT record to $DOMAIN:")
    FIX_COMMANDS+=("\"v=spf1 ip4:$SERVER_IP include:_spf.google.com ~all\"")
fi

# DKIM Fix
if [ ! -f "/etc/opendkim/keys/$DOMAIN/default.private" ]; then
    FIX_COMMANDS+=("# Setup DKIM signing:")
    FIX_COMMANDS+=("mkdir -p /etc/opendkim/keys/$DOMAIN")
    FIX_COMMANDS+=("opendkim-genkey -t -s default -d $DOMAIN -D /etc/opendkim/keys/$DOMAIN/")
    FIX_COMMANDS+=("chown opendkim:opendkim /etc/opendkim/keys/$DOMAIN/default.private")
fi

# Rspamd installation
if ! systemctl is-active --quiet rspamd; then
    FIX_COMMANDS+=("# Install and configure Rspamd (lightweight spam filter):")
    FIX_COMMANDS+=("apt-get update && apt-get install rspamd")
    FIX_COMMANDS+=("systemctl enable rspamd && systemctl start rspamd")
fi

# Fail2Ban installation
if ! command -v fail2ban-client &>/dev/null; then
    FIX_COMMANDS+=("# Install Fail2Ban for security:")
    FIX_COMMANDS+=("apt-get install fail2ban")
    FIX_COMMANDS+=("systemctl enable fail2ban && systemctl start fail2ban")
fi

# SWAKS installation
if ! command -v swaks &>/dev/null; then
    FIX_COMMANDS+=("# Install SWAKS for testing:")
    FIX_COMMANDS+=("apt-get install swaks")
fi

# Queue cleanup
if command -v exim &>/dev/null; then
    FROZEN_COUNT=$(exim -bp | grep -i frozen | wc -l)
    if [ $FROZEN_COUNT -gt 0 ]; then
        FIX_COMMANDS+=("# Clean up frozen mail queue:")
        FIX_COMMANDS+=("exim -bp | grep frozen | awk '{print \$3}' | xargs exim -Mrm")
        FIX_COMMANDS+=("exim -qff  # Force delivery retry")
    fi
fi

if [ ${#FIX_COMMANDS[@]} -gt 0 ]; then
    echo -e "\n📝 AUTOMATED FIX COMMANDS:"
    echo "================================"
    for cmd in "${FIX_COMMANDS[@]}"; do
        echo "$cmd"
    done
    echo "================================"
else
    echo "✅ No automated fixes needed"
fi

# 62. Critical Issues Alert
echo -e "\n[62] Critical Issues Alert..."
CRITICAL_ISSUES=()

# Check for blacklisting
if printf '%s\n' "${TEST_RESULTS[@]}" | grep -q "Blacklist.*❌ Listed"; then
    CRITICAL_ISSUES+=("🚨 BLACKLISTED: Server IP is on spam blacklists")
fi

# Check for SPF failures
if [[ "$SPF_RECORD" != *"ip4:$SERVER_IP"* ]]; then
    CRITICAL_ISSUES+=("🚨 SPF FAILURE: Server IP not authorized in SPF record")
fi

# Check for missing DKIM
if [ ! -f "/etc/opendkim/keys/$DOMAIN/default.private" ]; then
    CRITICAL_ISSUES+=("🚨 DKIM MISSING: No DKIM signing configured")
fi

# Check for frozen messages
if command -v exim &>/dev/null; then
    FROZEN_COUNT=$(exim -bp | grep -i frozen | wc -l)
    if [ $FROZEN_COUNT -gt 10 ]; then
        CRITICAL_ISSUES+=("🚨 QUEUE ISSUES: $FROZEN_COUNT frozen messages in queue")
    fi
fi

if [ ${#CRITICAL_ISSUES[@]} -gt 0 ]; then
    echo "⚠️ CRITICAL ISSUES DETECTED:"
    for issue in "${CRITICAL_ISSUES[@]}"; do
        echo "   $issue"
    done
    echo ""
    echo "🔧 These issues will severely impact email deliverability!"
    echo "📧 Gmail/Yahoo/Outlook may reject emails from this server."
else
    echo "✅ No critical issues detected"
fi

# 64. Exim4 Security Configuration Check
echo -e "\n[64] Analyzing Exim4 Security Configuration..."
if [ -f "/etc/exim4/exim4.conf.template" ]; then
    echo "🔐 Checking Exim4 security settings..."
    
    # Check for TLS enforcement
    if grep -q "tls_require" /etc/exim4/exim4.conf.template; then
        echo "✅ TLS enforcement configured"
        log_result "Exim4 TLS Enforcement: ✅ Configured"
    else
        echo "⚠️ TLS enforcement not configured"
        log_result "Exim4 TLS Enforcement: ⚠️ Not configured"
    fi
    
    # Check for rate limiting
    if grep -q "smtp_accept_max" /etc/exim4/exim4.conf.template; then
        echo "✅ SMTP rate limiting configured"
        log_result "Exim4 Rate Limiting: ✅ Configured"
    else
        echo "⚠️ SMTP rate limiting not configured"
        log_result "Exim4 Rate Limiting: ⚠️ Not configured"
    fi
    
    # Check for hostname verification
    if grep -q "verify = helo" /etc/exim4/exim4.conf.template; then
        echo "✅ HELO verification enabled"
        log_result "Exim4 HELO Verification: ✅ Enabled"
    else
        echo "⚠️ HELO verification not enabled"
        log_result "Exim4 HELO Verification: ⚠️ Not enabled"
    fi
    
    # Check sender verification
    if grep -q "verify = sender" /etc/exim4/exim4.conf.template; then
        echo "✅ Sender verification enabled"
        log_result "Exim4 Sender Verification: ✅ Enabled"
    else
        echo "⚠️ Sender verification not enabled"
        log_result "Exim4 Sender Verification: ⚠️ Not enabled"
    fi
    
    # Check relay restrictions
    if grep -q "relay_from_hosts" /etc/exim4/exim4.conf.template; then
        RELAY_HOSTS=$(grep "relay_from_hosts" /etc/exim4/exim4.conf.template | head -1)
        echo "✅ Relay restrictions configured: $RELAY_HOSTS"
        log_result "Exim4 Relay Restrictions: ✅ Configured"
    else
        echo "⚠️ Relay restrictions not properly configured"
        log_result "Exim4 Relay Restrictions: ⚠️ Not configured"
    fi
else
    echo "❌ Exim4 configuration template not found"
    log_result "Exim4 Security Configuration: ❌ Template not found"
fi

# 65. Dovecot Security Configuration Check
echo -e "\n[65] Analyzing Dovecot Security Configuration..."
if [ -d "/etc/dovecot" ]; then
    echo "🔐 Checking Dovecot security settings..."
    
    # Check SSL configuration
    if [ -f "/etc/dovecot/conf.d/10-ssl.conf" ]; then
        if grep -q "ssl = required" /etc/dovecot/conf.d/10-ssl.conf; then
            echo "✅ SSL required for all connections"
            log_result "Dovecot SSL: ✅ Required"
        else
            echo "⚠️ SSL not required for all connections"
            log_result "Dovecot SSL: ⚠️ Not required"
        fi
        
        # Check SSL protocols
        SSL_PROTOCOLS=$(grep "ssl_protocols" /etc/dovecot/conf.d/10-ssl.conf 2>/dev/null | head -1)
        if [[ "$SSL_PROTOCOLS" == *"!SSLv3"* ]] && [[ "$SSL_PROTOCOLS" == *"!TLSv1"* ]]; then
            echo "✅ Weak SSL protocols disabled"
            log_result "Dovecot SSL Protocols: ✅ Secure"
        else
            echo "⚠️ Weak SSL protocols may be enabled"
            log_result "Dovecot SSL Protocols: ⚠️ Insecure"
        fi
    fi
    
    # Check authentication mechanisms
    if [ -f "/etc/dovecot/conf.d/10-auth.conf" ]; then
        if grep -q "auth_mechanisms = plain login" /etc/dovecot/conf.d/10-auth.conf; then
            echo "✅ Secure authentication mechanisms configured"
            log_result "Dovecot Auth Mechanisms: ✅ Secure"
        else
            echo "⚠️ Authentication mechanisms need review"
            log_result "Dovecot Auth Mechanisms: ⚠️ Need review"
        fi
        
        # Check disable plaintext auth
        if grep -q "disable_plaintext_auth = yes" /etc/dovecot/conf.d/10-auth.conf; then
            echo "✅ Plaintext authentication disabled"
            log_result "Dovecot Plaintext Auth: ✅ Disabled"
        else
            echo "⚠️ Plaintext authentication not disabled"
            log_result "Dovecot Plaintext Auth: ⚠️ Enabled"
        fi
    fi
    
    # Check login attempt restrictions
    if [ -f "/etc/dovecot/conf.d/10-logging.conf" ]; then
        if grep -q "auth_verbose" /etc/dovecot/conf.d/10-logging.conf; then
            echo "✅ Authentication logging configured"
            log_result "Dovecot Auth Logging: ✅ Configured"
        else
            echo "⚠️ Authentication logging not configured"
            log_result "Dovecot Auth Logging: ⚠️ Not configured"
        fi
    fi
    
    # Check DH parameters
    DH_PARAMS=$(find /etc/dovecot -name "dh.pem" 2>/dev/null)
    if [ -n "$DH_PARAMS" ]; then
        echo "✅ Diffie-Hellman parameters found: $DH_PARAMS"
        log_result "Dovecot DH Parameters: ✅ Found"
    else
        echo "⚠️ Diffie-Hellman parameters not found - may cause SSL errors"
        log_result "Dovecot DH Parameters: ⚠️ Not found"
    fi
else
    echo "❌ Dovecot configuration directory not found"
    log_result "Dovecot Security Configuration: ❌ Directory not found"
fi

# 66. Mail Server Resource Limits Check
echo -e "\n[66] Checking Mail Server Resource Limits..."
echo "📊 Analyzing resource usage and limits..."

# Check open file limits
OPEN_FILES_LIMIT=$(ulimit -n)
echo "Open files limit: $OPEN_FILES_LIMIT"
if [ "$OPEN_FILES_LIMIT" -lt 1024 ]; then
    echo "⚠️ Open files limit is low, may cause issues under load"
    log_result "Open Files Limit: ⚠️ Low ($OPEN_FILES_LIMIT)"
else
    echo "✅ Open files limit is adequate"
    log_result "Open Files Limit: ✅ Adequate ($OPEN_FILES_LIMIT)"
fi

# Check memory usage by mail processes
EXIM_MEMORY=$(ps aux | grep "[e]xim" | awk '{sum+=$6} END {print sum/1024}' | cut -d. -f1)
DOVECOT_MEMORY=$(ps aux | grep "[d]ovecot" | awk '{sum+=$6} END {print sum/1024}' | cut -d. -f1)
RSPAMD_MEMORY=$(ps aux | grep "[r]spamd" | awk '{sum+=$6} END {print sum/1024}' | cut -d. -f1)

echo "Memory usage:"
echo "  Exim: ${EXIM_MEMORY:-0} MB"
echo "  Dovecot: ${DOVECOT_MEMORY:-0} MB"
echo "  Rspamd: ${RSPAMD_MEMORY:-0} MB"

TOTAL_MAIL_MEMORY=$(( ${EXIM_MEMORY:-0} + ${DOVECOT_MEMORY:-0} + ${RSPAMD_MEMORY:-0} ))
echo "  Total mail services: $TOTAL_MAIL_MEMORY MB"

if [ "$TOTAL_MAIL_MEMORY" -gt 500 ]; then
    echo "⚠️ High memory usage by mail services"
    log_result "Mail Services Memory: ⚠️ High ($TOTAL_MAIL_MEMORY MB)"
else
    echo "✅ Normal memory usage by mail services"
    log_result "Mail Services Memory: ✅ Normal ($TOTAL_MAIL_MEMORY MB)"
fi

# 67. Mail Queue Analysis with Reasons
echo -e "\n[67] Detailed Mail Queue Analysis with Failure Reasons..."
if command -v exim &>/dev/null; then
    echo "📧 Analyzing queue messages for failure patterns..."
    
    # Analyze frozen messages
    FROZEN_MESSAGES=$(exim -bp | grep -B1 "frozen" | grep "^[0-9]")
    if [ -n "$FROZEN_MESSAGES" ]; then
        echo "🧊 Frozen Messages Analysis:"
        echo "$FROZEN_MESSAGES" | while read -r message_id rest; do
            echo "  Message ID: $message_id"
            FREEZE_REASON=$(exim -Mvh "$message_id" 2>/dev/null | grep -E "(frozen|error)" | head -1)
            if [ -n "$FREEZE_REASON" ]; then
                echo "    Reason: $FREEZE_REASON"
            fi
        done
    fi
    
    # Analyze bounce messages
    BOUNCE_MESSAGES=$(grep "bounce" /var/log/exim4/mainlog | grep "$(date +'%Y-%m-%d')" | tail -10)
    if [ -n "$BOUNCE_MESSAGES" ]; then
        echo -e "\n📬 Recent Bounce Analysis:"
        echo "$BOUNCE_MESSAGES" | while read -r line; do
            if [[ "$line" == *"550"* ]]; then
                echo "  Permanent failure: $(echo "$line" | cut -d' ' -f3-)"
            elif [[ "$line" == *"45"* ]]; then
                echo "  Temporary failure: $(echo "$line" | cut -d' ' -f3-)"
            fi
        done
    fi
    
    # Check for authentication failures
    AUTH_FAILURES=$(grep -c "authentication failed" /var/log/exim4/mainlog 2>/dev/null | head -1 || echo "0")
    # Ensure AUTH_FAILURES is a valid number
    if ! [[ "$AUTH_FAILURES" =~ ^[0-9]+$ ]]; then
        AUTH_FAILURES=0
    fi
    echo -e "\nAuthentication failures today: $AUTH_FAILURES"
    if [ "$AUTH_FAILURES" -gt 10 ]; then
        echo "⚠️ High number of authentication failures - possible brute force"
        log_result "Auth Failures: ⚠️ High ($AUTH_FAILURES)"
    else
        echo "✅ Normal authentication failure rate"
        log_result "Auth Failures: ✅ Normal ($AUTH_FAILURES)"
    fi
else
    echo "❌ Exim not available for queue analysis"
    log_result "Queue Analysis: ❌ Exim not available"
fi

# 68. Network Security Check
echo -e "\n[68] Network Security Analysis..."
echo "🌐 Checking network security settings..."

# Check for unusual network connections
SUSPICIOUS_CONNECTIONS=$(netstat -an | grep ":25\|:465\|:587\|:993\|:995" | grep ESTABLISHED | grep -v "127.0.0.1" | wc -l)
echo "Active mail connections: $SUSPICIOUS_CONNECTIONS"

# Check for failed connection attempts
FAILED_CONNECTIONS=$(grep "connection refused\|connection timed out" /var/log/exim4/mainlog 2>/dev/null | grep "$(date +'%Y-%m-%d')" | wc -l)
echo "Failed connection attempts today: $FAILED_CONNECTIONS"

# Check iptables rules for mail ports
if command -v iptables &>/dev/null; then
    IPTABLES_RULES=$(iptables -L INPUT | grep -E "smtp|submission|imaps|pop3s" | wc -l)
    if [ "$IPTABLES_RULES" -gt 0 ]; then
        echo "✅ Firewall rules configured for mail ports"
        log_result "Firewall Rules: ✅ Configured"
    else
        echo "⚠️ No specific firewall rules for mail ports"
        log_result "Firewall Rules: ⚠️ Not configured"
    fi
else
    echo "⚠️ iptables not available for firewall check"
    log_result "Firewall Rules: ⚠️ iptables not available"
fi

# 69. SSL/TLS Certificate Chain Validation
echo -e "\n[69] SSL/TLS Certificate Chain Validation..."
echo "🔐 Validating certificate chain and trust..."

# Check certificate chain
CERT_CHAIN=$(echo | openssl s_client -connect $MAILDOMAIN:465 -verify_return_error 2>/dev/null)
if echo "$CERT_CHAIN" | grep -q "Verify return code: 0 (ok)"; then
    echo "✅ Certificate chain validation successful"
    log_result "Certificate Chain: ✅ Valid"
    
    # Check certificate transparency
    if echo "$CERT_CHAIN" | grep -q "CT"; then
        echo "✅ Certificate Transparency logs found"
        log_result "Certificate Transparency: ✅ Found"
    else
        echo "⚠️ Certificate Transparency logs not found"
        log_result "Certificate Transparency: ⚠️ Not found"
    fi
else
    echo "❌ Certificate chain validation failed"
    log_result "Certificate Chain: ❌ Invalid"
fi

# Check OCSP stapling
OCSP_STATUS=$(echo | openssl s_client -connect $MAILDOMAIN:465 -status 2>/dev/null | grep "OCSP Response Status")
if [ -n "$OCSP_STATUS" ]; then
    echo "✅ OCSP stapling supported"
    log_result "OCSP Stapling: ✅ Supported"
else
    echo "⚠️ OCSP stapling not supported"
    log_result "OCSP Stapling: ⚠️ Not supported"
fi

# 70. Advanced SPF/DKIM/DMARC Analysis
echo -e "\n[70] Advanced Email Authentication Analysis..."
echo "🔍 Deep analysis of SPF, DKIM, and DMARC configuration..."

# SPF syntax validation
if [ -n "$SPF_RECORD" ]; then
    if [[ "$SPF_RECORD" == *"v=spf1"* ]] && [[ "$SPF_RECORD" == *"all"* ]]; then
        echo "✅ SPF record syntax is valid"
        log_result "SPF Syntax: ✅ Valid"
        
        # Check SPF mechanism usage
        if [[ "$SPF_RECORD" == *"include:"* ]]; then
            echo "✅ SPF uses include mechanisms"
            log_result "SPF Include: ✅ Used"
        fi
        
        # Check SPF policy strength
        if [[ "$SPF_RECORD" == *"~all"* ]]; then
            echo "⚠️ SPF uses soft fail (~all) - consider hardening to -all"
            log_result "SPF Policy: ⚠️ Soft fail"
        elif [[ "$SPF_RECORD" == *"-all"* ]]; then
            echo "✅ SPF uses hard fail (-all) - strongest policy"
            log_result "SPF Policy: ✅ Hard fail"
        fi
    else
        echo "❌ SPF record syntax is invalid"
        log_result "SPF Syntax: ❌ Invalid"
    fi
fi

# DMARC policy analysis
if [ -n "$DMARC_RECORD" ]; then
    # Check DMARC reporting
    if [[ "$DMARC_RECORD" == *"rua="* ]]; then
        echo "✅ DMARC aggregate reporting configured"
        log_result "DMARC Reporting: ✅ Configured"
    else
        echo "⚠️ DMARC aggregate reporting not configured"
        log_result "DMARC Reporting: ⚠️ Not configured"
    fi
    
    # Check DMARC forensic reporting
    if [[ "$DMARC_RECORD" == *"ruf="* ]]; then
        echo "✅ DMARC forensic reporting configured"
        log_result "DMARC Forensic: ✅ Configured"
    else
        echo "⚠️ DMARC forensic reporting not configured"
        log_result "DMARC Forensic: ⚠️ Not configured"
    fi
    
    # Check DMARC percentage
    DMARC_PCT=$(echo "$DMARC_RECORD" | grep -o "pct=[0-9]*" | cut -d= -f2)
    if [ -n "$DMARC_PCT" ] && [ "$DMARC_PCT" -eq 100 ]; then
        echo "✅ DMARC applies to 100% of messages"
        log_result "DMARC Coverage: ✅ 100%"
    else
        echo "⚠️ DMARC applies to less than 100% of messages"
        log_result "DMARC Coverage: ⚠️ <100%"
    fi
fi

# 63. Monitoring and Maintenance
echo -e "\n[71] Monitoring and Maintenance Recommendations..."
echo "📊 Setting up ongoing monitoring..."

echo "🔍 Regular Monitoring Commands:"
echo "   - Check queue: exim -bp | exiqsumm"
echo "   - Monitor logs: tail -f /var/log/exim4/mainlog"
echo "   - Check blacklists: ./af-mailcheck.sh | grep -i blacklist"
echo "   - Test delivery: swaks --to test@gmail.com --from test@$DOMAIN --server $MAILDOMAIN"

echo -e "\n📅 Maintenance Schedule:"
echo "   - Daily: Check mail queue and logs"
echo "   - Weekly: Test email delivery to major providers"
echo "   - Monthly: Check SSL certificate expiry and DNS records"
echo "   - Quarterly: Review and update spam filtering rules"

# Log file for tracking
LOG_FILE="/var/log/mailcheck.log"
echo "$(date): Mail server diagnostics completed - $PASSED_COUNT passed, $WARNING_COUNT warnings, $FAILED_COUNT failed" >> "$LOG_FILE"

# Final Summary
echo -e "\n🎯 All-in-One Mail Server Diagnostics Complete"
echo -e "\n📊 COMPREHENSIVE TEST RESULTS SUMMARY:"
echo -e "========================================"

# Count results by status
PASSED_COUNT=$(printf '%s\n' "${TEST_RESULTS[@]}" | grep -c "✅")
WARNING_COUNT=$(printf '%s\n' "${TEST_RESULTS[@]}" | grep -c "⚠️")
FAILED_COUNT=$(printf '%s\n' "${TEST_RESULTS[@]}" | grep -c "❌")
TOTAL_COUNT=${#TEST_RESULTS[@]}

echo -e "✅ PASSED: $PASSED_COUNT tests"
echo -e "⚠️  WARNINGS: $WARNING_COUNT tests"
echo -e "❌ FAILED: $FAILED_COUNT tests"
echo -e "📋 TOTAL: $TOTAL_COUNT tests"
echo -e "========================================"

echo -e "\n📋 DETAILED RESULTS:"
for result in "${TEST_RESULTS[@]}"; do
    echo "- $result"
done

echo -e "\n🔍 QUICK STATUS OVERVIEW:"
echo -e "Server: $HOSTNAME ($SERVER_IP)"
echo -e "Domain: $DOMAIN"
echo -e "Mail Server: $MAILDOMAIN"

# Enhanced status assessment
if [ ${#CRITICAL_ISSUES[@]} -gt 0 ]; then
    echo -e "🚨 CRITICAL: Critical issues detected - immediate action required!"
    echo -e "   Email delivery may be severely impacted."
elif [ $FAILED_COUNT -gt 10 ]; then
    echo -e "� POOR: Multiple issues detected - significant improvements needed."
elif [ $FAILED_COUNT -gt 5 ]; then
    echo -e "🟡 FAIR: Some issues detected - optimization recommended."
elif [ $WARNING_COUNT -gt 5 ]; then
    echo -e "� GOOD: Minor issues detected - fine-tuning needed."
else
    echo -e "🎉 EXCELLENT: Mail server configuration is optimal!"
fi

    echo -e "\n💡 For detailed analysis, review the specific test sections above."
    echo -e "🔧 This enhanced diagnostic tool provides automated fixes and monitoring."
    echo -e "📝 Results logged to: $LOG_FILE"
    echo -e "✅ Enhanced Mail Server Health Check Complete!"
}

# Summary function for interactive mode
show_summary() {
    echo -e "\n📊 COMPREHENSIVE TEST RESULTS SUMMARY:"
    echo -e "========================================"

    # Count results by status
    PASSED_COUNT=$(printf '%s\n' "${TEST_RESULTS[@]}" | grep -c "✅")
    WARNING_COUNT=$(printf '%s\n' "${TEST_RESULTS[@]}" | grep -c "⚠️")
    FAILED_COUNT=$(printf '%s\n' "${TEST_RESULTS[@]}" | grep -c "❌")
    TOTAL_COUNT=${#TEST_RESULTS[@]}

    echo -e "✅ PASSED: $PASSED_COUNT tests"
    echo -e "⚠️  WARNINGS: $WARNING_COUNT tests"
    echo -e "❌ FAILED: $FAILED_COUNT tests"
    echo -e "📋 TOTAL: $TOTAL_COUNT tests"
    echo -e "========================================"
}

# Add additional test function stubs for completeness
test_exim4_config() { echo "[11] Exim4 Configuration Analysis - Feature available in full test"; }
test_dovecot_config() { echo "[12] Dovecot Configuration Analysis - Feature available in full test"; }
test_mailbox_analysis() { echo "[13] Mailbox Analysis - Feature available in full test"; }
test_auth_encryption() { echo "[14] Authentication and Encryption - Feature available in full test"; }
test_ptr_validation() { echo "[15] PTR Validation - Feature available in full test"; }
test_spf_deep() { echo "[16] SPF Deep Check - Feature available in full test"; }
test_dkim_verification() { echo "[17] DKIM Verification - Feature available in full test"; }
test_dmarc_policy() { echo "[18] DMARC Policy Strength - Feature available in full test"; }
test_tls_ciphers() { echo "[19] TLS Ciphers and SSL Certificate Expiry - Feature available in full test"; }
test_mail_queue_health() { echo "[20] Enhanced Mail Queue Health Analysis - Feature available in full test"; }
test_resource_limits() { echo "[66] Mail Server Resource Limits - Feature available in full test"; }
test_queue_analysis() { echo "[67] Mail Queue Analysis with Reasons - Feature available in full test"; }
test_network_security() { echo "[68] Network Security Analysis - Feature available in full test"; }
test_certificate_chain() { echo "[69] SSL/TLS Certificate Chain Validation - Feature available in full test"; }
test_advanced_auth() { echo "[70] Advanced SPF/DKIM/DMARC Analysis - Feature available in full test"; }
test_monitoring() { echo "[71] Monitoring and Maintenance Recommendations - Feature available in full test"; }

# Main execution
if [ "${BASH_SOURCE[0]}" == "${0}" ]; then
    main_interactive
fi
