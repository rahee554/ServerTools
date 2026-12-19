#!/usr/bin/env bash
# user-manager.sh - Advanced User Security Management System

set -euo pipefail

# Configuration
LOGFILE="/var/log/user_security.log"
SUDOERS_DIR="/etc/sudoers.d"
CONFIG_BACKUP_DIR="/var/backups/user-manager"
SECURITY_LOG="/var/log/user_security_audit.log"

# Color constants
readonly RED='\033[0;31m'
readonly GREEN='\033[0;32m'
readonly YELLOW='\033[1;33m'
readonly BLUE='\033[0;34m'
readonly PURPLE='\033[0;35m'
readonly CYAN='\033[0;36m'
readonly WHITE='\033[1;37m'
readonly BOLD='\033[1m'
readonly DIM='\033[2m'
readonly RESET='\033[0m'

# Unicode symbols
readonly CHECK='✅'
readonly CROSS='❌'
readonly WARNING='⚠️'
readonly INFO='ℹ️'
readonly LOCK='🔒'
readonly UNLOCK='🔓'
readonly SHIELD='🛡️'
readonly USER='👤'
readonly GROUP='👥'

# Enhanced logging functions
info() { echo -e "${CYAN}${INFO} $*${RESET}"; }
success() { echo -e "${GREEN}${CHECK} $*${RESET}"; }
warn() { echo -e "${YELLOW}${WARNING} $*${RESET}"; }
error() { echo -e "${RED}${CROSS} $*${RESET}"; echo "$(date): ERROR: $*" >> "$LOGFILE"; }
security_log() { echo "$(date): SECURITY: $*" >> "$SECURITY_LOG"; }

ensure_root() {
    if [ "$EUID" -ne 0 ]; then
        error "This script must be run as root or with sudo privileges."
        echo -e "${DIM}Usage: sudo $0${RESET}"
        exit 1
    fi
}

# Create necessary directories
initialize_directories() {
    mkdir -p "$CONFIG_BACKUP_DIR" 2>/dev/null || true
    touch "$LOGFILE" "$SECURITY_LOG" 2>/dev/null || true
}

safe_read_password() {
    local -n _out=$1
    stty -echo
    read -r _out
    stty echo
    echo
}

validate_username() {
    local u="$1"
    # username must start with a letter, contain only [a-z0-9_-], and be 1-32 chars
    if [[ "$u" =~ ^[a-zA-Z][a-zA-Z0-9_-]{0,31}$ ]]; then
        return 0
    fi
    return 1
}

# Comprehensive user security analysis
security_user_analysis() {
    echo -e "\n${BOLD}${SHIELD} User Security Analysis${RESET}"
    echo "═══════════════════════════════════════════════════════════════"
    
    local score=0
    local max_score=0
    local issues=()
    
    # Check for users with UID 0 (root privileges)
    echo -e "\n${BOLD}Root Privilege Analysis:${RESET}"
    max_score=$((max_score + 10))
    local root_users=$(awk -F: '$3 == 0 { print $1 }' /etc/passwd | grep -v '^root$' || true)
    if [ -z "$root_users" ]; then
        echo -e "${GREEN}${CHECK} No additional users with UID 0${RESET}"
        score=$((score + 10))
    else
        echo -e "${RED}${CROSS} WARNING: Users with root UID found:${RESET}"
        echo "$root_users" | while IFS= read -r user; do
            echo -e "  ${RED}• $user${RESET}"
            issues+=("User '$user' has UID 0 (root privileges)")
        done
    fi
    
    # Check for locked accounts
    echo -e "\n${BOLD}Account Lock Status:${RESET}"
    max_score=$((max_score + 10))
    local locked_count=0
    while IFS=: read -r username _ uid _ _ _ shell; do
        if [ "$uid" -ge 1000 ] && [ "$username" != "nobody" ]; then
            if passwd -S "$username" 2>/dev/null | grep -q " L "; then
                echo -e "${YELLOW}${LOCK} $username (locked)${RESET}"
                locked_count=$((locked_count + 1))
            else
                echo -e "${GREEN}${UNLOCK} $username (active)${RESET}"
            fi
        fi
    done < /etc/passwd
    score=$((score + 10))
    
    # Check sudo privileges
    echo -e "\n${BOLD}Sudo Privileges Analysis:${RESET}"
    max_score=$((max_score + 15))
    local sudo_issues=0
    for sudofile in "$SUDOERS_DIR"/*; do
        if [ -f "$sudofile" ]; then
            local filename=$(basename "$sudofile")
            if grep -q "NOPASSWD:ALL" "$sudofile" 2>/dev/null; then
                echo -e "${RED}${WARNING} $filename has NOPASSWD:ALL (Security Risk)${RESET}"
                sudo_issues=$((sudo_issues + 1))
                issues+=("User '$filename' has unrestricted sudo access")
            else
                echo -e "${GREEN}${CHECK} $filename has restricted sudo access${RESET}"
            fi
        fi
    done
    
    if [ "$sudo_issues" -eq 0 ]; then
        score=$((score + 15))
    elif [ "$sudo_issues" -le 2 ]; then
        score=$((score + 10))
    else
        score=$((score + 5))
    fi
    
    # Check for empty passwords
    echo -e "\n${BOLD}Password Security:${RESET}"
    max_score=$((max_score + 15))
    local empty_passwd_users=$(awk -F: '($2 == "" || $2 == "!!" || $2 == "*") && $3 >= 1000 && $1 != "nobody" { print $1 }' /etc/shadow 2>/dev/null || true)
    if [ -z "$empty_passwd_users" ]; then
        echo -e "${GREEN}${CHECK} All users have passwords set${RESET}"
        score=$((score + 15))
    else
        echo -e "${RED}${CROSS} Users without proper passwords:${RESET}"
        echo "$empty_passwd_users" | while IFS= read -r user; do
            echo -e "  ${RED}• $user${RESET}"
            issues+=("User '$user' has no password or disabled password")
        done
    fi
    
    # Calculate security score
    local percentage=$((score * 100 / max_score))
    echo -e "\n${BOLD}Security Score: ${WHITE}$score/$max_score ($percentage%)${RESET}"
    
    if [ "$percentage" -ge 90 ]; then
        echo -e "${GREEN}${CHECK} Excellent security posture${RESET}"
    elif [ "$percentage" -ge 75 ]; then
        echo -e "${YELLOW}${WARNING} Good security, minor improvements needed${RESET}"
    elif [ "$percentage" -ge 50 ]; then
        echo -e "${YELLOW}${WARNING} Moderate security risks present${RESET}"
    else
        echo -e "${RED}${CROSS} Significant security vulnerabilities detected${RESET}"
    fi
    
    security_log "User security analysis completed. Score: $score/$max_score ($percentage%)"
}

# Monitor failed login attempts
monitor_user_logins() {
    echo -e "\n${BOLD}${SHIELD} User Login Monitoring${RESET}"
    echo "═══════════════════════════════════════════════════════════════"
    
    echo -e "\n${BOLD}Failed Login Attempts (Last 24 hours):${RESET}"
    if command -v journalctl >/dev/null 2>&1; then
        local failed_logins=$(journalctl --since "24 hours ago" | grep -i "failed\|authentication failure" | wc -l)
        echo -e "${INFO} Total failed attempts: ${WHITE}$failed_logins${RESET}"
        
        if [ "$failed_logins" -gt 50 ]; then
            echo -e "${RED}${WARNING} HIGH: Possible brute force attack detected!${RESET}"
            security_log "HIGH ALERT: $failed_logins failed login attempts in 24 hours"
        elif [ "$failed_logins" -gt 20 ]; then
            echo -e "${YELLOW}${WARNING} MEDIUM: Elevated failed login attempts${RESET}"
        else
            echo -e "${GREEN}${CHECK} Normal login failure rate${RESET}"
        fi
        
        echo -e "\n${BOLD}Recent Failed Attempts:${RESET}"
        journalctl --since "1 hour ago" | grep -i "failed\|authentication failure" | tail -5 | while IFS= read -r line; do
            echo -e "${DIM}  $line${RESET}"
        done
    else
        echo -e "${YELLOW}${WARNING} journalctl not available, checking auth.log${RESET}"
        if [ -f "/var/log/auth.log" ]; then
            grep "Failed password" /var/log/auth.log | tail -10 | while IFS= read -r line; do
                echo -e "${DIM}  $line${RESET}"
            done
        fi
    fi
    
    echo -e "\n${BOLD}Currently Logged In Users:${RESET}"
    who | while IFS= read -r line; do
        echo -e "${GREEN}${USER} $line${RESET}"
    done
    
    echo -e "\n${BOLD}Last Login Information:${RESET}"
    lastlog | grep -v "Never logged in" | head -10 | while IFS= read -r line; do
        echo -e "${INFO} $line${RESET}"
    done
}

list_regular_users() {
    # Print local users with UID >= 1000 (conventional regular users) excluding nobody
    awk -F: '$3 >= 1000 && $1 != "nobody" { print $1 }' /etc/passwd | sort || true
}

# Enhanced user listing with security information
list_users_detailed() {
    echo -e "\n${BOLD}${USER} Detailed User Information${RESET}"
    echo "═══════════════════════════════════════════════════════════════"
    
    printf "%-15s %-8s %-10s %-15s %-20s\n" "Username" "UID" "Status" "Last Login" "Groups"
    echo "───────────────────────────────────────────────────────────────"
    
    while IFS=: read -r username _ uid gid _ home shell; do
        if [ "$uid" -ge 1000 ] && [ "$username" != "nobody" ]; then
            # Check account status
            local status="Active"
            if passwd -S "$username" 2>/dev/null | grep -q " L "; then
                status="${RED}Locked${RESET}"
            elif [ "$shell" = "/usr/sbin/nologin" ] || [ "$shell" = "/bin/false" ]; then
                status="${YELLOW}NoShell${RESET}"
            else
                status="${GREEN}Active${RESET}"
            fi
            
            # Get last login
            local last_login=$(lastlog -u "$username" 2>/dev/null | tail -1 | awk '{print $4,$5,$6,$7}' | sed 's/Never logged in/Never/')
            [ -z "$last_login" ] && last_login="Never"
            
            # Get groups
            local groups=$(groups "$username" 2>/dev/null | cut -d: -f2 | sed 's/^ //' | tr ' ' ',')
            
            printf "%-15s %-8s %-10s %-15s %-20s\n" "$username" "$uid" "$status" "$last_login" "$groups"
        fi
    done < /etc/passwd
}

# Group management functions
manage_groups() {
    echo -e "\n${BOLD}${GROUP} Group Management${RESET}"
    echo "═══════════════════════════════════════════════════════════════"
    
    echo -e "\n${BOLD}1. List All Groups${RESET}"
    echo -e "${BOLD}2. Create New Group${RESET}"
    echo -e "${BOLD}3. Delete Group${RESET}"
    echo -e "${BOLD}4. Add User to Group${RESET}"
    echo -e "${BOLD}5. Remove User from Group${RESET}"
    echo -e "${BOLD}6. Return to Main Menu${RESET}"
    
    read -rp "Select option [1-6]: " group_choice
    
    case "$group_choice" in
        1) list_all_groups ;;
        2) create_group_interactive ;;
        3) delete_group_interactive ;;
        4) add_user_to_group ;;
        5) remove_user_from_group ;;
        6) return ;;
        *) warn "Invalid choice. Please select 1-6." ;;
    esac
}

list_all_groups() {
    echo -e "\n${BOLD}System Groups:${RESET}"
    printf "%-20s %-8s %-30s\n" "Group Name" "GID" "Members"
    echo "──────────────────────────────────────────────────────"
    
    while IFS=: read -r groupname _ gid members; do
        if [ "$gid" -ge 1000 ] || [ "$groupname" = "sudo" ] || [ "$groupname" = "wheel" ] || [ "$groupname" = "admin" ]; then
            local member_list="$members"
            [ -z "$member_list" ] && member_list="(none)"
            printf "%-20s %-8s %-30s\n" "$groupname" "$gid" "$member_list"
        fi
    done < /etc/group
}

create_group_interactive() {
    echo -e "\n${BOLD}Create New Group${RESET}"
    read -rp "Enter new group name: " new_group
    
    if [ -z "$new_group" ]; then
        warn "No group name entered."
        return 1
    fi
    
    if getent group "$new_group" >/dev/null 2>&1; then
        error "Group '$new_group' already exists."
        return 1
    fi
    
    if groupadd "$new_group"; then
        success "Group '$new_group' created successfully"
        security_log "Group '$new_group' created by $(whoami)"
    else
        error "Failed to create group '$new_group'"
        return 1
    fi
}

delete_group_interactive() {
    echo -e "\n${BOLD}Delete Group${RESET}"
    read -rp "Enter group name to delete: " del_group
    
    if [ -z "$del_group" ]; then
        warn "No group name entered."
        return 1
    fi
    
    if ! getent group "$del_group" >/dev/null 2>&1; then
        error "Group '$del_group' does not exist."
        return 1
    fi
    
    # Check if group has members
    local members=$(getent group "$del_group" | cut -d: -f4)
    if [ -n "$members" ]; then
        warn "Group '$del_group' has members: $members"
        read -rp "Delete group anyway? (yes/no): " confirm
        if [[ ! "$confirm" =~ ^[Yy](es)?$ ]]; then
            info "Group deletion cancelled."
            return 0
        fi
    fi
    
    if groupdel "$del_group"; then
        success "Group '$del_group' deleted successfully"
        security_log "Group '$del_group' deleted by $(whoami)"
    else
        error "Failed to delete group '$del_group'"
        return 1
    fi
}

add_user_to_group() {
    echo -e "\n${BOLD}Add User to Group${RESET}"
    read -rp "Enter username: " username
    read -rp "Enter group name: " groupname
    
    if [ -z "$username" ] || [ -z "$groupname" ]; then
        warn "Both username and group name are required."
        return 1
    fi
    
    if ! id "$username" &>/dev/null; then
        error "User '$username' does not exist."
        return 1
    fi
    
    if ! getent group "$groupname" >/dev/null 2>&1; then
        error "Group '$groupname' does not exist."
        return 1
    fi
    
    if usermod -a -G "$groupname" "$username"; then
        success "User '$username' added to group '$groupname'"
        security_log "User '$username' added to group '$groupname' by $(whoami)"
    else
        error "Failed to add user '$username' to group '$groupname'"
        return 1
    fi
}

remove_user_from_group() {
    echo -e "\n${BOLD}Remove User from Group${RESET}"
    read -rp "Enter username: " username
    read -rp "Enter group name: " groupname
    
    if [ -z "$username" ] || [ -z "$groupname" ]; then
        warn "Both username and group name are required."
        return 1
    fi
    
    if ! id "$username" &>/dev/null; then
        error "User '$username' does not exist."
        return 1
    fi
    
    if ! getent group "$groupname" >/dev/null 2>&1; then
        error "Group '$groupname' does not exist."
        return 1
    fi
    
    if gpasswd -d "$username" "$groupname" 2>/dev/null; then
        success "User '$username' removed from group '$groupname'"
        security_log "User '$username' removed from group '$groupname' by $(whoami)"
    else
        error "Failed to remove user '$username' from group '$groupname' (user may not be in group)"
        return 1
    fi
}

# Audit security-sensitive groups
audit_security_groups() {
    echo -e "\n${BOLD}${SHIELD} Security Groups Audit${RESET}"
    echo "═══════════════════════════════════════════════════════════════"
    
    local security_groups=("sudo" "wheel" "admin" "root" "shadow" "adm" "sys")
    
    for group in "${security_groups[@]}"; do
        if getent group "$group" >/dev/null 2>&1; then
            local members=$(getent group "$group" | cut -d: -f4)
            if [ -n "$members" ]; then
                echo -e "\n${BOLD}Group: ${YELLOW}$group${RESET}"
                echo -e "${WARNING} Members with elevated privileges:"
                echo "$members" | tr ',' '\n' | while IFS= read -r member; do
                    [ -n "$member" ] && echo -e "  ${RED}• $member${RESET}"
                done
                security_log "Security group '$group' has members: $members"
            else
                echo -e "\n${BOLD}Group: ${GREEN}$group${RESET} (no members)"
            fi
        fi
    done
}

# Lock/unlock user accounts
manage_user_lock() {
    echo -e "\n${BOLD}${LOCK} User Account Lock Management${RESET}"
    echo "═══════════════════════════════════════════════════════════════"
    
    read -rp "Enter username to lock/unlock: " target_user
    if [ -z "$target_user" ]; then
        warn "No username entered."
        return 1
    fi
    
    if ! id "$target_user" &>/dev/null; then
        error "User '$target_user' does not exist."
        return 1
    fi
    
    # Check current status
    if passwd -S "$target_user" 2>/dev/null | grep -q " L "; then
        echo -e "${INFO} User '$target_user' is currently ${RED}LOCKED${RESET}"
        read -rp "Unlock this account? (yes/no): " unlock_choice
        if [[ "$unlock_choice" =~ ^[Yy](es)?$ ]]; then
            if passwd -u "$target_user" >/dev/null 2>&1; then
                success "User '$target_user' unlocked successfully"
                security_log "User '$target_user' unlocked by $(whoami)"
            else
                error "Failed to unlock user '$target_user'"
            fi
        fi
    else
        echo -e "${INFO} User '$target_user' is currently ${GREEN}ACTIVE${RESET}"
        read -rp "Lock this account? (yes/no): " lock_choice
        if [[ "$lock_choice" =~ ^[Yy](es)?$ ]]; then
            if passwd -l "$target_user" >/dev/null 2>&1; then
                success "User '$target_user' locked successfully"
                security_log "User '$target_user' locked by $(whoami)"
            else
                error "Failed to lock user '$target_user'"
            fi
        fi
    fi
}

show_users() {
    echo
    info "Local regular users (UID >= 1000):"
    local users
    users=$(list_regular_users)
    if [ -z "$users" ]; then
        echo "  (no regular users found)"
        return
    fi
    while IFS= read -r u; do
        local sudo_note=""
        if [ -f "$SUDOERS_DIR/$u" ]; then
            sudo_note=" (sudoers entry present)"
        elif id -nG "$u" 2>/dev/null | grep -qw sudo; then
            sudo_note=" (in sudo group)"
        fi
        echo "  - $u$sudo_note"
    done <<< "$users"
}

create_user_interactive() {
    echo
    read -rp "Enter new username: " NEWUSER
    if [ -z "$NEWUSER" ]; then
        warn "No username entered. Aborting."
        return 1
    fi
    if ! validate_username "$NEWUSER"; then
        error "Invalid username. Must start with a letter and contain only letters, digits, '_' or '-'. Max 32 chars."
        return 1
    fi
    if id "$NEWUSER" &>/dev/null; then
        error "User '$NEWUSER' already exists."
        return 1
    fi

    read -rp "Full name / comment (optional): " GECOS

    # Read password twice
    printf "Enter password for %s: " "$NEWUSER"
    safe_read_password PASS1
    printf "Confirm password: "
    safe_read_password PASS2
    if [ "$PASS1" != "$PASS2" ]; then
        error "Passwords do not match. Aborting."
        return 1
    fi

    # Create user
    if ! useradd -m -s /bin/bash -c "$GECOS" "$NEWUSER"; then
        error "Failed to create user '$NEWUSER'."
        return 1
    fi
    echo "$NEWUSER:$PASS1" | chpasswd || {
        error "Failed to set password for '$NEWUSER'. Rolling back user creation."
        userdel -r "$NEWUSER" >/dev/null 2>&1 || true
        return 1
    }

    # Optionally grant sudo
    read -rp "Grant full sudo (NOPASSWD) to $NEWUSER? (yes/no): " GIVE_ROOT
    if [[ "$GIVE_ROOT" =~ ^[Yy](es)?$ ]]; then
        # Create a sudoers file in /etc/sudoers.d
        local sfile="$SUDOERS_DIR/$NEWUSER"
        echo "$NEWUSER ALL=(ALL) NOPASSWD:ALL" > "$sfile"
        chmod 0440 "$sfile"
        success "Granted NOPASSWD sudo to $NEWUSER (file: $sfile)"
        security_log "Full sudo privileges granted to '$NEWUSER' by $(whoami)"
    else
        info "$NEWUSER created without sudo privileges."
    fi

    success "User '$NEWUSER' created successfully."
    security_log "User '$NEWUSER' created by $(whoami)"
}

delete_user_interactive() {
    echo
    read -rp "Enter username to delete: " DELUSER
    if [ -z "$DELUSER" ]; then
        warn "No username entered. Aborting."
        return 1
    fi
    if ! id "$DELUSER" &>/dev/null; then
        error "User '$DELUSER' does not exist."
        return 1
    fi
    # Prevent deleting root or current user
    if [ "$DELUSER" = "root" ] || [ "$DELUSER" = "$(whoami)" ]; then
        error "Refusing to delete root or the current user."
        return 1
    fi

    # Confirm
    read -rp "Are you sure you want to permanently delete user '$DELUSER' and their home directory? (yes/no): " CONF
    if [[ ! "$CONF" =~ ^[Yy](es)?$ ]]; then
        info "Aborted deletion of $DELUSER."
        return 0
    fi

    # Remove sudoers file if exists
    if [ -f "$SUDOERS_DIR/$DELUSER" ]; then
        rm -f "$SUDOERS_DIR/$DELUSER" || warn "Could not remove sudoers file for $DELUSER"
    fi

    if userdel -r "$DELUSER"; then
        success "User '$DELUSER' deleted (home removed)."
        security_log "User '$DELUSER' deleted by $(whoami)"
    else
        error "Failed to delete user '$DELUSER'."
        return 1
    fi
}

# Enhanced password change with security policies
change_user_password() {
    echo -e "\n${BOLD}🔑 Change User Password & Policies${RESET}"
    echo "═══════════════════════════════════════════════════════════════"
    
    read -rp "Enter username: " target_user
    if [ -z "$target_user" ]; then
        warn "No username entered."
        return 1
    fi
    
    if ! id "$target_user" &>/dev/null; then
        error "User '$target_user' does not exist."
        return 1
    fi
    
    echo -e "\n${BOLD}Password Policy Options:${RESET}"
    echo "1) Change password only"
    echo "2) Change password + enforce strong policy"
    echo "3) Set password expiration"
    echo "4) Force password change on next login"
    
    read -rp "Select option [1-4]: " pwd_choice
    
    case "$pwd_choice" in
        1)
            if passwd "$target_user"; then
                success "Password changed for '$target_user'"
                security_log "Password changed for user '$target_user' by $(whoami)"
            fi
            ;;
        2)
            echo -e "${INFO} Enforcing strong password policy..."
            if passwd "$target_user"; then
                chage -M 90 -m 1 -W 7 "$target_user" 2>/dev/null
                success "Password changed with 90-day expiration policy"
                security_log "Strong password policy applied to '$target_user' by $(whoami)"
            fi
            ;;
        3)
            read -rp "Enter password expiration days (default: 90): " exp_days
            exp_days=${exp_days:-90}
            chage -M "$exp_days" "$target_user"
            success "Password expiration set to $exp_days days for '$target_user'"
            ;;
        4)
            chage -d 0 "$target_user"
            success "User '$target_user' will be forced to change password on next login"
            security_log "Forced password change set for '$target_user' by $(whoami)"
            ;;
        *)
            warn "Invalid choice."
            ;;
    esac
}

# Monitor privilege escalation attempts
monitor_privilege_escalation() {
    echo -e "\n${BOLD}⚡ Privilege Escalation Monitoring${RESET}"
    echo "═══════════════════════════════════════════════════════════════"
    
    echo -e "\n${BOLD}Recent Sudo Usage (Last 24 hours):${RESET}"
    if command -v journalctl >/dev/null 2>&1; then
        local sudo_attempts=$(journalctl --since "24 hours ago" | grep -i "sudo" | wc -l)
        echo -e "${INFO} Total sudo attempts: ${WHITE}$sudo_attempts${RESET}"
        
        if [ "$sudo_attempts" -gt 100 ]; then
            echo -e "${RED}${WARNING} HIGH: Excessive sudo usage detected!${RESET}"
            security_log "HIGH ALERT: $sudo_attempts sudo attempts in 24 hours"
        elif [ "$sudo_attempts" -gt 50 ]; then
            echo -e "${YELLOW}${WARNING} MEDIUM: Elevated sudo usage${RESET}"
        else
            echo -e "${GREEN}${CHECK} Normal sudo usage pattern${RESET}"
        fi
        
        echo -e "\n${BOLD}Failed Sudo Attempts:${RESET}"
        journalctl --since "24 hours ago" | grep -i "sudo.*incorrect password" | tail -5 | while IFS= read -r line; do
            echo -e "${RED}  $line${RESET}"
        done
        
        echo -e "\n${BOLD}Successful Escalations by User:${RESET}"
        journalctl --since "24 hours ago" | grep "sudo.*COMMAND=" | awk '{print $6}' | sort | uniq -c | sort -nr | head -10 | while IFS= read -r count user; do
            echo -e "${INFO} $user: ${WHITE}$count commands${RESET}"
        done
    else
        warn "journalctl not available for privilege monitoring"
    fi
    
    echo -e "\n${BOLD}Current Sudo Group Members:${RESET}"
    getent group sudo | cut -d: -f4 | tr ',' '\n' | while IFS= read -r user; do
        [ -n "$user" ] && echo -e "${YELLOW}${USER} $user${RESET}"
    done
}

# Setup security alerts and hardening
setup_security_alerts() {
    echo -e "\n${BOLD}🚨 User Security Alerts & Hardening${RESET}"
    echo "═══════════════════════════════════════════════════════════════"
    
    echo -e "\n${BOLD}Available Security Hardening Options:${RESET}"
    echo "1) Enable account lockout after failed attempts"
    echo "2) Set strong password policies system-wide"
    echo "3) Configure user session timeouts"
    echo "4) Enable audit logging for user actions"
    echo "5) Apply all security hardening"
    
    read -rp "Select option [1-5]: " security_choice
    
    case "$security_choice" in
        1)
            echo -e "${INFO} Configuring account lockout policy..."
            # Configure PAM faillock
            if [ -f "/etc/pam.d/common-auth" ]; then
                if ! grep -q "pam_faillock" /etc/pam.d/common-auth; then
                    cp /etc/pam.d/common-auth /etc/pam.d/common-auth.backup.$(date +%Y%m%d)
                    echo "auth required pam_faillock.so preauth audit silent deny=3 unlock_time=600" >> /etc/pam.d/common-auth
                    success "Account lockout policy configured (3 attempts, 10min lockout)"
                    security_log "Account lockout policy enabled by $(whoami)"
                else
                    info "Account lockout already configured"
                fi
            fi
            ;;
        2)
            echo -e "${INFO} Setting strong password policies..."
            # Configure password complexity
            if command -v pwquality-config >/dev/null 2>&1; then
                cat > /etc/security/pwquality.conf << EOF
minlen = 12
dcredit = -1
ucredit = -1
lcredit = -1
ocredit = -1
minclass = 3
maxrepeat = 2
EOF
                success "Strong password policy configured"
                security_log "Password complexity policy updated by $(whoami)"
            else
                warn "pwquality not available, install libpam-pwquality package"
            fi
            ;;
        3)
            echo -e "${INFO} Configuring session timeouts..."
            echo "TMOUT=1800" >> /etc/profile.d/timeout.sh
            chmod +x /etc/profile.d/timeout.sh
            success "Session timeout set to 30 minutes"
            ;;
        4)
            echo -e "${INFO} Enabling audit logging..."
            if command -v auditd >/dev/null 2>&1; then
                systemctl enable auditd
                systemctl start auditd
                success "Audit logging enabled"
            else
                warn "auditd not installed, install auditd package for comprehensive logging"
            fi
            ;;
        5)
            echo -e "${INFO} Applying all security hardening..."
            setup_security_alerts 1
            setup_security_alerts 2
            setup_security_alerts 3
            setup_security_alerts 4
            success "All security hardening measures applied"
            ;;
        *)
            warn "Invalid choice."
            ;;
    esac
}

# Backup user configurations
backup_user_configs() {
    echo -e "\n${BOLD}💾 Backup User Configurations${RESET}"
    echo "═══════════════════════════════════════════════════════════════"
    
    local backup_dir="$CONFIG_BACKUP_DIR/$(date +%Y%m%d_%H%M%S)"
    mkdir -p "$backup_dir"
    
    echo -e "${INFO} Creating backup in: $backup_dir"
    
    # Backup critical user files
    local files_to_backup=("/etc/passwd" "/etc/shadow" "/etc/group" "/etc/gshadow" "/etc/sudoers")
    
    for file in "${files_to_backup[@]}"; do
        if [ -f "$file" ]; then
            cp "$file" "$backup_dir/" && echo -e "${GREEN}${CHECK} Backed up: $file${RESET}"
        fi
    done
    
    # Backup sudoers.d directory
    if [ -d "$SUDOERS_DIR" ]; then
        cp -r "$SUDOERS_DIR" "$backup_dir/sudoers.d" && echo -e "${GREEN}${CHECK} Backed up: $SUDOERS_DIR${RESET}"
    fi
    
    # Create backup manifest
    cat > "$backup_dir/manifest.txt" << EOF
User Configuration Backup
Created: $(date)
By: $(whoami)
System: $(hostname)

Files backed up:
$(ls -la "$backup_dir")
EOF
    
    success "User configuration backup completed: $backup_dir"
    security_log "User configuration backup created by $(whoami) at $backup_dir"
}

# Advanced security settings
advanced_security_settings() {
    echo -e "\n${BOLD}⚙️ Advanced Security Settings${RESET}"
    echo "═══════════════════════════════════════════════════════════════"
    
    echo -e "\n${BOLD}Current Security Configuration:${RESET}"
    
    # Check current settings
    echo -e "\n${BOLD}Login Settings:${RESET}"
    local max_logins=$(grep "^#*MaxStartups" /etc/ssh/sshd_config 2>/dev/null | tail -1)
    echo -e "${INFO} SSH Max Startups: ${WHITE}${max_logins:-"Default"}${RESET}"
    
    local login_grace=$(grep "^#*LoginGraceTime" /etc/ssh/sshd_config 2>/dev/null | tail -1)
    echo -e "${INFO} SSH Login Grace Time: ${WHITE}${login_grace:-"Default"}${RESET}"
    
    echo -e "\n${BOLD}Password Settings:${RESET}"
    if [ -f "/etc/login.defs" ]; then
        local pass_max=$(grep "^PASS_MAX_DAYS" /etc/login.defs | awk '{print $2}')
        local pass_min=$(grep "^PASS_MIN_DAYS" /etc/login.defs | awk '{print $2}')
        echo -e "${INFO} Password Max Age: ${WHITE}${pass_max:-"Not set"} days${RESET}"
        echo -e "${INFO} Password Min Age: ${WHITE}${pass_min:-"Not set"} days${RESET}"
    fi
    
    echo -e "\n${BOLD}Configuration Options:${RESET}"
    echo "1) Configure password aging policies"
    echo "2) Set user home directory permissions"
    echo "3) Configure system login banners"
    echo "4) Set user creation defaults"
    echo "5) Configure automatic logout"
    
    read -rp "Select option [1-5]: " adv_choice
    
    case "$adv_choice" in
        1)
            read -rp "Maximum password age (days, default 90): " max_age
            read -rp "Minimum password age (days, default 1): " min_age
            read -rp "Password warning days (default 7): " warn_age
            
            max_age=${max_age:-90}
            min_age=${min_age:-1}
            warn_age=${warn_age:-7}
            
            sed -i "s/^PASS_MAX_DAYS.*/PASS_MAX_DAYS\t$max_age/" /etc/login.defs
            sed -i "s/^PASS_MIN_DAYS.*/PASS_MIN_DAYS\t$min_age/" /etc/login.defs
            sed -i "s/^PASS_WARN_AGE.*/PASS_WARN_AGE\t$warn_age/" /etc/login.defs
            
            success "Password aging policies updated"
            ;;
        2)
            echo -e "${INFO} Setting secure home directory permissions..."
            find /home -maxdepth 1 -type d -exec chmod 750 {} \; 2>/dev/null
            success "Home directory permissions secured"
            ;;
        3)
            read -rp "Enter login banner message: " banner_msg
            echo "$banner_msg" > /etc/issue
            echo "$banner_msg" > /etc/motd
            success "Login banners configured"
            ;;
        4)
            echo -e "${INFO} Configuring secure user creation defaults..."
            sed -i 's/^UMASK.*/UMASK\t\t077/' /etc/login.defs
            success "User creation defaults secured"
            ;;
        5)
            read -rp "Automatic logout time (minutes, default 30): " logout_time
            logout_time=${logout_time:-30}
            echo "TMOUT=$((logout_time * 60))" > /etc/profile.d/auto-logout.sh
            success "Automatic logout configured for $logout_time minutes"
            ;;
        *)
            warn "Invalid choice."
            ;;
    esac
}

# Add pause function
pause_for_input() {
    echo -ne "\n${DIM}Press Enter to continue...${RESET}"
    read -r
}

show_header() {
    clear
    echo -e "${BOLD}${BLUE}"
    echo "╔═══════════════════════════════════════════════════════════════╗"
    echo "║                🔐 Advanced User Security Manager              ║"
    echo "╚═══════════════════════════════════════════════════════════════╝"
    echo -e "${RESET}"
    
    # Enhanced security status overview
    local total_users=$(list_regular_users | wc -l)
    local locked_users=$(passwd -Sa 2>/dev/null | grep " L " | wc -l)
    local sudo_users=$(getent group sudo | cut -d: -f4 | tr ',' '\n' | grep -v '^$' | wc -l)
    local root_users=$(awk -F: '$3 == 0 { print $1 }' /etc/passwd | grep -v '^root$' | wc -l)
    local active_sessions=$(who | wc -l)
    
    # Calculate basic security score
    local security_score=0
    local max_score=100
    
    # Good: No additional root users
    [ "$root_users" -eq 0 ] && security_score=$((security_score + 25))
    
    # Good: Some accounts are locked (shows security awareness)
    [ "$locked_users" -gt 0 ] && security_score=$((security_score + 15))
    
    # Good: Limited sudo users
    [ "$sudo_users" -le 3 ] && security_score=$((security_score + 20))
    
    # Good: Reasonable user count
    [ "$total_users" -le 10 ] && security_score=$((security_score + 15))
    
    # Good: Low active sessions
    [ "$active_sessions" -le 5 ] && security_score=$((security_score + 25))
    
    local security_color=""
    if [ "$security_score" -ge 80 ]; then
        security_color="${GREEN}"
    elif [ "$security_score" -ge 60 ]; then
        security_color="${YELLOW}"
    else
        security_color="${RED}"
    fi
    
    echo -e "${BOLD}📊 Security Dashboard:${RESET}"
    echo "════════════════════════════════════════════════════════════════"
    echo -e "${INFO} Regular Users: ${WHITE}$total_users${RESET} | ${INFO} Locked: ${WHITE}$locked_users${RESET} | ${INFO} Sudo Users: ${WHITE}$sudo_users${RESET}"
    echo -e "${INFO} Root Users: ${WHITE}$root_users${RESET} | ${INFO} Active Sessions: ${WHITE}$active_sessions${RESET}"
    echo -e "${INFO} Security Score: ${security_color}$security_score/100${RESET}"
    
    # Show security alerts if any
    if [ "$root_users" -gt 0 ]; then
        echo -e "${RED}${WARNING} Alert: Additional root UID users detected!${RESET}"
    fi
    if [ "$sudo_users" -gt 5 ]; then
        echo -e "${YELLOW}${WARNING} Notice: High number of sudo users${RESET}"
    fi
    echo
}

show_menu() {
    show_header
    
    echo -e "${BOLD}🛠️  User Management Options:${RESET}"
    echo "════════════════════════════════════════════════════════════════"
    echo -e "  ${GREEN}1)${RESET} ${USER} List All Users & Security Status"
    echo -e "  ${GREEN}2)${RESET} ➕ Create New User (Enhanced)"
    echo -e "  ${GREEN}3)${RESET} 🗑️  Delete User Account"
    echo -e "  ${GREEN}4)${RESET} ${LOCK} Lock/Unlock User Account"
    echo -e "  ${GREEN}5)${RESET} 🔑 Change User Password & Policies"
    echo -e "  ${GREEN}6)${RESET} ${USER} View Detailed User Information"
    echo
    echo -e "${BOLD}👥 Group Management:${RESET}"
    echo "════════════════════════════════════════════════════════════════"
    echo -e "  ${CYAN}7)${RESET} ${GROUP} Manage Groups & Memberships"
    echo -e "  ${CYAN}8)${RESET} 🔐 Audit Security Groups"
    echo
    echo -e "${BOLD}🛡️  Security & Monitoring:${RESET}"
    echo "════════════════════════════════════════════════════════════════"
    echo -e "  ${YELLOW}9)${RESET} ${SHIELD} Comprehensive Security Analysis"
    echo -e " ${YELLOW}10)${RESET} 📊 Monitor User Activity & Failed Logins"
    echo -e " ${YELLOW}11)${RESET} ⚡ Privilege Escalation Monitoring"
    echo -e " ${YELLOW}12)${RESET} 🚨 User Security Alerts & Hardening"
    echo
    echo -e "${BOLD}⚙️  System Operations:${RESET}"
    echo "════════════════════════════════════════════════════════════════"
    echo -e " ${PURPLE}13)${RESET} 💾 Backup User Configurations"
    echo -e " ${PURPLE}14)${RESET} ⚙️  Advanced Security Settings"
    echo -e " ${PURPLE}15)${RESET} ❌ Exit"
    echo "════════════════════════════════════════════════════════════════"
}

main() {
    ensure_root
    initialize_directories

    while true; do
        show_menu
        read -rp $'Select an option [1-15]: ' CHOICE
        
        case "$CHOICE" in
            1) 
                list_users_detailed
                pause_for_input
                ;;
            2) 
                create_user_interactive
                pause_for_input
                ;;
            3) 
                delete_user_interactive
                pause_for_input
                ;;
            4) 
                manage_user_lock
                pause_for_input
                ;;
            5) 
                change_user_password
                pause_for_input
                ;;
            6) 
                show_users
                pause_for_input
                ;;
            7) 
                manage_groups
                pause_for_input
                ;;
            8) 
                audit_security_groups
                pause_for_input
                ;;
            9) 
                security_user_analysis
                pause_for_input
                ;;
            10) 
                monitor_user_logins
                pause_for_input
                ;;
            11) 
                monitor_privilege_escalation
                pause_for_input
                ;;
            12) 
                setup_security_alerts
                pause_for_input
                ;;
            13) 
                backup_user_configs
                pause_for_input
                ;;
            14) 
                advanced_security_settings
                pause_for_input
                ;;
            15) 
                echo -e "${GREEN}${CHECK} Goodbye! Stay secure.${RESET}"
                exit 0 
                ;;
            *) 
                warn "Invalid choice. Please enter 1-15."
                sleep 2
                ;;
        esac
    done
}

main "$@"
