#!/bin/bash
# harden-linux.sh - Comprehensive Linux Security Hardening Script
# Version: 1.0
# Author: kubegrind
# Description: Automated security hardening for Linux systems

set -euo pipefail

# Configuration variables
LOG_FILE="/var/log/linux-hardening.log"
BACKUP_DIR="/root/hardening-backup-$(date +%Y%m%d-%H%M%S)"
DRY_RUN=false
VERBOSE=true

# Color codes for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Logging functions
log() {
    echo "$(date '+%Y-%m-%d %H:%M:%S') - $*" | tee -a "$LOG_FILE"
}

log_error() {
    echo -e "${RED}ERROR: $*${NC}" >&2
    log "ERROR: $*"
}

log_warning() {
    echo -e "${YELLOW}WARNING: $*${NC}"
    log "WARNING: $*"
}

log_success() {
    echo -e "${GREEN}SUCCESS: $*${NC}"
    log "SUCCESS: $*"
}

log_info() {
    echo -e "${BLUE}INFO: $*${NC}"
    log "INFO: $*"
}

# Backup function
backup_file() {
    local file="$1"
    local backup_file="$BACKUP_DIR/$(echo "$file" | sed 's|^/||; s|/|_|g')"

    if [[ -f "$file" ]]; then
        mkdir -p "$(dirname "$backup_file")"
        cp "$file" "$backup_file"
        log "Backed up $file to $backup_file"
    fi
}

# Check if running as root
check_root() {
    if [[ $EUID -ne 0 ]]; then
        log_error "This script must be run as root"
        exit 1
    fi
}

# Parse command line arguments
parse_args() {
    while [[ $# -gt 0 ]]; do
        case $1 in
            --dry-run)
                DRY_RUN=true
                log_info "Running in dry-run mode"
                ;;
            --quiet)
                VERBOSE=false
                ;;
            --comprehensive)
                COMPREHENSIVE=true
                ;;
            --firewall)
                ENABLE_FIREWALL=true
                ;;
            --selinux)
                ENABLE_SELINUX=true
                ;;
            --audit)
                ENABLE_AUDIT=true
                ;;
            --ssh)
                HARDEN_SSH=true
                ;;
            --password)
                HARDEN_PASSWORD=true
                ;;
            --kernel)
                HARDEN_KERNEL=true
                ;;
            --help)
                show_help
                exit 0
                ;;
            *)
                log_error "Unknown option: $1"
                show_help
                exit 1
                ;;
        esac
        shift
    done
}

show_help() {
    cat << EOF
Linux Security Hardening Script

USAGE:
    sudo ./harden-linux.sh [OPTIONS]

OPTIONS:
    --dry-run           Show what would be changed without making changes
    --quiet             Suppress verbose output
    --comprehensive     Run all hardening modules
    --firewall          Enable and configure firewall
    --selinux           Enable SELinux/AppArmor
    --audit             Configure audit system
    --ssh               Harden SSH configuration
    --password          Configure password policies
    --kernel            Apply kernel security parameters
    --help              Show this help message

EXAMPLES:
    sudo ./harden-linux.sh --comprehensive
    sudo ./harden-linux.sh --dry-run --firewall --ssh
    sudo ./harden-linux.sh --password --kernel

EOF
}

# Firewall hardening
harden_firewall() {
    log_info "Configuring firewall..."

    if ! command -v ufw &> /dev/null && ! command -v firewall-cmd &> /dev/null; then
        log_warning "Neither UFW nor firewalld found. Installing UFW..."
        if [[ "$DRY_RUN" != true ]]; then
            apt-get update && apt-get install -y ufw
        fi
    fi

    if command -v ufw &> /dev/null; then
        if [[ "$DRY_RUN" != true ]]; then
            # Backup current rules
            ufw status > "$BACKUP_DIR/ufw-status.txt" 2>/dev/null || true

            # Reset to defaults
            ufw --force reset

            # Set default policies
            ufw default deny incoming
            ufw default allow outgoing

            # Allow SSH (with rate limiting)
            ufw limit ssh/tcp

            # Allow HTTP/HTTPS if web server is detected
            if systemctl is-active --quiet apache2 2>/dev/null || systemctl is-active --quiet nginx 2>/dev/null; then
                ufw allow 80/tcp
                ufw allow 443/tcp
            fi

            # Enable firewall
            ufw --force enable
        fi
        log_success "Firewall configured with UFW"
    elif command -v firewall-cmd &> /dev/null; then
        if [[ "$DRY_RUN" != true ]]; then
            # CentOS/RHEL firewall configuration
            firewall-cmd --set-default-zone=drop
            firewall-cmd --permanent --add-service=ssh
            firewall-cmd --reload
        fi
        log_success "Firewall configured with firewalld"
    fi
}

# SSH hardening
harden_ssh() {
    log_info "Hardening SSH configuration..."

    local ssh_config="/etc/ssh/sshd_config"

    if [[ ! -f "$ssh_config" ]]; then
        log_error "SSH configuration file not found: $ssh_config"
        return 1
    fi

    if [[ "$DRY_RUN" != true ]]; then
        backup_file "$ssh_config"

        # Apply SSH hardening
        sed -i 's/^#*PermitRootLogin.*/PermitRootLogin no/' "$ssh_config"
        sed -i 's/^#*PasswordAuthentication.*/PasswordAuthentication no/' "$ssh_config"
        sed -i 's/^#*PermitEmptyPasswords.*/PermitEmptyPasswords no/' "$ssh_config"
        sed -i 's/^#*X11Forwarding.*/X11Forwarding no/' "$ssh_config"
        sed -i 's/^#*MaxAuthTries.*/MaxAuthTries 3/' "$ssh_config"
        sed -i 's/^#*ClientAliveInterval.*/ClientAliveInterval 300/' "$ssh_config"
        sed -i 's/^#*ClientAliveCountMax.*/ClientAliveCountMax 0/' "$ssh_config"

        # Restart SSH service
        systemctl reload sshd
    fi

    log_success "SSH configuration hardened"
}

# Password policy hardening
harden_password() {
    log_info "Configuring password policies..."

    local login_defs="/etc/login.defs"
    local pam_pwquality="/etc/security/pwquality.conf"
    local pam_common_password="/etc/pam.d/common-password"

    if [[ "$DRY_RUN" != true ]]; then
        # Backup configurations
        backup_file "$login_defs"
        backup_file "$pam_pwquality"
        backup_file "$pam_common_password"

        # Configure login.defs
        sed -i 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS   90/' "$login_defs"
        sed -i 's/^PASS_MIN_DAYS.*/PASS_MIN_DAYS   1/' "$login_defs"
        sed -i 's/^PASS_MIN_LEN.*/PASS_MIN_LEN    14/' "$login_defs"
        sed -i 's/^PASS_WARN_AGE.*/PASS_WARN_AGE   7/' "$login_defs"

        # Configure password quality
        if [[ -f "$pam_pwquality" ]]; then
            sed -i 's/^#*minlen.*/minlen = 14/' "$pam_pwquality"
            sed -i 's/^#*dcredit.*/dcredit = -1/' "$pam_pwquality"
            sed -i 's/^#*ucredit.*/ucredit = -1/' "$pam_pwquality"
            sed -i 's/^#*lcredit.*/lcredit = -1/' "$pam_pwquality"
            sed -i 's/^#*ocredit.*/ocredit = -1/' "$pam_pwquality"
        fi

        # Configure PAM
        if [[ -f "$pam_common_password" ]]; then
            sed -i 's/pam_pwquality.so.*/pam_pwquality.so retry=3/' "$pam_common_password"
        fi
    fi

    log_success "Password policies configured"
}

# Kernel security parameters
harden_kernel() {
    log_info "Applying kernel security parameters..."

    local sysctl_conf="/etc/sysctl.conf"
    local sysctl_d="/etc/sysctl.d/99-security.conf"

    if [[ "$DRY_RUN" != true ]]; then
        backup_file "$sysctl_conf"

        # Create custom sysctl configuration
        cat > "$sysctl_d" << 'EOF'
# Network security
net.ipv4.ip_forward=0
net.ipv4.conf.all.send_redirects=0
net.ipv4.conf.default.send_redirects=0
net.ipv4.conf.all.accept_redirects=0
net.ipv4.conf.default.accept_redirects=0
net.ipv4.tcp_syncookies=1
net.ipv4.icmp_echo_ignore_broadcasts=1
net.ipv4.conf.all.log_martians=1
net.ipv4.tcp_rfc1337=1

# IPv6 security
net.ipv6.conf.all.accept_redirects=0
net.ipv6.conf.default.accept_redirects=0

# Kernel security
kernel.randomize_va_space=2
kernel.kptr_restrict=2
kernel.dmesg_restrict=1
kernel.perf_event_paranoid=3
kernel.yama.ptrace_scope=1

# File system security
fs.suid_dumpable=0
fs.protected_hardlinks=1
fs.protected_symlinks=1

# Memory security
vm.mmap_min_addr=65536
EOF

        # Apply sysctl settings
        sysctl -p "$sysctl_d"
    fi

    log_success "Kernel security parameters applied"
}

# SELinux/AppArmor configuration
enable_selinux() {
    log_info "Configuring SELinux/AppArmor..."

    if command -v selinuxenabled &> /dev/null; then
        # CentOS/RHEL - SELinux
        if [[ "$DRY_RUN" != true ]]; then
            sed -i 's/^SELINUX=.*/SELINUX=enforcing/' /etc/selinux/config
            setenforce 1 2>/dev/null || log_warning "SELinux already enforcing"
        fi
        log_success "SELinux enabled"
    elif command -v apparmor_status &> /dev/null; then
        # Ubuntu - AppArmor
        if [[ "$DRY_RUN" != true ]]; then
            systemctl enable apparmor
            systemctl start apparmor 2>/dev/null || log_warning "AppArmor already running"
        fi
        log_success "AppArmor enabled"
    else
        log_warning "Neither SELinux nor AppArmor found"
    fi
}

# Audit system configuration
configure_audit() {
    log_info "Configuring audit system..."

    if ! command -v auditctl &> /dev/null; then
        log_warning "auditd not installed. Installing..."
        if [[ "$DRY_RUN" != true ]]; then
            apt-get update && apt-get install -y auditd audispd-plugins
        fi
    fi

    local audit_rules="/etc/audit/rules.d/security.rules"

    if [[ "$DRY_RUN" != true ]]; then
        backup_file "/etc/audit/auditd.conf"
        backup_file "/etc/audit/rules.d/audit.rules"

        # Configure audit rules
        cat > "$audit_rules" << 'EOF'
# Security audit rules

# Monitor passwd file changes
-w /etc/passwd -p wa -k passwd_changes

# Monitor shadow file changes
-w /etc/shadow -p wa -k shadow_changes

# Monitor sudoers changes
-w /etc/sudoers -p wa -k sudoers_changes

# Monitor SSH configuration
-w /etc/ssh/sshd_config -p wa -k ssh_config

# Monitor user/group files
-w /etc/group -p wa -k group_changes
-w /etc/gshadow -p wa -k gshadow_changes

# Monitor system log files
-w /var/log/auth.log -p wa -k auth_logs
-w /var/log/syslog -p wa -k syslog

# Monitor kernel modules
-w /sbin/insmod -p x -k module_insertion
-w /sbin/rmmod -p x -k module_removal
-w /sbin/modprobe -p x -k module_mgmt

# Monitor network-related files
-w /etc/hosts -p wa -k hosts_changes
-w /etc/network/ -p wa -k network_changes

# Monitor cron jobs
-w /etc/cron.allow -p wa -k cron_allow
-w /etc/cron.deny -p wa -k cron_deny
-w /var/spool/cron/crontabs/ -p wa -k cron_spool

# Monitor mount operations
-a always,exit -F arch=b64 -S mount -F auid>=1000 -F auid!=4294967295 -k mount_ops
-a always,exit -F arch=b32 -S mount -F auid>=1000 -F auid!=4294967295 -k mount_ops

# Monitor file deletions
-a always,exit -F arch=b64 -S unlink -S unlinkat -S rename -S renameat -F auid>=1000 -F auid!=4294967295 -k file_deletion
-a always,exit -F arch=b32 -S unlink -S unlinkat -S rename -S renameat -F auid>=1000 -F auid!=4294967295 -k file_deletion

# Make audit rules immutable
-e 2
EOF

        # Restart audit service
        systemctl enable auditd
        systemctl restart auditd
    fi

    log_success "Audit system configured"
}

# File permissions hardening
harden_file_permissions() {
    log_info "Setting secure file permissions..."

    if [[ "$DRY_RUN" != true ]]; then
        # Secure critical files
        chmod 644 /etc/passwd
        chmod 600 /etc/shadow
        chmod 644 /etc/group
        chmod 600 /etc/gshadow

        # Secure SSH keys
        if [[ -d /etc/ssh ]]; then
            find /etc/ssh -name "*.pub" -exec chmod 644 {} \;
            find /etc/ssh -name "*key" ! -name "*.pub" -exec chmod 600 {} \;
        fi

        # Secure home directories
        for user_home in /home/*; do
            if [[ -d "$user_home" ]]; then
                chmod 755 "$user_home"
                chmod 700 "$user_home/.ssh" 2>/dev/null || true
                find "$user_home/.ssh" -name "id_*" ! -name "*.pub" -exec chmod 600 {} \; 2>/dev/null || true
                find "$user_home/.ssh" -name "*.pub" -exec chmod 644 {} \; 2>/dev/null || true
            fi
        done
    fi

    log_success "File permissions secured"
}

# Disable unnecessary services
disable_services() {
    log_info "Disabling unnecessary services..."

    local services_to_disable=(
        avahi-daemon
        cups
        bluetooth
        nfs-server
        rpcbind
        telnet
        rsh
        rlogin
        rexec
    )

    if [[ "$DRY_RUN" != true ]]; then
        for service in "${services_to_disable[@]}"; do
            if systemctl is-enabled "$service" 2>/dev/null; then
                systemctl disable "$service" 2>/dev/null || true
                systemctl stop "$service" 2>/dev/null || true
                log "Disabled service: $service"
            fi
        done
    fi

    log_success "Unnecessary services disabled"
}

# Install security tools
install_security_tools() {
    log_info "Installing security tools..."

    if [[ "$DRY_RUN" != true ]]; then
        apt-get update

        # Install essential security tools
        local tools=(
            fail2ban
            rkhunter
            chkrootkit
            lynis
            aide
            clamav
            clamav-daemon
        )

        for tool in "${tools[@]}"; do
            if ! dpkg -l | grep -q "^ii  $tool"; then
                apt-get install -y "$tool"
                log "Installed: $tool"
            fi
        done

        # Update virus definitions
        freshclam 2>/dev/null || log_warning "Could not update ClamAV definitions"
    fi

    log_success "Security tools installed"
}

# Main hardening function
run_hardening() {
    log_info "Starting Linux security hardening..."

    # Create backup directory
    if [[ "$DRY_RUN" != true ]]; then
        mkdir -p "$BACKUP_DIR"
        log "Backup directory created: $BACKUP_DIR"
    fi

    # Run hardening modules based on flags or comprehensive mode
    if [[ "${COMPREHENSIVE:-false}" == true ]]; then
        harden_firewall
        harden_ssh
        harden_password
        harden_kernel
        enable_selinux
        configure_audit
        harden_file_permissions
        disable_services
        install_security_tools
    else
        [[ "${ENABLE_FIREWALL:-false}" == true ]] && harden_firewall
        [[ "${HARDEN_SSH:-false}" == true ]] && harden_ssh
        [[ "${HARDEN_PASSWORD:-false}" == true ]] && harden_password
        [[ "${HARDEN_KERNEL:-false}" == true ]] && harden_kernel
        [[ "${ENABLE_SELINUX:-false}" == true ]] && enable_selinux
        [[ "${ENABLE_AUDIT:-false}" == true ]] && configure_audit
    fi

    log_success "Linux security hardening completed"
    if [[ "$DRY_RUN" != true ]]; then
        log_info "Backup files stored in: $BACKUP_DIR"
        log_info "Review log file: $LOG_FILE"
    fi
}

# Validation function
validate_hardening() {
    log_info "Validating hardening configuration..."

    local issues_found=0

    # Check SSH configuration
    if grep -q "PermitRootLogin yes" /etc/ssh/sshd_config 2>/dev/null; then
        log_warning "SSH root login is still enabled"
        ((issues_found++))
    fi

    # Check firewall status
    if command -v ufw &> /dev/null; then
        if ! ufw status | grep -q "Status: active"; then
            log_warning "Firewall is not active"
            ((issues_found++))
        fi
    fi

    # Check SELinux/AppArmor
    if command -v getenforce &> /dev/null; then
        if [[ "$(getenforce 2>/dev/null)" != "Enforcing" ]]; then
            log_warning "SELinux is not enforcing"
            ((issues_found++))
        fi
    elif command -v apparmor_status &> /dev/null; then
        if ! apparmor_status | grep -q "processes are in enforce mode"; then
            log_warning "AppArmor is not properly configured"
            ((issues_found++))
        fi
    fi

    if [[ $issues_found -eq 0 ]]; then
        log_success "All hardening checks passed"
    else
        log_warning "Found $issues_found configuration issues"
    fi
}

# Main execution
main() {
    log "=== Linux Security Hardening Script Started ==="
    log "Version: 1.0"
    log "Date: $(date)"
    log "User: $(whoami)"
    log "Host: $(hostname)"

    check_root
    parse_args "$@"
    run_hardening
    validate_hardening

    log "=== Linux Security Hardening Script Completed ==="
}

# Trap for cleanup
trap 'log_error "Script interrupted by user"' INT TERM

# Run main function
main "$@"