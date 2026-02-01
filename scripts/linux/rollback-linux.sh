#!/bin/bash
# rollback-linux.sh - Linux Security Hardening Rollback Script
# Version: 1.0
# Author: kubegrind
# Description: Safe rollback of security hardening changes

set -euo pipefail

# Configuration
ROLLBACK_LOG="/var/log/linux-rollback-$(date +%Y%m%d-%H%M%S).log"
BACKUP_DIR=""
DRY_RUN=false
VERBOSE=true

# Color codes
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

# Logging functions
log() {
    echo "$(date '+%Y-%m-%d %H:%M:%S') - ROLLBACK: $*" | tee -a "$ROLLBACK_LOG"
}

log_error() {
    echo -e "${RED}ERROR: $*${NC}" >&2
    log "ERROR: $*"
}

log_success() {
    echo -e "${GREEN}SUCCESS: $*${NC}"
    log "SUCCESS: $*"
}

log_warning() {
    echo -e "${YELLOW}WARNING: $*${NC}"
    log "WARNING: $*"
}

log_info() {
    echo -e "${BLUE}INFO: $*${NC}"
    log "INFO: $*"
}

# Help function
show_help() {
    cat << EOF
Linux Security Hardening Rollback Script

USAGE:
    sudo ./rollback-linux.sh [OPTIONS]

OPTIONS:
    --backup-dir DIR    Specify backup directory to restore from
    --dry-run          Show what would be rolled back without making changes
    --quiet            Suppress verbose output
    --help             Show this help message

DESCRIPTION:
    This script safely rolls back security hardening changes by restoring
    configuration files from backup. It will:

    - Restore SSH configuration
    - Restore firewall settings
    - Restore sysctl parameters
    - Restore audit rules
    - Restart affected services

    WARNING: This script assumes you have run the hardening script previously
    and have backup files available.

EXAMPLES:
    sudo ./rollback-linux.sh --backup-dir /root/hardening-backup-20231201-120000
    sudo ./rollback-linux.sh --dry-run

EOF
}

# Parse command line arguments
parse_args() {
    while [[ $# -gt 0 ]]; do
        case $1 in
            --backup-dir)
                BACKUP_DIR="$2"
                shift 2
                ;;
            --dry-run)
                DRY_RUN=true
                shift
                ;;
            --quiet)
                VERBOSE=false
                shift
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
    done
}

# Find latest backup directory
find_backup_dir() {
    if [[ -z "$BACKUP_DIR" ]]; then
        # Look for the most recent backup directory
        BACKUP_DIR=$(find /root -maxdepth 1 -type d -name "hardening-backup-*" 2>/dev/null | sort | tail -1)
        if [[ -z "$BACKUP_DIR" ]]; then
            log_error "No backup directory found. Please specify --backup-dir"
            exit 1
        fi
    fi

    if [[ ! -d "$BACKUP_DIR" ]]; then
        log_error "Backup directory does not exist: $BACKUP_DIR"
        exit 1
    fi

    log_info "Using backup directory: $BACKUP_DIR"
}

# Validate backup integrity
validate_backup() {
    log_info "Validating backup integrity..."

    local required_files=(
        "etc_ssh_sshd_config"
        "etc_sysctl.conf"
        "etc_audit_auditd.conf"
        "etc_audit_rules.d_audit.rules"
    )

    local missing_files=0
    for file in "${required_files[@]}"; do
        if [[ ! -f "$BACKUP_DIR/$file" ]]; then
            log_warning "Backup file missing: $file"
            ((missing_files++))
        fi
    done

    if [[ $missing_files -gt 0 ]]; then
        log_warning "Some backup files are missing. Rollback may be incomplete."
    else
        log_success "Backup validation passed"
    fi
}

# Rollback SSH configuration
rollback_ssh() {
    log_info "Rolling back SSH configuration..."

    local backup_file="$BACKUP_DIR/etc_ssh_sshd_config"
    local target_file="/etc/ssh/sshd_config"

    if [[ -f "$backup_file" ]]; then
        if [[ "$DRY_RUN" != true ]]; then
            cp "$backup_file" "$target_file"
            log "Restored SSH configuration from backup"

            # Test SSH configuration
            if sshd -t; then
                systemctl reload sshd
                log_success "SSH configuration rolled back and service reloaded"
            else
                log_error "SSH configuration test failed. Not reloading service."
                return 1
            fi
        else
            log_info "Would restore SSH configuration from: $backup_file"
        fi
    else
        log_warning "SSH backup file not found. Skipping SSH rollback."
    fi
}

# Rollback firewall configuration
rollback_firewall() {
    log_info "Rolling back firewall configuration..."

    if command -v ufw &> /dev/null; then
        if [[ "$DRY_RUN" != true ]]; then
            # Reset UFW to defaults
            ufw --force reset
            ufw --force enable
            log_success "UFW firewall reset to defaults"
        else
            log_info "Would reset UFW firewall to defaults"
        fi
    elif command -v firewall-cmd &> /dev/null; then
        if [[ "$DRY_RUN" != true ]]; then
            # Reset firewalld
            firewall-cmd --reload
            log_success "Firewalld configuration reloaded"
        else
            log_info "Would reload firewalld configuration"
        fi
    else
        log_warning "No firewall management tool found"
    fi
}

# Rollback sysctl parameters
rollback_sysctl() {
    log_info "Rolling back sysctl parameters..."

    local backup_file="$BACKUP_DIR/etc_sysctl.conf"
    local target_file="/etc/sysctl.conf"

    if [[ -f "$backup_file" ]]; then
        if [[ "$DRY_RUN" != true ]]; then
            cp "$backup_file" "$target_file"
            log "Restored sysctl configuration from backup"

            # Reload sysctl settings
            sysctl -p
            log_success "Sysctl parameters rolled back"
        else
            log_info "Would restore sysctl configuration from: $backup_file"
        fi
    else
        log_warning "Sysctl backup file not found. Skipping sysctl rollback."
    fi

    # Remove custom sysctl file if it exists
    local custom_sysctl="/etc/sysctl.d/99-security.conf"
    if [[ -f "$custom_sysctl" ]]; then
        if [[ "$DRY_RUN" != true ]]; then
            rm "$custom_sysctl"
            log "Removed custom sysctl security configuration"
        else
            log_info "Would remove custom sysctl file: $custom_sysctl"
        fi
    fi
}

# Rollback audit configuration
rollback_audit() {
    log_info "Rolling back audit configuration..."

    local backup_auditd="$BACKUP_DIR/etc_audit_auditd.conf"
    local backup_rules="$BACKUP_DIR/etc_audit_rules.d_audit.rules"
    local target_auditd="/etc/audit/auditd.conf"
    local target_rules="/etc/audit/rules.d/audit.rules"

    if [[ -f "$backup_auditd" ]]; then
        if [[ "$DRY_RUN" != true ]]; then
            cp "$backup_auditd" "$target_auditd"
            log "Restored auditd configuration from backup"
        else
            log_info "Would restore auditd configuration from: $backup_auditd"
        fi
    fi

    if [[ -f "$backup_rules" ]]; then
        if [[ "$DRY_RUN" != true ]]; then
            cp "$backup_rules" "$target_rules"
            log "Restored audit rules from backup"

            # Restart audit service
            systemctl restart auditd
            log_success "Audit configuration rolled back"
        else
            log_info "Would restore audit rules from: $backup_rules"
        fi
    else
        log_warning "Audit rules backup file not found. Skipping audit rollback."
    fi
}

# Rollback password policies
rollback_password() {
    log_info "Rolling back password policies..."

    local backup_file="$BACKUP_DIR/etc_login.defs"
    local target_file="/etc/login.defs"

    if [[ -f "$backup_file" ]]; then
        if [[ "$DRY_RUN" != true ]]; then
            cp "$backup_file" "$target_file"
            log_success "Password policies rolled back"
        else
            log_info "Would restore password policies from: $backup_file"
        fi
    else
        log_warning "Password policy backup file not found. Skipping password rollback."
    fi
}

# Rollback PAM configuration
rollback_pam() {
    log_info "Rolling back PAM configuration..."

    local pam_files=(
        "etc_security_pwquality.conf"
        "etc_pam.d_common-password"
    )

    for pam_file in "${pam_files[@]}"; do
        local backup_file="$BACKUP_DIR/$pam_file"
        local target_file="/${pam_file//_/\/}"

        if [[ -f "$backup_file" ]]; then
            if [[ "$DRY_RUN" != true ]]; then
                cp "$backup_file" "$target_file"
                log "Restored PAM configuration: $target_file"
            else
                log_info "Would restore PAM configuration from: $backup_file"
            fi
        fi
    done

    log_success "PAM configuration rolled back"
}

# Re-enable services
reenable_services() {
    log_info "Re-enabling previously disabled services..."

    local services_to_check=(
        avahi-daemon
        cups
        bluetooth
        nfs-server
        rpcbind
    )

    for service in "${services_to_check[@]}"; do
        if [[ "$DRY_RUN" != true ]]; then
            # Only enable if the service exists and was previously disabled
            if systemctl list-unit-files "$service.service" 2>/dev/null | grep -q "disabled"; then
                systemctl enable "$service" 2>/dev/null || true
                log "Re-enabled service: $service"
            fi
        else
            log_info "Would check and potentially re-enable service: $service"
        fi
    done
}

# Validate rollback
validate_rollback() {
    log_info "Validating rollback..."

    local issues=0

    # Check SSH service
    if ! systemctl is-active --quiet sshd; then
        log_error "SSH service is not running after rollback"
        ((issues++))
    fi

    # Check firewall
    if command -v ufw &> /dev/null; then
        if ! ufw status | grep -q "Status: active"; then
            log_warning "Firewall is not active after rollback"
            ((issues++))
        fi
    fi

    if [[ $issues -eq 0 ]]; then
        log_success "Rollback validation passed"
    else
        log_warning "Found $issues issues after rollback"
    fi
}

# Create rollback report
create_report() {
    local report_file="/var/log/rollback-report-$(date +%Y%m%d-%H%M%S).txt"

    cat > "$report_file" << EOF
Linux Security Hardening Rollback Report
========================================

Date: $(date)
Backup Directory: $BACKUP_DIR
Rollback Log: $ROLLBACK_LOG

Actions Performed:
$(grep "SUCCESS\|Restored\|Removed\|Re-enabled" "$ROLLBACK_LOG" | sed 's/.*ROLLBACK: /- /')

Validation Results:
$(tail -10 "$ROLLBACK_LOG")

Notes:
- Review system functionality after rollback
- Test critical services and applications
- Consider re-applying selective hardening measures
- Keep backup files for future reference

EOF

    log_info "Rollback report created: $report_file"
}

# Main rollback function
perform_rollback() {
    log_info "Starting Linux security hardening rollback..."

    find_backup_dir
    validate_backup

    # Perform rollback in reverse order of hardening
    rollback_ssh
    rollback_firewall
    rollback_sysctl
    rollback_audit
    rollback_password
    rollback_pam
    reenable_services

    if [[ "$DRY_RUN" != true ]]; then
        validate_rollback
        create_report
    fi

    log_success "Linux security hardening rollback completed"
}

# Safety check
safety_check() {
    log_warning "This will rollback security hardening changes!"
    echo "Backup directory: $BACKUP_DIR"
    echo "This action may reduce system security."
    echo ""

    if [[ "$DRY_RUN" != true ]]; then
        read -p "Are you sure you want to proceed? (yes/no): " -r
        if [[ ! "$REPLY" =~ ^[Yy][Ee][Ss]$ ]]; then
            log_info "Rollback cancelled by user"
            exit 0
        fi
    fi
}

# Main execution
main() {
    log "=== Linux Security Hardening Rollback Started ==="

    # Check if running as root
    if [[ $EUID -ne 0 ]]; then
        log_error "This script must be run as root"
        exit 1
    fi

    parse_args "$@"
    safety_check
    perform_rollback

    log "=== Linux Security Hardening Rollback Completed ==="
    log "Review the rollback log: $ROLLBACK_LOG"
}

# Run main function
main "$@"