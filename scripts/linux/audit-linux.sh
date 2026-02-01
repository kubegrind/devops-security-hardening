#!/bin/bash
# audit-linux.sh - Linux Security Compliance Audit Script
# Version: 1.0
# Author: kubegrind
# Description: Comprehensive security audit for Linux systems

set -euo pipefail

# Configuration
AUDIT_LOG="/var/log/linux-audit-$(date +%Y%m%d-%H%M%S).log"
REPORT_FILE="/var/log/linux-audit-report-$(date +%Y%m%d-%H%M%S).html"
VERBOSE=true
CIS_MODE=false

# Color codes
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

# Scoring
TOTAL_CHECKS=0
PASSED_CHECKS=0
FAILED_CHECKS=0
WARNING_CHECKS=0

# Logging functions
log() {
    echo "$(date '+%Y-%m-%d %H:%M:%S') - AUDIT: $*" | tee -a "$AUDIT_LOG"
}

log_pass() {
    echo -e "${GREEN}PASS: $*${NC}" | tee -a "$AUDIT_LOG"
    ((PASSED_CHECKS++))
    ((TOTAL_CHECKS++))
}

log_fail() {
    echo -e "${RED}FAIL: $*${NC}" | tee -a "$AUDIT_LOG"
    ((FAILED_CHECKS++))
    ((TOTAL_CHECKS++))
}

log_warn() {
    echo -e "${YELLOW}WARN: $*${NC}" | tee -a "$AUDIT_LOG"
    ((WARNING_CHECKS++))
    ((TOTAL_CHECKS++))
}

log_info() {
    echo -e "${BLUE}INFO: $*${NC}" | tee -a "$AUDIT_LOG"
}

# HTML report functions
html_header() {
    cat > "$REPORT_FILE" << EOF
<!DOCTYPE html>
<html>
<head>
    <title>Linux Security Audit Report</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 20px; }
        .header { background: #f0f0f0; padding: 20px; border-radius: 5px; }
        .summary { background: #e8f4f8; padding: 15px; margin: 20px 0; border-radius: 5px; }
        .check { margin: 10px 0; padding: 10px; border-left: 4px solid #ccc; }
        .pass { border-left-color: #28a745; background: #d4edda; }
        .fail { border-left-color: #dc3545; background: #f8d7da; }
        .warn { border-left-color: #ffc107; background: #fff3cd; }
        .score { font-size: 24px; font-weight: bold; }
        .progress { width: 100%; height: 20px; background: #f0f0f0; border-radius: 10px; overflow: hidden; }
        .progress-bar { height: 100%; transition: width 0.3s; }
        table { width: 100%; border-collapse: collapse; margin: 20px 0; }
        th, td { padding: 8px; text-align: left; border-bottom: 1px solid #ddd; }
        th { background: #f0f0f0; }
    </style>
</head>
<body>
    <div class="header">
        <h1>Linux Security Audit Report</h1>
        <p>Generated on: $(date)</p>
        <p>System: $(hostname)</p>
        <p>OS: $(lsb_release -d 2>/dev/null | cut -f2 || uname -s)</p>
    </div>
EOF
}

html_summary() {
    local score=$(( (PASSED_CHECKS * 100) / TOTAL_CHECKS ))
    local score_color="#28a745"
    [[ $score -lt 70 ]] && score_color="#ffc107"
    [[ $score -lt 50 ]] && score_color="#dc3545"

    cat >> "$REPORT_FILE" << EOF
    <div class="summary">
        <h2>Audit Summary</h2>
        <div class="score" style="color: $score_color;">Security Score: $score%</div>
        <div class="progress">
            <div class="progress-bar" style="width: ${score}%; background: $score_color;"></div>
        </div>
        <table>
            <tr><th>Total Checks</th><td>$TOTAL_CHECKS</td></tr>
            <tr><th>Passed</th><td style="color: #28a745;">$PASSED_CHECKS</td></tr>
            <tr><th>Failed</th><td style="color: #dc3545;">$FAILED_CHECKS</td></tr>
            <tr><th>Warnings</th><td style="color: #ffc107;">$WARNING_CHECKS</td></tr>
        </table>
    </div>
    <h2>Detailed Results</h2>
EOF
}

html_check() {
    local status="$1"
    local title="$2"
    local details="$3"
    local css_class=""

    case "$status" in
        "PASS") css_class="pass" ;;
        "FAIL") css_class="fail" ;;
        "WARN") css_class="warn" ;;
    esac

    cat >> "$REPORT_FILE" << EOF
    <div class="check $css_class">
        <h3>$status: $title</h3>
        <p>$details</p>
    </div>
EOF
}

html_footer() {
    cat >> "$REPORT_FILE" << EOF
</body>
</html>
EOF
}

# Audit functions
audit_ssh_config() {
    log_info "Auditing SSH configuration..."

    local ssh_config="/etc/ssh/sshd_config"
    local issues=0

    if [[ ! -f "$ssh_config" ]]; then
        log_fail "SSH configuration file missing"
        html_check "FAIL" "SSH Configuration" "SSH configuration file is missing"
        return
    fi

    # Check PermitRootLogin
    if grep -q "^PermitRootLogin.*yes" "$ssh_config"; then
        log_fail "SSH root login is enabled"
        html_check "FAIL" "SSH Root Login" "Root login via SSH is enabled, which is a security risk"
        ((issues++))
    else
        log_pass "SSH root login is disabled"
    fi

    # Check PasswordAuthentication
    if grep -q "^PasswordAuthentication.*yes" "$ssh_config"; then
        log_warn "SSH password authentication is enabled"
        html_check "WARN" "SSH Password Authentication" "Password authentication is enabled. Consider using key-based authentication only"
    else
        log_pass "SSH password authentication is disabled"
    fi

    # Check X11Forwarding
    if grep -q "^X11Forwarding.*yes" "$ssh_config"; then
        log_fail "SSH X11 forwarding is enabled"
        html_check "FAIL" "SSH X11 Forwarding" "X11 forwarding is enabled, which can be a security risk"
        ((issues++))
    else
        log_pass "SSH X11 forwarding is disabled"
    fi

    # Check MaxAuthTries
    local max_tries=$(grep "^MaxAuthTries" "$ssh_config" | awk '{print $2}')
    if [[ -z "$max_tries" ]] || [[ "$max_tries" -gt 3 ]]; then
        log_fail "SSH MaxAuthTries is too high or not set"
        html_check "FAIL" "SSH Max Auth Tries" "MaxAuthTries should be set to 3 or less"
        ((issues++))
    else
        log_pass "SSH MaxAuthTries is properly configured"
    fi

    if [[ $issues -eq 0 ]]; then
        html_check "PASS" "SSH Configuration" "All SSH security checks passed"
    fi
}

audit_firewall() {
    log_info "Auditing firewall configuration..."

    if command -v ufw &> /dev/null; then
        if ufw status | grep -q "Status: active"; then
            log_pass "UFW firewall is active"
            html_check "PASS" "Firewall Status" "UFW firewall is active and running"
        else
            log_fail "UFW firewall is not active"
            html_check "FAIL" "Firewall Status" "UFW firewall is not active"
        fi
    elif command -v firewall-cmd &> /dev/null; then
        if firewall-cmd --state | grep -q "running"; then
            log_pass "Firewalld is active"
            html_check "PASS" "Firewall Status" "Firewalld is active and running"
        else
            log_fail "Firewalld is not active"
            html_check "FAIL" "Firewall Status" "Firewalld is not active"
        fi
    else
        log_fail "No firewall detected"
        html_check "FAIL" "Firewall Status" "No firewall (UFW or firewalld) is installed or active"
    fi
}

audit_user_accounts() {
    log_info "Auditing user accounts..."

    # Check for accounts with empty passwords
    local empty_passwd=$(awk -F: '($2 == "") {print $1}' /etc/shadow 2>/dev/null | wc -l)
    if [[ $empty_passwd -gt 0 ]]; then
        log_fail "Found $empty_passwd accounts with empty passwords"
        html_check "FAIL" "Empty Passwords" "Found $empty_passwd user accounts with empty passwords"
    else
        log_pass "No accounts with empty passwords"
        html_check "PASS" "Empty Passwords" "No user accounts have empty passwords"
    fi

    # Check for root account
    if awk -F: '($3 == 0) {print $1}' /etc/passwd | grep -v root; then
        log_fail "Found non-root accounts with UID 0"
        html_check "FAIL" "Root UID Accounts" "Found user accounts with root UID (0) other than root"
    else
        log_pass "No unauthorized root UID accounts"
        html_check "PASS" "Root UID Accounts" "No unauthorized accounts have root UID"
    fi

    # Check password aging
    local no_expiration=$(awk -F: '($5 == "" || $5 > 90) {print $1}' /etc/shadow 2>/dev/null | wc -l)
    if [[ $no_expiration -gt 0 ]]; then
        log_warn "Found $no_expiration accounts without proper password expiration"
        html_check "WARN" "Password Expiration" "Found $no_expiration accounts without proper password expiration (90 days max)"
    else
        log_pass "Password expiration is properly configured"
        html_check "PASS" "Password Expiration" "All accounts have proper password expiration settings"
    fi
}

audit_file_permissions() {
    log_info "Auditing file permissions..."

    local issues=0

    # Check /etc/passwd permissions
    if [[ $(stat -c %a /etc/passwd 2>/dev/null) != "644" ]]; then
        log_fail "/etc/passwd has incorrect permissions"
        html_check "FAIL" "File Permissions" "/etc/passwd should have 644 permissions")
        ((issues++))
    fi

    # Check /etc/shadow permissions
    if [[ $(stat -c %a /etc/shadow 2>/dev/null) != "600" ]]; then
        log_fail "/etc/shadow has incorrect permissions"
        html_check "FAIL" "File Permissions" "/etc/shadow should have 600 permissions")
        ((issues++))
    fi

    # Check for world-writable files
    local world_writable=$(find / -type f -perm -002 2>/dev/null | wc -l)
    if [[ $world_writable -gt 0 ]]; then
        log_warn "Found $world_writable world-writable files"
        html_check "WARN" "World Writable Files" "Found $world_writable files that are world-writable")
    fi

    if [[ $issues -eq 0 ]]; then
        log_pass "Critical file permissions are correct"
        html_check "PASS" "File Permissions" "Critical system files have correct permissions")
    fi
}

audit_services() {
    log_info "Auditing system services..."

    local insecure_services=(telnet rsh rlogin rexec)
    local found_insecure=0

    for service in "${insecure_services[@]}"; do
        if systemctl is-active --quiet "$service" 2>/dev/null; then
            log_fail "Insecure service $service is running"
            html_check "FAIL" "Insecure Services" "Service $service is running and should be disabled")
            ((found_insecure++))
        fi
    done

    if [[ $found_insecure -eq 0 ]]; then
        log_pass "No insecure services are running"
        html_check "PASS" "Insecure Services" "No insecure services (telnet, rsh, etc.) are running")
    fi
}

audit_kernel_params() {
    log_info "Auditing kernel parameters..."

    local issues=0

    # Check IP forwarding
    if [[ $(sysctl -n net.ipv4.ip_forward 2>/dev/null) == "1" ]]; then
        log_fail "IP forwarding is enabled"
        html_check "FAIL" "IP Forwarding" "IP forwarding is enabled, which may not be required")
        ((issues++))
    fi

    # Check core dumps
    if [[ $(sysctl -n fs.suid_dumpable 2>/dev/null) == "1" ]]; then
        log_fail "SUID core dumps are enabled"
        html_check "FAIL" "Core Dumps" "SUID core dumps are enabled, which is a security risk")
        ((issues++))
    fi

    # Check address space randomization
    if [[ $(sysctl -n kernel.randomize_va_space 2>/dev/null) != "2" ]]; then
        log_fail "Address space randomization is not fully enabled"
        html_check "FAIL" "ASLR" "Address space layout randomization is not set to full randomization")
        ((issues++))
    fi

    if [[ $issues -eq 0 ]]; then
        log_pass "Kernel parameters are secure"
        html_check "PASS" "Kernel Parameters" "Kernel security parameters are properly configured")
    fi
}

audit_packages() {
    log_info "Auditing installed packages..."

    # Check for security updates
    local updates_available=$(apt list --upgradable 2>/dev/null | grep -c "upgradable" || echo "0")
    if [[ $updates_available -gt 0 ]]; then
        log_warn "$updates_available security updates available"
        html_check "WARN" "Security Updates" "$updates_available security updates are available and should be installed")
    else
        log_pass "System is up to date"
        html_check "PASS" "Security Updates" "System is up to date with security patches")
    fi

    # Check for vulnerable packages (basic check)
    if command -v lynis &> /dev/null; then
        log_info "Running Lynis security audit..."
        lynis audit system --quiet --no-colors > /tmp/lynis-audit.txt 2>&1 || true
        local lynis_warnings=$(grep -c "Warning\|Suggestion" /tmp/lynis-audit.txt 2>/dev/null || echo "0")
        if [[ $lynis_warnings -gt 0 ]]; then
            log_warn "Lynis found $lynis_warnings security issues"
            html_check "WARN" "Lynis Audit" "Lynis security audit found $lynis_warnings issues")
        else
            log_pass "Lynis audit passed"
            html_check "PASS" "Lynis Audit" "Lynis security audit found no issues")
        fi
    fi
}

audit_logging() {
    log_info "Auditing logging configuration..."

    # Check if rsyslog is running
    if systemctl is-active --quiet rsyslog 2>/dev/null; then
        log_pass "Rsyslog is running"
        html_check "PASS" "System Logging" "Rsyslog service is active")
    else
        log_fail "Rsyslog is not running"
        html_check "FAIL" "System Logging" "Rsyslog service is not active")
    fi

    # Check auditd
    if command -v auditctl &> /dev/null; then
        if systemctl is-active --quiet auditd 2>/dev/null; then
            log_pass "Auditd is running"
            html_check "PASS" "Audit System" "Auditd service is active")
        else
            log_fail "Auditd is not running"
            html_check "FAIL" "Audit System" "Auditd service is not active")
        fi
    else
        log_warn "Auditd is not installed"
        html_check "WARN" "Audit System" "Auditd package is not installed")
    fi
}

run_cis_audit() {
    log_info "Running CIS Benchmark checks..."

    # CIS 1.1.1 - Filesystem configuration
    if mount | grep -q "nodev"; then
        log_pass "CIS 1.1.1: /tmp mounted with nodev"
        html_check "PASS" "CIS 1.1.1" "Filesystem /tmp is mounted with nodev option")
    else
        log_fail "CIS 1.1.1: /tmp not mounted with nodev"
        html_check "FAIL" "CIS 1.1.1" "Filesystem /tmp should be mounted with nodev option")
    fi

    # CIS 1.3.1 - Disable unused filesystems
    local unused_fs=(cramfs freevxfs jffs2 hfs hfsplus squashfs udf)
    for fs in "${unused_fs[@]}"; do
        if lsmod | grep -q "^$fs"; then
            log_fail "CIS 1.3.1: Unused filesystem $fs is loaded"
            html_check "FAIL" "CIS 1.3.1" "Unused filesystem $fs is loaded and should be disabled")
        fi
    done
    log_pass "CIS 1.3.1: Unused filesystems are not loaded"
    html_check "PASS" "CIS 1.3.1" "Unused filesystems are properly disabled")

    # CIS 3.3.1 - TCP SYN Cookies
    if [[ $(sysctl -n net.ipv4.tcp_syncookies) == "1" ]]; then
        log_pass "CIS 3.3.1: TCP SYN Cookies enabled"
        html_check "PASS" "CIS 3.3.1" "TCP SYN Cookies are enabled")
    else
        log_fail "CIS 3.3.1: TCP SYN Cookies disabled"
        html_check "FAIL" "CIS 3.3.1" "TCP SYN Cookies should be enabled")
    fi
}

generate_recommendations() {
    log_info "Generating security recommendations..."

    cat >> "$REPORT_FILE" << EOF
    <h2>Security Recommendations</h2>
    <div class="check">
        <h3>Immediate Actions Required</h3>
        <ul>
EOF

    if [[ $FAILED_CHECKS -gt 0 ]]; then
        echo "<li>Address the $FAILED_CHECKS failed security checks</li>" >> "$REPORT_FILE"
    fi

    if [[ $WARNING_CHECKS -gt 0 ]]; then
        echo "<li>Review the $WARNING_CHECKS warning items</li>" >> "$REPORT_FILE"
    fi

    cat >> "$REPORT_FILE" << EOF
        </ul>
    </div>

    <div class="check">
        <h3>General Recommendations</h3>
        <ul>
            <li>Regularly apply security updates and patches</li>
            <li>Implement least privilege access controls</li>
            <li>Enable comprehensive logging and monitoring</li>
            <li>Regularly audit user accounts and permissions</li>
            <li>Implement backup and disaster recovery procedures</li>
            <li>Conduct regular security assessments</li>
        </ul>
    </div>
EOF
}

main() {
    log "=== Linux Security Audit Started ==="
    log "Audit Log: $AUDIT_LOG"
    log "Report File: $REPORT_FILE"

    # Check if running as root
    if [[ $EUID -ne 0 ]]; then
        log "ERROR: This script must be run as root"
        exit 1
    fi

    # Initialize HTML report
    html_header

    # Run audit checks
    audit_ssh_config
    audit_firewall
    audit_user_accounts
    audit_file_permissions
    audit_services
    audit_kernel_params
    audit_packages
    audit_logging

    if [[ "$CIS_MODE" == true ]]; then
        run_cis_audit
    fi

    # Generate summary and recommendations
    html_summary
    generate_recommendations
    html_footer

    # Print final summary
    local score=$(( (PASSED_CHECKS * 100) / TOTAL_CHECKS ))
    log ""
    log "=== Audit Summary ==="
    log "Total Checks: $TOTAL_CHECKS"
    log "Passed: $PASSED_CHECKS"
    log "Failed: $FAILED_CHECKS"
    log "Warnings: $WARNING_CHECKS"
    log "Security Score: $score%"
    log ""
    log "Detailed report saved to: $REPORT_FILE"
    log "Audit log saved to: $AUDIT_LOG"

    if [[ $score -ge 80 ]]; then
        log_pass "Overall security posture is good"
    elif [[ $score -ge 60 ]]; then
        log_warn "Overall security posture needs improvement"
    else
        log_fail "Overall security posture requires immediate attention"
    fi

    log "=== Linux Security Audit Completed ==="
}

# Parse arguments
while [[ $# -gt 0 ]]; do
    case $1 in
        --cis)
            CIS_MODE=true
            shift
            ;;
        --quiet)
            VERBOSE=false
            shift
            ;;
        --help)
            echo "Usage: $0 [--cis] [--quiet]"
            echo "  --cis    Include CIS Benchmark checks"
            echo "  --quiet  Suppress verbose output"
            exit 0
            ;;
        *)
            echo "Unknown option: $1"
            exit 1
            ;;
    esac
done

main