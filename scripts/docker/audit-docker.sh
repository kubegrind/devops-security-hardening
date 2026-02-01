#!/bin/bash
# audit-docker.sh - Docker Security Audit Script
# Version: 1.0
# Author: kubegrind
# Description: Comprehensive security audit for Docker environments

set -euo pipefail

# Configuration
AUDIT_LOG="/var/log/docker-audit-$(date +%Y%m%d-%H%M%S).log"
REPORT_FILE="/var/log/docker-audit-report-$(date +%Y%m%d-%H%M%S).html"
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
    <title>Docker Security Audit Report</title>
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
        <h1>Docker Security Audit Report</h1>
        <p>Generated on: $(date)</p>
        <p>System: $(hostname)</p>
        <p>Docker Version: $(docker --version 2>/dev/null | cut -d' ' -f3 || echo 'N/A')</p>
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
audit_daemon_config() {
    log_info "Auditing Docker daemon configuration..."

    local daemon_config="/etc/docker/daemon.json"

    if [[ ! -f "$daemon_config" ]]; then
        log_fail "Docker daemon configuration file missing"
        html_check "FAIL" "Daemon Configuration" "Docker daemon configuration file is missing at /etc/docker/daemon.json"
        return
    fi

    # Check for inter-container communication
    if grep -q '"icc": false' "$daemon_config"; then
        log_pass "Inter-container communication is disabled"
        html_check "PASS" "Inter-Container Communication" "Inter-container communication is properly disabled")
    else
        log_fail "Inter-container communication is not disabled"
        html_check "FAIL" "Inter-Container Communication" "Inter-container communication should be disabled (icc: false)")
    fi

    # Check for live restore
    if grep -q '"live-restore": true' "$daemon_config"; then
        log_pass "Live restore is enabled"
        html_check "PASS" "Live Restore" "Live restore is enabled for daemon restarts")
    else
        log_warn "Live restore is not enabled"
        html_check "WARN" "Live Restore" "Live restore should be enabled for production environments")
    fi

    # Check for userland proxy
    if grep -q '"userland-proxy": false' "$daemon_config"; then
        log_pass "Userland proxy is disabled"
        html_check "PASS" "Userland Proxy" "Userland proxy is properly disabled")
    else
        log_fail "Userland proxy is not disabled"
        html_check "FAIL" "Userland Proxy" "Userland proxy should be disabled (userland-proxy: false)")
    fi

    # Check for user namespace remapping
    if grep -q '"userns-remap"' "$daemon_config"; then
        log_pass "User namespace remapping is configured"
        html_check "PASS" "User Namespace Remapping" "User namespace remapping is configured")
    else
        log_fail "User namespace remapping is not configured"
        html_check "FAIL" "User Namespace Remapping" "User namespace remapping should be configured")
    fi
}

audit_docker_socket() {
    log_info "Auditing Docker socket security..."

    if [[ ! -S /var/run/docker.sock ]]; then
        log_fail "Docker socket not found"
        html_check "FAIL" "Docker Socket" "Docker socket not found at /var/run/docker.sock")
        return
    fi

    local socket_perms
    socket_perms=$(stat -c %a /var/run/docker.sock 2>/dev/null)

    if [[ "$socket_perms" == "660" ]]; then
        log_pass "Docker socket has correct permissions (660)"
        html_check "PASS" "Docker Socket Permissions" "Docker socket has correct permissions (660)")
    else
        log_fail "Docker socket has incorrect permissions: $socket_perms"
        html_check "FAIL" "Docker Socket Permissions" "Docker socket should have 660 permissions, found: $socket_perms")
    fi

    local socket_owner
    socket_owner=$(stat -c %U:%G /var/run/docker.sock 2>/dev/null)

    if [[ "$socket_owner" == "root:docker" ]]; then
        log_pass "Docker socket has correct ownership"
        html_check "PASS" "Docker Socket Ownership" "Docker socket is owned by root:docker")
    else
        log_fail "Docker socket has incorrect ownership: $socket_owner"
        html_check "FAIL" "Docker Socket Ownership" "Docker socket should be owned by root:docker, found: $socket_owner")
    fi
}

audit_containers() {
    log_info "Auditing container security..."

    local containers
    containers=$(docker ps --quiet 2>/dev/null)

    if [[ -z "$containers" ]]; then
        log_info "No running containers found"
        html_check "INFO" "Running Containers" "No running containers found to audit")
        return
    fi

    local privileged_count=0
    local root_containers=0
    local total_containers=0

    echo "$containers" | while read -r container_id; do
        if [[ -n "$container_id" ]]; then
            ((total_containers++))

            # Check for privileged containers
            if docker inspect "$container_id" | grep -q '"Privileged": true'; then
                ((privileged_count++))
                local container_name
                container_name=$(docker inspect "$container_id" --format '{{.Name}}' | sed 's/^\/*//')
                log_fail "Container $container_name is running in privileged mode"
            fi

            # Check for root user
            local user
            user=$(docker inspect "$container_id" --format '{{.Config.User}}')
            if [[ -z "$user" || "$user" == "0" || "$user" == "root" ]]; then
                ((root_containers++))
            fi
        fi
    done

    if [[ $privileged_count -eq 0 ]]; then
        log_pass "No privileged containers found"
        html_check "PASS" "Privileged Containers" "No containers are running in privileged mode")
    else
        log_fail "Found $privileged_count privileged containers"
        html_check "FAIL" "Privileged Containers" "Found $privileged_count containers running in privileged mode")
    fi

    if [[ $root_containers -eq 0 ]]; then
        log_pass "No containers running as root"
        html_check "PASS" "Root Containers" "No containers are running as root user")
    else
        log_warn "Found $root_containers containers running as root"
        html_check "WARN" "Root Containers" "Found $root_containers containers running as root user")
    fi

    log_info "Audited $total_containers running containers"
}

audit_images() {
    log_info "Auditing container images..."

    local images
    images=$(docker images --format "{{.Repository}}:{{.Tag}}" | grep -v "<none>" | head -10)

    if [[ -z "$images" ]]; then
        log_info "No images found to audit"
        return
    fi

    local vulnerable_images=0
    local total_images=0

    # Check if Trivy is available
    if command -v trivy &> /dev/null; then
        echo "$images" | while read -r image; do
            if [[ -n "$image" ]]; then
                ((total_images++))
                log_info "Scanning image: $image"

                # Run vulnerability scan
                local vuln_count
                vuln_count=$(trivy image --exit-code 0 --format json "$image" 2>/dev/null | jq '.Results[0].Vulnerabilities | length' 2>/dev/null || echo "0")

                if [[ "$vuln_count" -gt 0 ]]; then
                    ((vulnerable_images++))
                    log_warn "Image $image has $vuln_count vulnerabilities"
                fi
            fi
        done

        if [[ $vulnerable_images -eq 0 ]]; then
            log_pass "No vulnerable images found"
            html_check "PASS" "Image Vulnerabilities" "No vulnerable images found in recent scans")
        else
            log_fail "Found $vulnerable_images images with vulnerabilities"
            html_check "FAIL" "Image Vulnerabilities" "Found $vulnerable_images images with known vulnerabilities")
        fi
    else
        log_warn "Trivy not installed - cannot scan for vulnerabilities"
        html_check "WARN" "Image Vulnerabilities" "Trivy vulnerability scanner not installed")
    fi
}

audit_networking() {
    log_info "Auditing Docker networking..."

    # Check for default bridge network usage
    local bridge_containers
    bridge_containers=$(docker ps --filter network=bridge --quiet | wc -l)

    if [[ $bridge_containers -gt 0 ]]; then
        log_warn "Found $bridge_containers containers using default bridge network"
        html_check "WARN" "Network Configuration" "Found $bridge_containers containers using default bridge network - consider using custom networks")
    else
        log_pass "No containers using default bridge network"
        html_check "PASS" "Network Configuration" "No containers are using the default bridge network")
    fi

    # Check for published ports
    local published_ports
    published_ports=$(docker ps --format "{{.Ports}}" | grep -c "0.0.0.0:" || echo "0")

    if [[ $published_ports -gt 0 ]]; then
        log_warn "Found $published_ports containers with ports published to all interfaces"
        html_check "WARN" "Port Publishing" "Found $published_ports containers with ports published to all interfaces (0.0.0.0)")
    else
        log_pass "No containers publishing ports to all interfaces"
        html_check "PASS" "Port Publishing" "No containers are publishing ports to all interfaces")
    fi

    # Check for custom networks
    local custom_networks
    custom_networks=$(docker network ls --format "{{.Name}}" | grep -v -E "^(bridge|host|none)$" | wc -l)

    if [[ $custom_networks -gt 0 ]]; then
        log_pass "Found $custom_networks custom networks configured"
        html_check "PASS" "Custom Networks" "Found $custom_networks custom networks configured")
    else
        log_warn "No custom networks configured"
        html_check "WARN" "Custom Networks" "No custom networks configured - consider using custom networks for better isolation")
    fi
}

audit_security_tools() {
    log_info "Auditing security tools..."

    # Check for Falco
    if command -v falco &> /dev/null; then
        if systemctl is-active --quiet falco 2>/dev/null; then
            log_pass "Falco runtime security monitor is running"
            html_check "PASS" "Runtime Security" "Falco runtime security monitor is active")
        else
            log_warn "Falco is installed but not running"
            html_check "WARN" "Runtime Security" "Falco is installed but not running")
        fi
    else
        log_fail "Falco runtime security monitor is not installed"
        html_check "FAIL" "Runtime Security" "Falco runtime security monitor should be installed")
    fi

    # Check for Docker Bench Security
    if docker images | grep -q "docker/docker-bench-security"; then
        log_pass "Docker Bench for Security is available"
        html_check "PASS" "Security Benchmarking" "Docker Bench for Security tool is available")
    else
        log_warn "Docker Bench for Security is not available"
        html_check "WARN" "Security Benchmarking" "Docker Bench for Security tool should be installed")
    fi
}

run_cis_audit() {
    log_info "Running CIS Docker Benchmark checks..."

    # CIS 1.1.1 - Ensure a separate partition for containers has been created
    if mount | grep -q " /var/lib/docker "; then
        local docker_partition
        docker_partition=$(mount | grep " /var/lib/docker " | awk '{print $1}')
        if [[ "$docker_partition" != "/dev/mapper"* ]] && [[ "$docker_partition" != "tmpfs" ]]; then
            log_pass "CIS 1.1.1: Docker data is on separate partition"
            html_check "PASS" "CIS 1.1.1" "Docker data directory is on a separate partition")
        else
            log_fail "CIS 1.1.1: Docker data should be on separate partition"
            html_check "FAIL" "CIS 1.1.1" "Docker data directory should be on a separate partition")
        fi
    fi

    # CIS 2.1 - Ensure network traffic is restricted between containers on the default bridge
    if docker network ls --format "{{.Name}} {{.Driver}}" | grep -q "bridge bridge"; then
        log_fail "CIS 2.1: Default bridge network allows inter-container communication"
        html_check "FAIL" "CIS 2.1" "Default bridge network should have inter-container communication disabled")
    else
        log_pass "CIS 2.1: Default bridge network configuration is secure"
        html_check "PASS" "CIS 2.1" "Default bridge network has restricted inter-container communication")
    fi
}

main() {
    log "=== Docker Security Audit Started ==="
    log "Audit Log: $AUDIT_LOG"
    log "Report File: $REPORT_FILE"

    # Check if running as root
    if [[ $EUID -ne 0 ]]; then
        log "ERROR: This script must be run as root"
        exit 1
    fi

    # Check if Docker is available
    if ! command -v docker &> /dev/null; then
        log "ERROR: Docker is not installed or not available"
        exit 1
    fi

    # Initialize HTML report
    html_header

    # Run audit checks
    audit_daemon_config
    audit_docker_socket
    audit_containers
    audit_images
    audit_networking
    audit_security_tools

    if [[ "$CIS_MODE" == true ]]; then
        run_cis_audit
    fi

    # Generate summary and close report
    html_summary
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
        log_pass "Overall Docker security posture is good"
    elif [[ $score -ge 60 ]]; then
        log_warn "Overall Docker security posture needs improvement"
    else
        log_fail "Overall Docker security posture requires immediate attention"
    fi

    log "=== Docker Security Audit Completed ==="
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
            echo "  --cis    Include CIS Docker Benchmark checks"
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