#!/bin/bash
# harden-docker.sh - Docker Security Hardening Script
# Version: 1.0
# Author: kubegrind
# Description: Comprehensive security hardening for Docker environments

set -euo pipefail

# Configuration variables
LOG_FILE="/var/log/docker-hardening-$(date +%Y%m%d-%H%M%S).log"
BACKUP_DIR="/root/docker-hardening-backup-$(date +%Y%m%d-%H%M%S)"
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

# Check if running as root
check_root() {
    if [[ $EUID -ne 0 ]]; then
        log_error "This script must be run as root"
        exit 1
    fi
}

# Check if Docker is installed
check_docker() {
    if ! command -v docker &> /dev/null; then
        log_error "Docker is not installed or not in PATH"
        exit 1
    fi

    if ! systemctl is-active --quiet docker; then
        log_warning "Docker service is not running. Starting it..."
        systemctl start docker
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
            --daemon)
                HARDEN_DAEMON=true
                ;;
            --containers)
                HARDEN_CONTAINERS=true
                ;;
            --images)
                SCAN_IMAGES=true
                ;;
            --network)
                SECURE_NETWORK=true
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
Docker Security Hardening Script

USAGE:
    sudo ./harden-docker.sh [OPTIONS]

OPTIONS:
    --dry-run           Show what would be changed without making changes
    --quiet             Suppress verbose output
    --comprehensive     Run all hardening modules
    --daemon            Harden Docker daemon configuration
    --containers        Apply security to running containers
    --images            Scan and secure container images
    --network           Secure Docker networking
    --help              Show this help message

EXAMPLES:
    sudo ./harden-docker.sh --comprehensive
    sudo ./harden-docker.sh --dry-run --daemon --containers
    sudo ./harden-docker.sh --images

EOF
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

# Harden Docker daemon configuration
harden_daemon() {
    log_info "Hardening Docker daemon configuration..."

    local daemon_config="/etc/docker/daemon.json"

    if [[ "$DRY_RUN" != true ]]; then
        # Create backup directory
        mkdir -p "$BACKUP_DIR"

        # Backup existing configuration
        backup_file "$daemon_config"

        # Create secure daemon configuration
        cat > "$daemon_config" << 'EOF'
{
  "icc": false,
  "log-driver": "json-file",
  "log-opts": {
    "max-size": "10m",
    "max-file": "3"
  },
  "disable-legacy-registry": true,
  "live-restore": true,
  "userland-proxy": false,
  "no-new-privileges": true,
  "userns-remap": "default",
  "selinux-enabled": true,
  "iptables": true,
  "bridge": "docker0"
}
EOF

        # Set proper permissions
        chmod 644 "$daemon_config"

        # Restart Docker daemon
        systemctl restart docker
        log_success "Docker daemon configuration hardened"
    else
        log_info "Would create secure daemon configuration"
    fi
}

# Secure Docker daemon socket
secure_docker_socket() {
    log_info "Securing Docker daemon socket..."

    if [[ "$DRY_RUN" != true ]]; then
        # Create docker group if it doesn't exist
        if ! getent group docker > /dev/null; then
            groupadd docker
        fi

        # Set proper permissions on Docker socket
        if [[ -S /var/run/docker.sock ]]; then
            chmod 660 /var/run/docker.sock
            chown root:docker /var/run/docker.sock
            log_success "Docker socket permissions secured"
        else
            log_warning "Docker socket not found at /var/run/docker.sock"
        fi
    else
        log_info "Would secure Docker socket permissions"
    fi
}

# Configure user namespaces
configure_userns() {
    log_info "Configuring user namespaces..."

    if [[ "$DRY_RUN" != true ]]; then
        # Create subuid and subgid files for userns-remap
        if [[ ! -f /etc/subuid ]]; then
            echo "dockremap:165536:65536" > /etc/subuid
        fi

        if [[ ! -f /etc/subgid ]]; then
            echo "dockremap:165536:65536" > /etc/subgid
        fi

        # Create dockremap user
        if ! id dockremap > /dev/null 2>&1; then
            useradd -r -s /bin/false dockremap
        fi

        log_success "User namespaces configured"
    else
        log_info "Would configure user namespaces"
    fi
}

# Harden running containers
harden_containers() {
    log_info "Applying security to running containers..."

    if [[ "$DRY_RUN" != true ]]; then
        # Get all running containers
        local containers
        containers=$(docker ps --format "table {{.Names}}" | tail -n +2)

        if [[ -z "$containers" ]]; then
            log_info "No running containers found"
            return
        fi

        echo "$containers" | while read -r container; do
            if [[ -n "$container" ]]; then
                log_info "Checking container: $container"

                # Check if container is privileged
                if docker inspect "$container" | grep -q '"Privileged": true'; then
                    log_warning "Container $container is running in privileged mode"
                fi

                # Check for sensitive mounts
                if docker inspect "$container" | grep -q "/proc\|/sys\|/dev"; then
                    log_warning "Container $container has sensitive mounts"
                fi

                # Apply resource limits if not set
                local memory_limit
                memory_limit=$(docker inspect "$container" --format '{{.HostConfig.Memory}}')
                if [[ "$memory_limit" == "0" ]]; then
                    log_info "Container $container has no memory limit set"
                fi
            fi
        done

        log_success "Container security assessment completed"
    else
        log_info "Would assess running containers for security issues"
    fi
}

# Scan container images
scan_images() {
    log_info "Scanning container images for vulnerabilities..."

    # Check if Trivy is installed
    if ! command -v trivy &> /dev/null; then
        log_info "Installing Trivy vulnerability scanner..."
        if [[ "$DRY_RUN" != true ]]; then
            # Install Trivy
            curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /usr/local/bin
        fi
    fi

    if [[ "$DRY_RUN" != true ]]; then
        # Get all images
        local images
        images=$(docker images --format "table {{.Repository}}:{{.Tag}}" | tail -n +2 | grep -v "<none>")

        if [[ -z "$images" ]]; then
            log_info "No images found to scan"
            return
        fi

        echo "$images" | while read -r image; do
            if [[ -n "$image" && "$image" != *"none"* ]]; then
                log_info "Scanning image: $image"
                if trivy image --exit-code 0 --no-progress "$image" > /dev/null 2>&1; then
                    log_success "Image $image scan completed"
                else
                    log_warning "Image $image has vulnerabilities"
                fi
            fi
        done
    else
        log_info "Would scan container images for vulnerabilities"
    fi
}

# Secure Docker networking
secure_networking() {
    log_info "Securing Docker networking..."

    if [[ "$DRY_RUN" != true ]]; then
        # Create secure networks
        if ! docker network ls --format "{{.Name}}" | grep -q "^secure-net$"; then
            docker network create --driver bridge --internal secure-net
            log_success "Created secure internal network"
        fi

        # Remove unused networks
        local unused_networks
        unused_networks=$(docker network ls --format "{{.Name}}" | grep -E "^bridge$|^host$|^none$" | head -3)

        # Note: We keep default networks but log them
        if [[ -n "$unused_networks" ]]; then
            log_info "Default networks found: $unused_networks"
        fi

        # Configure iptables rules for Docker
        if command -v iptables &> /dev/null; then
            # Allow Docker bridge traffic
            iptables -I DOCKER-USER -i docker0 -o eth0 -j ACCEPT 2>/dev/null || true
            # Drop traffic from containers to external by default
            iptables -I DOCKER-USER -i docker0 -j DROP 2>/dev/null || true
            log_success "Docker network iptables rules configured"
        fi
    else
        log_info "Would secure Docker networking"
    fi
}

# Install security tools
install_security_tools() {
    log_info "Installing Docker security tools..."

    if [[ "$DRY_RUN" != true ]]; then
        # Install Falco for runtime security monitoring
        if ! command -v falco &> /dev/null; then
            curl -fsSL https://falco.org/repo/falco-deb.asc | apt-key add -
            echo "deb https://dl.bintray.com/falcosecurity/deb stable main" | tee -a /etc/apt/sources.list.d/falco.list
            apt-get update && apt-get install -y falco
            log_success "Falco runtime security monitor installed"
        fi

        # Install Docker Bench for Security
        if ! command -v docker-bench-security &> /dev/null; then
            docker pull docker/docker-bench-security
            log_success "Docker Bench for Security installed"
        fi
    else
        log_info "Would install Docker security tools"
    fi
}

# Configure logging
configure_logging() {
    log_info "Configuring Docker logging..."

    if [[ "$DRY_RUN" != true ]]; then
        # Create log rotation for Docker
        cat > /etc/logrotate.d/docker << 'EOF'
/var/log/docker.log {
    weekly
    rotate 4
    copytruncate
    missingok
    notifempty
    compress
    postrotate
        systemctl reload docker
    endscript
}
EOF

        # Set proper permissions on log files
        if [[ -f /var/log/docker.log ]]; then
            chmod 644 /var/log/docker.log
        fi

        log_success "Docker logging configured"
    else
        log_info "Would configure Docker logging"
    fi
}

# Validate hardening
validate_hardening() {
    log_info "Validating Docker hardening..."

    local issues=0

    # Check daemon configuration
    if [[ -f /etc/docker/daemon.json ]]; then
        if grep -q '"icc": false' /etc/docker/daemon.json; then
            log_success "Inter-container communication disabled"
        else
            log_warning "Inter-container communication not disabled"
            ((issues++))
        fi
    fi

    # Check Docker socket permissions
    if [[ -S /var/run/docker.sock ]]; then
        local socket_perms
        socket_perms=$(stat -c %a /var/run/docker.sock 2>/dev/null)
        if [[ "$socket_perms" == "660" ]]; then
            log_success "Docker socket has correct permissions"
        else
            log_warning "Docker socket permissions are incorrect: $socket_perms"
            ((issues++))
        fi
    fi

    # Check for privileged containers
    local privileged_containers
    privileged_containers=$(docker ps --quiet | xargs docker inspect -f '{{.Name}}: {{.HostConfig.Privileged}}' | grep "true" | wc -l)
    if [[ $privileged_containers -gt 0 ]]; then
        log_warning "Found $privileged_containers privileged containers"
        ((issues++))
    fi

    if [[ $issues -eq 0 ]]; then
        log_success "Docker hardening validation passed"
    else
        log_warning "Found $issues issues during validation"
    fi
}

# Main hardening function
run_hardening() {
    log_info "Starting Docker security hardening..."

    # Create backup directory
    if [[ "$DRY_RUN" != true ]]; then
        mkdir -p "$BACKUP_DIR"
        log "Backup directory created: $BACKUP_DIR"
    fi

    # Run hardening modules based on flags or comprehensive mode
    if [[ "${COMPREHENSIVE:-false}" == true ]]; then
        harden_daemon
        secure_docker_socket
        configure_userns
        harden_containers
        scan_images
        secure_networking
        install_security_tools
        configure_logging
    else
        [[ "${HARDEN_DAEMON:-false}" == true ]] && harden_daemon
        [[ "${HARDEN_CONTAINERS:-false}" == true ]] && harden_containers
        [[ "${SCAN_IMAGES:-false}" == true ]] && scan_images
        [[ "${SECURE_NETWORK:-false}" == true ]] && secure_networking
    fi

    if [[ "$DRY_RUN" != true ]]; then
        validate_hardening
    fi

    log_success "Docker security hardening completed"
    if [[ "$DRY_RUN" != true ]]; then
        log_info "Backup files stored in: $BACKUP_DIR"
        log_info "Review log file: $LOG_FILE"
    fi
}

# Main execution
main() {
    log "=== Docker Security Hardening Script Started ==="
    log "Version: 1.0"
    log "Date: $(date)"
    log "User: $(whoami)"

    check_root
    check_docker
    parse_args "$@"
    run_hardening

    log "=== Docker Security Hardening Script Completed ==="
}

# Trap for cleanup
trap 'log_error "Script interrupted by user"' INT TERM

# Run main function
main "$@"