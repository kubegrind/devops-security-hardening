# DevOps Security Hardening

A comprehensive repository containing production-grade security hardening guidelines, automated scripts, and configuration templates for DevOps environments. This project provides enterprise-ready security practices for Linux, Windows, Docker, and web servers.

## Quick Start Guide

### Prerequisites
- Administrative access to target systems
- Backup of current configurations
- Understanding of your compliance requirements (CIS, PCI-DSS, HIPAA, etc.)

### Basic Usage
1. **Clone the repository:**
   ```bash
   git clone https://github.com/your-org/devops-security-hardening.git
   cd devops-security-hardening
   ```

2. **Choose your platform:**
   - [Linux Hardening](docs/linux-hardening.md)
   - [Windows Hardening](docs/windows-hardening.md)
   - [Docker Hardening](docs/docker-hardening.md)
   - [Web Server Hardening](docs/web-server-hardening.md)

3. **Run automated scripts:**
   ```bash
   # For Linux systems
   ./scripts/linux/harden-linux.sh

   # For Windows systems
   .\scripts\windows\Harden-Windows.ps1

   # For Docker environments
   ./scripts/docker/harden-docker.sh
   ```

4. **Validate hardening:**
   Follow the security guidelines in the documentation to verify compliance.

## Table of Contents

- [Quick Start Guide](#quick-start-guide)
- [Prerequisites and Dependencies](#prerequisites-and-dependencies)
- [Documentation](#documentation)
  - [Linux Hardening](docs/linux-hardening.md)
  - [Windows Hardening](docs/windows-hardening.md)
  - [Docker Hardening](docs/docker-hardening.md)
  - [Web Server Hardening](docs/web-server-hardening.md)
  - [General Security Practices](docs/general-practices.md)
- [Scripts](#scripts)
- [Configuration Templates](#configuration-templates)
- [Security Policy](#security-policy)
- [License](#license)

## Prerequisites and Dependencies

### System Requirements
- **Linux:** Ubuntu 18.04+, CentOS 7+, RHEL 7+
- **Windows:** Windows Server 2016+, Windows 10 Pro+
- **Docker:** Docker CE/EE 18.06+
- **Web Servers:** Nginx 1.14+, Apache 2.4+

### Required Tools
- Bash 4.0+ (for Linux scripts)
- PowerShell 5.1+ (for Windows scripts)
- Docker CLI
- Git
- OpenSSL

### Dependencies
```bash
# Install common dependencies on Linux
sudo apt-get update
sudo apt-get install -y curl wget jq openssl

# Install common dependencies on Windows (PowerShell as Administrator)
Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Force
Install-Module -Name PowerShellGet -Force
```

## Usage Examples

### Automated Linux Hardening
```bash
# Run comprehensive hardening
sudo ./scripts/linux/harden-linux.sh --comprehensive

# Run specific hardening modules
sudo ./scripts/linux/harden-linux.sh --firewall --selinux --audit

# Dry run to preview changes
sudo ./scripts/linux/harden-linux.sh --dry-run
```

### Windows Security Configuration
```powershell
# Execute hardening script
.\scripts\windows\Harden-Windows.ps1 -Comprehensive

# Apply specific security policies
.\scripts\windows\Harden-Windows.ps1 -Firewall -Antivirus -Updates
```

### Docker Security Setup
```bash
# Secure Docker daemon
sudo ./scripts/docker/harden-docker.sh --daemon

# Create secure container configurations
sudo ./scripts/docker/harden-docker.sh --containers

# Run security audit
sudo ./scripts/docker/harden-docker.sh --audit
```

## Documentation

### Platform-Specific Guides
- **[Linux Hardening](docs/linux-hardening.md)**: Comprehensive security hardening for Linux servers including kernel parameters, access controls, and monitoring
- **[Windows Hardening](docs/windows-hardening.md)**: Windows Server and workstation security configurations, Group Policy settings, and compliance
- **[Docker Hardening](docs/docker-hardening.md)**: Container security, image scanning, runtime protection, and orchestration security
- **[Web Server Hardening](docs/web-server-hardening.md)**: Nginx and Apache security configurations, SSL/TLS setup, and application security

### General Practices
- **[General Security Practices](docs/general-practices.md)**: Cross-platform security principles, compliance frameworks, and best practices

## Scripts

### Linux Scripts (`scripts/linux/`)
- `harden-linux.sh`: Main hardening script with modular components
- `audit-linux.sh`: Compliance auditing and vulnerability assessment
- `rollback-linux.sh`: Safe rollback procedures for hardening changes

### Windows Scripts (`scripts/windows/`)
- `Harden-Windows.ps1`: Comprehensive Windows security hardening
- `Audit-Windows.ps1`: Windows security assessment and reporting
- `Rollback-Windows.ps1`: Revert hardening configurations

### Docker Scripts (`scripts/docker/`)
- `harden-docker.sh`: Docker daemon and container security
- `audit-docker.sh`: Container security scanning and analysis
- `secure-images.sh`: Image hardening and vulnerability management

## Configuration Templates

### Web Server Configurations
- **Nginx** (`configs/nginx/`): Secure nginx.conf, SSL configurations, security headers
- **Apache** (`configs/apache/`): httpd.conf hardening, mod_security rules, SSL setup

### Docker Configurations
- **Docker Daemon** (`configs/docker/`): daemon.json security settings, registry configurations
- **Container Templates**: Secure base images and runtime configurations

## Security Policy

### Reporting Security Vulnerabilities
If you discover a security vulnerability, please report it responsibly by emailing security@your-org.com instead of creating a public issue.

### Security Updates
- Critical security updates will be released within 48 hours
- High-priority updates within 1 week
- Regular security patches included in monthly releases

### Supported Versions
We provide security updates for the latest major version and the previous major version.

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## Support

- **Documentation**: [docs/](docs/)
- **Issues**: [GitHub Issues](https://github.com/your-org/devops-security-hardening/issues)
- **Discussions**: [GitHub Discussions](https://github.com/your-org/devops-security-hardening/discussions)