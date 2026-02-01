# Linux Security Hardening Guide

This guide provides comprehensive security hardening procedures for Linux systems, aligned with CIS (Center for Internet Security) Benchmarks and industry best practices.

## Table of Contents

- [Initial Setup](#initial-setup)
- [User and Access Management](#user-and-access-management)
- [File System Security](#file-system-security)
- [Network Security](#network-security)
- [Service Hardening](#service-hardening)
- [Logging and Monitoring](#logging-and-monitoring)
- [Kernel Security](#kernel-security)
- [Common Vulnerabilities](#common-vulnerabilities)
- [Testing and Validation](#testing-and-validation)
- [Troubleshooting](#troubleshooting)

## Initial Setup

### System Preparation
Before applying hardening measures, ensure you have:
- Administrative (root) access
- Backup of critical data and configurations
- System restore capabilities
- Test environment for validation

### Update System
```bash
# Update package lists
sudo apt-get update

# Upgrade all packages
sudo apt-get upgrade -y

# Remove unnecessary packages
sudo apt-get autoremove -y
sudo apt-get autoclean
```

## User and Access Management

### Password Policies
Configure strong password requirements:

```bash
# Edit password policy
sudo vi /etc/login.defs

# Add/modify these lines:
PASS_MAX_DAYS   90
PASS_MIN_DAYS   1
PASS_MIN_LEN    14
PASS_WARN_AGE   7
```

### SSH Hardening
Secure SSH daemon configuration:

```bash
# Backup original config
sudo cp /etc/ssh/sshd_config /etc/ssh/sshd_config.backup

# Edit SSH configuration
sudo vi /etc/ssh/sshd_config

# Key security settings:
PermitRootLogin no
PermitEmptyPasswords no
PasswordAuthentication no
PubkeyAuthentication yes
X11Forwarding no
MaxAuthTries 3
ClientAliveInterval 300
ClientAliveCountMax 0
```

### User Account Management
```bash
# Lock inactive accounts
sudo usermod -L -e 1 username

# Remove unnecessary users
sudo userdel -r username

# Create secure user
sudo useradd -m -s /bin/bash secureuser
sudo passwd secureuser
```

## File System Security

### File Permissions
Set proper permissions on critical files:

```bash
# Secure /etc/passwd and /etc/shadow
sudo chmod 644 /etc/passwd
sudo chmod 600 /etc/shadow

# Secure SSH keys
sudo chmod 700 ~/.ssh
sudo chmod 600 ~/.ssh/id_rsa
sudo chmod 644 ~/.ssh/id_rsa.pub
```

### Disable Unnecessary File Systems
```bash
# Edit /etc/modprobe.d/blacklist.conf
sudo vi /etc/modprobe.d/blacklist.conf

# Add:
install cramfs /bin/true
install freevxfs /bin/true
install jffs2 /bin/true
install hfs /bin/true
install hfsplus /bin/true
install squashfs /bin/true
install udf /bin/true
```

## Network Security

### Firewall Configuration (UFW)
```bash
# Install UFW if not present
sudo apt-get install ufw

# Enable UFW
sudo ufw enable

# Allow only necessary ports
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow ssh
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp

# Rate limiting for SSH
sudo ufw limit ssh/tcp
```

### Network Parameters
```bash
# Edit sysctl.conf
sudo vi /etc/sysctl.conf

# Add network hardening parameters:
net.ipv4.ip_forward=0
net.ipv4.conf.all.send_redirects=0
net.ipv4.conf.default.send_redirects=0
net.ipv4.conf.all.accept_redirects=0
net.ipv4.conf.default.accept_redirects=0
net.ipv4.tcp_syncookies=1
net.ipv4.icmp_echo_ignore_broadcasts=1
net.ipv4.conf.all.log_martians=1
```

## Service Hardening

### Disable Unnecessary Services
```bash
# List all services
sudo systemctl list-units --type=service

# Disable unnecessary services
sudo systemctl disable avahi-daemon
sudo systemctl disable cups
sudo systemctl disable bluetooth
```

### NTP Configuration
```bash
# Install NTP
sudo apt-get install ntp

# Configure NTP servers
sudo vi /etc/ntp.conf

# Add trusted NTP servers:
server time.nist.gov iburst
server time-a.nist.gov iburst
```

## Logging and Monitoring

### Syslog Configuration
```bash
# Install rsyslog if not present
sudo apt-get install rsyslog

# Configure remote logging
sudo vi /etc/rsyslog.conf

# Add:
*.* @logserver.example.com:514
```

### Audit System
```bash
# Install auditd
sudo apt-get install auditd

# Configure audit rules
sudo vi /etc/audit/rules.d/audit.rules

# Add key security events:
-w /etc/passwd -p wa -k passwd_changes
-w /etc/shadow -p wa -k shadow_changes
-w /etc/sudoers -p wa -k sudoers_changes
```

## Kernel Security

### GRUB Password Protection
```bash
# Set GRUB password
sudo grub-mkpasswd-pbkdf2

# Edit GRUB config
sudo vi /etc/grub.d/40_custom

# Add:
set superusers="admin"
password_pbkdf2 admin <generated-hash>

# Update GRUB
sudo update-grub
```

### Address Space Layout Randomization (ASLR)
```bash
# Enable ASLR
sudo vi /etc/sysctl.conf

# Add:
kernel.randomize_va_space=2
```

## Common Vulnerabilities

### Shellshock (Bash CVE-2014-6271)
```bash
# Check bash version
bash --version

# Update bash if vulnerable
sudo apt-get install --only-upgrade bash
```

### Heartbleed (OpenSSL CVE-2014-0160)
```bash
# Check OpenSSL version
openssl version

# Update OpenSSL
sudo apt-get install --only-upgrade openssl
```

### Dirty COW (CVE-2016-5195)
```bash
# Check kernel version
uname -r

# Update kernel if vulnerable
sudo apt-get install linux-image-generic
```

## Testing and Validation

### Automated Testing Script
```bash
#!/bin/bash
# linux-security-test.sh

echo "=== Linux Security Hardening Validation ==="

# Check SSH configuration
echo "Checking SSH configuration..."
if grep -q "PermitRootLogin no" /etc/ssh/sshd_config; then
    echo "[PASS] Root login disabled"
else
    echo "[FAIL] Root login not disabled"
fi

# Check firewall status
echo "Checking firewall..."
if sudo ufw status | grep -q "Status: active"; then
    echo "[PASS] Firewall active"
else
    echo "[FAIL] Firewall not active"
fi

# Check password policy
echo "Checking password policy..."
if grep -q "PASS_MAX_DAYS.*90" /etc/login.defs; then
    echo "[PASS] Password expiration set"
else
    echo "[FAIL] Password expiration not set"
fi

echo "=== Validation Complete ==="
```

### CIS Benchmark Compliance
Run CIS-CAT or similar tools to validate compliance with CIS Linux benchmarks.

## Troubleshooting

### Common Issues

#### SSH Connection Refused
- Check if SSH service is running: `sudo systemctl status ssh`
- Verify firewall rules: `sudo ufw status`
- Check SSH configuration syntax: `sudo sshd -t`

#### Service Startup Failures
- Check service status: `sudo systemctl status <service>`
- Review logs: `sudo journalctl -u <service>`
- Verify configuration files for syntax errors

#### Network Connectivity Issues
- Check network interfaces: `ip addr show`
- Verify routing: `ip route show`
- Test DNS resolution: `nslookup google.com`

### Rollback Procedures
```bash
# Restore SSH configuration
sudo cp /etc/ssh/sshd_config.backup /etc/ssh/sshd_config
sudo systemctl restart ssh

# Restore firewall rules
sudo ufw reset
sudo ufw enable

# Restore sysctl settings
sudo sysctl -p /etc/sysctl.conf.backup
```

### Log Analysis
```bash
# Check system logs
sudo journalctl -p err

# Check authentication logs
sudo tail -f /var/log/auth.log

# Check security events
sudo aureport -l
```

## References

- [CIS Ubuntu Linux 18.04 LTS Benchmark](https://www.cisecurity.org/benchmark/ubuntu_linux/)
- [NIST SP 800-53 Security Controls](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-53r5.pdf)
- [Linux Kernel Security Parameters](https://www.kernel.org/doc/html/latest/admin-guide/sysctl/index.html)