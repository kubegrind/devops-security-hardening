# Windows Security Hardening Guide

This guide provides comprehensive security hardening procedures for Windows systems, aligned with CIS Benchmarks, Microsoft Security Baselines, and industry best practices.

## Table of Contents

- [Initial Setup](#initial-setup)
- [User and Access Management](#user-and-access-management)
- [System Security](#system-security)
- [Network Security](#network-security)
- [Service Hardening](#service-hardening)
- [Logging and Monitoring](#logging-and-monitoring)
- [Application Security](#application-security)
- [Common Vulnerabilities](#common-vulnerabilities)
- [Testing and Validation](#testing-and-validation)
- [Troubleshooting](#troubleshooting)

## Initial Setup

### System Preparation
Before applying hardening measures, ensure you have:
- Administrative privileges
- System backup and restore points
- Test environment for validation
- Microsoft Security Compliance Toolkit

### Windows Updates
```powershell
# Check for and install updates
Install-Module PSWindowsUpdate
Get-WindowsUpdate
Install-WindowsUpdate -AcceptAll -AutoReboot
```

### Security Baselines
Download and apply Microsoft Security Baselines:
1. Download from [Microsoft Security Compliance Toolkit](https://www.microsoft.com/en-us/download/details.aspx?id=55319)
2. Apply appropriate baseline for your Windows version

## User and Access Management

### Password Policies
Configure strong password requirements using Group Policy:

```powershell
# Set password policy via PowerShell
secedit /export /cfg c:\secpol.cfg
(Get-Content c:\secpol.cfg) | ForEach-Object {
    $_ -replace "PasswordComplexity = 0", "PasswordComplexity = 1" `
       -replace "MinimumPasswordLength = 0", "MinimumPasswordLength = 14" `
       -replace "MaximumPasswordAge = -1", "MaximumPasswordAge = 90"
} | Set-Content c:\secpol.cfg
secedit /configure /db c:\windows\security\local.sdb /cfg c:\secpol.cfg /areas SECURITYPOLICY
```

### Account Lockout Policy
```powershell
# Configure account lockout
net accounts /lockoutduration:30 /lockoutthreshold:5 /lockoutwindow:30
```

### User Rights Assignment
```powershell
# Remove unnecessary privileges
# Edit Local Security Policy > Local Policies > User Rights Assignment

# Key settings:
# Deny log on locally: Remove unnecessary users
# Deny log on through Remote Desktop Services: Restrict RDP access
# Access this computer from the network: Limit network access
```

## System Security

### Windows Defender Configuration
```powershell
# Enable Windows Defender
Set-MpPreference -DisableRealtimeMonitoring $false

# Configure scan schedule
Set-MpPreference -ScanScheduleQuickScanTime 12:00:00
Set-MpPreference -ScanScheduleTime 02:00:00

# Enable cloud protection
Set-MpPreference -MAPSReporting Advanced
Set-MpPreference -SubmitSamplesConsent Always
```

### BitLocker Encryption
```powershell
# Enable BitLocker on system drive
Enable-BitLocker -MountPoint "C:" -EncryptionMethod Aes256 -UsedSpaceOnly -RecoveryPasswordProtector

# Backup recovery key to Active Directory
# (Requires domain environment)
```

### Secure Boot Verification
```powershell
# Check Secure Boot status
Confirm-SecureBootUEFI

# Enable Secure Boot in BIOS/UEFI if not enabled
```

## Network Security

### Windows Firewall Configuration
```powershell
# Enable Windows Firewall for all profiles
Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True

# Configure default actions
Set-NetFirewallProfile -Profile Domain,Public,Private -DefaultInboundAction Block -DefaultOutboundAction Allow

# Allow only necessary ports
New-NetFirewallRule -DisplayName "Allow RDP" -Direction Inbound -Protocol TCP -LocalPort 3389 -Action Allow -Profile Domain
```

### Network Security Settings
```powershell
# Disable SMBv1
Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol

# Enable SMB signing
Set-SmbServerConfiguration -RequireSecuritySignature $true -EnableSecuritySignature $true

# Configure network isolation
Set-NetFirewallRule -DisplayGroup "Network Discovery" -Enabled False
Set-NetFirewallRule -DisplayGroup "File and Printer Sharing" -Enabled False
```

### Remote Desktop Security
```powershell
# Configure RDP security
# Edit Local Group Policy > Computer Configuration > Administrative Templates > Windows Components > Remote Desktop Services > Remote Desktop Session Host > Security

# Key settings:
# Require secure RPC communication: Enabled
# Require user authentication for remote connections: Enabled
# Set client connection encryption level: High Level
```

## Service Hardening

### Disable Unnecessary Services
```powershell
# Disable Remote Registry
Set-Service -Name RemoteRegistry -StartupType Disabled -Status Stopped

# Disable SSDP Discovery
Set-Service -Name SSDPSRV -StartupType Disabled -Status Stopped

# Disable UPnP Device Host
Set-Service -Name upnphost -StartupType Disabled -Status Stopped

# Disable Windows Media Player Network Sharing
Set-Service -Name WMPNetworkSvc -StartupType Disabled -Status Stopped
```

### IIS Security (if installed)
```powershell
# Install URL Rewrite module
# Configure request filtering
# Enable dynamic IP restrictions
# Set up SSL/TLS configurations
```

## Logging and Monitoring

### Event Log Configuration
```powershell
# Configure event log sizes
wevtutil sl Security /ms:104857600  # 100MB
wevtutil sl System /ms:104857600
wevtutil sl Application /ms:104857600

# Enable audit policies
auditpol /set /category:"Logon/Logoff" /success:enable /failure:enable
auditpol /set /category:"Account Management" /success:enable /failure:enable
auditpol /set /category:"Object Access" /success:enable /failure:enable
```

### Windows Event Forwarding
```powershell
# Configure event forwarding to central log server
# Create subscription in Event Viewer
# Configure source-initiated subscription
```

### Sysmon Installation and Configuration
```powershell
# Download Sysmon
# Create configuration file
# Install Sysmon with configuration
sysmon.exe -accepteula -i sysmon-config.xml
```

## Application Security

### Internet Explorer/Edge Hardening
```powershell
# Configure IE security zones
# Enable SmartScreen
# Disable ActiveX controls
# Enable Enhanced Protected Mode
```

### Office Security
```powershell
# Enable Protected View
# Disable macros by default
# Configure Trusted Locations
# Enable Office File Validation
```

### .NET Framework Security
```powershell
# Configure .NET security settings
# Enable Code Access Security
# Configure assembly binding
```

## Common Vulnerabilities

### EternalBlue (MS17-010)
```powershell
# Ensure patches are applied
# KB4013389 for Windows 7
# KB4015550 for Windows 10
# KB4015551 for Windows Server 2012 R2
```

### WannaCry (MS17-010)
```powershell
# Install MS17-010 patches
# Disable SMBv1
# Block ports 445, 139, 138
```

### PrintNightmare (CVE-2021-34527)
```powershell
# Install KB5005010 or later
# Disable Spooler service if not needed
# Configure Point and Print restrictions
```

## Testing and Validation

### Automated Testing Script
```powershell
# windows-security-test.ps1

Write-Host "=== Windows Security Hardening Validation ===" -ForegroundColor Green

# Check Windows Defender status
$defender = Get-MpComputerStatus
if ($defender.RealTimeProtectionEnabled) {
    Write-Host "[PASS] Windows Defender Real-time Protection: Enabled" -ForegroundColor Green
} else {
    Write-Host "[FAIL] Windows Defender Real-time Protection: Disabled" -ForegroundColor Red
}

# Check firewall status
$firewall = Get-NetFirewallProfile
if ($firewall.Enabled -contains $true) {
    Write-Host "[PASS] Windows Firewall: Enabled" -ForegroundColor Green
} else {
    Write-Host "[FAIL] Windows Firewall: Disabled" -ForegroundColor Red
}

# Check SMBv1 status
$smb1 = Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol
if ($smb1.State -eq "Disabled") {
    Write-Host "[PASS] SMBv1: Disabled" -ForegroundColor Green
} else {
    Write-Host "[FAIL] SMBv1: Enabled" -ForegroundColor Red
}

# Check password policy
$passwordPolicy = net accounts
if ($passwordPolicy -match "Length of password history maintained: 24") {
    Write-Host "[PASS] Password History: Configured" -ForegroundColor Green
} else {
    Write-Host "[FAIL] Password History: Not Configured" -ForegroundColor Red
}

Write-Host "=== Validation Complete ===" -ForegroundColor Green
```

### CIS Benchmark Compliance
Use CIS-CAT Pro or Microsoft Security Compliance Manager to validate against CIS Windows benchmarks.

## Troubleshooting

### Common Issues

#### Windows Defender Not Starting
- Check service status: `Get-Service WinDefend`
- Verify Windows Security app
- Check for conflicting antivirus software

#### Firewall Blocking Legitimate Traffic
- Review firewall rules: `Get-NetFirewallRule`
- Check application-specific rules
- Temporarily disable firewall for testing

#### RDP Connection Issues
- Verify RDP service status
- Check firewall rules for port 3389
- Review Network Level Authentication settings

### Rollback Procedures
```powershell
# Restore Group Policy settings
gpupdate /force

# Restore Windows Firewall defaults
Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True -DefaultInboundAction NotConfigured -DefaultOutboundAction NotConfigured

# Re-enable disabled services
Set-Service -Name RemoteRegistry -StartupType Manual
Set-Service -Name SSDPSRV -StartupType Manual
```

### Log Analysis
```powershell
# View recent security events
Get-EventLog -LogName Security -Newest 50

# Check Windows Defender logs
Get-MpThreatDetection

# Review audit logs
auditpol /get /category:*
```

## References

- [CIS Microsoft Windows 10 Benchmark](https://www.cisecurity.org/benchmark/microsoft_windows_10/)
- [Microsoft Security Baselines](https://docs.microsoft.com/en-us/windows/security/threat-protection/windows-security-baselines)
- [NIST SP 800-53 Security Controls](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-53r5.pdf)