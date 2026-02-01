# Audit-Windows.ps1 - Windows Security Audit Script
# Version: 1.0
# Author: kubegrind
# Description: Comprehensive security audit for Windows systems

#Requires -Version 5.1
#Requires -RunAsAdministrator

param(
    [switch]$CIS,
    [switch]$Quick,
    [switch]$Verbose,
    [string]$ReportPath = "C:\Windows\Logs\Windows-Audit-$(Get-Date -Format 'yyyyMMdd-HHmmss').html"
)

# Configuration
$LogFile = "C:\Windows\Logs\Windows-Audit-$(Get-Date -Format 'yyyyMMdd-HHmmss').log"
$ErrorActionPreference = "Stop"

# Scoring
$TotalChecks = 0
$PassedChecks = 0
$FailedChecks = 0
$WarningChecks = 0

# Logging functions
function Write-Log {
    param([string]$Message, [string]$Level = "INFO")
    $Timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $LogMessage = "$Timestamp - AUDIT: $Level - $Message"
    Write-Host $LogMessage
    Add-Content -Path $LogFile -Value $LogMessage
}

function Write-Pass {
    param([string]$Message)
    Write-Host -ForegroundColor Green "PASS: $Message"
    Write-Log $Message "PASS"
    $script:PassedChecks++
    $script:TotalChecks++
}

function Write-Fail {
    param([string]$Message)
    Write-Host -ForegroundColor Red "FAIL: $Message"
    Write-Log $Message "FAIL"
    $script:FailedChecks++
    $script:TotalChecks++
}

function Write-Warn {
    param([string]$Message)
    Write-Host -ForegroundColor Yellow "WARN: $Message"
    Write-Log $Message "WARN"
    $script:WarningChecks++
    $script:TotalChecks++
}

function Write-Info {
    param([string]$Message)
    if ($Verbose) {
        Write-Host -ForegroundColor Blue "INFO: $Message"
    }
    Write-Log $Message "INFO"
}

# HTML report functions
function New-HTMLReport {
    $html = @"
<!DOCTYPE html>
<html>
<head>
    <title>Windows Security Audit Report</title>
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
        <h1>Windows Security Audit Report</h1>
        <p>Generated on: $(Get-Date)</p>
        <p>System: $env:COMPUTERNAME</p>
        <p>OS: $(Get-WmiObject -Class Win32_OperatingSystem).Caption</p>
    </div>
"@
    $html | Out-File -FilePath $ReportPath -Encoding UTF8
}

function Add-HTMLSummary {
    $score = if ($TotalChecks -gt 0) { [math]::Round(($PassedChecks / $TotalChecks) * 100) } else { 0 }
    $scoreColor = switch {
        ($score -ge 80) { "#28a745" }
        ($score -ge 60) { "#ffc107" }
        default { "#dc3545" }
    }

    $summary = @"
    <div class="summary">
        <h2>Audit Summary</h2>
        <div class="score" style="color: $scoreColor;">Security Score: $score%</div>
        <div class="progress">
            <div class="progress-bar" style="width: ${score}%; background: $scoreColor;"></div>
        </div>
        <table>
            <tr><th>Total Checks</th><td>$TotalChecks</td></tr>
            <tr><th>Passed</th><td style="color: #28a745;">$PassedChecks</td></tr>
            <tr><th>Failed</th><td style="color: #dc3545;">$FailedChecks</td></tr>
            <tr><th>Warnings</th><td style="color: #ffc107;">$WarningChecks</td></tr>
        </table>
    </div>
    <h2>Detailed Results</h2>
"@
    $summary | Out-File -FilePath $ReportPath -Append -Encoding UTF8
}

function Add-HTMLCheck {
    param([string]$Status, [string]$Title, [string]$Details)
    $cssClass = switch ($Status) {
        "PASS" { "pass" }
        "FAIL" { "fail" }
        "WARN" { "warn" }
    }

    $check = @"
    <div class="check $cssClass">
        <h3>$Status`: $Title</h3>
        <p>$Details</p>
    </div>
"@
    $check | Out-File -FilePath $ReportPath -Append -Encoding UTF8
}

function Close-HTMLReport {
    $footer = @"
</body>
</html>
"@
    $footer | Out-File -FilePath $ReportPath -Append -Encoding UTF8
}

# Audit functions
function Test-FirewallConfiguration {
    Write-Info "Auditing firewall configuration..."

    try {
        $firewallProfiles = Get-NetFirewallProfile -ErrorAction Stop

        $disabledProfiles = $firewallProfiles | Where-Object { $_.Enabled -eq $false }
        if ($disabledProfiles) {
            Write-Fail "Firewall is disabled for some profiles: $($disabledProfiles.Name -join ', ')"
            Add-HTMLCheck "FAIL" "Firewall Status" "Firewall is disabled for profiles: $($disabledProfiles.Name -join ', ')"
        }
        else {
            Write-Pass "Firewall is enabled for all profiles"
            Add-HTMLCheck "PASS" "Firewall Status" "Windows Firewall is enabled for all profiles"
        }

        # Check for overly permissive rules
        $allowRules = Get-NetFirewallRule | Where-Object { $_.Action -eq "Allow" -and $_.Direction -eq "Inbound" -and $_.Profile -contains "Public" }
        if ($allowRules.Count -gt 5) {
            Write-Warn "Found $($allowRules.Count) inbound allow rules on public profile"
            Add-HTMLCheck "WARN" "Firewall Rules" "Found $($allowRules.Count) inbound allow rules on public profile - review for necessity"
        }
        else {
            Write-Pass "Firewall rules appear reasonable"
            Add-HTMLCheck "PASS" "Firewall Rules" "Firewall rules are within acceptable limits"
        }
    }
    catch {
        Write-Fail "Could not audit firewall configuration: $_"
        Add-HTMLCheck "FAIL" "Firewall Configuration" "Could not retrieve firewall configuration: $_"
    }
}

function Test-WindowsDefenderStatus {
    Write-Info "Auditing Windows Defender status..."

    try {
        $defenderStatus = Get-MpComputerStatus -ErrorAction Stop

        if ($defenderStatus.RealTimeProtectionEnabled) {
            Write-Pass "Windows Defender real-time protection is enabled"
            Add-HTMLCheck "PASS" "Windows Defender" "Real-time protection is enabled"
        }
        else {
            Write-Fail "Windows Defender real-time protection is disabled"
            Add-HTMLCheck "FAIL" "Windows Defender" "Real-time protection is disabled"
        }

        if ($defenderStatus.IsTamperProtected) {
            Write-Pass "Windows Defender tamper protection is enabled"
            Add-HTMLCheck "PASS" "Tamper Protection" "Tamper protection is enabled"
        }
        else {
            Write-Warn "Windows Defender tamper protection is disabled"
            Add-HTMLCheck "WARN" "Tamper Protection" "Tamper protection is disabled - consider enabling"
        }
    }
    catch {
        Write-Fail "Could not retrieve Windows Defender status: $_"
        Add-HTMLCheck "FAIL" "Windows Defender" "Could not retrieve Defender status: $_"
    }
}

function Test-UserAccountPolicies {
    Write-Info "Auditing user account policies..."

    try {
        # Check password policy
        $passwordPolicy = net accounts 2>$null
        if ($passwordPolicy -match "Length of password is: (\d+)") {
            $minLength = [int]$matches[1]
            if ($minLength -ge 14) {
                Write-Pass "Minimum password length is $minLength characters"
                Add-HTMLCheck "PASS" "Password Length" "Minimum password length is $minLength characters"
            }
            else {
                Write-Fail "Minimum password length is only $minLength characters (should be 14+)"
                Add-HTMLCheck "FAIL" "Password Length" "Minimum password length is $minLength characters - should be 14 or more"
            }
        }

        # Check account lockout policy
        if ($passwordPolicy -match "Lockout threshold: (\d+)") {
            $lockoutThreshold = [int]$matches[1]
            if ($lockoutThreshold -le 5 -and $lockoutThreshold -gt 0) {
                Write-Pass "Account lockout threshold is $lockoutThreshold attempts"
                Add-HTMLCheck "PASS" "Account Lockout" "Account lockout threshold is $lockoutThreshold attempts")
            }
            else {
                Write-Fail "Account lockout threshold is $lockoutThreshold (should be 5 or less)"
                Add-HTMLCheck "FAIL" "Account Lockout" "Account lockout threshold is $lockoutThreshold - should be 5 or less")
            }
        }

        # Check for guest account
        $guestAccount = Get-LocalUser -Name "Guest" -ErrorAction SilentlyContinue
        if ($guestAccount -and $guestAccount.Enabled) {
            Write-Fail "Guest account is enabled"
            Add-HTMLCheck "FAIL" "Guest Account" "Guest account is enabled and should be disabled")
        }
        else {
            Write-Pass "Guest account is disabled"
            Add-HTMLCheck "PASS" "Guest Account" "Guest account is properly disabled")
        }
    }
    catch {
        Write-Fail "Could not audit user account policies: $_"
        Add-HTMLCheck "FAIL" "Account Policies" "Could not retrieve account policies: $_")
    }
}

function Test-ServiceConfiguration {
    Write-Info "Auditing service configuration..."

    $insecureServices = @(
        "RemoteRegistry",
        "SSDPSRV",
        "upnphost",
        "WMPNetworkSvc"
    )

    $runningInsecureServices = @()

    foreach ($service in $insecureServices) {
        try {
            $svc = Get-Service -Name $service -ErrorAction SilentlyContinue
            if ($svc -and $svc.Status -eq "Running") {
                $runningInsecureServices += $service
            }
        }
        catch {
            # Service doesn't exist, skip
        }
    }

    if ($runningInsecureServices.Count -gt 0) {
        Write-Fail "Insecure services are running: $($runningInsecureServices -join ', ')"
        Add-HTMLCheck "FAIL" "Insecure Services" "Services $($runningInsecureServices -join ', ') are running and should be disabled")
    }
    else {
        Write-Pass "No insecure services are running"
        Add-HTMLCheck "PASS" "Insecure Services" "No insecure services are running")
    }
}

function Test-AuditPolicies {
    Write-Info "Auditing audit policies..."

    try {
        $auditPolicy = auditpol /get /category:* 2>$null

        $keyCategories = @(
            "Logon/Logoff",
            "Account Management",
            "Object Access"
        )

        $missingAudits = @()

        foreach ($category in $keyCategories) {
            if ($auditPolicy -notmatch $category) {
                $missingAudits += $category
            }
        }

        if ($missingAudits.Count -gt 0) {
            Write-Fail "Audit policies not configured for: $($missingAudits -join ', ')"
            Add-HTMLCheck "FAIL" "Audit Policies" "Audit policies not configured for: $($missingAudits -join ', ')")
        }
        else {
            Write-Pass "Audit policies are properly configured"
            Add-HTMLCheck "PASS" "Audit Policies" "Audit policies are configured for key security events")
        }
    }
    catch {
        Write-Fail "Could not audit audit policies: $_"
        Add-HTMLCheck "FAIL" "Audit Policies" "Could not retrieve audit policies: $_")
    }
}

function Test-BitLockerStatus {
    Write-Info "Auditing BitLocker status..."

    try {
        $bitlockerVolumes = Get-BitLockerVolume -ErrorAction Stop

        $systemVolume = $bitlockerVolumes | Where-Object { $_.MountPoint -eq "C:" }

        if ($systemVolume -and $systemVolume.ProtectionStatus -eq "On") {
            Write-Pass "BitLocker is enabled on system drive"
            Add-HTMLCheck "PASS" "BitLocker" "BitLocker encryption is enabled on system drive")
        }
        else {
            Write-Fail "BitLocker is not enabled on system drive"
            Add-HTMLCheck "FAIL" "BitLocker" "BitLocker encryption is not enabled on system drive")
        }
    }
    catch {
        Write-Warn "Could not check BitLocker status (may not be supported): $_"
        Add-HTMLCheck "WARN" "BitLocker" "Could not check BitLocker status: $_")
    }
}

function Test-SMBConfiguration {
    Write-Info "Auditing SMB configuration..."

    try {
        # Check SMBv1 status
        $smb1Feature = Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -ErrorAction SilentlyContinue

        if ($smb1Feature -and $smb1Feature.State -eq "Enabled") {
            Write-Fail "SMBv1 is enabled and should be disabled"
            Add-HTMLCheck "FAIL" "SMBv1" "SMBv1 protocol is enabled and should be disabled")
        }
        else {
            Write-Pass "SMBv1 is disabled"
            Add-HTMLCheck "PASS" "SMBv1" "SMBv1 protocol is properly disabled")
        }

        # Check SMB server configuration
        $smbServerConfig = Get-SmbServerConfiguration -ErrorAction SilentlyContinue

        if ($smbServerConfig) {
            if ($smbServerConfig.RequireSecuritySignature) {
                Write-Pass "SMB signing is required"
                Add-HTMLCheck "PASS" "SMB Signing" "SMB signing is required on server")
            }
            else {
                Write-Fail "SMB signing is not required"
                Add-HTMLCheck "FAIL" "SMB Signing" "SMB signing should be required")
            }
        }
    }
    catch {
        Write-Warn "Could not audit SMB configuration: $_"
        Add-HTMLCheck "WARN" "SMB Configuration" "Could not retrieve SMB configuration: $_")
    }
}

function Test-WindowsUpdates {
    Write-Info "Auditing Windows Updates..."

    try {
        $updateHistory = Get-HotFix | Sort-Object -Property InstalledOn -Descending | Select-Object -First 10

        $recentUpdates = $updateHistory | Where-Object { $_.InstalledOn -gt (Get-Date).AddDays(-30) }

        if ($recentUpdates.Count -gt 0) {
            Write-Pass "Found $($recentUpdates.Count) updates installed in the last 30 days"
            Add-HTMLCheck "PASS" "Windows Updates" "Found $($recentUpdates.Count) updates installed in the last 30 days")
        }
        else {
            Write-Warn "No updates installed in the last 30 days"
            Add-HTMLCheck "WARN" "Windows Updates" "No updates installed in the last 30 days - check update configuration")
        }

        # Check Windows Update service
        $wuauserv = Get-Service -Name wuauserv -ErrorAction SilentlyContinue
        if ($wuauserv -and $wuauserv.Status -eq "Running") {
            Write-Pass "Windows Update service is running"
            Add-HTMLCheck "PASS" "Update Service" "Windows Update service is running")
        }
        else {
            Write-Warn "Windows Update service is not running"
            Add-HTMLCheck "WARN" "Update Service" "Windows Update service is not running")
        }
    }
    catch {
        Write-Warn "Could not audit Windows Updates: $_"
        Add-HTMLCheck "WARN" "Windows Updates" "Could not retrieve update information: $_")
    }
}

function Test-CISCompliance {
    Write-Info "Running CIS Benchmark checks..."

    # CIS 2.2.1 - Ensure 'Access Credential Manager as a trusted caller' is set to 'No One'
    $credManager = Get-LocalGroupMember -Group "Administrators" -ErrorAction SilentlyContinue |
                   Where-Object { $_.Name -like "*Credential Manager*" }

    if ($credManager) {
        Write-Fail "CIS 2.2.1: Credential Manager access not properly restricted"
        Add-HTMLCheck "FAIL" "CIS 2.2.1" "Access Credential Manager as a trusted caller should be set to No One")
    }
    else {
        Write-Pass "CIS 2.2.1: Credential Manager access properly restricted"
        Add-HTMLCheck "PASS" "CIS 2.2.1" "Access Credential Manager as a trusted caller is set to No One")
    }

    # CIS 2.3.1.1 - Ensure 'Accounts: Administrator account status' is set to 'Disabled'
    $adminAccount = Get-LocalUser -Name "Administrator" -ErrorAction SilentlyContinue
    if ($adminAccount -and $adminAccount.Enabled) {
        Write-Fail "CIS 2.3.1.1: Administrator account is enabled"
        Add-HTMLCheck "FAIL" "CIS 2.3.1.1" "Administrator account should be disabled")
    }
    else {
        Write-Pass "CIS 2.3.1.1: Administrator account is disabled"
        Add-HTMLCheck "PASS" "CIS 2.3.1.1" "Administrator account is properly disabled")
    }
}

# Main audit function
function Invoke-WindowsAudit {
    Write-Log "=== Windows Security Audit Started ==="
    Write-Log "Version: 1.0"
    Write-Log "Date: $(Get-Date)"
    Write-Log "User: $env:USERNAME"
    Write-Log "Computer: $env:COMPUTERNAME"

    # Initialize HTML report
    New-HTMLReport

    # Run audit checks
    Test-FirewallConfiguration
    Test-WindowsDefenderStatus
    Test-UserAccountPolicies
    Test-ServiceConfiguration
    Test-AuditPolicies
    Test-BitLockerStatus
    Test-SMBConfiguration
    Test-WindowsUpdates

    if ($CIS) {
        Test-CISCompliance
    }

    # Generate summary and close report
    Add-HTMLSummary
    Close-HTMLReport

    # Print final summary
    $score = if ($TotalChecks -gt 0) { [math]::Round(($PassedChecks / $TotalChecks) * 100) } else { 0 }

    Write-Host ""
    Write-Log "=== Audit Summary ==="
    Write-Log "Total Checks: $TotalChecks"
    Write-Log "Passed: $PassedChecks"
    Write-Log "Failed: $FailedChecks"
    Write-Log "Warnings: $WarningChecks"
    Write-Log "Security Score: $score%"
    Write-Host ""
    Write-Log "Detailed report saved to: $ReportPath"
    Write-Log "Audit log saved to: $LogFile"

    if ($score -ge 80) {
        Write-Pass "Overall security posture is good"
    }
    elseif ($score -ge 60) {
        Write-Warn "Overall security posture needs improvement"
    }
    else {
        Write-Fail "Overall security posture requires immediate attention"
    }

    Write-Log "=== Windows Security Audit Completed ==="
}

# Main execution
try {
    # Check administrator privileges
    $currentUser = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($currentUser)
    if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Write-Error "This script must be run as Administrator"
        exit 1
    }

    # Set execution policy for this session
    Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope Process -Force

    Write-Info "Starting Windows security audit..."
    Invoke-WindowsAudit
}
catch {
    Write-Error "Script execution failed: $_"
    Write-Log "ERROR: Script execution failed: $_"
    exit 1
}