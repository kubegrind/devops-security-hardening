# Rollback-Windows.ps1 - Windows Security Hardening Rollback Script
# Version: 1.0
# Author: kubegrind
# Description: Safe rollback of Windows security hardening changes

#Requires -Version 5.1
#Requires -RunAsAdministrator

param(
    [string]$BackupDir,
    [switch]$DryRun,
    [switch]$Verbose
)

# Configuration
$RollbackLog = "C:\Windows\Logs\Windows-Rollback-$(Get-Date -Format 'yyyyMMdd-HHmmss').log"
$ErrorActionPreference = "Stop"

# Logging functions
function Write-Log {
    param([string]$Message, [string]$Level = "INFO")
    $Timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $LogMessage = "$Timestamp - ROLLBACK: $Level - $Message"
    Write-Host $LogMessage
    Add-Content -Path $RollbackLog -Value $LogMessage
}

function Write-Success {
    param([string]$Message)
    Write-Host -ForegroundColor Green "SUCCESS: $Message"
    Write-Log $Message "SUCCESS"
}

function Write-Warning {
    param([string]$Message)
    Write-Host -ForegroundColor Yellow "WARNING: $Message"
    Write-Log $Message "WARNING"
}

function Write-Error {
    param([string]$Message)
    Write-Host -ForegroundColor Red "ERROR: $Message"
    Write-Log $Message "ERROR"
}

function Write-Info {
    param([string]$Message)
    if ($Verbose) {
        Write-Host -ForegroundColor Blue "INFO: $Message"
    }
    Write-Log $Message "INFO"
}

# Find latest backup directory
function Find-BackupDirectory {
    if ([string]::IsNullOrEmpty($BackupDir)) {
        # Look for the most recent backup directory
        $BackupDir = Get-ChildItem "C:\Windows\Hardening-Backup-*" -Directory -ErrorAction SilentlyContinue |
                     Sort-Object LastWriteTime -Descending |
                     Select-Object -First 1 -ExpandProperty FullName
    }

    if ([string]::IsNullOrEmpty($BackupDir) -or !(Test-Path $BackupDir)) {
        Write-Error "No backup directory found. Please specify -BackupDir"
        exit 1
    }

    Write-Info "Using backup directory: $BackupDir"
    return $BackupDir
}

# Validate backup integrity
function Test-BackupIntegrity {
    Write-Info "Validating backup integrity..."

    $requiredFiles = @(
        "Windows_System32_config_SYSTEM",
        "Windows_System32_config_SOFTWARE"
    )

    $missingFiles = 0
    foreach ($file in $requiredFiles) {
        $backupFile = Join-Path $BackupDir $file
        if (!(Test-Path $backupFile)) {
            Write-Warning "Backup file missing: $file"
            $missingFiles++
        }
    }

    if ($missingFiles -gt 0) {
        Write-Warning "Some backup files are missing. Rollback may be incomplete."
    }
    else {
        Write-Success "Backup validation passed"
    }
}

# Rollback Windows Firewall
function Restore-WindowsFirewall {
    Write-Info "Rolling back Windows Firewall configuration..."

    if ($DryRun) {
        Write-Info "Would reset Windows Firewall to defaults"
        return
    }

    try {
        # Reset firewall to defaults
        Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True -DefaultInboundAction NotConfigured -DefaultOutboundAction NotConfigured

        # Remove custom rules (keep basic ones)
        $customRules = Get-NetFirewallRule | Where-Object { $_.DisplayName -like "*Harden*" -or $_.DisplayName -like "*Security*" }
        foreach ($rule in $customRules) {
            Remove-NetFirewallRule -Name $rule.Name -ErrorAction SilentlyContinue
        }

        Write-Success "Windows Firewall reset to defaults"
    }
    catch {
        Write-Error "Failed to rollback Windows Firewall: $_"
    }
}

# Rollback Windows Defender
function Restore-WindowsDefender {
    Write-Info "Rolling back Windows Defender configuration..."

    if ($DryRun) {
        Write-Info "Would restore Windows Defender defaults"
        return
    }

    try {
        # Restore default Defender settings
        Set-MpPreference -DisableRealtimeMonitoring $false
        Set-MpPreference -ScanScheduleQuickScanTime 02:00:00
        Set-MpPreference -ScanScheduleTime 02:00:00
        Set-MpPreference -MAPSReporting 1  # Basic reporting
        Set-MpPreference -SubmitSamplesConsent 1  # Always prompt
        Set-MpPreference -DisableBehaviorMonitoring $false
        Set-MpPreference -EnableNetworkProtection 0  # Disabled

        Write-Success "Windows Defender configuration reset to defaults"
    }
    catch {
        Write-Error "Failed to rollback Windows Defender: $_"
    }
}

# Rollback audit policies
function Restore-AuditPolicies {
    Write-Info "Rolling back audit policies..."

    if ($DryRun) {
        Write-Info "Would reset audit policies to defaults"
        return
    }

    try {
        # Reset audit policies to defaults (mostly disabled)
        auditpol /set /category:"Logon/Logoff" /success:disable /failure:disable
        auditpol /set /category:"Account Management" /success:disable /failure:disable
        auditpol /set /category:"Object Access" /success:disable /failure:disable
        auditpol /set /category:"Privilege Use" /success:disable /failure:disable
        auditpol /set /category:"System" /success:disable /failure:disable

        # Reset event log sizes to defaults
        wevtutil sl Security /ms:20971520  # 20MB default
        wevtutil sl System /ms:20971520
        wevtutil sl Application /ms:20971520

        Write-Success "Audit policies reset to defaults"
    }
    catch {
        Write-Error "Failed to rollback audit policies: $_"
    }
}

# Rollback user account policies
function Restore-UserAccountPolicies {
    Write-Info "Rolling back user account policies..."

    if ($DryRun) {
        Write-Info "Would restore user account policy defaults"
        return
    }

    try {
        # Reset password policy to defaults
        net accounts /lockoutduration:30 /lockoutthreshold:0 /lockoutwindow:30
        net accounts /minpwlen:0 /maxpwage:unlimited /minpwage:0

        # Re-enable guest account if it was disabled
        $guestAccount = Get-LocalUser -Name "Guest" -ErrorAction SilentlyContinue
        if ($guestAccount -and !$guestAccount.Enabled) {
            Enable-LocalUser -Name "Guest"
            Write-Info "Re-enabled Guest account"
        }

        Write-Success "User account policies reset to defaults"
    }
    catch {
        Write-Error "Failed to rollback user account policies: $_"
    }
}

# Re-enable services
function Restore-Services {
    Write-Info "Re-enabling previously disabled services..."

    if ($DryRun) {
        Write-Info "Would re-enable disabled services"
        return
    }

    $servicesToCheck = @(
        "RemoteRegistry",
        "SSDPSRV",
        "upnphost",
        "WMPNetworkSvc",
        "Fax",
        "TapiSrv"
    )

    foreach ($service in $servicesToCheck) {
        try {
            $svc = Get-Service -Name $service -ErrorAction SilentlyContinue
            if ($svc -and $svc.StartType -eq "Disabled") {
                Set-Service -Name $service -StartupType Manual
                Write-Info "Re-enabled service: $service"
            }
        }
        catch {
            Write-Warning "Could not restore service $service`: $_"
        }
    }

    Write-Success "Services restoration completed"
}

# Rollback SMB configuration
function Restore-SMBConfiguration {
    Write-Info "Rolling back SMB configuration..."

    if ($DryRun) {
        Write-Info "Would restore SMB defaults"
        return
    }

    try {
        # Re-enable SMBv1 if it was disabled
        $smb1Feature = Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -ErrorAction SilentlyContinue
        if ($smb1Feature -and $smb1Feature.State -eq "Disabled") {
            Enable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart
            Write-Info "Re-enabled SMBv1"
        }

        # Reset SMB server configuration
        Set-SmbServerConfiguration -RequireSecuritySignature $false -EnableSecuritySignature $false -Confirm:$false

        # Reset SMB null session access
        Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" -Name "RestrictNullSessAccess" -Value 0 -Type DWord

        Write-Success "SMB configuration reset to defaults"
    }
    catch {
        Write-Error "Failed to rollback SMB configuration: $_"
    }
}

# Rollback RDP configuration
function Restore-RDPConfiguration {
    Write-Info "Rolling back RDP configuration..."

    if ($DryRun) {
        Write-Info "Would restore RDP defaults"
        return
    }

    try {
        $rdpPath = "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp"

        # Reset RDP security settings to defaults
        Set-ItemProperty -Path $rdpPath -Name "SecurityLayer" -Value 0 -Type DWord
        Set-ItemProperty -Path $rdpPath -Name "UserAuthentication" -Value 0 -Type DWord
        Set-ItemProperty -Path $rdpPath -Name "MinEncryptionLevel" -Value 2 -Type DWord

        Write-Success "RDP configuration reset to defaults"
    }
    catch {
        Write-Error "Failed to rollback RDP configuration: $_"
    }
}

# Validate rollback
function Test-Rollback {
    Write-Info "Validating rollback..."

    $issues = 0

    # Check firewall status
    $firewallProfiles = Get-NetFirewallProfile -ErrorAction SilentlyContinue
    if ($firewallProfiles | Where-Object { $_.Enabled -eq $false }) {
        Write-Warning "Some firewall profiles are still disabled after rollback"
        $issues++
    }

    # Check Windows Defender status
    $defenderStatus = Get-MpComputerStatus -ErrorAction SilentlyContinue
    if (!$defenderStatus -or !$defenderStatus.RealTimeProtectionEnabled) {
        Write-Warning "Windows Defender real-time protection is still disabled"
        $issues++
    }

    if ($issues -eq 0) {
        Write-Success "Rollback validation passed"
    }
    else {
        Write-Warning "Found $issues issues after rollback"
    }
}

# Create rollback report
function New-RollbackReport {
    $reportFile = "C:\Windows\Logs\Rollback-Report-$(Get-Date -Format 'yyyyMMdd-HHmmss').txt"

    $report = @"
Windows Security Hardening Rollback Report
==========================================

Date: $(Get-Date)
Backup Directory: $BackupDir
Rollback Log: $RollbackLog

Actions Performed:
$(Get-Content $RollbackLog | Select-String "SUCCESS|Re-enabled|Re-enabled|Reset" | ForEach-Object { "- " + $_.Line.Split(" - ")[-1] })

Validation Results:
$(Get-Content $RollbackLog | Select-String "validation|issues" | Select-Object -Last 5 | ForEach-Object { "- " + $_.Line.Split(" - ")[-1] })

Notes:
- Review system functionality after rollback
- Test critical services and applications
- Consider re-applying selective hardening measures
- Keep backup files for future reference

"@

    $report | Out-File -FilePath $reportFile -Encoding UTF8
    Write-Info "Rollback report created: $reportFile"
}

# Main rollback function
function Invoke-WindowsRollback {
    Write-Info "Starting Windows security hardening rollback..."

    $script:BackupDir = Find-BackupDirectory
    Test-BackupIntegrity

    # Perform rollback in reverse order of hardening
    Restore-WindowsFirewall
    Restore-WindowsDefender
    Restore-AuditPolicies
    Restore-UserAccountPolicies
    Restore-Services
    Restore-SMBConfiguration
    Restore-RDPConfiguration

    if (!$DryRun) {
        Test-Rollback
        New-RollbackReport
    }

    Write-Success "Windows security hardening rollback completed"
}

# Safety check
function Show-SafetyWarning {
    Write-Warning "This will rollback security hardening changes!"
    Write-Host "Backup directory: $BackupDir"
    Write-Host "This action may reduce system security."
    Write-Host ""

    if (!$DryRun) {
        $confirmation = Read-Host "Are you sure you want to proceed? (yes/no)"
        if ($confirmation -ne "yes") {
            Write-Info "Rollback cancelled by user"
            exit 0
        }
    }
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

    Show-SafetyWarning
    Invoke-WindowsRollback

    Write-Log "=== Windows Security Hardening Rollback Completed ==="
    Write-Info "Review the rollback log: $RollbackLog"
}
catch {
    Write-Error "Script execution failed: $_"
    Write-Log "ERROR: Script execution failed: $_"
    exit 1
}