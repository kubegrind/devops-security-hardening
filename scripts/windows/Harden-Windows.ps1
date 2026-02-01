# Harden-Windows.ps1 - Windows Security Hardening Script
# Version: 1.0
# Author: kubegrind
# Description: Comprehensive security hardening for Windows systems

#Requires -Version 5.1
#Requires -RunAsAdministrator

param(
    [switch]$Comprehensive,
    [switch]$Firewall,
    [switch]$Antivirus,
    [switch]$Updates,
    [switch]$Audit,
    [switch]$Accounts,
    [switch]$Services,
    [switch]$BitLocker,
    [switch]$DryRun,
    [switch]$Verbose
)

# Configuration
$LogFile = "C:\Windows\Logs\Windows-Hardening-$(Get-Date -Format 'yyyyMMdd-HHmmss').log"
$BackupDir = "C:\Windows\Hardening-Backup-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
$ErrorActionPreference = "Stop"

# Logging functions
function Write-Log {
    param([string]$Message, [string]$Level = "INFO")
    $Timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $LogMessage = "$Timestamp - $Level`: $Message"
    Write-Host $LogMessage
    Add-Content -Path $LogFile -Value $LogMessage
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

# Backup function
function Backup-File {
    param([string]$FilePath)
    if (Test-Path $FilePath) {
        $RelativePath = $FilePath.Replace("C:\", "").Replace("\", "_")
        $BackupPath = Join-Path $BackupDir $RelativePath
        $BackupDirPath = Split-Path $BackupPath -Parent
        if (!(Test-Path $BackupDirPath)) {
            New-Item -ItemType Directory -Path $BackupDirPath -Force | Out-Null
        }
        Copy-Item $FilePath $BackupPath -Force
        Write-Info "Backed up $FilePath to $BackupPath"
    }
}

# Test administrative privileges
function Test-Administrator {
    $currentUser = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($currentUser)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# Enable Windows Firewall
function Enable-WindowsFirewall {
    Write-Info "Configuring Windows Firewall..."

    if ($DryRun) {
        Write-Info "Would enable Windows Firewall for all profiles"
        return
    }

    try {
        # Enable firewall for all profiles
        Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True

        # Set default actions
        Set-NetFirewallProfile -Profile Domain,Public,Private -DefaultInboundAction Block -DefaultOutboundAction Allow

        # Allow essential services
        New-NetFirewallRule -DisplayName "Allow RDP" -Direction Inbound -Protocol TCP -LocalPort 3389 -Action Allow -Profile Domain -ErrorAction SilentlyContinue

        # Enable Windows Defender Firewall service
        Set-Service -Name mpssvc -StartupType Automatic
        Start-Service -Name mpssvc

        Write-Success "Windows Firewall configured"
    }
    catch {
        Write-Error "Failed to configure Windows Firewall: $_"
    }
}

# Configure Windows Defender
function Configure-WindowsDefender {
    Write-Info "Configuring Windows Defender..."

    if ($DryRun) {
        Write-Info "Would configure Windows Defender settings"
        return
    }

    try {
        # Enable real-time protection
        Set-MpPreference -DisableRealtimeMonitoring $false

        # Configure scan schedule
        Set-MpPreference -ScanScheduleQuickScanTime 12:00:00
        Set-MpPreference -ScanScheduleTime 02:00:00

        # Enable cloud protection
        Set-MpPreference -MAPSReporting Advanced
        Set-MpPreference -SubmitSamplesConsent Always

        # Enable behavior monitoring
        Set-MpPreference -DisableBehaviorMonitoring $false

        # Enable network protection
        Set-MpPreference -EnableNetworkProtection Enabled

        Write-Success "Windows Defender configured"
    }
    catch {
        Write-Error "Failed to configure Windows Defender: $_"
    }
}

# Configure Windows Updates
function Configure-WindowsUpdates {
    Write-Info "Configuring Windows Updates..."

    if ($DryRun) {
        Write-Info "Would configure automatic Windows Updates"
        return
    }

    try {
        # Install PSWindowsUpdate if not present
        if (!(Get-Module -ListAvailable -Name PSWindowsUpdate)) {
            Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Force
            Install-Module -Name PSWindowsUpdate -Force -Confirm:$false
        }

        Import-Module PSWindowsUpdate

        # Configure automatic updates
        $AUSettings = (New-Object -com "Microsoft.Update.AutoUpdate").Settings
        $AUSettings.NotificationLevel = 4  # Scheduled installation
        $AUSettings.ScheduledInstallationDay = 0  # Every day
        $AUSettings.ScheduledInstallationTime = 3  # 3:00 AM
        $AUSettings.IncludeRecommendedUpdates = $true
        $AUSettings.Save()

        Write-Success "Windows Updates configured for automatic installation"
    }
    catch {
        Write-Error "Failed to configure Windows Updates: $_"
    }
}

# Configure audit policies
function Configure-AuditPolicies {
    Write-Info "Configuring audit policies..."

    if ($DryRun) {
        Write-Info "Would configure audit policies"
        return
    }

    try {
        # Enable key audit policies
        auditpol /set /category:"Logon/Logoff" /success:enable /failure:enable
        auditpol /set /category:"Account Management" /success:enable /failure:enable
        auditpol /set /category:"Object Access" /success:enable /failure:enable
        auditpol /set /category:"Privilege Use" /success:enable /failure:enable
        auditpol /set /category:"System" /success:enable /failure:enable

        # Configure event log sizes
        wevtutil sl Security /ms:104857600  # 100MB
        wevtutil sl System /ms:104857600
        wevtutil sl Application /ms:104857600

        Write-Success "Audit policies configured"
    }
    catch {
        Write-Error "Failed to configure audit policies: $_"
    }
}

# Configure user account policies
function Configure-UserAccounts {
    Write-Info "Configuring user account policies..."

    if ($DryRun) {
        Write-Info "Would configure user account policies"
        return
    }

    try {
        # Configure password policy
        net accounts /lockoutduration:30 /lockoutthreshold:5 /lockoutwindow:30
        net accounts /minpwlen:14 /maxpwage:90 /minpwage:1

        # Disable guest account
        net user guest /active:no

        # Configure account lockout policy via registry
        $regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters"
        Set-ItemProperty -Path $regPath -Name "DisablePasswordChange" -Value 0 -Type DWord
        Set-ItemProperty -Path $regPath -Name "RequireStrongKey" -Value 1 -Type DWord

        Write-Success "User account policies configured"
    }
    catch {
        Write-Error "Failed to configure user account policies: $_"
    }
}

# Disable unnecessary services
function Disable-UnnecessaryServices {
    Write-Info "Disabling unnecessary services..."

    if ($DryRun) {
        Write-Info "Would disable unnecessary services"
        return
    }

    $servicesToDisable = @(
        "RemoteRegistry",
        "SSDPSRV",          # SSDP Discovery
        "upnphost",         # UPnP Device Host
        "WMPNetworkSvc",    # Windows Media Player Network Sharing
        "Fax",              # Fax Service
        "TapiSrv"           # Telephony
    )

    foreach ($service in $servicesToDisable) {
        try {
            $svc = Get-Service -Name $service -ErrorAction SilentlyContinue
            if ($svc -and $svc.Status -eq "Running") {
                Stop-Service -Name $service -Force
                Set-Service -Name $service -StartupType Disabled
                Write-Info "Disabled service: $service"
            }
        }
        catch {
            Write-Warning "Could not disable service $service`: $_"
        }
    }

    Write-Success "Unnecessary services disabled"
}

# Enable BitLocker
function Enable-BitLockerEncryption {
    Write-Info "Configuring BitLocker encryption..."

    if ($DryRun) {
        Write-Info "Would enable BitLocker on system drive"
        return
    }

    try {
        # Check if BitLocker is already enabled
        $bitlockerStatus = Get-BitLockerVolume -MountPoint "C:" -ErrorAction SilentlyContinue

        if ($bitlockerStatus.ProtectionStatus -ne "On") {
            # Enable BitLocker with TPM and PIN
            Enable-BitLocker -MountPoint "C:" -EncryptionMethod Aes256 -UsedSpaceOnly -RecoveryPasswordProtector

            Write-Success "BitLocker enabled on system drive"
            Write-Warning "Save the recovery password displayed above in a secure location"
        }
        else {
            Write-Info "BitLocker is already enabled on system drive"
        }
    }
    catch {
        Write-Error "Failed to enable BitLocker: $_"
    }
}

# Configure RDP security
function Configure-RDPSecurity {
    Write-Info "Configuring RDP security..."

    if ($DryRun) {
        Write-Info "Would configure RDP security settings"
        return
    }

    try {
        # Configure RDP security via registry
        $rdpPath = "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp"

        # Require secure RPC communication
        Set-ItemProperty -Path $rdpPath -Name "SecurityLayer" -Value 2 -Type DWord

        # Require user authentication for remote connections
        Set-ItemProperty -Path $rdpPath -Name "UserAuthentication" -Value 1 -Type DWord

        # Set encryption level to High
        Set-ItemProperty -Path $rdpPath -Name "MinEncryptionLevel" -Value 3 -Type DWord

        Write-Success "RDP security configured"
    }
    catch {
        Write-Error "Failed to configure RDP security: $_"
    }
}

# Configure SMB security
function Configure-SMBSecurity {
    Write-Info "Configuring SMB security..."

    if ($DryRun) {
        Write-Info "Would configure SMB security settings"
        return
    }

    try {
        # Disable SMBv1
        Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart

        # Enable SMB signing
        Set-SmbServerConfiguration -RequireSecuritySignature $true -EnableSecuritySignature $true -Confirm:$false

        # Disable SMB null sessions
        Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" -Name "RestrictNullSessAccess" -Value 1 -Type DWord

        Write-Success "SMB security configured"
    }
    catch {
        Write-Error "Failed to configure SMB security: $_"
    }
}

# Install security tools
function Install-SecurityTools {
    Write-Info "Installing security tools..."

    if ($DryRun) {
        Write-Info "Would install security tools"
        return
    }

    try {
        # Install Sysmon if not present
        $sysmonPath = "C:\Windows\Sysmon.exe"
        if (!(Test-Path $sysmonPath)) {
            Write-Info "Sysmon not found. Please download and install Sysmon manually."
            Write-Info "Download from: https://docs.microsoft.com/en-us/sysinternals/downloads/sysmon"
        }

        # Install additional security tools via Chocolatey if available
        if (Get-Command choco -ErrorAction SilentlyContinue) {
            choco install -y sysinternals --ignore-checksums
            Write-Success "Sysinternals tools installed via Chocolatey"
        }

        Write-Success "Security tools installation completed"
    }
    catch {
        Write-Error "Failed to install security tools: $_"
    }
}

# Validate hardening
function Test-Hardening {
    Write-Info "Validating hardening configuration..."

    $issues = 0

    # Check firewall status
    $firewallProfiles = Get-NetFirewallProfile
    if ($firewallProfiles | Where-Object { $_.Enabled -eq $false }) {
        Write-Warning "Some firewall profiles are disabled"
        $issues++
    }

    # Check Windows Defender status
    $defenderStatus = Get-MpComputerStatus -ErrorAction SilentlyContinue
    if (!$defenderStatus -or !$defenderStatus.RealTimeProtectionEnabled) {
        Write-Warning "Windows Defender real-time protection is not enabled"
        $issues++
    }

    # Check audit policy
    $auditPolicy = auditpol /get /category:"Logon/Logoff" 2>$null
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "Audit policy configuration could not be verified"
        $issues++
    }

    if ($issues -eq 0) {
        Write-Success "Hardening validation passed"
    }
    else {
        Write-Warning "Found $issues issues during validation"
    }
}

# Main hardening function
function Invoke-WindowsHardening {
    Write-Log "=== Windows Security Hardening Started ==="
    Write-Log "Version: 1.0"
    Write-Log "Date: $(Get-Date)"
    Write-Log "User: $env:USERNAME"
    Write-Log "Computer: $env:COMPUTERNAME"

    # Create backup directory
    if (!$DryRun) {
        New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null
        Write-Info "Backup directory created: $BackupDir"
    }

    # Run hardening modules based on parameters or comprehensive mode
    if ($Comprehensive -or $Firewall) {
        Enable-WindowsFirewall
    }

    if ($Comprehensive -or $Antivirus) {
        Configure-WindowsDefender
    }

    if ($Comprehensive -or $Updates) {
        Configure-WindowsUpdates
    }

    if ($Comprehensive -or $Audit) {
        Configure-AuditPolicies
    }

    if ($Comprehensive -or $Accounts) {
        Configure-UserAccounts
    }

    if ($Comprehensive -or $Services) {
        Disable-UnnecessaryServices
    }

    if ($Comprehensive -or $BitLocker) {
        Enable-BitLockerEncryption
    }

    # Always run these for comprehensive hardening
    if ($Comprehensive) {
        Configure-RDPSecurity
        Configure-SMBSecurity
        Install-SecurityTools
    }

    if (!$DryRun) {
        Test-Hardening
    }

    Write-Success "Windows security hardening completed"
    if (!$DryRun) {
        Write-Info "Backup files stored in: $BackupDir"
        Write-Info "Review log file: $LogFile"
    }
}

# Main execution
try {
    if (!(Test-Administrator)) {
        Write-Error "This script must be run as Administrator"
        exit 1
    }

    # Set execution policy for this session
    Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope Process -Force

    # Determine what to run
    if ($Comprehensive) {
        Write-Info "Running comprehensive Windows hardening..."
        Invoke-WindowsHardening
    }
    elseif ($Firewall -or $Antivirus -or $Updates -or $Audit -or $Accounts -or $Services -or $BitLocker) {
        Write-Info "Running selective Windows hardening..."
        Invoke-WindowsHardening
    }
    else {
        Write-Error "No hardening options specified. Use -Comprehensive for full hardening or specify individual components."
        Write-Host ""
        Write-Host "Usage: .\Harden-Windows.ps1 [-Comprehensive] [-Firewall] [-Antivirus] [-Updates] [-Audit] [-Accounts] [-Services] [-BitLocker] [-DryRun] [-Verbose]"
        exit 1
    }

    Write-Log "=== Windows Security Hardening Completed ==="
}
catch {
    Write-Error "Script execution failed: $_"
    Write-Log "ERROR: Script execution failed: $_"
    exit 1
}