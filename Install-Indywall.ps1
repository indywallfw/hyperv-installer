<#
.SYNOPSIS
  Installs an Indywall firewall VM on this Hyper-V host.

.DESCRIPTION
  Creates a WAN switch (on a physical network adapter) and an internal LAN
  switch, creates the Indywall VM from the Indywall ISO and starts it. You
  run the Indywall installer in the VM console it opens (log in as
  "installer"); the script waits for the installed system, ejects the ISO
  and checks that the web GUI answers on the LAN.

  Indywall assigns its first network adapter to LAN (10.23.5.1/24, with
  a DHCP server) and the second to WAN (DHCP from your network); the VM is
  wired in that order and this computer gets a LAN address by DHCP.

  The install media stays off that address (its LAN is on a random
  169.254.x.y address): the installer checks the LAN address on the LAN
  switch and gives it to the installed system, or asks for another one
  when a device already has it. The script finds the address the
  firewall got after the install, whichever it is.

.EXAMPLE
  .\Install-Indywall.ps1 -IsoPath D:\Indywall\images\Indywall_1.0.13.1-dvd-amd64.iso

.EXAMPLE
  .\Install-Indywall.ps1 -IsoPath .\Indywall_1.0.13.1-dvd-amd64.iso -WanAdapter Ethernet -MemoryGB 16

.NOTES
  Without -MemoryGB the VM gets 8 GB, or less (down to 4 GB) when this
  computer does not have that much free memory right now.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$IsoPath,
    [string]$VmName = 'Indywall',
    [string]$VmPath = '',
    [ValidateRange(2, 64)][int]$Cpu = 4,
    [ValidateRange(4, 256)][int]$MemoryGB = 8,  # without it: up to 8, sized to free memory
    [ValidateRange(32, 2048)][int]$DiskGB = 64,
    [string]$WanSwitch = 'Indywall-WAN',
    [string]$LanSwitch = 'Indywall-LAN',
    [string]$WanAdapter = '',
    # $false hands the WAN adapter to the firewall alone: this computer then
    # reaches the internet only through Indywall's LAN
    [bool]$ShareWanWithHost = $true,
    # the LAN address you expect; the one the installer gave is found
    # after the install either way
    [string]$LanAddress = '10.23.5.1',
    [ValidateRange(8, 24)][int]$LanPrefix = 24,
    [ValidateRange(10, 240)][int]$InstallTimeoutMin = 60,
    [switch]$NonInteractive,
    # the web GUI's address is written to this file once the install is done (Indywall-Setup.exe)
    [string]$ResultPath = ''
)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'lib\Indywall.HyperV.psm1') -Force -DisableNameChecking
$log = Initialize-IWLog -Directory (Join-Path $PSScriptRoot 'logs')
# record whatever stops the script, so the log shows why it ended
trap { Write-IWLog "$($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber))" 'ERROR'; break }

Write-Host ''
Write-Host '  Indywall - Hyper-V installation' -ForegroundColor White
Write-Host "  log: $log" -ForegroundColor DarkGray

# -- 1. Checks --------------------------------------------------------------
Write-IWStep 'Checking this computer'
if (-not (Test-IWElevated)) { throw 'Run this script from an elevated PowerShell (Run as Administrator).' }
if (-not (Get-Command Get-VMSwitch -ErrorAction SilentlyContinue)) {
    throw 'Hyper-V is not enabled: Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All, then reboot.'
}
if ((Get-Service vmms -ErrorAction SilentlyContinue).Status -ne 'Running') { throw 'The Hyper-V service (vmms) is not running.' }
Write-IWOk 'Hyper-V is available'

$IsoPath = (Resolve-Path $IsoPath).Path
$checksum = Test-IWIsoChecksum -IsoPath $IsoPath
if ($checksum -eq $false) { throw "$IsoPath does not match its .sha256 file: download or copy it again." }
if ($checksum) { Write-IWOk "ISO checksum matches ($(Split-Path -Leaf $IsoPath))" }
else { Write-IWWarn "no $(Split-Path -Leaf $IsoPath).sha256 next to the ISO; not verified" }

if (Get-VM -Name $VmName -ErrorAction SilentlyContinue) {
    throw "A VM named '$VmName' already exists. Remove it with .\Uninstall-Indywall.ps1 -VmName $VmName or pass another -VmName."
}
if (-not $VmPath) { $VmPath = (Get-VMHost).VirtualMachinePath }

# the VM's memory is fixed and has to be free when it starts, so size it
# by what is available now rather than by what is installed
$memory = Get-IWHostMemory
$fitsGB = [math]::Floor($memory.FreeGB - 1)   # 1 GB left for Hyper-V and Windows
if ($PSBoundParameters.ContainsKey('MemoryGB')) {
    if ($fitsGB -lt $MemoryGB) {
        throw "Only $($memory.FreeGB) GB of $($memory.TotalGB) GB is free; the VM needs $MemoryGB GB. Close programs, or pass a lower -MemoryGB (4 at least)."
    }
} else {
    if ($fitsGB -lt 4) {
        throw "Only $($memory.FreeGB) GB of $($memory.TotalGB) GB is free; Indywall needs at least 4 GB plus 1 GB for Hyper-V. Close programs and run this again."
    }
    $MemoryGB = [math]::Min($MemoryGB, $fitsGB)
    if ($MemoryGB -lt 8) {
        Write-IWWarn "only $($memory.FreeGB) GB free: the VM gets $MemoryGB GB instead of 8. It runs, but intrusion prevention has less room; close programs and raise it later with Set-VMMemory while the VM is off."
    }
}
Write-IWOk "memory: $($memory.FreeGB) GB free of $($memory.TotalGB) GB, $MemoryGB GB for the VM (fixed)"
$drive = (Split-Path -Qualifier $VmPath).TrimEnd(':')
$freeGB = [math]::Round((Get-PSDrive -Name $drive).Free / 1GB, 1)
if ($freeGB -lt 20) { throw "Only $freeGB GB free on ${drive}:; Indywall needs about 20 GB (its $DiskGB GB disk grows as needed)." }
Write-IWOk "disk: $freeGB GB free on ${drive}:"

# Indywall's LAN is 10.23.5.0/24 by default; a network this computer
# already uses with that range would make the firewall unreachable from here
if (-not (Test-IWLanAddress $LanAddress $LanPrefix)) {
    throw "-LanAddress $LanAddress/$LanPrefix cannot be a LAN address (unicast IPv4, not 169.254.x.y, not the network or broadcast address)."
}
$lanNet = "$LanAddress/$LanPrefix"
$clash = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.InterfaceAlias -ne "vEthernet ($LanSwitch)" -and (Test-IWSameNetwork $_.IPAddress $LanAddress $LanPrefix) }
if ($clash) {
    throw "This computer already has $($clash[0].IPAddress) on '$($clash[0].InterfaceAlias)', in Indywall's LAN network $lanNet. Use a computer on another network, or pass another -LanAddress (and -LanPrefix) and enter the same address at ""LAN Address"" in the installer."
}
Write-IWOk "no other network here overlaps $lanNet"
# a device on the current network at Indywall's LAN address
# answers in its place until this computer has an address on the LAN switch
if ((Test-IWTcpPort -ComputerName $LanAddress -Port 443 -TimeoutMs 1500) -or (Test-IWTcpPort -ComputerName $LanAddress -Port 80 -TimeoutMs 1500)) {
    Write-IWWarn "something on your current network already answers at $LanAddress. Indywall's GUI is reached through the LAN switch; change Indywall's LAN subnet once installed to avoid confusing the two."
}

# -- 2. Switches ------------------------------------------------------------
Write-IWStep 'Virtual switches'
$adapter = Resolve-IWWanAdapter -Configured $WanAdapter -SwitchName $WanSwitch -NonInteractive:$NonInteractive
if (New-IWSwitch -Name $WanSwitch -Type External -AdapterName $adapter -AllowManagementOS $ShareWanWithHost) {
    Write-IWOk "$WanSwitch created on '$adapter' (shared with this computer: $ShareWanWithHost)"
} else {
    Write-IWOk "$WanSwitch exists"
}
Write-IWInfo "VMQ on '$adapter': $(Disable-IWAdapterVmq -AdapterName $adapter)"
if (New-IWSwitch -Name $LanSwitch -Type Internal) { Write-IWOk "$LanSwitch created" } else { Write-IWOk "$LanSwitch exists" }
$alias = Set-IWHostLanDhcp -SwitchName $LanSwitch
Write-IWOk "'$alias' takes its address from Indywall's DHCP"

# -- 3. VM ------------------------------------------------------------------
Write-IWStep "VM $VmName"
$disk = New-IWFirewallVm -Name $VmName -Path $VmPath -IsoPath $IsoPath -LanSwitch $LanSwitch -WanSwitch $WanSwitch `
    -Cpu $Cpu -MemoryGB $MemoryGB -DiskGB $DiskGB
Write-IWOk "created: Generation 1, $Cpu CPUs, $MemoryGB GB, $DiskGB GB disk ($disk)"

# -- 4. Install -------------------------------------------------------------
Write-IWStep 'Indywall installer'
try {
    Start-VM -Name $VmName -ErrorAction Stop
} catch {
    # nothing is installed yet: remove the VM and its empty disk so a rerun starts clean
    Remove-VM -Name $VmName -Force -ErrorAction SilentlyContinue
    Remove-Item -Path $disk -Force -ErrorAction SilentlyContinue
    $free = (Get-IWHostMemory).FreeGB
    throw "Could not start $VmName with $MemoryGB GB ($free GB free now): $($_.Exception.Message) The VM was removed; close programs or pass a lower -MemoryGB, then run this again."
}
Start-Process vmconnect.exe -ArgumentList 'localhost', $VmName -ErrorAction SilentlyContinue
Write-IWAction 'In the VM window that just opened' @(
    'Wait for the login prompt (a few minutes), then log in as "installer" with password "indywall".',
    'Follow the installer. At "Final Configuration" set the root password (required; at least 8 characters), optionally the host name, GeoIP key and license key, then "Complete Install" and "Reboot now".',
    $(if ($LanAddress -eq '10.23.5.1' -and $LanPrefix -eq 24) {
        'After the root password the installer checks the LAN address 10.23.5.1 on the LAN switch and takes it. Only when another device has it does it ask for a different one; "LAN Address" in the menu changes it at any time.'
    } else {
        "At ""LAN Address"" in the menu enter $LanAddress with prefix length $LanPrefix (the installer checks that no other device has it)."
    }),
    'Leave this window open: it continues once Indywall has started from its disk.'
)

$script:lastUptime = (Get-VM -Name $VmName).Uptime
$installed = Wait-IWCondition -TimeoutSec ($InstallTimeoutMin * 60) -PollSec 10 -What 'the installer to finish and reboot' -Condition {
    # a reboot shows as the uptime going back; the disk only holds a few MB
    # until the installer has written the system to it
    $uptime = (Get-VM -Name $VmName).Uptime
    $rebooted = $uptime -lt $script:lastUptime
    $script:lastUptime = $uptime
    $rebooted -and (Get-VHD -Path $disk).FileSize -gt 1GB
}
if (-not $installed) { throw "No completed installation after $InstallTimeoutMin minutes. Rerun after finishing in the VM, or see $log." }
Set-VMDvdDrive -VMName $VmName -ControllerNumber 1 -ControllerLocation 0 -Path $null
Write-IWOk 'installed; ISO ejected, the VM starts from its disk'

# -- 5. First boot ----------------------------------------------------------
Write-IWStep 'First boot'
# without an address on the LAN switch, requests for the GUI leave over
# this computer's own network, so get one first: from Indywall's DHCP, or
# a fixed one when that does not answer. A lease from before the install
# may be from another network (an earlier firewall, or this one's
# installer gave it another address), so it is dropped first.
if (Reset-IWHostLanLease -SwitchName $LanSwitch) { Write-IWInfo 'dropped the LAN lease from before the install' }
$staticLan = $false
$script:polls = 0
$leased = Wait-IWCondition -TimeoutSec 300 -PollSec 10 -What "an address from Indywall's DHCP" -Condition {
    if (($script:polls++ % 3) -eq 0) { Request-IWHostLanLease -SwitchName $LanSwitch }
    Get-IWHostLanAddress -SwitchName $LanSwitch
}
if (-not $leased) {
    # without DHCP the address the installer gave is not known here unless
    # Hyper-V reports it; otherwise the one expected
    $known = Get-IWFirewallLanCandidates -VmName $VmName -SwitchName $LanSwitch |
        Where-Object { Test-IWLanAddress $_ 8 } | Select-Object -First 1
    $near = if ($known) { $known } else { $LanAddress }
    $fallback = $near -replace '\.\d+$', '.250'
    if ($fallback -eq $near) { $fallback = $near -replace '\.\d+$', '.251' }
    $alias = Set-IWHostLanStatic -SwitchName $LanSwitch -Address $fallback -PrefixLength $LanPrefix
    $staticLan = $true
    Write-IWWarn "Indywall's DHCP did not answer within 5 minutes; '$alias' uses the fixed address $fallback/$LanPrefix instead"
}
$script:fwLan = $null
$up = Wait-IWCondition -TimeoutSec 900 -PollSec 10 -What "the web GUI on Indywall's LAN" -Condition {
    if (-not (Get-IWHostLanAddress -SwitchName $LanSwitch)) { return $false }
    $script:fwLan = Find-IWFirewallLanAddress -VmName $VmName -SwitchName $LanSwitch -Expected $LanAddress
    [bool]$script:fwLan
}
$hostIp = Get-IWHostLanAddress -SwitchName $LanSwitch
if (-not $up) {
    Write-IWWarn "the web GUI did not answer within 15 minutes (this computer's LAN address: $hostIp)"
    Write-IWAction 'Check in the VM console' @(
        "Log in as root. The console menu shows LAN and WAN addresses: LAN should be the address the installer showed ($LanAddress unless it was changed) on hn0, WAN an address from your network on hn1.",
        'If the interfaces are swapped, use option 1 (Assign interfaces): LAN = hn0, WAN = hn1.',
        "If another firewall on the '$LanSwitch' switch serves DHCP, this computer may have its lease: give each firewall its own LAN switch."
    )
    exit 1
}
$LanAddress = $script:fwLan
Write-IWOk "Indywall's LAN address is $LanAddress; this computer has $hostIp on the Indywall LAN"

Write-Host ''
Write-Host '  Indywall is running.' -ForegroundColor Green
Write-Host "    Web GUI:   https://$LanAddress   (user root, the password you set)" -ForegroundColor White
Write-Host '    The first boot keeps setting up intrusion prevention, CrowdSec, the threat feeds and DNS filtering' -ForegroundColor Gray
Write-Host '    in the background once WAN has internet; the dashboard shows their state.' -ForegroundColor Gray
if ($staticLan) {
    Write-Host "    This computer has the fixed LAN address $hostIp because Indywall's DHCP did not answer." -ForegroundColor Yellow
    Write-Host '    Enable the DHCP server on LAN in the GUI, then switch this computer back to DHCP with:' -ForegroundColor Yellow
    Write-Host "      Remove-NetIPAddress -InterfaceAlias 'vEthernet ($LanSwitch)' -IPAddress $hostIp -Confirm:`$false; Set-NetIPInterface -InterfaceAlias 'vEthernet ($LanSwitch)' -Dhcp Enabled" -ForegroundColor Yellow
}
if (-not $ShareWanWithHost) {
    Write-Host '    This computer now reaches the internet only through Indywall (set its gateway/DNS to the LAN).' -ForegroundColor Gray
}
Write-Host "    Log: $log" -ForegroundColor DarkGray
Write-IWLog "done: $VmName, GUI https://$LanAddress, host LAN $hostIp" 'OK'
if ($ResultPath) { Set-Content -Path $ResultPath -Value "https://$LanAddress" -Encoding Ascii }
