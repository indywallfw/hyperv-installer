# Indywall.HyperV - helpers for installing an Indywall firewall VM on Hyper-V.
#
# Indywall is one VM: the dashboard, intrusion prevention and CrowdSec are
# part of the image, so all the host does is provide two switches (WAN,
# LAN) and a VM booted from the Indywall ISO. The Indywall installer itself
# runs attended in the VM console.

Set-StrictMode -Version 2.0

# -- Output and log ---------------------------------------------------------

$script:LogPath = $null
$script:StepIndex = 0

function Initialize-IWLog {
    param([Parameter(Mandatory)][string]$Directory)
    if (-not (Test-Path $Directory)) { New-Item -ItemType Directory -Path $Directory -Force | Out-Null }
    $script:LogPath = Join-Path $Directory ("install-{0}.log" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
    "=== Indywall Hyper-V installer - $(Get-Date -Format o) ===" | Out-File -FilePath $script:LogPath -Encoding utf8
    return $script:LogPath
}

function Write-IWLog {
    param([string]$Message, [string]$Level = 'INFO')
    if ($script:LogPath) {
        Add-Content -Path $script:LogPath -Encoding utf8 -Value ("{0} [{1}] {2}" -f (Get-Date -Format 'HH:mm:ss'), $Level, $Message)
    }
}

function Write-IWStep {
    param([string]$Message)
    $script:StepIndex++
    Write-Host ''
    Write-Host "==> [$($script:StepIndex)] $Message" -ForegroundColor Cyan
    Write-IWLog $Message 'STEP'
}

function Write-IWInfo { param([string]$Message) Write-Host "    $Message" -ForegroundColor Gray; Write-IWLog $Message 'INFO' }
function Write-IWOk   { param([string]$Message) Write-Host "    [ok] $Message" -ForegroundColor Green; Write-IWLog $Message 'OK' }
function Write-IWWarn { param([string]$Message) Write-Host "    [warn] $Message" -ForegroundColor Yellow; Write-IWLog $Message 'WARN' }

# A block the operator has to act on, so it does not get lost in scrollback.
function Write-IWAction {
    param([Parameter(Mandatory)][string]$Title, [Parameter(Mandatory)][string[]]$Lines)
    $width = 74
    $rule = '  +' + ('-' * $width) + '+'
    Write-Host ''
    Write-Host $rule -ForegroundColor Yellow
    Write-Host ('  | ' + $Title.PadRight($width - 1) + '|') -ForegroundColor Yellow
    Write-Host $rule -ForegroundColor Yellow
    foreach ($line in $Lines) {
        $rest = $line
        do {
            $chunk = $rest
            if ($chunk.Length -gt ($width - 2)) {
                $cut = $chunk.LastIndexOf(' ', $width - 2)
                if ($cut -lt 1) { $cut = $width - 2 }
                $chunk = $rest.Substring(0, $cut)
            }
            Write-Host ('  | ' + $chunk.PadRight($width - 1) + '|') -ForegroundColor Yellow
            $rest = $rest.Substring($chunk.Length).TrimStart()
        } while ($rest.Length -gt 0)
    }
    Write-Host $rule -ForegroundColor Yellow
    Write-IWLog ("ACTION: $Title :: " + ($Lines -join ' | ')) 'ACTION'
}

# -- Small helpers ----------------------------------------------------------

function Test-IWElevated {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    return (New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

<#
.SYNOPSIS
  Polls a condition until it is true or the timeout expires; returns whether it was met.
#>
function Wait-IWCondition {
    param(
        [Parameter(Mandatory)][scriptblock]$Condition,
        [Parameter(Mandatory)][int]$TimeoutSec,
        [int]$PollSec = 10,
        [string]$What = 'condition'
    )
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    $spin = @('|', '/', '-', '\')
    $i = 0
    while ((Get-Date) -lt $deadline) {
        $ok = $false
        try { $ok = [bool](& $Condition) } catch { $ok = $false }
        if ($ok) {
            Write-Host ("`r    [ok] $What".PadRight(78)) -ForegroundColor Green
            Write-IWLog "$What satisfied" 'OK'
            return $true
        }
        $left = [int]($deadline - (Get-Date)).TotalSeconds
        Write-Host ("`r    {0} waiting for {1} ({2}s left) " -f $spin[$i % 4], $What, $left) -NoNewline -ForegroundColor Gray
        $i++
        Start-Sleep -Seconds $PollSec
    }
    Write-Host ''
    Write-IWLog "$What timed out after ${TimeoutSec}s" 'WARN'
    return $false
}

function Test-IWTcpPort {
    param([Parameter(Mandatory)][string]$ComputerName, [Parameter(Mandatory)][int]$Port, [int]$TimeoutMs = 3000)
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $client.BeginConnect($ComputerName, $Port, $null, $null)
        if (-not $iar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)) { return $false }
        $client.EndConnect($iar)
        return $true
    } catch {
        return $false
    } finally {
        $client.Close()
    }
}

<#
.SYNOPSIS
  Checks an ISO against the .sha256 file next to it (sha256sum or BSD format).
.OUTPUTS
  $true when it matches, $false when it does not, $null when there is no .sha256 file.
#>
function Test-IWIsoChecksum {
    param([Parameter(Mandatory)][string]$IsoPath)
    $sumFile = "$IsoPath.sha256"
    if (-not (Test-Path $sumFile)) { return $null }
    $expected = ((Get-Content $sumFile -Raw) -split '[\s=]+' | Where-Object { $_ -match '^[0-9a-fA-F]{64}$' } | Select-Object -First 1)
    if (-not $expected) { return $null }
    $actual = (Get-FileHash -Path $IsoPath -Algorithm SHA256).Hash
    return ($actual -ieq $expected)
}

<#
.SYNOPSIS
  Installed and currently available physical memory, in GB.
#>
function Get-IWHostMemory {
    $os = Get-CimInstance Win32_OperatingSystem
    [pscustomobject]@{
        TotalGB = [math]::Round($os.TotalVisibleMemorySize / 1MB, 1)   # both in KB
        FreeGB  = [math]::Round($os.FreePhysicalMemory / 1MB, 1)
    }
}

# -- Network ----------------------------------------------------------------

function Get-IWWanCandidates {
    $bound = @(Get-VMSwitch -ErrorAction SilentlyContinue | Where-Object { $_.SwitchType -eq 'External' } |
        ForEach-Object { $_.NetAdapterInterfaceDescription })
    Get-NetAdapter -Physical -ErrorAction SilentlyContinue |
        Where-Object { $_.InterfaceDescription -notmatch 'Hyper-V Virtual' } |
        Select-Object Name, InterfaceDescription, Status, ifIndex,
            @{ n = 'BoundToSwitch'; e = { $bound -contains $_.InterfaceDescription } }
}

<#
.SYNOPSIS
  Picks the physical NIC for the WAN switch: the configured one, the one an
  existing WAN switch already uses, or (asked) the one with the default route.
#>
function Resolve-IWWanAdapter {
    param([string]$Configured = '', [Parameter(Mandatory)][string]$SwitchName, [switch]$NonInteractive)

    $existing = Get-VMSwitch -Name $SwitchName -ErrorAction SilentlyContinue
    if ($existing -and $existing.SwitchType -eq 'External') {
        $adapter = Get-NetAdapter -Physical -ErrorAction SilentlyContinue |
            Where-Object { $_.InterfaceDescription -eq $existing.NetAdapterInterfaceDescription }
        if ($adapter) { return $adapter.Name }
    }

    $candidates = @(Get-IWWanCandidates)
    if ($Configured) {
        if (-not ($candidates | Where-Object { $_.Name -eq $Configured })) {
            throw "No physical adapter named '$Configured'. Available: $(($candidates | ForEach-Object { $_.Name }) -join ', ')"
        }
        return $Configured
    }
    if ($candidates.Count -eq 0) { throw 'No physical network adapter found for the WAN switch.' }

    $routed = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | ForEach-Object { $_.InterfaceIndex })
    $preferred = $candidates | Where-Object { $_.Status -eq 'Up' -and ($routed -contains $_.ifIndex) } | Select-Object -First 1
    if ($NonInteractive) {
        if ($preferred) { return $preferred.Name }
        throw 'Could not pick the WAN adapter automatically; pass -WanAdapter.'
    }

    Write-Host ''
    Write-Host '  Physical adapters for the WAN (internet) side:' -ForegroundColor Cyan
    $default = 0
    for ($i = 0; $i -lt $candidates.Count; $i++) {
        $c = $candidates[$i]
        $mark = ' '
        if ($preferred -and $c.Name -eq $preferred.Name) { $mark = '*'; $default = $i }
        $note = ''
        if ($c.BoundToSwitch) { $note = '  (already used by an external switch)' }
        Write-Host ("   {0} [{1}] {2,-22} {3,-12} {4}{5}" -f $mark, $i, $c.Name, $c.Status, $c.InterfaceDescription, $note)
    }
    Write-Host "  * = carries this computer's internet connection now" -ForegroundColor DarkGray
    $answer = Read-Host "  Which adapter connects to the internet? [$default]"
    if ([string]::IsNullOrWhiteSpace($answer)) { $answer = $default }
    $index = 0
    if (-not [int]::TryParse([string]$answer, [ref]$index) -or $index -lt 0 -or $index -ge $candidates.Count) {
        throw "Invalid selection '$answer'."
    }
    return $candidates[$index].Name
}

function New-IWSwitch {
    param(
        [Parameter(Mandatory)][string]$Name,
        [ValidateSet('External', 'Internal')][string]$Type = 'Internal',
        [string]$AdapterName = '',
        [bool]$AllowManagementOS = $true
    )
    $existing = Get-VMSwitch -Name $Name -ErrorAction SilentlyContinue
    if ($existing) {
        if ($existing.SwitchType -ne $Type) {
            throw "A switch named '$Name' exists but is $($existing.SwitchType), not $Type. Remove it or choose another name."
        }
        return $false
    }
    if ($Type -eq 'External') {
        New-VMSwitch -Name $Name -NetAdapterName $AdapterName -AllowManagementOS $AllowManagementOS -ErrorAction Stop | Out-Null
    } else {
        New-VMSwitch -Name $Name -SwitchType Internal -ErrorAction Stop | Out-Null
    }
    return $true
}

<#
.SYNOPSIS
  Turns VMQ off on a physical NIC: VMQ under a FreeBSD guest shows up as
  intermittent packet loss on Hyper-V.
#>
function Disable-IWAdapterVmq {
    param([Parameter(Mandatory)][string]$AdapterName)
    try {
        $vmq = Get-NetAdapterVmq -Name $AdapterName -ErrorAction Stop
        if ($vmq.Enabled) { Disable-NetAdapterVmq -Name $AdapterName -Confirm:$false -ErrorAction Stop; return 'disabled' }
        return 'already off'
    } catch {
        return 'not supported'
    }
}

<#
.SYNOPSIS
  Lets the host's vNIC on the LAN switch take an address from Indywall's
  DHCP server and marks the network Private (so the Windows firewall allows ping).
#>
function Set-IWHostLanDhcp {
    param([Parameter(Mandatory)][string]$SwitchName)
    $alias = "vEthernet ($SwitchName)"
    $adapter = $null
    for ($i = 0; $i -lt 30 -and -not $adapter; $i++) {
        $adapter = Get-NetAdapter -Name $alias -ErrorAction SilentlyContinue
        if (-not $adapter) { Start-Sleep -Milliseconds 500 }
    }
    if (-not $adapter) { throw "Host network adapter '$alias' did not appear." }
    Get-NetIPAddress -InterfaceAlias $alias -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.PrefixOrigin -eq 'Manual' } | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
    Set-NetIPInterface -InterfaceAlias $alias -AddressFamily IPv4 -Dhcp Enabled -ErrorAction Stop
    try { Set-NetConnectionProfile -InterfaceAlias $alias -NetworkCategory Private -ErrorAction Stop } catch { }
    return $alias
}

<#
.SYNOPSIS
  The host's usable address on the LAN switch: one from Indywall's DHCP
  or the fixed fallback, not a 169.254 self-assigned one.
#>
function Get-IWHostLanAddress {
    param([Parameter(Mandatory)][string]$SwitchName)
    Get-NetIPAddress -InterfaceAlias "vEthernet ($SwitchName)" -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.PrefixOrigin -in 'Dhcp', 'Manual' -and $_.AddressState -eq 'Preferred' } |
        Select-Object -First 1 -ExpandProperty IPAddress
}

<#
.SYNOPSIS
  Gives the host a fixed LAN address when Indywall's DHCP does not answer,
  without a gateway so this computer's internet stays on its own network.
#>
function Set-IWHostLanStatic {
    param([Parameter(Mandatory)][string]$SwitchName, [Parameter(Mandatory)][string]$Address)
    $alias = "vEthernet ($SwitchName)"
    New-NetIPAddress -InterfaceAlias $alias -IPAddress $Address -PrefixLength 24 -ErrorAction Stop | Out-Null
    return $alias
}

# -- VM ---------------------------------------------------------------------

<#
.SYNOPSIS
  Creates the Indywall VM: Generation 1 (broadest FreeBSD driver support),
  static memory (FreeBSD memory hot-add is unreliable on Hyper-V), LAN
  adapter first and WAN second (Indywall assigns its first NIC to LAN and
  the second to WAN), VMQ off, no time sync (the firewall runs NTP itself),
  no automatic checkpoints (they block disk changes later), and boot from
  disk first so the installed system starts by itself after the installer's
  reboot while the ISO is still attached.
#>
function New-IWFirewallVm {
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$IsoPath,
        [Parameter(Mandatory)][string]$LanSwitch,
        [Parameter(Mandatory)][string]$WanSwitch,
        [int]$Cpu = 4,
        [int]$MemoryGB = 8,
        [int]$DiskGB = 64
    )
    $vmDir = Join-Path $Path $Name
    $disk = Join-Path $vmDir "$Name.vhdx"
    New-Item -ItemType Directory -Path $vmDir -Force | Out-Null
    if (-not (Test-Path $disk)) { New-VHD -Path $disk -SizeBytes ([int64]$DiskGB * 1GB) -Dynamic -ErrorAction Stop | Out-Null }

    New-VM -Name $Name -Generation 1 -MemoryStartupBytes ([int64]$MemoryGB * 1GB) -Path $Path -NoVHD -ErrorAction Stop | Out-Null
    Set-VMMemory -VMName $Name -DynamicMemoryEnabled $false -StartupBytes ([int64]$MemoryGB * 1GB)
    Set-VMProcessor -VMName $Name -Count $Cpu
    Add-VMHardDiskDrive -VMName $Name -ControllerType IDE -ControllerNumber 0 -ControllerLocation 0 -Path $disk -ErrorAction Stop
    Set-VMDvdDrive -VMName $Name -ControllerNumber 1 -ControllerLocation 0 -Path $IsoPath -ErrorAction Stop

    Get-VMNetworkAdapter -VMName $Name | Remove-VMNetworkAdapter
    Add-VMNetworkAdapter -VMName $Name -Name 'LAN' -SwitchName $LanSwitch -ErrorAction Stop
    Add-VMNetworkAdapter -VMName $Name -Name 'WAN' -SwitchName $WanSwitch -ErrorAction Stop
    Get-VMNetworkAdapter -VMName $Name | Set-VMNetworkAdapter -VmqWeight 0 -ErrorAction SilentlyContinue

    Set-VMBios -VMName $Name -StartupOrder @('IDE', 'CD', 'LegacyNetworkAdapter', 'Floppy')
    Disable-VMIntegrationService -VMName $Name -Name 'Time Synchronization' -ErrorAction SilentlyContinue
    Set-VM -Name $Name -AutomaticCheckpointsEnabled $false -CheckpointType Production `
        -AutomaticStartAction Start -AutomaticStartDelay 0 -AutomaticStopAction ShutDown -ErrorAction SilentlyContinue
    return $disk
}

Export-ModuleMember -Function Initialize-IWLog, Write-IWLog, Write-IWStep, Write-IWInfo, Write-IWOk,
    Write-IWWarn, Write-IWAction, Test-IWElevated, Get-IWHostMemory, Wait-IWCondition, Test-IWTcpPort, Test-IWIsoChecksum,
    Get-IWWanCandidates, Resolve-IWWanAdapter, New-IWSwitch, Disable-IWAdapterVmq, Set-IWHostLanDhcp,
    Get-IWHostLanAddress, Set-IWHostLanStatic, New-IWFirewallVm
