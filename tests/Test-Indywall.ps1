<#
.SYNOPSIS
  Tests of the Hyper-V installer's helpers that need no Hyper-V: the LAN
  address checks and how the firewall's LAN address is picked after the
  install. Runs in Windows PowerShell 5.1 and PowerShell 7, without Pester
  and without elevation.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\tests\Test-Indywall.ps1
#>
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '..\lib\Indywall.HyperV.psm1') -Force -DisableNameChecking

$script:failed = 0
$script:passed = 0
function Assert-Equal {
    param($Expected, $Actual, [string]$What)
    if ($Expected -eq $Actual -and ($null -eq $Expected) -eq ($null -eq $Actual)) {
        $script:passed++
    } else {
        $script:failed++
        Write-Host "FAIL: $What (expected '$Expected', got '$Actual')" -ForegroundColor Red
    }
}

# -- address math -------------------------------------------------------------
Assert-Equal 169280769 (ConvertTo-IWIPv4Number '10.23.5.1') 'number of 10.23.5.1'
Assert-Equal 4294967295 (ConvertTo-IWIPv4Number '255.255.255.255') 'number of the broadcast address'
foreach ($bad in '10.23.5', '10.23.5.256', '1.2.3.4;x', '', 'fe80::1') {
    Assert-Equal $null (ConvertTo-IWIPv4Number $bad) "no number for '$bad'"
}

Assert-Equal $true (Test-IWSameNetwork '10.23.5.1' '10.23.5.200' 24) 'same /24'
Assert-Equal $false (Test-IWSameNetwork '10.23.5.1' '10.23.6.1' 24) 'other /24'
Assert-Equal $true (Test-IWSameNetwork '10.23.5.1' '10.23.6.1' 16) 'same /16'
Assert-Equal $true (Test-IWSameNetwork '192.168.10.1' '192.168.11.7' 23) 'same /23'
Assert-Equal $false (Test-IWSameNetwork '192.168.10.1' '192.168.12.7' 23) 'other /23'
Assert-Equal $false (Test-IWSameNetwork '10.23.5.1' 'nonsense' 24) 'no network for a non-address'

# -- LAN address --------------------------------------------------------------
foreach ($ok in @('10.23.5.1', 24), @('192.168.10.1', 24), @('10.0.0.1', 8), @('172.16.0.254', 16)) {
    Assert-Equal $true (Test-IWLanAddress $ok[0] $ok[1]) "$($ok[0])/$($ok[1]) is a LAN address"
}
foreach ($bad in @('10.23.5.0', 24), @('10.23.5.255', 24), @('169.254.12.34', 16), @('127.0.0.1', 8),
    @('224.0.0.1', 24), @('0.1.2.3', 24), @('10.23.5', 24), @('', 24)) {
    Assert-Equal $false (Test-IWLanAddress $bad[0] $bad[1]) "$($bad[0])/$($bad[1]) is not a LAN address"
}

Assert-Equal '00-15-5D-38-01-18' (ConvertTo-IWMac '00155D380118') 'Hyper-V MAC'
Assert-Equal '00-15-5D-38-01-18' (ConvertTo-IWMac '00-15-5d-38-01-18') 'neighbour table MAC'
Assert-Equal '' (ConvertTo-IWMac '') 'no MAC'

# -- picking the firewall's LAN address ---------------------------------------
# answering: addresses whose GUI answers; macs: the neighbour table
function Select-Case {
    param([string[]]$Candidates, [string[]]$Answering, [hashtable]$Macs, [string]$VmMac = '00155D380118')
    Select-IWFirewallLanAddress -Candidates $Candidates -VmMac $VmMac `
        -Answers { param($a) $Answering -contains $a }.GetNewClosure() `
        -NeighborMac { param($a) if ($Macs.ContainsKey($a)) { $Macs[$a] } else { '' } }.GetNewClosure()
}

# the installer kept the default: the DHCP server of the lease
Assert-Equal '10.23.5.1' (Select-Case @('10.23.5.1', '10.23.5.1', '10.23.5.1') @('10.23.5.1') @{ '10.23.5.1' = '00-15-5D-38-01-18' }) 'default address'
# the installer chose another address: found by the lease, not by the expected one
Assert-Equal '192.168.10.1' (Select-Case @('192.168.10.1', '10.23.5.1') @('192.168.10.1') @{ '192.168.10.1' = '00-15-5D-38-01-18' }) 'address chosen in the installer'
# another firewall on the LAN switch answers at the expected address: not this VM
Assert-Equal $null (Select-Case @('10.23.5.1') @('10.23.5.1') @{ '10.23.5.1' = '00-15-5D-38-01-99' }) 'another firewall is not taken'
Assert-Equal '10.23.5.2' (Select-Case @('10.23.5.1', '10.23.5.2') @('10.23.5.1', '10.23.5.2') @{ '10.23.5.1' = '00-15-5D-38-01-99'; '10.23.5.2' = '00-15-5D-38-01-18' }) 'this VM next to another firewall'
# nothing answers yet
Assert-Equal $null (Select-Case @('10.23.5.1') @() @{}) 'GUI not up yet'
# the install media's link-local address and junk are never candidates
Assert-Equal $null (Select-Case @('169.254.7.9', '255.255.255.255', 'fe80::215:5dff:fe38:118') @('169.254.7.9', '255.255.255.255', 'fe80::215:5dff:fe38:118') @{}) 'link-local and junk skipped'
# MAC unknown (no neighbour entry, VM MAC not known): the answering address
Assert-Equal '10.23.5.1' (Select-Case @('10.23.5.1') @('10.23.5.1') @{}) 'no neighbour entry'
Assert-Equal '10.23.5.1' (Select-Case @('10.23.5.1') @('10.23.5.1') @{ '10.23.5.1' = '00-15-5D-38-01-99' } '') 'VM MAC unknown'

Write-Host "$script:passed passed, $script:failed failed"
if ($script:failed) { exit 1 }
# GitHub's PowerShell step exits with $LASTEXITCODE, which a command the tests
# ran (an install that is meant to fail) may have left at 1
exit 0
