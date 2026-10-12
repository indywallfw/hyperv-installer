<#
.SYNOPSIS
  Removes the Indywall VM made by Install-Indywall.ps1.

.DESCRIPTION
  Turns the VM off and removes it. Its disk and the two switches stay unless
  -RemoveDisk and -RemoveSwitches are given: the disk holds the firewall's
  configuration, and removing the WAN switch briefly drops this computer's
  connection on that adapter.

.EXAMPLE
  .\Uninstall-Indywall.ps1 -RemoveDisk -RemoveSwitches
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [string]$VmName = 'Indywall',
    [string]$WanSwitch = 'Indywall-WAN',
    [string]$LanSwitch = 'Indywall-LAN',
    [switch]$RemoveDisk,
    [switch]$RemoveSwitches
)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'lib\Indywall.HyperV.psm1') -Force -DisableNameChecking
if (-not (Test-IWElevated)) { throw 'Run this script from an elevated PowerShell (Run as Administrator).' }

$vm = Get-VM -Name $VmName -ErrorAction SilentlyContinue
if ($vm) {
    $disks = @(Get-VMHardDiskDrive -VMName $VmName | ForEach-Object { $_.Path })
    if ($PSCmdlet.ShouldProcess($VmName, 'Turn off and remove the VM')) {
        if ($vm.State -ne 'Off') { Stop-VM -Name $VmName -TurnOff -Force }
        Get-VMSnapshot -VMName $VmName -ErrorAction SilentlyContinue | Remove-VMSnapshot
        Remove-VM -Name $VmName -Force
        Write-IWOk "VM $VmName removed"
        if ($RemoveDisk) {
            foreach ($d in $disks) { Remove-Item -Path $d -Force; Write-IWOk "disk $d removed" }
        } elseif ($disks) {
            Write-IWInfo "disk kept: $($disks -join ', ')"
        }
    }
} else {
    Write-IWInfo "no VM named $VmName"
}

if ($RemoveSwitches) {
    foreach ($s in @($LanSwitch, $WanSwitch)) {
        $sw = Get-VMSwitch -Name $s -ErrorAction SilentlyContinue
        $users = @(Get-VMNetworkAdapter -VMName * -ErrorAction SilentlyContinue | Where-Object { $_.SwitchName -eq $s })
        if (-not $sw) { continue }
        if ($users) { Write-IWWarn "switch $s kept: still used by $(($users | ForEach-Object { $_.VMName }) -join ', ')"; continue }
        if ($PSCmdlet.ShouldProcess($s, 'Remove the virtual switch')) { Remove-VMSwitch -Name $s -Force; Write-IWOk "switch $s removed" }
    }
}
