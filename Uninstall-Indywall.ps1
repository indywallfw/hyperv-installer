<#
.SYNOPSIS
  Removes the Indywall VM made by Install-Indywall.ps1.

.DESCRIPTION
  Turns the VM off and removes it. You are asked whether to delete its disk
  too (it holds the firewall's installed system and configuration); delete
  it for a clean reinstall. -RemoveDisk deletes it without asking,
  -RemoveDisk:$false keeps it. The two switches stay unless -RemoveSwitches
  is given: removing the WAN switch briefly drops this computer's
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
        if ($disks -and -not $PSBoundParameters.ContainsKey('RemoveDisk')) {
            Write-Host ''
            foreach ($d in $disks) {
                $size = [math]::Round((Get-Item $d -ErrorAction SilentlyContinue).Length / 1GB, 1)
                Write-Host "    disk: $d ($size GB)"
            }
            Write-Host '    It holds the installed firewall and its configuration. If you keep it, a reinstall with' -ForegroundColor Gray
            Write-Host '    the same VM name reuses it and starts this old system instead of the installer.' -ForegroundColor Gray
            $answer = Read-Host '    Delete the disk as well? [y/N]'
            $RemoveDisk = $answer -match '^\s*y(es)?\s*$'
        }
        if ($RemoveDisk) {
            foreach ($d in $disks) {
                Remove-Item -Path $d -Force -ErrorAction SilentlyContinue
                if (Test-Path $d) { Write-IWWarn "could not delete $d; delete it by hand before reinstalling" } else { Write-IWOk "disk $d removed" }
                # the VM's own folder, if nothing else is left in it
                $dir = Split-Path -Parent $d
                if ((Test-Path $dir) -and -not (Get-ChildItem -Path $dir -Recurse -File -Force -ErrorAction SilentlyContinue)) {
                    Remove-Item -Path $dir -Recurse -Force -ErrorAction SilentlyContinue
                }
            }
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
