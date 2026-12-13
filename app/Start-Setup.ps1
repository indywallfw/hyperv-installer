<#
.SYNOPSIS
  What Indywall-Setup.exe runs: reads this computer's settings, turns
  Hyper-V on, or installs with the choices made in its window.

.DESCRIPTION
  Info          writes computer.json (Get-IWSetupInfo)
  EnableHyperV  turns the Windows feature on; Windows has to restart then
  Install       runs Install-Indywall.ps1 with the parameters in options.json
#>
param(
    [Parameter(Mandatory)][ValidateSet('Info', 'EnableHyperV', 'Install')][string]$Action,
    [switch]$NoPause
)

$ErrorActionPreference = 'Stop'
$code = 0
try {
    if ($Action -eq 'Install') {
        try { $Host.UI.RawUI.WindowTitle = 'Indywall installation' } catch { }
        $options = @{}
        (Get-Content (Join-Path $PSScriptRoot 'options.json') -Raw -Encoding UTF8 | ConvertFrom-Json).PSObject.Properties |
            ForEach-Object { $options[$_.Name] = $_.Value }
        $global:LASTEXITCODE = 0
        & (Join-Path $PSScriptRoot 'Install-Indywall.ps1') @options -NonInteractive
        # its own "exit 1"; what ran in it (ipconfig) may leave a code too,
        # so the file it writes at its end decides
        if (-not (Test-Path $options.ResultPath)) { $code = 1 }
    } else {
        Import-Module (Join-Path $PSScriptRoot 'lib\Indywall.HyperV.psm1') -Force -DisableNameChecking
        if ($Action -eq 'Info') {
            ConvertTo-Json (Get-IWSetupInfo) -Depth 4 | Out-File (Join-Path $PSScriptRoot 'computer.json') -Encoding utf8
            exit 0
        }
        Write-Host '  Turning Hyper-V on. This takes a few minutes.'
        Enable-IWHyperV
        Write-Host '  Done. Restart Windows, then start the Indywall installer again.' -ForegroundColor Green
    }
} catch {
    $code = 1
    Write-Host ''
    Write-Host "  $($_.Exception.Message)" -ForegroundColor Red
}
if (-not $NoPause) {
    Write-Host ''
    $null = Read-Host '  Press Enter to close this window'
}
exit $code
