<#
.SYNOPSIS
  Builds dist\Indywall-Setup.exe: one file that downloads the newest
  Indywall image and installs it in a Hyper-V VM.

.DESCRIPTION
  Uses the C# compiler that comes with Windows (.NET Framework 4), so
  nothing has to be installed. The PowerShell scripts and the public
  signing key are put into the EXE.

.PARAMETER CertificateThumbprint
  Signs the EXE with this code signing certificate from the user's or the
  computer's certificate store. Without it Windows shows "Unknown
  publisher" and SmartScreen warns when the EXE was downloaded.

.EXAMPLE
  .\Build-Setup.ps1 -Version 1.0.0
#>
[CmdletBinding()]
param(
    [ValidatePattern('^\d{1,5}(\.\d{1,5}){2,3}$')][string]$Version = '1.0.0',
    [string]$OutDir = '',
    [string]$CertificateThumbprint = '',
    [string]$TimestampServer = 'http://timestamp.digicert.com'
)

$ErrorActionPreference = 'Stop'
$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path $csc)) { throw "No C# compiler at $csc (.NET Framework 4)." }

# what the EXE writes to its folder, by the path it has there
$scripts = [ordered]@{
    'Install-Indywall.ps1'     = 'Install-Indywall.ps1'
    'Uninstall-Indywall.ps1'   = 'Uninstall-Indywall.ps1'
    'lib/Indywall.HyperV.psm1' = 'lib\Indywall.HyperV.psm1'
    'Start-Setup.ps1'          = 'app\Start-Setup.ps1'
}

if (-not $OutDir) { $OutDir = Join-Path $PSScriptRoot 'dist' }
$OutDir = (New-Item -ItemType Directory -Path $OutDir -Force).FullName
$exe = Join-Path $OutDir 'Indywall-Setup.exe'
$versionFile = Join-Path $OutDir 'Version.cs'
"[assembly: System.Reflection.AssemblyVersion(`"$Version`")]" | Out-File $versionFile -Encoding utf8
try {
    $app = Join-Path $PSScriptRoot 'app'
    $arguments = @('/nologo', '/target:winexe', '/platform:anycpu', '/optimize+', '/warnaserror+', '/codepage:65001',
        "/out:$exe", "/win32manifest:$app\app.manifest", "/win32icon:$app\indywall.ico",
        '/reference:System.dll', '/reference:System.Core.dll', '/reference:System.Drawing.dll',
        '/reference:System.Windows.Forms.dll', '/reference:System.Web.Extensions.dll',
        "/resource:$app\signing-key.pub,signing-key.pub")
    foreach ($name in $scripts.Keys) { $arguments += "/resource:$(Join-Path $PSScriptRoot $scripts[$name]),scripts/$name" }
    $arguments += "$app\ImageSource.cs", "$app\Workspace.cs", "$app\MainForm.cs", $versionFile
    & $csc $arguments
    if ($LASTEXITCODE -ne 0) { throw "csc failed ($LASTEXITCODE)" }
} finally {
    Remove-Item $versionFile -ErrorAction SilentlyContinue
}

if ($CertificateThumbprint) {
    $certificate = Get-ChildItem Cert:\CurrentUser\My, Cert:\LocalMachine\My -CodeSigningCert |
        Where-Object { $_.Thumbprint -eq $CertificateThumbprint } | Select-Object -First 1
    if (-not $certificate) { throw "No code signing certificate $CertificateThumbprint in the certificate stores." }
    $signed = Set-AuthenticodeSignature -FilePath $exe -Certificate $certificate -HashAlgorithm SHA256 -TimestampServer $TimestampServer
    if ($signed.Status -ne 'Valid') { throw "Signing failed: $($signed.StatusMessage)" }
}
Write-Output $exe
