<#
.SYNOPSIS
  Tests of Indywall-Setup.exe: builds it, then checks its classes against a
  local web server (signature, download, resume, damaged files), its
  PowerShell side with Hyper-V stubbed out, and that the window opens.
  Needs Windows PowerShell 5.1; no Hyper-V, elevation or internet.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\tests\Test-Setup.ps1
#>
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
$work = Join-Path ([IO.Path]::GetTempPath()) "indywall-setup-test-$PID"
New-Item -ItemType Directory $work | Out-Null

$script:failed = 0
$script:passed = 0
function Assert-Equal {
    param($Expected, $Actual, [string]$What)
    if ($Expected -ceq $Actual -and ($null -eq $Expected) -eq ($null -eq $Actual)) { $script:passed++ } else {
        $script:failed++
        Write-Host "FAIL: $What (expected '$Expected', got '$Actual')" -ForegroundColor Red
    }
}
# the message of the error a block ends with, '' when it ends without one
function Get-Failure {
    param([scriptblock]$Do)
    try { & $Do | Out-Null; return '' } catch {
        $e = $_.Exception
        while ($e.InnerException -and $e -is [Management.Automation.MethodInvocationException]) { $e = $e.InnerException }
        return $e.Message
    }
}
function Assert-Fails {
    param([string]$Like, [scriptblock]$Do, [string]$What)
    $message = Get-Failure $Do
    Assert-Equal $true ($message -like $Like) "$What, got '$message'"
}

# -- a signing key and signatures as tools' scripts/pkg_sign.sh makes them ----
function ConvertTo-Der {
    param([byte]$Tag, [byte[]]$Body)
    $n = $Body.Length
    $length = if ($n -lt 128) { , [byte]$n } elseif ($n -lt 256) { [byte]0x81, [byte]$n } else { [byte]0x82, [byte][math]::Floor($n / 256), [byte]($n % 256) }
    return , [byte[]](@($Tag) + $length + $Body)
}
function ConvertTo-Pem {
    param($Rsa)
    $p = $Rsa.ExportParameters($false)
    $key = ConvertTo-Der 0x30 ((ConvertTo-Der 0x02 (@([byte]0) + $p.Modulus)) + (ConvertTo-Der 0x02 $p.Exponent))
    $oid = [byte[]](0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00)
    $der = ConvertTo-Der 0x30 ($oid + (ConvertTo-Der 0x03 (@([byte]0) + $key)))
    return "-----BEGIN PUBLIC KEY-----`n$([Convert]::ToBase64String($der))`n-----END PUBLIC KEY-----`n"
}
function New-Signature {
    param([byte[]]$Data, $Rsa)
    $ascii = [Text.Encoding]::ASCII
    $hex = [Indywall.Setup.ImageSource]::Sha256Hex($Data)
    return , [byte[]]($ascii.GetBytes("SIGNATURE`n") + $Rsa.SignData($ascii.GetBytes($hex), 'SHA256') +
        $ascii.GetBytes("`nCERT`n$(ConvertTo-Pem $Rsa)END`n"))
}

# -- the update server: files by name, and how it misbehaves -----------------
$site = [hashtable]::Synchronized(@{ Files = @{}; Cut = 0; IgnoreRange = $false; Requests = (New-Object Collections.ArrayList) })
$listener = New-Object Net.HttpListener
$probe = New-Object Net.Sockets.TcpListener ([Net.IPAddress]::Loopback, 0)
$probe.Start(); $port = $probe.LocalEndpoint.Port; $probe.Stop()
$listener.Prefixes.Add("http://localhost:$port/")
$listener.Start()
$server = [powershell]::Create()
$null = $server.AddScript({
    param($listener, $site)
    while ($listener.IsListening) {
        try { $context = $listener.GetContext() } catch { return }
        $response = $context.Response
        try {
            $name = $context.Request.Url.AbsolutePath -replace '^/images/', ''
            $range = $context.Request.Headers['Range']
            $null = $site.Requests.Add("$name $range".Trim())
            if (-not $site.Files.ContainsKey($name)) { $response.StatusCode = 404; $response.Close(); continue }
            [byte[]]$data = $site.Files[$name]
            $from = 0
            if ($range -match 'bytes=(\d+)-' -and -not $site.IgnoreRange) {
                $from = [int]$Matches[1]
                $response.StatusCode = 206
                $response.Headers['Content-Range'] = "bytes $from-$($data.Length - 1)/$($data.Length)"
            }
            $response.ContentLength64 = $data.Length - $from
            if ($site.Cut -gt 0 -and $name -like '*.iso') {
                # the connection breaks after Cut bytes
                $site.Cut, $cut = 0, $site.Cut
                $response.OutputStream.Write($data, $from, $cut)
                $response.OutputStream.Flush()
                Start-Sleep -Milliseconds 300
                $response.Abort()
                continue
            }
            $response.OutputStream.Write($data, $from, $data.Length - $from)
            $response.Close()
        } catch { try { $response.Abort() } catch { } }
    }
}).AddArgument($listener).AddArgument($site)
$null = $server.BeginInvoke()

try {
    $exe = & (Join-Path $root 'Build-Setup.ps1') -Version 1.2.3 -OutDir (Join-Path $work 'dist')
    $assembly = [Reflection.Assembly]::LoadFrom($exe)
    Assert-Equal '1.2.3.0' $assembly.GetName().Version.ToString() 'version of the EXE'
    Assert-Equal $true ([Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($exe)).Contains('level="requireAdministrator"')) 'asks for elevation'

    # -- signature ------------------------------------------------------------
    # a file as it is on the mirror, against the key in the EXE
    $key = [Indywall.Setup.Workspace]::Resource('signing-key.pub')
    $real = [IO.File]::ReadAllBytes((Join-Path $PSScriptRoot 'fixtures\changelog.txz'))
    $realSig = [IO.File]::ReadAllBytes((Join-Path $PSScriptRoot 'fixtures\changelog.txz.sig'))
    Assert-Equal $true ([Indywall.Setup.Signature]::Verify($real, $realSig, $key)) 'a real signature of the Indywall key'
    $changed = $real.Clone(); $changed[100] = $changed[100] -bxor 1
    Assert-Equal $false ([Indywall.Setup.Signature]::Verify($changed, $realSig, $key)) 'changed file'

    $rsa = New-Object Security.Cryptography.RSACryptoServiceProvider 2048
    $pem = ConvertTo-Pem $rsa
    $other = New-Object Security.Cryptography.RSACryptoServiceProvider 2048
    $data = [Text.Encoding]::ASCII.GetBytes('x')
    Assert-Equal $true ([Indywall.Setup.Signature]::Verify($data, (New-Signature $data $rsa), $pem)) 'own signature'
    # it carries its own public key, which must not count
    Assert-Equal $false ([Indywall.Setup.Signature]::Verify($data, (New-Signature $data $other), $pem)) 'signature of another key'
    foreach ($junk in '', 'SIGNATURE', "SIGNATURE`nabc", "SIGNATURE`nabc`nCERT`nEND`n", '<html>') {
        Assert-Equal $false ([Indywall.Setup.Signature]::Verify($data, [Text.Encoding]::ASCII.GetBytes($junk), $pem)) "junk signature '$junk'"
    }

    # -- images/latest --------------------------------------------------------
    $iso = New-Object byte[] 700000
    (New-Object Random 1).NextBytes($iso)
    $sum = [Indywall.Setup.ImageSource]::Sha256Hex($iso)
    $isoName = 'Indywall_1.0.18.1-dvd-amd64.iso'
    function New-Latest { param($Version = '1.0.18.1', $File = $isoName, $Size = $iso.Length, $Sha256 = $sum)
        "# Indywall install image`nversion=$Version`nfile=$File`nsize=$Size`nsha256=$Sha256`n" }
    function Publish-Latest { param([string]$Text, $Rsa = $rsa)
        $bytes = [Text.Encoding]::ASCII.GetBytes($Text)
        $site.Files['latest'] = $bytes
        $site.Files['latest.sig'] = New-Signature $bytes $Rsa }
    foreach ($bad in (New-Latest -Version '1.0.18.1;x'), (New-Latest -File '..\x.iso'), (New-Latest -File 'Indywall_1.0.19-dvd-amd64.iso'),
        (New-Latest -Size '-5'), (New-Latest -Size '0'), (New-Latest -Sha256 'abc'), '', '<html>') {
        Assert-Fails '*cannot be read*' { [Indywall.Setup.ImageInfo]::Parse($bad) } "refuses '$($bad -replace "`n", '|')'"
    }

    $source = New-Object Indywall.Setup.ImageSource "http://localhost:$port/images", $pem
    $source.RetryWait = 50
    $source.Tries = 3
    Assert-Fails '*has no install image*' { $source.Latest() } 'nothing published'
    Publish-Latest (New-Latest) $other
    Assert-Fails '*not signed by Indywall*' { $source.Latest() } 'description signed with another key'
    Publish-Latest (New-Latest)
    $image = $source.Latest()
    Assert-Equal '1.0.18.1' $image.Version 'version'
    Assert-Equal $iso.Length ([int]$image.Size) 'size'
    $nobody = New-Object Indywall.Setup.ImageSource 'http://localhost:1/images/', $pem
    $nobody.RetryWait = 10
    Assert-Fails 'Cannot reach the update server (localhost)*' { $nobody.Latest() } 'server not reachable'

    # -- download -------------------------------------------------------------
    $none = [Threading.CancellationToken]::None
    $site.Files[$isoName] = $iso
    $images = Join-Path $work 'images'
    function Get-Sum { param($Path) if (Test-Path $Path) { (Get-FileHash $Path -Algorithm SHA256).Hash.ToLower() } }

    $path = $source.Download($image, $images, $null, $none)
    Assert-Equal (Join-Path $images $isoName) $path 'where the image is'
    Assert-Equal $sum (Get-Sum $path) 'downloaded image'
    Assert-Equal $false (Test-Path "$path.part") 'no partial file left'
    # Install-Indywall.ps1 reads the checksum file
    Import-Module (Join-Path $root 'lib\Indywall.HyperV.psm1') -Force -DisableNameChecking
    Assert-Equal $true (Test-IWIsoChecksum -IsoPath $path) 'checksum file for Install-Indywall.ps1'

    $site.Requests.Clear()
    $null = $source.Download($image, $images, $null, $none)
    Assert-Equal 0 $site.Requests.Count 'an image that is there is not downloaded again'
    [IO.File]::WriteAllBytes($path, (New-Object byte[] $iso.Length))
    $null = $source.Download($image, $images, $null, $none)
    Assert-Equal $sum (Get-Sum $path) 'a damaged image is downloaded again'

    Remove-Item $path
    $site.Requests.Clear(); $site.Cut = 300000
    $null = $source.Download($image, $images, $null, $none)
    Assert-Equal $sum (Get-Sum $path) 'image after a broken connection'
    Assert-Equal 2 $site.Requests.Count 'requests after a broken connection'
    Assert-Equal $true ($site.Requests[1] -match 'bytes=[1-9]\d*-$') "goes on where it stopped ($($site.Requests[1]))"

    Remove-Item $path
    [IO.File]::WriteAllBytes("$path.part", $iso[0..9999])
    $site.Requests.Clear()
    $null = $source.Download($image, $images, $null, $none)
    Assert-Equal "$isoName bytes=10000-" $site.Requests[0] 'continues a download from before'
    Assert-Equal $sum (Get-Sum $path) 'image continued from before'

    Remove-Item $path
    [IO.File]::WriteAllBytes("$path.part", $iso[0..9999])
    $site.IgnoreRange = $true
    $null = $source.Download($image, $images, $null, $none)
    Assert-Equal $sum (Get-Sum $path) 'image from a server without ranges'
    $site.IgnoreRange = $false

    Remove-Item $path
    $site.Files[$isoName] = New-Object byte[] $iso.Length
    Assert-Fails '*damaged and was deleted*' { $source.Download($image, $images, $null, $none) } 'wrong contents'
    Assert-Equal 0 @(Get-ChildItem $images -Filter '*.iso*' | Where-Object { $_.Name -notlike '*.sha256' }).Count 'wrong contents are not kept'
    $site.Files[$isoName] = New-Object byte[] ($iso.Length + 1)
    Assert-Fails '*more data than the image has*' { $source.Download($image, $images, $null, $none) } 'too much data'
    Remove-Item "$path.part" -ErrorAction SilentlyContinue
    $site.Files.Remove($isoName)
    Assert-Fails '*Start again to continue*' { $source.Download($image, $images, $null, $none) } 'image missing'
    $site.Files[$isoName] = $iso
    $stop = New-Object Threading.CancellationTokenSource; $stop.Cancel()
    Assert-Fails '*' { $source.Download($image, $images, $null, $stop.Token) } 'cancelled'
    Assert-Equal $false (Test-Path $path) 'cancelled download leaves no image'
    $huge = [Indywall.Setup.ImageInfo]::Parse((New-Latest -Size 900000000000000))
    Assert-Fails 'The image needs*' { $source.Download($huge, $images, $null, $none) } 'no room'

    # -- options --------------------------------------------------------------
    $computer = [Indywall.Setup.ComputerInfo]::Parse('{"HyperV":"ready","Adapters":[{"Name":"Ethernet 2","Description":"Intel \"X\"","Up":true,"Switch":"","Preferred":true}],"Vms":["Build"],"FreeMemoryGB":12.5}')
    Assert-Equal 'Ethernet 2 (Intel "X")' $computer.Adapters[0].ToString() 'adapter in the list'
    $options = New-Object Indywall.Setup.InstallOptions
    Assert-Equal 'Choose the network adapter*' ($options.Problem($computer) -replace 'adapter.*', 'adapter*') 'no adapter'
    $options.Adapter = $computer.Adapters[0]
    Assert-Equal $null $options.Problem($computer) 'default options'
    foreach ($case in @('VmName', 'build'), @('VmName', ''), @('VmName', "a'b"), @('VmName', 'a\b'), @('LanAddress', '10.23.5'), @('LanAddress', '10.23.5.999'),
        @('VmPath', '\\server\vms'), @('VmPath', 'vms')) {
        $bad = New-Object Indywall.Setup.InstallOptions
        $bad.Adapter = $options.Adapter
        $bad.($case[0]) = $case[1]
        Assert-Equal $true ([bool]$bad.Problem($computer)) "refuses $($case[0]) '$($case[1])'"
    }
    # every parameter in the JSON exists in Install-Indywall.ps1
    $options.VmPath = 'D:\VMs'; $options.MemoryGB = 6; $options.Adapter.Switch = 'External'
    $known = (Get-Command (Join-Path $root 'Install-Indywall.ps1')).Parameters.Keys
    $json = $options.ToJson('C:\i.iso', 'C:\r.txt') | ConvertFrom-Json
    foreach ($name in $json.PSObject.Properties.Name) { Assert-Equal $true ($known -contains $name) "Install-Indywall.ps1 has -$name" }
    Assert-Equal 'External' $json.WanSwitch 'uses the switch the adapter has'
    $options.Adapter.Switch = ''; $options.VmPath = ''; $options.MemoryGB = 0
    $json = $options.ToJson('C:\i.iso', 'C:\r.txt') | ConvertFrom-Json
    Assert-Equal 'IsoPath ResultPath VmName Cpu DiskGB WanAdapter LanAddress' ($json.PSObject.Properties.Name -join ' ') 'what is not chosen is left to the script'

    # -- scripts --------------------------------------------------------------
    $space = New-Object Indywall.Setup.Workspace (Join-Path $work 'with space')
    $space.Extract()
    foreach ($file in 'Install-Indywall.ps1', 'Uninstall-Indywall.ps1', 'lib\Indywall.HyperV.psm1') {
        Assert-Equal (Get-Sum (Join-Path $root $file)) (Get-Sum (Join-Path $space.Root $file)) "$file from the EXE"
    }
    # nothing in the EXE, code or scripts, names a folder of the computer it was built on
    $bytes = [IO.File]::ReadAllBytes($exe)
    $text = [Text.Encoding]::ASCII.GetString($bytes) + [Text.Encoding]::Unicode.GetString($bytes) + [Text.Encoding]::Unicode.GetString($bytes, 1, $bytes.Length - 1)
    Assert-Equal '' (([regex]::Matches($text, '[A-Za-z]:\\[\w .\\-]{4,}') | ForEach-Object Value) -join ', ') 'fixed folders in the EXE'
    function Invoke-Install {
        param([string]$Script)
        Set-Content (Join-Path $space.Root 'Install-Indywall.ps1') $Script
        Remove-Item (Join-Path $space.Root 'result.txt') -ErrorAction SilentlyContinue
        $options.ToJson('C:\i.iso', (Join-Path $space.Root 'result.txt')) | Out-File (Join-Path $space.Root 'options.json') -Encoding utf8
        $null = powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $space.Root 'Start-Setup.ps1') -Action Install -NoPause
        return $LASTEXITCODE
    }
    $params = 'param($IsoPath,$ResultPath,$VmName,$Cpu,$DiskGB,$WanAdapter,$LanAddress,[switch]$NonInteractive)'
    $options.Adapter.Name = "Caf$([char]0xe9) `$(x) `"1`""
    Assert-Equal 0 (Invoke-Install "$params; Set-Content seen.txt `"`$WanAdapter|`$NonInteractive|`$Cpu`" -Encoding UTF8; cmd /c exit 3; Set-Content `$ResultPath 'https://10.23.5.1'") 'install that succeeds'
    Assert-Equal "$($options.Adapter.Name)|True|4" ((Get-Content (Join-Path (Get-Location) 'seen.txt') -Encoding UTF8) -join '') 'choices arrive unchanged'
    Remove-Item seen.txt
    Assert-Equal 'https://10.23.5.1' $space.Result() 'address for the window'
    Assert-Equal 1 (Invoke-Install "$params; exit 1") 'install that gives up'
    Assert-Equal 1 (Invoke-Install "$params; throw 'no memory'") 'install that fails'
    Assert-Equal $null $space.Result() 'no address after a failed install'
    Set-Content (Join-Path $space.Root 'result.txt') 'C:\Windows\System32\calc.exe'
    Assert-Equal $null $space.Result() 'only a web address is opened'

    # -- this computer, with Hyper-V stubbed ----------------------------------
    function global:Get-Service { if ($global:vmms) { [pscustomobject]@{ Status = $global:vmms } } }
    function global:Get-VM { [pscustomobject]@{ Name = 'Build' } }
    function global:Get-VMSwitch {
        [pscustomobject]@{ Name = 'Ext'; SwitchType = 'External'; NetAdapterInterfaceDescription = 'NIC B' }
        [pscustomobject]@{ Name = 'Default Switch'; SwitchType = 'Internal'; NetAdapterInterfaceDescription = $null }
    }
    function global:Get-NetAdapter {
        param([switch]$Physical)
        [pscustomobject]@{ Name = 'A'; InterfaceDescription = 'NIC A'; Status = 'Disconnected'; ifIndex = 1 }
        [pscustomobject]@{ Name = 'B'; InterfaceDescription = 'NIC B'; Status = 'Up'; ifIndex = 2 }
    }
    function global:Get-NetRoute { param($DestinationPrefix) [pscustomobject]@{ InterfaceAlias = 'vEthernet (Ext)' } }
    $global:vmms = 'Running'
    $info = [Indywall.Setup.ComputerInfo]::Parse((ConvertTo-Json (Get-IWSetupInfo) -Depth 4))
    Assert-Equal 'ready' $info.HyperV 'Hyper-V there'
    Assert-Equal 'Build' ($info.Vms -join ',') 'VMs'
    Assert-Equal 'A|NIC A|False||False B|NIC B|True|Ext|True' (($info.Adapters | ForEach-Object { $_.Name, $_.Description, $_.Up, $_.Switch, $_.Preferred -join '|' }) -join ' ') 'adapters'
    $global:vmms = 'Stopped'
    Assert-Equal 'stopped' (Get-IWSetupInfo).HyperV 'service stopped'
    $global:vmms = $null
    $info = [Indywall.Setup.ComputerInfo]::Parse((ConvertTo-Json (Get-IWSetupInfo) -Depth 4))
    Assert-Equal 'missing' $info.HyperV 'Hyper-V not there'
    Assert-Equal 0 $info.Adapters.Count 'no adapters without Hyper-V'
    Get-Item function:Get-Service, function:Get-VM, function:Get-VMSwitch, function:Get-NetAdapter, function:Get-NetRoute | Remove-Item

    # -- the window -----------------------------------------------------------
    $form = New-Object Indywall.Setup.MainForm $space, $source
    Assert-Equal 'Indywall Setup' $form.Text 'the window is made'
    $grid = $form.Controls | Where-Object { $_ -is [Windows.Forms.TableLayoutPanel] }
    $labels = foreach ($row in 0..($grid.RowCount - 1)) { $grid.GetControlFromPosition(0, $row).Text }
    Assert-Equal "VM name, Internet connection, Firewall's LAN address, Processors, Memory, Disk, up to (GB), VM folder (optional)" ($labels -join ', ') 'order of the choices'
    $form.Dispose()
} finally {
    $listener.Stop()
    # the loaded EXE stays locked until this process ends
    Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host "$script:passed passed, $script:failed failed"
if ($script:failed) { exit 1 }
# GitHub's PowerShell step exits with $LASTEXITCODE, which a command the tests
# ran (an install that is meant to fail) may have left at 1
exit 0
