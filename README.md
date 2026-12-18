Indywall Hyper-V installer
==========================

Installs an Indywall firewall as a VM on a Windows Hyper-V host. Indywall
is a single VM: its dashboard, intrusion prevention (Suricata), CrowdSec,
threat feeds and DNS filtering come with the image and set themselves up
at first boot. This script prepares Hyper-V and the VM; the Indywall
installer itself runs in the VM console, where you choose the disk and set
the root password.

Quick start
-----------

You need a Windows 10/11 Pro, Enterprise or Education computer, or Windows
Server, with:

- a network adapter connected to the internet, which becomes the firewall's
  WAN;
- 8 GB of free memory for the firewall (4 GB at least) and about 20 GB of
  free disk;
- your Indywall licence key. It can also be entered later on the
  firewall's Indywall > License page; until then the firewall runs in
  restricted mode.

Then:

1. **Download [Indywall-Setup.exe](https://github.com/indywallfw/hyperv-installer/releases/latest/download/Indywall-Setup.exe)**
   (from the [newest release](https://github.com/indywallfw/hyperv-installer/releases/latest)).
2. **Start it** and allow it to make changes. If Windows says "Windows
   protected your PC", click **More info**, then **Run anyway**: the EXE is
   not code-signed yet. If Hyper-V is not turned on, press **Turn on
   Hyper-V**, restart Windows when that is done, then start Setup again.
3. **Check the choices and press Install.** Pick the adapter that connects
   to the internet. Setup downloads the newest Indywall image (about
   2.8 GB) from `mirror.indywall.com`, checks its signature and creates the
   VM.
4. **Finish the installation in the VM's console**, which opens by itself.
   Log in as `installer` with the password `indywall`, choose the disk, set
   a root password (at least 8 characters) and enter your licence key when
   asked (or leave it for later). The VM restarts into the installed firewall.
5. **Open the web GUI.** Setup waits for the firewall, then opens its
   address, normally `https://10.23.5.1`. Accept the certificate warning
   (the certificate is self-signed at first) and log in as `root` with the
   password you set.

The firewall's LAN is the `Indywall-LAN` switch on this computer. To put
other computers behind it, connect the LAN to a physical adapter or use
the firewall from VMs on that switch.

Two ways to use it: `Indywall-Setup.exe`, one file that also downloads the
image, or the scripts with an ISO you have. The rest of this page describes
both in detail.

Indywall-Setup.exe
------------------

Start it on the Hyper-V host (it asks for administrator rights), check the
choices and press Install. It

1. looks at this computer: Hyper-V (which it can turn on), the network
   adapters and the VM names in use;
2. downloads the newest Indywall image from the update server,
   `https://mirror.indywall.com/images/`. `images/latest` names the image
   with its size and SHA-256 and has to be signed with the Indywall signing
   key, whose public half (`app/signing-key.pub`) is in the EXE. An image
   that does not match is deleted. A download that was cut short goes on
   where it stopped, and an image that is already there is not downloaded
   again;
3. runs `Install-Indywall.ps1`, described below, in a PowerShell window
   with the choices made. You finish the installation in the VM's console.

An adapter that already belongs to an external switch is used through that
switch. Images, logs and the scripts are in
`C:\Program Files\Indywall\Installer`; the images can be deleted once the
VM is installed.

Build it (nothing to install: it uses the C# compiler in Windows):

```powershell
.\Build-Setup.ps1 -Version 1.0.0
```

The result is `dist\Indywall-Setup.exe`. Give it to customers signed
(`-CertificateThumbprint` of a code signing certificate): Windows shows
"Unknown publisher" for an unsigned one, and SmartScreen warns when it was
downloaded. The image it installs comes from tools'
`indywall/publish-image.sh`, run after each release; the EXE itself does
not change with releases.

To publish a new EXE for the Quick start link, push a tag:

```powershell
git tag -a v1.0.1 -m "Indywall Setup 1.0.1"
git push origin v1.0.1
```

GitHub Actions (`.github/workflows/release.yml`) runs the tests, builds the
EXE with that version and attaches it, with its SHA-256, to a release of
that name. It is signed when the repository has the secrets `CODESIGN_PFX`
(the certificate's `.pfx`, base64) and `CODESIGN_PASSWORD`.

The scripts
-----------

```powershell
.\Install-Indywall.ps1 -IsoPath .\Indywall_1.0.18.1-dvd-amd64.iso
```

If PowerShell refuses with "is not digitally signed", Windows has marked
the downloaded files as coming from the internet. Unblock them once from
the installer folder (this covers `lib\` too), then run the script again:

```powershell
Get-ChildItem -Recurse | Unblock-File
```

Or bypass the policy for a single run without changing any settings:

```powershell
powershell -ExecutionPolicy Bypass -File .\Install-Indywall.ps1 -IsoPath .\Indywall_1.0.18.1-dvd-amd64.iso
```

```
            internet
               |
        [ physical NIC ]                      this computer
               |                              +------------------------+
     Indywall-WAN (External) ----- hn1 WAN    | vEthernet (Indywall-LAN)|
               |                  (DHCP)      |   10.23.5.x (DHCP)      |
        +-------------+                       +------------------------+
        |  Indywall   |                                   |
        |  Gen 1 VM   | hn0 LAN 10.23.5.1/24 ------ Indywall-LAN (Internal)
        +-------------+
```

What it does
------------

1. **Checks** the host: elevated session, Hyper-V, the ISO against the
   `.sha256` next to it, memory, disk space, and that no network of this
   computer already uses `10.23.5.0/24` (Indywall's LAN). Memory is
   checked against what is free now, not what is installed.
2. **Switches**: `Indywall-WAN` (External, on the physical adapter that
   connects to the internet; you are asked which unless `-WanAdapter` is
   given) and `Indywall-LAN` (Internal). VMQ is turned off on the physical
   adapter. This computer's adapter on the LAN switch takes its address
   from Indywall's DHCP server.
3. **VM**: Generation 1, static memory, LAN adapter first and WAN second
   (Indywall assigns its first NIC to LAN, the second to WAN), VMQ off,
   no time synchronisation, no automatic checkpoints, ISO attached, boot
   from disk first.
4. **Starts** the VM and opens its console. Log in as `installer`
   (password `indywall`) and follow the installer; it requires a root
   password of at least 8 characters before it completes. The `installer`
   account exists only on the install media: the installed system has no
   such account, so log in there as `root` with the password you set.

   The install media keeps its LAN on a random `169.254.x.y` address and
   serves no DHCP. After the root password the installer checks the LAN
   address (`10.23.5.1`) on the LAN switch and takes it for the installed
   system; only when another device already has it (another firewall on
   the same switch, for example) does it ask for a different one. "LAN
   Address" in the installer's menu changes it at any time. (Images
   before 1.0.17 hold `10.23.5.1` on the install media itself and do not
   check it; the script finds the GUI with either.)
5. **Waits** until the installer has rebooted into the installed system,
   then ejects the ISO.
6. **Checks** that this computer got a LAN address and finds the web
   GUI on the address the installer gave, whichever it was: a lease from
   before the install is dropped first, the address comes from the new
   lease (Indywall's DHCP server is its LAN address), and it must belong
   to this VM's LAN adapter (its MAC address), so another firewall on the
   same switch is not taken for it. If Indywall's DHCP does not answer
   within 5 minutes, this computer's LAN adapter gets the fixed address
   `.250` in the LAN network (`10.23.5.250`, no gateway) so the GUI is
   still reachable; the script prints how to switch back to DHCP once it
   is enabled on LAN.

If your current network already has a device at `10.23.5.1`, the script
warns about it: until this computer has an address on the LAN switch,
`https://10.23.5.1` reaches that device, not Indywall. Change Indywall's
LAN subnet after installing to keep them apart.

Options
-------

| Parameter | Default | |
|---|---|---|
| `-IsoPath` | (required) | Indywall ISO |
| `-VmName` | `Indywall` | |
| `-VmPath` | Hyper-V default | folder for the VM and its disk |
| `-Cpu`, `-MemoryGB`, `-DiskGB` | 4, 8, 64 | memory is fixed and must be free when the VM starts: without `-MemoryGB` the VM gets 8 GB, or less (down to 4) when less is free; the disk grows as needed |
| `-WanAdapter` | asked | physical adapter for the WAN switch |
| `-ShareWanWithHost` | `$true` | `$false` gives the adapter to the firewall alone; this computer then reaches the internet only through Indywall's LAN |
| `-WanSwitch`, `-LanSwitch` | `Indywall-WAN`, `Indywall-LAN` | existing switches of that name and type are reused |
| `-LanAddress`, `-LanPrefix` | `10.23.5.1`, 24 | the LAN address you will give Indywall: used for the network check before the install and the fixed fallback address. Another value is shown as what to enter at "LAN Address" in the installer. The address the installer actually gave is found after the install either way |
| `-InstallTimeoutMin` | 60 | how long to wait for the installer |
| `-ResultPath` | none | file that gets the web GUI's address when the install is done (used by Indywall-Setup.exe) |

A log of each run is written to `logs\`.

Tests
-----

```powershell
powershell -ExecutionPolicy Bypass -File .\tests\Test-Indywall.ps1
powershell -ExecutionPolicy Bypass -File .\tests\Test-Setup.ps1
```

The first checks the LAN address helpers and how the firewall's address is
picked after the install, the second builds `Indywall-Setup.exe` and checks
its download, signature and options against a local web server, with
Hyper-V stubbed out. Neither needs Hyper-V, elevation or the internet. Run
both before every change (GitHub Actions does for every pull request); a
whole install on a Hyper-V host is the release check.

Removing it
-----------

```powershell
.\Uninstall-Indywall.ps1                  # asks whether to delete the disk; switches stay
.\Uninstall-Indywall.ps1 -RemoveDisk -RemoveSwitches   # everything, no question
```

Delete the disk for a clean reinstall: a disk left behind is reused by the
next install with the same `-VmName`, which then starts the old system
instead of the installer. `-RemoveDisk:$false` keeps it without asking.

Requirements
------------

Windows 10/11 Pro or Windows Server with Hyper-V, an elevated PowerShell
(5.1 or later), a physical network adapter for WAN, 8 GB for the VM plus
memory for Windows, and about 20 GB of disk.

History
-------

This replaces the earlier lab installer (`iwall-development/installer`),
which built three VMs (OPNsense, a MySQL VM and a dashboard VM), seeded an
OPNsense configuration and set it up over SSH. Indywall now ships the
dashboard and the security services in its own image, so none of that is
needed.
