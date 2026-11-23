Indywall Hyper-V installer
==========================

Installs an Indywall firewall as a VM on a Windows Hyper-V host. Indywall
is a single VM: its dashboard, intrusion prevention (Suricata), CrowdSec,
threat feeds and DNS filtering come with the image and set themselves up
at first boot. This script prepares Hyper-V and the VM; the Indywall
installer itself runs in the VM console, where you choose the disk and set
the root password.

```powershell
.\Install-Indywall.ps1 -IsoPath D:\Indywall\images\Indywall_1.0.13.1-dvd-amd64.iso
```

If PowerShell refuses with "is not digitally signed", Windows has marked
the downloaded files as coming from the internet. Unblock them once from
the installer folder (this covers `lib\` too), then run the script again:

```powershell
Get-ChildItem -Recurse | Unblock-File
```

Or bypass the policy for a single run without changing any settings:

```powershell
powershell -ExecutionPolicy Bypass -File .\Install-Indywall.ps1 -IsoPath D:\Indywall\images\Indywall_1.0.13.1-dvd-amd64.iso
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
5. **Waits** until the installer has rebooted into the installed system,
   then ejects the ISO.
6. **Checks** that this computer got a LAN address and that the web GUI
   answers on `https://10.23.5.1`. If Indywall's DHCP does not answer
   within 5 minutes, this computer's LAN adapter gets the fixed address
   `10.23.5.250` (no gateway) so the GUI is still reachable; the script
   prints how to switch back to DHCP once it is enabled on LAN.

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
| `-LanAddress` | `10.23.5.1` | Indywall's LAN address (the installation default since 1.0.11), used for the checks above |
| `-WanSwitch`, `-LanSwitch` | `Indywall-WAN`, `Indywall-LAN` | existing switches of that name and type are reused |
| `-LanAddress` | `10.23.5.1` | Indywall's LAN address (a /24), used for the subnet check, the fallback host address (`.250`) and the GUI check; set it only if you changed Indywall's LAN default |
| `-InstallTimeoutMin` | 60 | how long to wait for the installer |

A log of each run is written to `logs\`.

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
