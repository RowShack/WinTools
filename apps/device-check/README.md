# Device Check

Type in a device's IP address, say what kind of device it is, and get a **plain-English verdict on whether a PC can reach and use it**: which ports answer, what is blocked, what is simply switched off, and what to try next. It ships with a **Printer** profile (the print ports, the web page, SNMP status and toner, IPP, discovery) and profiles for domain controllers, mail servers, web servers, network gear, Windows hosts and VoIP phones. Profiles are plain JSON files, so you can make your own.

[![Latest release](https://img.shields.io/github/v/release/RowShack/WinTools?filter=device-check-v*&display_name=tag&label=latest)](https://github.com/RowShack/WinTools/releases/tag/device-check-v0.1.1) &nbsp; **[Download from the release page](https://github.com/RowShack/WinTools/releases/tag/device-check-v0.1.1)**

![device-check screenshot](docs/screenshot.png)
*Verdict for a (demo) printer: what works, what does not matter, and what to fix. Demo data only.*

![device-check screenshot, ports tab](docs/screenshot-2.png)
*Ports tab: every port in the profile, colour-coded, with what it is for and what the result means (demo data).*

## What it checks (Printer profile)

| Check | Why it matters |
|-------|----------------|
| TCP **9100** (RAW / JetDirect) | How the Windows "Standard TCP/IP port" sends jobs. The most common print path. |
| TCP **631** (IPP), **443** (IPPS) | Driverless printing: Windows IPP, AirPrint, Mopria. |
| TCP **515** (LPD / LPR) | Old Unix-style queues. |
| TCP **80 / 443** web page | The admin page. The page title and server header are read, and the certificate checked. |
| UDP **161** SNMP | Status, toner and model name. A wrong community makes Windows show a working printer as **offline**; the app explains this when SNMP does not answer. |
| UDP **5353** mDNS, **3702** WS-Discovery | How "Add a printer" and AirPrint find the device. |
| TCP **445** SMB | Optional, info only. Some MFPs host a file share; most do not, and scan-to-folder is the printer connecting out to your PC (not testable from here). |
| TCP 21 FTP, 23 Telnet | Raise a warning if open (unencrypted management). |

Beyond open/closed it also:

- **pings** the device and shows the **reverse DNS** name (and whether a name resolves);
- reads the printer's **model, status, serial number and toner/drum levels over SNMP** (v2c);
- sends a real **IPP Get-Printer-Attributes** request: model, state ("stopped", "not accepting jobs"), state reasons, the addresses to use, supply levels;
- grabs the **web page title** and checks the **TLS certificate** (expired, self-signed, name mismatch).

The **verdict** groups this into capabilities ("Can receive print jobs", "Standard TCP/IP port printing", "Status and toner reading"...) and sorts the worst first. It tells apart **"refused"** (the device was reached, the service is off: not a firewall problem) from **"no answer"** (a firewall or ACL is dropping it, or the device is off).

## Other profiles

Pick one from the *It is a* list: **Domain controller** (DNS, Kerberos, LDAP/LDAPS, SMB, RPC, Global Catalog, NTP), **Mail server** (SMTP 25/587/465, IMAP, POP3, webmail + certificate), **Web server**, **Switch / firewall / access point** (SSH, web UI, SNMP), **Windows PC / server** (SMB, RDP, RPC, WinRM), **Print server (Windows)** (SMB for `\\server\Queue`, RPC for adding printers and drivers, RDP/WinRM, Internet Printing) and **VoIP phone / PBX** (SIP, web, provisioning). The *About this profile* tab lists every port, what it is for, and what the verdict looks at.

## Your own profiles

Press **Customise profile...** to save an editable copy of the selected profile in `%APPDATA%\DeviceCheck\profiles`, change it, then press **Reload profiles**. A profile is just:

```json
{
  "name": "Camera",
  "description": "IP camera: RTSP stream and web page.",
  "ports": [
    { "proto": "tcp", "port": 554, "name": "RTSP", "purpose": "Live video stream." },
    { "proto": "tcp", "port": 80,  "name": "HTTP", "purpose": "Web page." }
  ],
  "capabilities": [
    { "name": "Video stream", "anyOf": ["tcp/554"], "level": "fail", "missing": "RTSP is not reachable; check the camera and any firewall." }
  ],
  "inspectors": ["ping", "dns", "web"]
}
```

- `capabilities`: works if **any** listed port is open; `level` (`fail`, `warn`, `info`) says how bad it is when none is.
- `risk` on a port (optional text) raises a warning when that port is open.
- `inspectors` (extra checks): `ping`, `dns`, `web`, `tls`, `snmp`, `ipp`.
- A file with the same `name` as a built-in profile replaces it. Broken files are reported and skipped.

## Results

- **Copy report** (full text), **Copy ticket text** (short summary for a helpdesk ticket), **Export CSV** (port table) and **Export text**.
- Every check runs in the background with a **Cancel** button; the window never freezes.
- Command line: `DeviceCheck.exe 192.0.2.50 printer 1500` starts a check straight away (address, part of the profile name, optional timeout in ms).

## Requirements and admin rights

Windows 10 / 11 (or Server 2016+). **Runs as a normal user; no administrator rights are needed.** It makes ordinary outgoing connections, pings and UDP queries, changes nothing on your PC, and nothing is left running or saved (the SNMP community you type is not stored anywhere).

## Safe on printers

- Port 9100 is only **connected to, never written to**: no stray data is sent to the print port.
- The UDP probes are small, standard requests (an SNMP `sysDescr` GET, an mDNS service query, a WS-Discovery probe).
- Scans are one device at a time with a modest number of parallel connections.

## Honest limits

- **UDP cannot tell "open but silent" from "blocked".** Those show as *no reply*, never as a guess. For SNMP the separate SNMP check gives a definite answer.
- Some printers answer mDNS or WS-Discovery only to multicast, so a unicast probe may get no reply even though discovery works on the LAN.
- The IPP and SNMP readings are verified against self-made test agents; vendors differ, so please report anything odd from a real printer (the model and what it showed).
- Closed ports on the **same machine** (127.0.0.1) take about 2 seconds to report "refused" on Windows; raise *Timeout ms* above 2000 when testing against yourself.
- SNMP v2c only for now (no v3). This is a connectivity checker, not a port scanner for ranges: it checks one device at a time.

## Libraries

[Lextm.SharpSnmpLib](https://github.com/lextudio/sharpsnmplib) (MIT licence) for SNMP. Everything else is built into .NET.

## Build

```bash
dotnet test apps/device-check/tests
dotnet publish apps/device-check/gui -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -o dist/device-check
```
