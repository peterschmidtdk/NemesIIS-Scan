# NemesIIS Scan

**Exposure, patch & reboot check for three IIS flaws from December 2026: NemesIIS (CVE-2026-142748), IIS access bypass (CVE-2026-105519) and iis2bleed (CVE-2026-145705)**

`Invoke-NemesIISScan.ps1` finds out, for one server or every server in Active Directory, whether it can be attacked through three IIS flaws from December 2026:

- **CVE-2026-142748 (NemesIIS)**, fixed by the 2026-12-08 .NET Framework update. Exploited.
- **CVE-2026-105519 (IIS access bypass)**, fixed by the 2026-12-10 out-of-band Windows update. Exploited.
- **CVE-2026-145705 (iis2bleed)**, fixed by the 2026-12-08 Windows cumulative update. RCE chain demonstrated.

For each server and each flaw it checks whether the fix is installed, **which KB installed it** (or which KB is still needed), and whether the fix is active because the server has been restarted. The output is an HTML report that lets you filter and sort servers, plus CSV and JSON exports for further processing.

![NemesIIS Scan report preview](report-preview.png)

*Example report with sample data.*

---

## About the vulnerability

| | |
|---|---|
| **CVE** | [CVE-2026-142748](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748) ("NemesIIS") |
| **Severity** | CVSS 3.1 9.8. Exploited in the wild; in CISA KEV since 2026-12-09, flagged by CISA as used in ransomware campaigns |
| **Fix released** | 2026-12-08 (.NET Framework security update) |
| **Affected** | ASP.NET runtime compilation in .NET Framework 3.5 and 4.6.2 – 4.8.1, hosted on IIS. Windows 10/11 and Windows Server 2016 – 2025. |
| **Not affected** | ASP.NET Core and .NET 5 or later |
| **Attack** | An unauthenticated attacker sends one crafted HTTP request to an ASP.NET application and runs code with the application pool identity. The finder reproduced it on a default IIS + ASP.NET install with the unchanged Default Web Site. |
| **Workaround** | None published. Install the update, then reboot (or at minimum recycle every ASP.NET application pool). |

### CVE-2026-105519 (IIS out-of-band)

| | |
|---|---|
| **CVE** | [CVE-2026-105519](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519) |
| **Severity** | CVSS 3.1 8.1, Microsoft severity Critical. Exploited in the wild; in CISA KEV since 2026-12-10 |
| **Fix released** | 2026-12-10, out-of-band Windows cumulative update ([Microsoft guidance](https://www.microsoft.com/en-us/msrc/blog/2026/12/customer-guidance-for-the-out-of-band-iis-security-update-cve-2026-105519)) |
| **Cause** | Improper resolution of path equivalence in IIS |
| **Attack** | An unauthenticated attacker bypasses application access restrictions with crafted requests. Depending on the app: data exposure, access to protected functions, denial of service or remote code execution. |
| **Condition** | An ASP.NET application using Forms authentication with configuration-based access restrictions |
| **Note** | Separate from the .NET update. You need **both** updates. |
| **Microsoft guidance** | Install promptly, starting with internet-facing IIS servers and systems that host sensitive or business-critical applications, then all remaining affected systems. Install the latest Windows **and** .NET Framework security updates, complete the restarts and verify the installation. An Azure Front Door WAF rule is an interim mitigation only. See [Customer guidance for the out-of-band IIS security update](https://www.microsoft.com/en-us/msrc/blog/2026/12/customer-guidance-for-the-out-of-band-iis-security-update-cve-2026-105519). |

### After patching

Both flaws were exploited before many servers were patched. Microsoft's guidance: if you suspect or detect attacker activity on a server running classic ASP.NET, investigate whether ASP.NET machine keys or other secrets were exposed, and rotate compromised keys using Microsoft-supported guidance. Attackers can use stolen keys to keep access after the update is installed. Rotation can affect authentication and protected application data, so plan it; and rotating keys alone does not remove an attacker, so investigate and remediate the server too.

Microsoft Defender Antivirus detects exploitation as `Exploit:Win32/IISMemLeak.BT`, and Defender for Endpoint has alerts such as *Possible IIS web shell*, *Suspicious IIS worker process behavior* and *IIS worker process loaded suspicious .NET assembly*. Check those in your tenant for any server the scan reports as exposed.

### CVE-2026-145705 (iis2bleed)

| | |
|---|---|
| **CVE** | [CVE-2026-145705](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705) |
| **Severity** | CVSS 3.1 7.5, Microsoft severity Important. Researchers chained it to remote code execution by leaking the ASP.NET machine key. |
| **Fix released** | 2026-12-08, Windows cumulative update. The 2026-12-10 out-of-band update is cumulative and includes it. |
| **Cause** | Out-of-bounds read in the HTTP.sys kernel driver (HTTP/2 and HTTP/3 range responses) |
| **Affected** | Windows Server 2019, 2022, 2025 and supported Windows 10/11. **Server 2016 is not listed.** |

Earlier versions reported on **CVE-2026-145705 ("iis2bleed")**, an HTTP.sys information disclosure flaw fixed in the 2026-12-08 Windows cumulative update.

Background: [Cycode – NemesIIS (CVE-2026-142748)](https://cycode.com/blog/nemesiis-cve-2026-142748/)

---

## What the script checks

For each server the script answers five questions:

| # | Question | How it is answered |
|---|---|---|
| 1 | **Is the server exposed?** | IIS is installed (W3SVC service, InetStp registry or Web-Server feature) **and** classic ASP.NET is enabled (Web-Asp-Net / Web-Asp-Net45 feature, InetStp components, or a `PageHandlerFactory` / `aspnet_isapi.dll` handler in applicationHost.config). |
| 2 | **Which fixes apply?** | **NemesIIS:** the OS build plus the .NET Framework family (3.5, 4.6.2–4.7.2, 4.8, 4.8.1) decide the KB and the fixed `System.Web.dll` build. **CVE-2026-105519:** the OS build decides the out-of-band KB and the fixed OS build revision. |
| 3 | **Are the fixes on disk?** | **NemesIIS:** the file version of every `System.Web.dll` under `Microsoft.NET\Framework*` and in the GAC. **CVE-2026-105519:** the OS build revision (UBR), or the Server 2025 hotpatch. **Versions decide.** KBs are supporting evidence only, because later updates supersede them. |
| 4 | **Is the fix active?** | No pending reboot (CBS, Windows Update, ConfigMgr), last boot **after** the patch install time, and no `w3wp.exe` process started before the patch. |
| 5 | **What could not be checked?** | Every gap goes into a per-server **Manual checks** list. Nothing is assumed. |

### Patch install time vs. last reboot

To prove the server was restarted after patching, the script looks for the exact install time of each required KB in:

1. Windows Update agent history
2. System event log, event 19 (WindowsUpdateClient)
3. Setup event log, event 2 (CBS servicing)
4. CBS package registry (`InstallTimeHigh/Low`)
5. `Get-HotFix` (date only, used as a last resort)

The earliest exact time is compared with `LastBootUpTime`. If only a date is available and it is the same day as the last boot, the restart cannot be proven and the server is reported as **REBOOT REQUIRED**. The report also lists the last five restarts with who or what started them (System event 1074).

### Other checks

- **Forms authentication** in site `web.config` files is flagged as an extra risk marker for CVE-2026-105519 (site root and three levels below).
- **Exchange / SharePoint** servers are flagged as high priority (ASP.NET on .NET Framework).
- **Container hosts** (Docker / containerd) get a manual check: patching the host does not patch .NET Framework inside Windows container images.
- **HTTP.sys / iis2bleed**: a server at or above the CVE-2026-105519 fixed build also has the December Windows fixes, because the out-of-band update is cumulative. Otherwise the check uses `-HttpSysMinUBR` if supplied, or looks for a 2026-12 or later cumulative update in Windows Update history.
- **Static ASP.NET machine keys** in web.config / machine.config are flagged: a leaked static key (NemesIIS, iis2bleed) stays valid after patching.
- **Threat hunt** (optional, `-ThreatHunt`), split into strong signals and leads:
  - **Strong (any hit = INVESTIGATE):** Microsoft Defender detections related to IIS/webshells; `w3wp.exe` starting shells or recon tools (needs Security event 4688 with command line, or Sysmon); IIS native modules loaded from outside the IIS folder.
  - **Leads (manual checks):** requests for 8.3 short names (`~1`) answered 404/206 in the IIS logs (iis2bleed-style; scanners do the same); web files created or changed in the period; ASP.NET event 1309; hits for your own `-HuntPattern`.

---

## Results

Each server gets one action. The report sorts servers by this priority:

| Action | Colour | Meaning |
|---|---|---|
| **INVESTIGATE** | 🔴 | Threat hunt found a strong signal: a Defender detection, `w3wp.exe` starting a shell, or a non-Microsoft IIS module. Triage this before anything else. |
| **PATCH REQUIRED** | 🔴 | A fix the server is exposed to is missing: NemesIIS or CVE-2026-105519 (servers with IIS + classic ASP.NET), or iis2bleed (any server with IIS). |
| **ESCALATE** | 🔴 | IIS + ASP.NET present but no fix is mapped for this OS or .NET version (for example Server 2012 R2, or .NET older than 4.6.2). |
| **REBOOT REQUIRED** | 🟡 | The fix is on disk but not proven active: a reboot is pending, the server hasn't rebooted since the patch, a `w3wp.exe` is older than the patch, or the restart time cannot be proven. |
| **CHECK MANUALLY** | 🟡 | The server was unreachable, or there was not enough data to decide. |
| **NOT EXPOSED - PATCH IN CYCLE** | 🔵 | A fix is missing, but there is no IIS or classic ASP.NET. Patch in the normal cycle. |
| **PATCHED** | 🟢 | IIS present, every fix it is exposed to installed and active (restart proven). |
| **NOT EXPOSED** | 🟢 | No IIS, and all fixes are installed anyway. |

HTTP.sys, container and threat-hunt findings don't change the NemesIIS action. They show in their own columns and in the Manual checks list.

---

## Requirements

| Requirement | Notes |
|---|---|
| Windows PowerShell 5.1 or PowerShell 7 | Run from a Windows machine |
| Local administrator rights on each target | Needed for the registry, CBS, event logs and IIS configuration |
| WinRM (TCP 5985/5986) | Remote targets only. `Enable-PSRemoting` is on by default on Windows Server 2012 and later. |
| RSAT Active Directory module | Only with `-DiscoverADServers` |
| Read access to the domain | Only with `-DiscoverADServers` |

The scan is **read-only**: it changes nothing on the targets.

---

## Usage

```powershell
# 1. Local server only (run in an elevated PowerShell on the server itself)
.\Invoke-NemesIISScan.ps1

# 2. Specific servers
.\Invoke-NemesIISScan.ps1 -ComputerName web01, web02, exch01

# 3. Every enabled Windows Server in AD, 32 in parallel
.\Invoke-NemesIISScan.ps1 -DiscoverADServers -ThrottleLimit 32

# 4. Limit discovery to one OU and run the optional threat hunt
.\Invoke-NemesIISScan.ps1 -DiscoverADServers -SearchBase "OU=Servers,DC=contoso,DC=local" -ThreatHunt -HuntDays 30

# 5. Other credentials and a fixed output folder
.\Invoke-NemesIISScan.ps1 -ComputerName web01 -Credential (Get-Credential) -OutputPath D:\Reports\NemesIIS

# 6. Server list from a file
.\Invoke-NemesIISScan.ps1 -ComputerName (Get-Content .\servers.txt)

# 7. Scheduled task / RMM: no prompt, exit code for alerting
.\Invoke-NemesIISScan.ps1 -DiscoverADServers -RMM -NoPrompt
```

When the script runs with no `-ComputerName` and no `-DiscoverADServers`, it scans only the local server. It says so in the console and at the top of the report. When the scan finishes it asks whether to open the HTML report. Use `-OpenReport` to open it without asking, or `-NoPrompt` to skip the question.

If PowerShell blocks the script because it was downloaded:

```powershell
Unblock-File .\Invoke-NemesIISScan.ps1
```

---

## Parameters

| Parameter | Default | Description |
|---|---|---|
| `-ComputerName` | local computer | One or more servers to scan |
| `-DiscoverADServers` | off | Adds every enabled computer account whose `OperatingSystem` is `Windows Server*` |
| `-SearchBase` | whole domain | OU distinguished name that limits AD discovery |
| `-Credential` | current user | Credentials for WinRM |
| `-OutputPath` | `.\NemesIIS-Scan-yyyyMMdd-HHmm` | Folder for the reports |
| `-ThrottleLimit` | 16 | Number of servers scanned in parallel (1–64) |
| `-ThreatHunt` | off | Runs the log, web-root and event 1309 triage |
| `-HuntDays` | 14 | How many days back the threat hunt looks (1–90) |
| `-HuntPattern` | none | Optional extra regex for the IIS/HTTPERR log search, for IoCs from your own sources. |
| `-ReportView` | IIS | Which servers the report opens with: `IIS` (IIS confirmed), `Exposed` (IIS + ASP.NET confirmed), `Unknown`, or `All`. The reader can switch in the report. |
| `-HttpSysMinUBR` | empty | Optional override: OS build to minimum UBR for the iis2bleed fix, for builds where the table has no fixed build. Example: `@{ 19045 = <UBR> }` |
| `-OpenReport` | off | Opens `Report.html` when done, without asking |
| `-NoPrompt` | off | Never asks to open the report |
| `-RMM` | off | Returns an exit code (see below) and suppresses the prompt |

### Exit codes (`-RMM`)

| Code | Meaning |
|---|---|
| `0` | All servers are PATCHED or NOT EXPOSED |
| `1` | At least one server needs a reboot, a manual check, or patching in the normal cycle |
| `2` | At least one server is INVESTIGATE, PATCH REQUIRED or ESCALATE |

---

## Output

Each run writes a folder with:

| File | Contents |
|---|---|
| `Report.html` | The report on its own, needing no internet connection. Contents: <ul><li>a status headline ("X of Y IIS + ASP.NET servers protected") with a progress bar</li><li>tiles per action that filter the table when clicked</li><li>a server table you can sort and filter</li><li>a Manual checks list</li><li>expandable details per server: DLL versions, patch time vs. boot, restart history, sites and bindings, w3wp processes</li><li>the fix table and the decision logic</li></ul> |
| `Summary.csv` | One row per server, for Excel or Power BI |
| `ManualChecks.csv` | One row per open item, with empty `Owner` and `Resolved` columns for tracking |
| `Details.json` | Every collected field, for automation or for rebuilding the report |

The report prints cleanly and records the script version, author, the computer that ran the scan, and the account that ran it.

---

## Fix matrix: CVE-2026-142748 (.NET Framework, 2026-12-08)

| OS | Build | .NET | KB | Fixed `System.Web.dll` |
|---|---|---|---|---|
| Server 2016 / Win10 1607 | 14393 | 4.8 | KB5137295 | 4.8.4813.0 |
| Server 2016 / Win10 1607 | 14393 | 3.5, 4.6.2–4.7.2 | KB5134786 | 2.0.50727.8990 / 4.7.4152.0 |
| Server 2019 / Win10 1809 | 17763 | 3.5, 4.8 | KB5137289 | 2.0.50727.9077 / 4.8.4813.0 |
| Server 2019 / Win10 1809 | 17763 | 3.5, 4.6.2–4.7.2 | KB5137290 | 2.0.50727.9077 / 4.7.4152.0 |
| Win10 21H2 / 22H2 | 19044 / 19045 | 3.5, 4.8.1 | KB5137285 | 2.0.50727.9192 / 4.8.9366.0 |
| Win10 21H2 / 22H2 | 19044 / 19045 | 3.5, 4.8 | KB5137288 | 2.0.50727.9192 / 4.8.4813.0 |
| Server 2022 | 20348 | 3.5, 4.8.1 | KB5137284 | 2.0.50727.9192 / 4.8.9366.0 |
| Server 2022 | 20348 | 3.5, 4.8 | KB5137287 | 2.0.50727.9192 / 4.8.4813.0 |
| Win11 23H2 | 22631 | 3.5, 4.8.1 | KB5137286 | 2.0.50727.9192 / 4.8.9366.0 |
| Server 2025 / Win11 24H2, 25H2 | 26100 / 26200 | 3.5, 4.8.1 | KB5137282 | 2.0.50727.9192 / 4.8.9366.0 |
| Win11 26H1 | 28000 ¹ | 4.8.1 | KB5137297 | 4.8.9366.0 |
| Win11 26H1 | 28000 ¹ | 3.5 | KB5138063 | 2.0.50727.9192 |
| Win11 26H2 | 26300 ¹ | 3.5, 4.8.1 | KB5137299 | 2.0.50727.9192 / 4.8.10011.0 |

¹ Build number not verified against an official source.

Source: the Cycode write-up, which reflects Microsoft's 2026-12-08 release. **Check the table against [MSRC](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748) before using results as compliance evidence.** The table is the `$Matrix` block at the top of the script and is easy to update.

## Fix matrix: CVE-2026-145705 iis2bleed (Windows cumulative update, 2026-12-08)

| OS | Build | KB | Fixed OS build |
|---|---|---|---|
| Server 2016 / Win10 1607 | 14393 | not listed by Microsoft (not affected) | |
| Server 2019 / Win10 1809 | 17763 | KB5134640 | 17763.9623 |
| Server 2022 | 20348 | KB5133464 | 20348.6016 |
| Server 2025 | 26100 | KB5134635 (hotpatch KB5134633) | 26100.34029 |
| Win11 24H2 / 25H2 / 26H2 | 26100 / 26200 / 26300 | KB5135566 (hotpatch KB5135659) | not published; KB record or CVE-2026-105519 build used |
| Win10 21H2 / 22H2, Win11 26H1 | | see MSRC | CVE-2026-105519 build used |

Any build at or above the CVE-2026-105519 fixed build also passes, because that update is cumulative. Source: Microsoft release notes as listed by Kudelski Security and others. The table is the `$HttpMatrix` block in the script.

## Fix matrix: CVE-2026-105519 (out-of-band Windows update, 2026-12-10)

| OS | Build | KB | Fixed OS build |
|---|---|---|---|
| Server 2016 / Win10 1607 | 14393 | KB5143581 | 14393.9784 |
| Server 2019 / Win10 1809 | 17763 | KB5143582 | 17763.9625 |
| Win10 21H2 / 22H2 | 19044 / 19045 | KB5143583 | 19044.7943 / 19045.7943 |
| Server 2022 | 20348 | KB5143584 | 20348.6019 |
| Server 2025 | 26100 | KB5143580 (hotpatch KB5143588) | 26100.34034 |
| Win11 24H2 / 25H2 / 26H2 | 26100 / 26200 / 26300 | KB5143579 (hotpatch KB5143587) | x.10251 |
| Win11 26H1 | 28000 | KB5143578 | 28000.3782 |

Source: KB numbers from [Microsoft's customer guidance](https://www.microsoft.com/en-us/msrc/blog/2026/12/customer-guidance-for-the-out-of-band-iis-security-update-cve-2026-105519), fixed builds from the CVE record. The table is the `$OobMatrix` block at the top of the script.

Windows Server 2012 R2 and other builds not in the tables are reported as **ESCALATE** (if exposed). Check Microsoft for fix or ESU availability.

---

## Limitations

- **Not a compromise assessment.** The script shows patch and restart state. A server that was exploited before patching is still compromised after it. Use `-ThreatHunt` as triage only.
- **Internet exposure is not determined.** The report lists site bindings. Check them against your firewall and reverse-proxy rules to set priorities.
- **A missing KB does not mean a missing fix.** Superseding updates and installs through WSUS, ConfigMgr or manual MSU may not show the KB. File versions decide.
- **Event logs roll over.** On busy servers the December 2026 install events may already be gone. Windows Update history and the CBS registry are not affected.
- **Containers.** Windows container images must be rebuilt separately: `aspnet` 4.8/4.8.1 tags dated `20261208` or later. For .NET 3.5 images, install the update in the Dockerfile.

---

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `CHECK MANUALLY` with "WinRM cannot complete the operation" | Check DNS, WinRM listener (`winrm quickconfig`), firewall 5985/5986, and local admin rights. Or run the script locally on the server. |
| Many AD servers unreachable | Stale computer accounts. The console shows how many have no logon in the last 60 days. Use `-SearchBase` to narrow the scope. |
| `REBOOT REQUIRED` on a server you know was rebooted | No exact install time was found and the patch and reboot fall on the same day. See *Patch install vs. last boot* under Server details. |
| HTTP.sys shows `Unverified` everywhere | Updates are installed outside Windows Update. Supply `-HttpSysMinUBR` with the December build numbers. |
| Report does not open | Server Core or no browser. Copy `Report.html` to a workstation. |

---

## Version history

| Version | Date | Changes |
|---|---|---|
| 3.4 | 2026-12-11 | All three CVEs validated: iis2bleed (CVE-2026-145705) by OS build with its own column; per CVE the report names the KB that installed the fix or the KB still needed; exposure per flaw (iis2bleed applies to any IIS server); static machine key detection; threat hunt rebuilt. |
| 3.3 | 2026-12-11 | Report: fix columns named by update and CVE (NemesIIS fix / IIS bypass fix), column legend, last boot merged into the Restart column, exploitation status in the header. NemesIIS marked as used in ransomware campaigns (CISA). |
| 3.2 | 2026-12-10 | Adds CVE-2026-105519: OS build check, KB evidence, Forms authentication detection, combined verdict. NemesIIS marked as exploited (CISA KEV). Report view filter. |
| 3.1 | 2026-12-10 | Report redesign: status headline, combined restart column, author and version shown. Exact install time from four sources, plus restart history. PATCHED - VERIFY removed. Local-scan notice and prompt to open the report. |
| 3.0 | 2026-12-10 | Rewrite: file-version patch check, exposure logic, parallel WinRM, manual-check list, HTML/CSV/JSON reports |

---

## References

- [MSRC: CVE-2026-142748 (NemesIIS)](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748)
- [MSRC: CVE-2026-105519](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519)
- [MSRC: CVE-2026-145705 (iis2bleed)](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705)
- [Microsoft: Customer guidance for the out-of-band IIS security update CVE-2026-105519](https://www.microsoft.com/en-us/msrc/blog/2026/12/customer-guidance-for-the-out-of-band-iis-security-update-cve-2026-105519)
- [Cycode: NemesIIS (CVE-2026-142748)](https://cycode.com/blog/nemesiis-cve-2026-142748/)

## Author

**Peter Schmidt** — [msdigest.net](https://msdigest.net)

## Disclaimer

Provided as-is, without warranty. Test in your environment before relying on the results. Always confirm patch requirements against Microsoft's official guidance.
