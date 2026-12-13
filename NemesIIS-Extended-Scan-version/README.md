# NemesIIS Scan

**Exposure, patch & reboot check for three IIS flaws from December 2026: NemesIIS (CVE-2026-142748), IIS access bypass (CVE-2026-105519) and iis2bleed (CVE-2026-145705)**

`Invoke-NemesIISScan.ps1` finds out, for one server or every server in Active Directory, whether it can be attacked through three IIS flaws from December 2026:

- **CVE-2026-142748 (NemesIIS)**, fixed by the 2026-12-08 .NET Framework update. Exploited.
- **CVE-2026-105519 (IIS access bypass)**, fixed by the 2026-12-10 out-of-band Windows update. Exploited.
- **CVE-2026-145705 (iis2bleed)**, fixed by the 2026-12-08 Windows cumulative update. RCE chain demonstrated.

For each server and each flaw it checks whether the fix is installed, **which KB installed it** (or which KB is still needed), and whether the fix is active because the server has been restarted. The output is an HTML report that lets you filter and sort servers, plus CSV and JSON exports for further processing.

Version 8.0 combines two lines of development: v7.2 by Thomas Friis (faster scanning, live report, missing-update export, bounded deep hunt) and v3.4 (all three CVEs validated, "fixed by KB" per CVE, static machine keys, stronger threat hunt). Everything from v7.2 is still opt-in; the three-CVE check is part of the default run.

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

- **Forms authentication** in `web.config` files is flagged as an extra risk marker for CVE-2026-105519 (every virtual directory of every site, three levels deep; single or double quotes).
- **Exchange / SharePoint** servers are flagged as high priority (ASP.NET on .NET Framework).
- **Container hosts** (Docker / containerd) get a manual check: patching the host does not patch .NET Framework inside Windows container images.
- **iis2bleed (CVE-2026-145705)** is checked by OS build against its own fix table. A server at or above the CVE-2026-105519 fixed build also passes, because the out-of-band update is cumulative. For builds where no fixed build is published, the KB record decides; `-HttpSysMinUBR` can supply the build. Server 2016 is not listed by Microsoft and shows as *Not affected*.
- **Static ASP.NET machine keys** in web.config / machine.config are flagged: a leaked static key (NemesIIS, iis2bleed) stays valid after patching. Each key gets a fingerprint (first 16 characters of a SHA-256 hash; the key itself never leaves the server), so the report can show **the same key on several servers**. Encrypted `<machineKey>` sections are listed because they can't be checked.
- **Forms + access rules:** sites with Forms authentication *and* `<authorization>` deny rules match the full CVE-2026-105519 condition and are listed separately.
- **ViewState MAC** switched off machine-wide (`AspNetEnforceViewStateMac = 0`) is flagged: forged ViewState then needs no key at all.
- **App pools running as LocalSystem** are flagged: any of these flaws then gives full control of the server.
- **HTTP/2 and HTTP/3** settings of HTTP.sys are shown. iis2bleed is only reachable over HTTP/2 or HTTP/3, so the researchers' workaround is to switch off `EnableHttp2Tls`, `EnableHttp2Cleartext` and `EnableHttp3`. An IIS server without the fix shows *temporary workaround configured* when all three are 0, or *workaround incomplete* when only some are (the verdict stays PATCH REQUIRED: the workaround buys time, the update fixes it).
- **iis2bleed and servers without IIS:** the bug is in HTTP.sys, which every Windows version has, and the researchers report that other HTTP.sys applications using HTTP/2 or HTTP/3 can be affected too. The published attack is against IIS, so the verdict counts iis2bleed for IIS servers; other servers missing the update show NOT EXPOSED - PATCH IN CYCLE. On servers without IIS the report names other running web services that use HTTP.sys (AD FS, Reporting Services, Power BI Report Server) so you can move them up the patch list.
- **Threat hunt** (optional, `-ThreatHunt`), split into strong signals and leads:
  - **Strong (any hit = INVESTIGATE):** Microsoft Defender detections related to IIS/webshells; `w3wp.exe` starting shells or recon tools (needs Security event 4688 with command line, or Sysmon); IIS native modules that are unsigned or have an invalid signature. Microsoft-signed modules (Exchange, ASP.NET Core module, WSMan) are listed as information; other vendors' modules are leads.
  - **Leads (manual checks):** requests for 8.3 short names (`~1`) answered 404/206 in the IIS logs (iis2bleed-style; scanners do the same); web files changed in the period that are *not* within 2 hours of an update install (those are listed separately, since Exchange, SharePoint and .NET updates rewrite web files); unusual files in Temporary ASP.NET Files; ViewState verification failures (event 1316); IIS configuration changes (`inetpub\history`); services, scheduled tasks, local accounts and local group changes not near an update install; ASP.NET event 1309; hits for your own `-HuntPattern`.
  - Every finding comes with **how to validate it**, and the report has a guide table: common harmless cause, how to check, and what would confirm compromise.
  - **`-DeepHunt`** (opt-in) does the same with limits and a coverage table: streaming log scan, SHA256 of changed web files in all virtual directories, 5-minute time correlation between log hits and process/Defender events, and `Findings.csv` / `Coverage.csv`. Raw request lines are never exported, only hashes.
  - The hunt is triage, not a compromise assessment. See [What the threat hunt can and cannot see](#what-the-threat-hunt-can-and-cannot-see).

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
| **NOT EXPOSED - PATCH IN CYCLE** | 🔵 | A fix is missing, but the server is not exposed to that flaw (no IIS, or IIS without classic ASP.NET). Patch in the normal cycle. |
| **PATCHED - VERIFY BASELINE** | 🔵 | Only with `-Conservative`: patched against the embedded fix tables, which you have not yet validated. Add `-TrustEmbeddedBaselines` once you have. |
| **PATCHED** | 🟢 | IIS present, every fix it is exposed to installed and active (restart proven). |
| **NOT EXPOSED** | 🟢 | No IIS, and all fixes are installed anyway. |

Exposure is decided per flaw: NemesIIS and CVE-2026-105519 count for servers with IIS + classic ASP.NET, iis2bleed for every server with IIS. Container findings and threat-hunt leads don't change the action; they show in the Manual checks list.

---

## Requirements

| Requirement | Notes |
|---|---|
| Windows PowerShell 5.1 or PowerShell 7 | Run from a Windows machine |
| Local administrator rights on each target | Needed for the registry, CBS, event logs and IIS configuration |
| WinRM (TCP 5985/5986) | Remote targets only. `Enable-PSRemoting` is on by default on Windows Server 2012 and later. |
| RSAT Active Directory module | Only with `-DiscoverADServers` or a wildcard in `-ComputerName` |
| Read access to the domain | Only with `-DiscoverADServers` or a wildcard in `-ComputerName` |
| Security event 4688 with command line, or Sysmon | Only for the `w3wp.exe` child process check in the threat hunt |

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

# 8. Large estate, fast: skip dead and stale servers, watch the report fill in
.\Invoke-NemesIISScan.ps1 -DiscoverADServers -Fast -PreCheck -SkipStale -LiveReport -ThrottleLimit 32

# 9. Patch list for the update team (Danish Excel)
.\Invoke-NemesIISScan.ps1 -ComputerName 'web*' -ExportMissing -IncludeRestartNeeded -CsvDelimiter ';'

# 10. Incident triage of the web tier
.\Invoke-NemesIISScan.ps1 -ComputerName web01, web02 -DeepHunt -HuntDays 30 -LiveReport -ThrottleLimit 10
```

When the script runs with no `-ComputerName` and no `-DiscoverADServers`, it scans only the local server. It says so in the console and at the top of the report. When the scan finishes it asks whether to open the HTML report. Use `-OpenReport` to open it without asking, or `-NoPrompt` to skip the question.

If PowerShell blocks the script because it was downloaded:

```powershell
Unblock-File .\Invoke-NemesIISScan.ps1
```

---

## GUI launcher (optional)

`Start-NemesIISScan.ps1` is a window for choosing the scan options. Put it in the same folder as `Invoke-NemesIISScan.ps1` and run it:

```powershell
.\Start-NemesIISScan.ps1
```

![NemesIIS Scan launcher](launcher-preview.png)

*Mockup of the launcher with sample data.*

It doesn't scan anything itself. It builds the command, shows it, and starts the scan script in a new PowerShell window, so you see the progress as usual. Everything it can do, the command line can do too.

- **Presets:** quick local check, all servers in AD, patch list for the update team, incident triage. You can change every option afterwards.
- **The exact command** is always shown. Copy it, or save it as a `.ps1` for a scheduled task (saved scripts create a new report folder on every run).
- **Checks before starting:** server names, numbers, your own log pattern, and the AD module for AD discovery and wildcards. Warnings for a hunt shorter than 30 days and for too many parallel servers with the deep hunt.
- **Test connection** checks the WinRM port on the selected servers without scanning them.
- **Browse** lists the OUs in AD for `-SearchBase` (needs the RSAT Active Directory module).
- **Reports** go to `Documents\NemesIIS-Scan-Reports` by default, so report data stays out of the script and repository folder. "Open last report" opens the newest one.
- Options the scan script version doesn't have are greyed out.
- The last settings are kept in `%APPDATA%\NemesIIS-Scan\launcher.json` on that computer, including server names and OU if you entered them. Credentials are never saved; with "Use other credentials", the scan window asks for them.

The full guide to the launcher is in [`README-Start-NemesIISScan.md`](README-Start-NemesIISScan.md).

Needs Windows PowerShell 5.1 with a desktop (not Server Core). Run it as administrator to scan the local server; it offers to restart itself elevated. Without the launcher, `Show-Command .\Invoke-NemesIISScan.ps1` gives a plain built-in form with every parameter.

---

## Parameters

| Parameter | Default | Description |
|---|---|---|
| `-ComputerName` | local computer | One or more servers to scan. A name with `*` or `?` is looked up in AD, for example `'web*'` |
| `-DiscoverADServers` | off | Adds every enabled computer account whose `OperatingSystem` is `Windows Server*` |
| `-SearchBase` | whole domain | OU distinguished name that limits AD discovery |
| `-Credential` | current user | Credentials for WinRM |
| `-OutputPath` | `.\NemesIIS-Scan-yyyyMMdd-HHmm` | Folder for the reports |
| `-ThrottleLimit` | 16 | Number of servers scanned in parallel (1–64) |
| `-ThreatHunt` | off | Quick threat hunt (strong signals and leads, see above) |
| `-HuntDays` | 14 | How far back the hunt looks (1–90). 14 days reaches back past the NemesIIS report (2 December) but not iis2bleed (21 November); after a shorter hunt the script suggests a second run with 30 days and prints the command |
| `-DeepHunt` | off | Bounded deep hunt with coverage table (implies `-ThreatHunt`). Limits: `-MaxLogFiles` 500, `-MaxLogMB` 100, `-MaxWebFiles` 1000. Same strong-signal rules as `-ThreatHunt`, plus hashes, time correlation and coverage |
| `-MaxEvents` | 20000 | Both hunts: newest events read per event log query; a capped read is reported |
| `-HuntPattern` | none | Optional extra regex for the IIS/HTTPERR log search, for IoCs from your own sources. |
| `-ReportView` | IIS | Which servers the report opens with: `IIS` (IIS confirmed), `Exposed` (IIS + ASP.NET confirmed), `Unknown`, or `All`. The reader can switch in the report. |
| `-HttpSysMinUBR` | empty | Optional override: OS build to minimum UBR for the iis2bleed fix, for builds where the table has no fixed build. Example: `@{ '19045' = <UBR> }`. Build 26100 must say `'26100-Server'` or `'26100-Client'` |
| `-Fast` | off | Speed: light scan for servers without IIS + ASP.NET, newest-first WU history, lazy CBS/Get-HotFix lookups |
| `-UseSSL` | off | WinRM over HTTPS (port 5986). The server names must match the certificates |
| `-Port` | 5985 / 5986 | WinRM port, when it differs from the default |
| `-RemoteBatchTimeoutSec` | 0 = automatic | Deadline for all remote servers, including queued ones. Automatic: 16 minutes per batch of `-ThrottleLimit` servers, at least 1 hour. Servers not done by then show CHECK MANUALLY |
| `-PreCheck` | off | Parallel TCP test of the WinRM port first (5985, or 5986 with `-UseSSL`, or `-Port`); dead servers go straight to CHECK MANUALLY (`-PreCheckTimeoutSec`, default 3) |
| `-SkipStale` | off | Skips AD computers with no logon in `-StaleDays` days (default 60) |
| `-LiveReport` | off | Writes and refreshes the report while the scan runs (`-LiveInterval`, default 15 s) |
| `-ExportMissing` | off | Writes `Missing-Updates.csv` (one row per server and missing update, with priority) and `Missing-Servers.txt`. `-MissingScope All\|Exposed`, `-IncludeRestartNeeded` |
| `-FullExport` | off | Writes `Full-Results.csv` and one CSV per detail table under `Full\` |
| `-CsvDelimiter` | `,` | `,` or `;` for every CSV (use `;` for Excel with Danish regional settings) |
| `-Conservative` | off | Reports PATCHED - VERIFY BASELINE until you add `-TrustEmbeddedBaselines` |
| `-OpenReport` | off | Opens `Report.html` when done, without asking |
| `-NoPrompt` | off | Never asks to open the report |
| `-RMM` | off | Returns an exit code (see below) and suppresses the prompt |

### Exit codes (`-RMM`)

| Code | Meaning |
|---|---|
| `0` | All servers are PATCHED or NOT EXPOSED |
| `1` | At least one server needs a reboot, a manual check, or patching in the normal cycle |
| `2` | At least one server is INVESTIGATE, PATCH REQUIRED or ESCALATE |

With `-RMM -DeepHunt`, an incomplete hunt gives at least exit code 1 (8.0.1 and later).

---

## Output

Each run writes a folder with:

| File | Contents |
|---|---|
| `Report.html` | The report on its own, needing no internet connection. Contents: <ul><li>a status headline ("X of Y servers with IIS protected against every IIS flaw they are exposed to") with a bar that also shows servers that could not be assessed</li><li>tiles per action that filter the table when clicked</li><li>a server table you can sort and filter</li><li>a Manual checks list</li><li>expandable details per server: DLL versions, patch time vs. boot, restart history, sites and bindings, w3wp processes</li><li>the fix table and the decision logic</li></ul> |
| `Summary.csv` | One row per server, for Excel or Power BI |
| `ManualChecks.csv` | One row per open item, with empty `Owner` and `Resolved` columns for tracking |
| `Details.json` | Every collected field, for automation or for rebuilding the report |
| `Missing-Updates.csv`, `Missing-Servers.txt` | With `-ExportMissing`: one row per server and missing update (NemesIIS, CVE-2026-105519, iis2bleed; the last two share one row when the same Windows update fixes both) with KB, required version and priority (1 = IIS + ASP.NET, 2 = IIS only, 3 = no IIS) |
| `AssessmentRequired.csv` | With `-ExportMissing`: servers that could not be fully assessed and may therefore be missing from `Missing-Updates.csv`, with the reason |
| `Findings.csv`, `Coverage.csv` | With `-DeepHunt`: hunt findings (HIGH / LEAD, hashes only) and what could and could not be searched |
| `Full-Results.csv`, `Full\*.csv` | With `-FullExport`: every property of every server, one CSV per detail table |
| `Live\*.json`, `Live-Summary.csv` | With `-LiveReport`: results as they arrive |
| `KQL\*.kql` | Copy of the Defender advanced hunting queries (when the `KQL` folder is next to the script) |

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

- **Hotpatched servers and builds without a published iis2bleed fixed build show UNKNOWN** (CHECK MANUALLY) when only the KB record shows the fix: a hotpatch record doesn't prove the patch is active, and a KB record without a known build can't be checked. Confirm with the build in `winver` or the Windows Update history.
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
| iis2bleed shows `Unknown` | No fixed build is published for that OS in the table and the KB record was not found. Supply `-HttpSysMinUBR` with the December build numbers. |
| Large AD scan is slow | Use `-Fast -PreCheck -SkipStale`, and raise `-ThrottleLimit` to about 32 (8–12 with `-DeepHunt`). |
| CSV columns merge in Excel | Use `-CsvDelimiter ';'`. |
| Report does not open | Server Core or no browser. Copy `Report.html` to a workstation. |

---

## What changed from 7.2 to 8.x

For upgrade notes and a version-by-version list, see [`README-7.2-to-8.1.6.md`](README-7.2-to-8.1.6.md).

Version 7.2 by Thomas Friis is the base of 8.x. Everything in 7.2 is still there and still opt-in: `-Fast`, `-PreCheck`, `-SkipStale`, `-LiveReport`, `-DeepHunt`, `-Conservative`, `-FullExport`, `-ExportMissing` and `-CsvDelimiter`. This section lists what 8.x (up to 8.1.6) changed or added on top.

**Default verdict and patch checks**

- iis2bleed (CVE-2026-145705) is checked against its own table of fixed Windows builds and counts in the default verdict for every server with IIS. The 7.2 guess ("likely patched / likely missing") is gone. This is why the major version changed: an IIS server missing the 8 December Windows update now gets PATCH REQUIRED, where 7.2 said PATCHED.
- Exposure is decided per flaw: NemesIIS and CVE-2026-105519 need IIS with classic ASP.NET, iis2bleed needs only IIS.
- Servers without IIS that are missing the iis2bleed fix show NOT EXPOSED - PATCH IN CYCLE.
- A Windows fix shown by the OS build counts as active even if another update has a reboot pending (fewer false REBOOT REQUIRED).
- An unreadable System.Web.dll gives UNKNOWN instead of FIXED.
- When the out-of-band update waits for a restart, iis2bleed also shows restart pending, since that update includes the fix.
- Hotpatches, and iis2bleed KB records for builds without a known fixed build, give UNKNOWN rather than an unproven FIXED.

**Fixed by KB**

- For each CVE the report says which KB installed the fix ("by KB...") or which one is needed ("needs KB..."). The same is in Summary.csv.
- `Missing-Updates.csv` has iis2bleed rows, and merges them with the CVE-2026-105519 rows when one Windows update fixes both.
- `AssessmentRequired.csv` lists servers that couldn't be fully assessed.

**New configuration checks**

- Forms authentication with access-deny rules on the same site (the exact CVE-2026-105519 condition).
- Static ASP.NET machine keys, a fingerprint of each, and the same key used on several servers; encrypted key sections are listed.
- ViewState protection switched off machine-wide in the registry.
- App pools running as LocalSystem.
- HTTP/2 and HTTP/3 settings, with detection of the iis2bleed workaround (all three switched off) or an incomplete one.
- On servers without IIS: other web services using HTTP.sys (AD FS, Reporting Services, Power BI Report Server), named in a note.

**Threat hunt**

- Strong signals (INVESTIGATE):
  - Defender detections related to IIS, webshells or backdoors
  - `w3wp.exe` starting shells or recon tools
  - unsigned or invalid IIS modules
- Changed from 7.2: log-pattern hits alone no longer give INVESTIGATE, and other Defender detections are LEAD.
- IIS modules are judged by signature. Microsoft-signed modules (Exchange, ASP.NET Core, WSMan) are information only.
- New leads:
  - Temporary ASP.NET Files
  - ViewState verification failures (event 1316)
  - IIS configuration changes
  - services, scheduled tasks and accounts
  - third-party managed modules
- Changed web files within 2 hours of an update install are kept apart from unexplained changes (Exchange/SharePoint/.NET updates rewrite web files).
- The unsourced 7.2 log patterns are replaced by a built-in iis2bleed-style pattern; `-HuntPattern` adds your own.
- `-DeepHunt` uses the same rules as the quick hunt, plus hashes, time correlation and coverage. It reads 20,000 events instead of 2,000, and keeps HIGH findings when its cap is hit.
- A hunt shorter than 30 days prints the command for a second run with 30 days.

**Report**

- Three fix columns: NemesIIS, IIS bypass and iis2bleed.
- The headline counts servers with IIS and says "protected against every IIS flaw they are exposed to".
- A "How to validate" guide per finding type, with what to check and what would confirm a compromise.
- A Defender section covering the KQL files, the licences needed and what to confirm in the tenant.
- A `KQL` folder with 9 Defender advanced hunting queries, copied into the report folder.

**Running and stability**

- `-UseSSL` and `-Port` for WinRM, and `-PreCheck` tests the port actually used.
- An automatic deadline for all remote servers (`-RemoteBatchTimeoutSec`).
- Scan errors show the script line, and script errors are no longer labelled as connection problems.
- Fixed the Windows PowerShell 5.1 error ("Argument types do not match") that failed every server in 8.1 to 8.1.3.
- Smaller fixes:
  - an invalid `-HuntPattern` stops the run with a clear error
  - `-RMM` exit code with an incomplete deep hunt, and exit 1 when nothing was scanned
  - hunt columns in Summary.csv with `-ThreatHunt` too
  - unique report folder name with seconds

**Kept as in 7.2**

- `PATCHED - VERIFY BASELINE` only with `-Conservative`.
- `-Fast` skips the slow Windows feature query on all servers.
- The install time is the earliest exact record.
- A newer .NET update counts for the restart check.

---

## Version history

| Version | Date | Changes |
|---|---|---|
| 8.1.6 | 2026-12-12 | Review of 8.1.5: its improvements kept (see 8.1.5), five changes that gave wrong results reverted, `PATCHED - VERIFY BASELINE` back to opt-in with `-Conservative`, iis2bleed verdict IIS-only again. New: iis2bleed workaround detection, other HTTP.sys services named on servers without IIS, automatic remote deadline. |
| 8.1.5 | 2026-12-12 | Forms + access rules must be on the same site; an unreadable System.Web.dll gives UNKNOWN; the deep hunt keeps HIGH findings when its cap is hit and counts totals; `-UseSSL` and `-Port`; overall remote deadline; validated `-HttpSysMinUBR`; `AssessmentRequired.csv`; report folder name with seconds; `-RMM` exit 1 when nothing was scanned; hotpatch evidence and iis2bleed KB records without a known fixed build give UNKNOWN. |
| 8.1.4 | 2026-12-12 | Fix: every server failed with "Argument types do not match" (managed module list, Windows PowerShell 5.1). Script errors are no longer reported as connection problems. |
| 8.1.3 | 2026-12-12 | Scan errors now show the script line where they happened. |
| 8.1.2 | 2026-12-12 | `-DeepHunt` is now the quick hunt plus more: same list of shells and recon tools for `w3wp.exe` child processes, same Defender rule (IIS/web shell/backdoor detections HIGH, other detections LEAD instead of HIGH), `-MaxEvents` 20000 by default for both hunts (was 2000 for `-DeepHunt`), faster event filtering. |
| 8.1.1 | 2026-12-11 | After a hunt shorter than 30 days, the console and the report recommend a second run with `-HuntDays 30` and show the exact command (same switches; only the IIS servers when there are 50 or fewer). |
| 8.1 | 2026-12-11 | New hardening checks (Forms + access rules, ViewState MAC, machine key fingerprints and keys shared across servers, encrypted keys, LocalSystem app pools, HTTP/2/3). Hunt: IIS modules judged by signature (fixes false INVESTIGATE for Exchange and ASP.NET Core modules), web files changed during update installs kept apart, Temporary ASP.NET Files, event 1316, IIS config history, services/tasks/accounts. Report: "How to validate" guide and Defender guide. New `KQL` folder with Defender advanced hunting queries. |
| 8.0.2 | 2026-12-11 | A Windows fix that the OS build shows as installed counts as active even when another update has a reboot pending (fewer false REBOOT REQUIRED); `Missing-Updates.csv` merges the CVE-2026-105519 and iis2bleed rows when the same Windows update fixes both; clearer headline; faster process-event check in the quick hunt. |
| 8.0.1 | 2026-12-11 | Review fixes: `-RMM -DeepHunt` gives exit code 1 for an incomplete hunt without needing `-Conservative`; hunt columns in Summary.csv also with `-ThreatHunt`; quick hunt checks web files in every virtual directory; an invalid `-HuntPattern` stops the run with a clear error; a capped 4688/Sysmon read is reported; faster Defender lookup; each web.config read once; `-Fast` skips the iis2bleed KB lookup when the OS build decides; newer Windows update titles recognised in "fixed by". |
| 8.0 | 2026-12-11 | Merge of v7.2 and v3.4. v7.2 base (speed options, live report, missing-update export, full export, deep hunt, wildcard targets, fixes). From v3.4: iis2bleed validated by OS build and counted in the default verdict for every IIS server; "fixed by / needs KB" per CVE in the report, CSV and `Missing-Updates.csv` (iis2bleed rows added); static machine key detection; quick hunt adds Defender and `w3wp.exe` child processes; IIS native module check in both hunts; built-in iis2bleed-style log pattern replaces the unsourced default patterns; log hits are leads and no longer give INVESTIGATE on their own. |
| 7.0–7.2 | 2026-12-11 | By Thomas Friis, based on 3.3: `-Fast`, `-PreCheck`, `-SkipStale`, wildcard `-ComputerName`, `-LiveReport`, `-DeepHunt`, `-Conservative`, `-FullExport`, `-CsvDelimiter`, `-ExportMissing`. Fixes: Forms detection with single quotes and in all virtual directories, unknown OS build no longer reported as vulnerable, a locked log file no longer stops the hunt, status bar under non-English number formats. |
| 3.4 | 2026-12-11 | All three CVEs validated: iis2bleed (CVE-2026-145705) by OS build with its own column; per CVE the report names the KB that installed the fix or the KB still needed; exposure per flaw (iis2bleed applies to any IIS server); static machine key detection; threat hunt rebuilt. |
| 3.3 | 2026-12-11 | Report: fix columns named by update and CVE (NemesIIS fix / IIS bypass fix), column legend, last boot merged into the Restart column, exploitation status in the header. NemesIIS marked as used in ransomware campaigns (CISA). |
| 3.2 | 2026-12-10 | Adds CVE-2026-105519: OS build check, KB evidence, Forms authentication detection, combined verdict. NemesIIS marked as exploited (CISA KEV). Report view filter. |
| 3.1 | 2026-12-10 | Report redesign: status headline, combined restart column, author and version shown. Exact install time from four sources, plus restart history. PATCHED - VERIFY removed. Local-scan notice and prompt to open the report. |
| 3.0 | 2026-12-10 | Rewrite: file-version patch check, exposure logic, parallel WinRM, manual-check list, HTML/CSV/JSON reports |

---

## Defender for Endpoint hunting queries (KQL)

The `KQL` folder holds advanced hunting queries for the same flaws. They search 30 days of Defender for Endpoint data for every onboarded server, which an attacker on the server can't clean up. The script copies the folder into each report folder, and the report links to them.

| File | Finds |
|---|---|
| `00-Prerequisites-Onboarding.kql` | Onboarded servers, sensor health, internet-facing, runs IIS. **Run first.** |
| `01-W3wp-ChildProcesses.kql` | Shells and recon tools started by `w3wp.exe` |
| `02-WebShell-FileWrites.kql` | Script files written into web folders, flagged when `w3wp.exe` wrote them |
| `03-TempAspNetFiles.kql` | Unusual files in Temporary ASP.NET Files |
| `04-IIS-Alerts.kql` | Defender alerts for IIS web shells, IIS worker behaviour, IISMemLeak, publicly disclosed machine keys |
| `05-W3wp-NetworkAndLsass.kql` | `w3wp.exe` connecting to the internet or opening LSASS |
| `06-Config-Changes.kql` | Changes to web.config, machine.config, applicationHost.config |
| `07-Persistence-IISServers.kql` | New services, tasks and local accounts on IIS servers |
| `08-Vulnerable-Devices-TVM.kql` | What Defender Vulnerability Management lists for the three CVEs |

Run them in the Defender portal under **Investigation & response > Hunting > Advanced hunting**.

**Licences:**
- Servers need **Microsoft Defender for Servers Plan 1 or Plan 2** (Defender for Cloud, also for on-premises servers through Azure Arc) or **Defender for Endpoint for Servers**. Microsoft documents that Defender for Servers includes the Defender for Endpoint Plan 2 capabilities for the server.
- The Defender for Endpoint Plan 2 licences in Microsoft 365 E5 cover user devices, not servers.
- Defender for Endpoint Plan 1, Microsoft 365 E3 and Defender for Business don't include advanced hunting over endpoint events.
- Query 08 uses the Defender Vulnerability Management tables (core vulnerability management is included in Defender for Endpoint Plan 2 and Defender for Servers). They can only be queried in Defender advanced hunting, not in Microsoft Sentinel.

**Confirm in the tenant before trusting a clean result:**
- Every IIS server shows in query 00 as onboarded, sensor health *Active*, seen today.
- Microsoft Defender Antivirus runs in **active** mode on the IIS servers. In passive mode there are no antivirus detections and no "Publicly disclosed ASP.NET machine key" alert.
- Your account can run advanced hunting, and its device groups include the servers (Defender unified RBAC security data read, or the Entra role Security Reader).
- The data reaches back before 2026-12-08: advanced hunting keeps 30 days, so older activity needs Sentinel or another SIEM.
- Recommended: tamper protection on, and the attack surface reduction rule **Block Webshell creation for Servers** enabled.

The queries haven't been run against a tenant yet. Check each one returns results without errors in your environment before relying on an empty result.

---

## What the threat hunt can and cannot see

The hunt looks for **traces of a successful attack**, not for the exploit itself. Microsoft and the researchers have not published request patterns for NemesIIS or CVE-2026-105519, and a path-equivalence request for CVE-2026-105519 can look like normal traffic. What the hunt does catch is what attackers usually do next: a web shell file, `w3wp.exe` starting `cmd` or `powershell`, a malicious IIS module, or a Defender detection.

It will miss activity that stays in memory, attacks that happened before the log retention period, servers where logs are off or 4688/Sysmon is not collected, and attackers who clean up. A clean result is not proof that the server was not compromised. For servers that were reachable from the internet before they were patched, use Microsoft Defender for Endpoint (or your EDR) and Microsoft's own detections (`Exploit:Win32/IISMemLeak.BT` and the MDE alerts for IIS web shells and suspicious IIS worker behaviour).

---

## References

- [MSRC: CVE-2026-142748 (NemesIIS)](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748)
- [MSRC: CVE-2026-105519](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519)
- [MSRC: CVE-2026-145705 (iis2bleed)](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705)
- [Microsoft: Customer guidance for the out-of-band IIS security update CVE-2026-105519](https://www.microsoft.com/en-us/msrc/blog/2026/12/customer-guidance-for-the-out-of-band-iis-security-update-cve-2026-105519)
- [Cycode: NemesIIS (CVE-2026-142748)](https://cycode.com/blog/nemesiis-cve-2026-142748/)

## Author

**Peter Schmidt**, [msdigest.net](https://msdigest.net)

Version 7.x improvements by **Thomas Friis**.

## Disclaimer

Provided as-is, without warranty. Test in your environment before relying on the results. Always confirm patch requirements against Microsoft's official guidance.
