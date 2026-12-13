# NemesIIS Scan v8.1.6

Archived version, 2026-12-12. Review of 8.1.5: improvements kept, wrong-result changes reverted; iis2bleed workaround detection; automatic remote deadline.

This README is generated from the built-in help of the script in this folder, so it matches this version exactly. The same text is shown by `Get-Help .\Invoke-NemesIISScan.ps1 -Full`. For the current version, use the script and README in the main folder.

## Requirements

- Windows PowerShell 5.1, run as administrator.
- Local administrator on the servers you scan; WinRM (TCP 5985) for remote servers.
- RSAT Active Directory module only for `-DiscoverADServers` or a wildcard in `-ComputerName`.

## Overview

```text
NemesIIS Scan v8 - exposure, patch & reboot check for three IIS flaws from December 2026:
NemesIIS (CVE-2026-142748), IIS access bypass (CVE-2026-105519) and iis2bleed (CVE-2026-145705).

DEFAULT RUN (no switches) = the v3.3 checks plus the v3.4 additions:
  * iis2bleed is validated by OS build (fix table) and counts in the verdict for EVERY server with IIS
    (NemesIIS and CVE-2026-105519 still need IIS + classic ASP.NET)
  * per CVE the report names the KB that installed the fix ("by KB...") or the KB still needed ("needs KB...")
  * static ASP.NET machine keys are flagged (a leaked static key stays valid after patching)
This changes the verdict compared with v3.3/v7.x for IIS servers that miss the 2026-12-08 Windows update.
Everything below is an OPT-IN switch.

TARGETS
  -ComputerName web01,web02          Names, and/or patterns resolved in Active Directory: -ComputerName '*-dp0*','WEB-??'
  -DiscoverADServers [-SearchBase]   All enabled Windows Servers in AD (or in the OU given by -SearchBase)

SPEED
  -Fast             Same verdicts for exposed servers, much shorter scan time:
                      * servers WITHOUT IIS+ASP.NET get a "lite" scan: only System.Web.dll versions + OS build
                        (install-time, restart, w3wp, Forms and restart-history evidence are skipped - they only change
                        the verdict of EXPOSED servers; a lite server in the report is marked in its details)
                      * Get-WindowsFeature is not called (W3SVC service + InetStp registry decide)
                      * Windows Update history and event logs are read only back to 45 days before the fix shipped
                      * Get-HotFix (WMI) and the CBS package registry are read only if no exact install time was found
                      * remote jobs start before the local scan; sessions use -NoMachineProfile; adds ScanSeconds
                        to Summary.csv so slow servers can be found
  -PreCheck         Tests TCP 5985/5986 on all targets at once BEFORE scanning (-PreCheckTimeoutSec, default 3).
                    Dead/unreachable servers are reported as CHECK MANUALLY immediately and do not block a throttle
                    slot for 30+ seconds. Assumes default WinRM ports.
  -SkipStale        With -DiscoverADServers: do not scan AD accounts without logon for -StaleDays (default 60).
  -ThrottleLimit n  Parallel servers (default 16; about 32 for a normal scan, 8-12 with -DeepHunt).

DEPTH (threat hunting: leads for triage, never proof of compromise or of a clean server)
  -ThreatHunt       Quick hunt. Strong signals (= INVESTIGATE): Defender detections related to IIS/webshells,
                    w3wp.exe starting shells (Security 4688 / Sysmon 1), IIS native modules outside the IIS folder.
                    Leads (manual checks): iis2bleed-style log lines (8.3 short name ~1 with 404/206), recently
                    changed web files, ASP.NET event 1309, -HuntPattern hits.
  -DeepHunt         Bounded v4-style hunt (implies -ThreatHunt): block-wise fast log scan with limits, w3wp.exe child
                    processes (Sysmon 1 / Security 4688), local Defender detections, IIS native modules, SHA256 of
                    recent web files in all virtual directories, time correlation, coverage table, Findings.csv +
                    Coverage.csv.
                    Limits: -MaxLogFiles -MaxLogMB -MaxWebFiles; -MaxEvents applies to both hunts.

REPORTING
  -FullExport       At the end, dump EVERY result as CSV: Full-Results.csv (one row per server, all properties) plus
                    Full\*.csv with one row per item (System.Web.dll files, KB evidence, sites, app pools, w3wp, restarts,
                    hunt hits/files/findings/coverage, manual checks, notes).
  -ExportMissing    At the end, write Missing-Updates.csv: one row per server and MISSING update (the .NET update for
                    CVE-2026-142748 and/or the Windows out-of-band update for CVE-2026-105519) with KB, current and
                    required version/build, exposure and priority (1 = IIS + ASP.NET, 2 = IIS only, 3 = no IIS), plus
                    Missing-Servers.txt (one server per line, usable as a patch list or for a re-scan).
                    -MissingScope Exposed limits it to servers with IIS + ASP.NET. -IncludeRestartNeeded also lists
                    exposed servers where the update is installed but a restart is still needed. Servers that could not
                    be assessed are not listed (see Manual checks).
  -CsvDelimiter ;   Delimiter of ALL CSV files (default ','; use ';' so Excel with Danish regional settings splits columns).
  -LiveReport       Reports while the scan runs: Live\<server>.json + Live-Summary.csv per finished server and a
                    Report.html that refreshes itself (-LiveInterval seconds).
  -ReportView / -OpenReport / -NoPrompt   Report view, open the report, or never ask.

VERDICT STRICTNESS
  -Conservative     Never claims PATCHED on the provisional embedded thresholds: shows 'PATCHED - VERIFY BASELINE'
                    until you validated them with MSRC and add -TrustEmbeddedBaselines.
  -RMM              Exit code 2 = INVESTIGATE / PATCH REQUIRED / ESCALATE, 1 = anything else not PATCHED / NOT EXPOSED,
                    0 = all clear.

TYPICAL COMBINATIONS
  Daily fleet scan, fast:       -DiscoverADServers -SkipStale -PreCheck -Fast -ThrottleLimit 32
  Incident triage of web tier:  -ComputerName web01,web02 -DeepHunt -LiveReport -ThrottleLimit 10
  Scheduled RMM check:          -DiscoverADServers -Fast -PreCheck -Conservative -RMM
```

## Description

```text
For each target the scan answers five questions and writes an HTML, CSV and JSON report:

  1. Exposed?        IIS installed/running AND classic ASP.NET (.NET Framework) enabled.
  2. Which fix?      CVE-2026-142748: OS build + .NET family -> KB and fixed System.Web.dll build.
                     CVE-2026-105519: OS build -> out-of-band KB and fixed OS build revision (UBR).
  3. Fix on disk?    System.Web.dll file versions and the OS build revision. These are the
                     authoritative checks and also recognise later updates that supersede the KBs.
  4. Fix in memory?  Last boot vs. patch install time, pending-reboot signals, w3wp start times.
  5. Gaps?           Anything that could not be determined goes into a per-server
                     "manual checks" list instead of being guessed.

Exposure differs per flaw: NemesIIS and CVE-2026-105519 need IIS + classic ASP.NET, iis2bleed
(CVE-2026-145705, HTTP.sys) needs IIS. A server is PATCHED only when every fix it is exposed to is
installed and active. Forms authentication (the condition for CVE-2026-105519) and static ASP.NET
machine keys are detected in web.config / machine.config as extra risk markers.
```

## Examples

```powershell
.\Invoke-NemesIISScan.ps1

.\Invoke-NemesIISScan.ps1 -DiscoverADServers -ThrottleLimit 32 -ThreatHunt

.\Invoke-NemesIISScan.ps1 -ComputerName web01,web02 -Credential (Get-Credential) -OutputPath D:\Reports

# Same as v3.3 plus the bounded v4-style hunt, live progress files and a report that refreshes during the scan
.\Invoke-NemesIISScan.ps1 -DiscoverADServers -DeepHunt -LiveReport -OpenReport

# Never claim PATCHED on provisional thresholds; exit code for an RMM tool
.\Invoke-NemesIISScan.ps1 -ComputerName web01,web02 -Conservative -RMM

# Fast fleet scan: skip stale AD accounts, test connectivity first, lite scan of non-IIS servers
.\Invoke-NemesIISScan.ps1 -DiscoverADServers -SkipStale -PreCheck -Fast -ThrottleLimit 32

```

## Parameters

| Parameter | Description |
|---|---|
| `-ComputerName` | Targets. Defaults to the local computer. Plain names are used as given. A name with * or ? is a PATTERN, e.g. '*-dp0*' or 'WEB-??', and is resolved against Active Directory (needs the ActiveDirectory module): enabled computer accounts with OperatingSystem 'Windows Server*' whose Name or DNSHostName matches. -SearchBase limits the search and -SkipStale/-StaleDays apply. Plain names and patterns can be mixed. A pattern that matches nothing is reported; if nothing matches at all the script stops instead of scanning the local server. |
| `-DiscoverADServers` | Adds all enabled computer accounts with OperatingSystem "Windows Server*" (needs RSAT AD module). |
| `-SearchBase` | Optional OU distinguished name to limit AD discovery. |
| `-ThrottleLimit` | Parallel WinRM sessions (default 16). |
| `-ThreatHunt` | Optional triage, see TARGETS/DEPTH above. Strong signals give INVESTIGATE; log hits and changed files are leads. |
| `-HuntPattern` | Optional extra regex for the IIS/HTTPERR log search (your own IoCs). Always combined with the built-in iis2bleed-style pattern (8.3 short name ~1 answered 404/206). No public request IoCs exist for NemesIIS or CVE-2026-105519, so log hits are leads, never proof. |
| `-HttpSysMinUBR` | Optional hashtable of OS build -> minimum UBR of the December 2026 cumulative update (iis2bleed), for example @{ '17763' = 9623; '26100-Server' = 34029 }. Build 26100 must say -Server or -Client. Overrides the built-in table. |
| `-ReportView` | Which servers the HTML report shows when opened: IIS (default: IIS confirmed installed), Exposed (IIS + classic ASP.NET confirmed), Unknown (IIS or exposure could not be determined) or All. The reader can switch views in the report; the CSV and JSON exports always contain every server. |
| `-DeepHunt` | OPT-IN (implies -ThreatHunt). Bounded, read-only hunt taken from the v4 assessment: fast streaming log scan with limits, w3wp.exe child processes (Sysmon 1 / Security 4688), local Defender detections, IIS native modules outside the IIS folder, ASP.NET 1309, SHA256 of recently changed web files in ALL virtual directories, time correlation, a coverage table and Findings.csv / Coverage.csv. Raw request lines are never exported (hash only). A clean result is not proof of no compromise. Without -DeepHunt, -ThreatHunt runs the quick hunt (see -ThreatHunt). |
| `-MaxLogFiles` | -DeepHunt only. Maximum number of log files scanned per server (default 500). |
| `-MaxLogMB` | -DeepHunt only. Maximum MB read per log file (default 100). Larger files are scanned up to the limit and marked LIMITED. |
| `-MaxWebFiles` | -DeepHunt only. Maximum recently changed web files listed/hashed per server (default 1000). |
| `-MaxEvents` | Both hunts. Maximum events read per event query, newest first (default 20000). Busy servers can roll their Security log faster; a capped read is reported (LIMITED / hunt note). |
| `-Conservative` | OPT-IN. Never claims PATCHED on the embedded (provisional) baselines alone: a fully patched and restarted server is reported as 'PATCHED - VERIFY BASELINE' until you validate the thresholds with MSRC and add -TrustEmbeddedBaselines. With -RMM, an incomplete -DeepHunt also gives exit code 1. |
| `-TrustEmbeddedBaselines` | Only meaningful together with -Conservative: you confirm the embedded KB/build thresholds were validated. |
| `-LiveReport` | OPT-IN. Reports while the scan runs: every finished server is written at once to Live\<server>.json and Live-Summary.csv, and Report.html is refreshed during the scan (auto-refresh every few seconds). |
| `-LiveInterval` | Minimum seconds between Report.html refreshes with -LiveReport (default 15). |
| `-FullExport` | OPT-IN. Writes Full-Results.csv (every property of every server, one row each) and Full\<Table>.csv for every list in the result (Files, KBEvidence, OobEvidence, Sites, AppPools, Workers, RebootHistory, HuntLogHits, HuntWebFiles, HuntFindings, HuntCoverage, ManualChecks, Notes). The normal reports are written as before. |
| `-ExportMissing` | OPT-IN. Writes Missing-Updates.csv (Priority, ComputerName, Exposure, Action, Update, CVE, KB, Status, CurrentVersion, RequiredVersion, OS, Build, LastBoot, RebootPending, FormsAuth, Exchange, SharePoint, Detail) and Missing-Servers.txt. Status is MISSING (installed version below the fix), NO FIX MAPPED (no fix known for this OS/.NET version, escalate) or, with -IncludeRestartNeeded, INSTALLED - RESTART NEEDED. |
| `-MissingScope` | With -ExportMissing: All (default) lists every server with a missing update, Exposed only servers with IIS + ASP.NET. |
| `-IncludeRestartNeeded` | With -ExportMissing: also list EXPOSED servers where the fix is installed but not yet active (restart needed). |
| `-CsvDelimiter` | Delimiter for all CSV files: ',' (default, as v3.3) or ';' (Excel with Danish/European regional settings). |
| `-Fast` | OPT-IN. Speed mode, see SYNOPSIS for exactly what is skipped or bounded. The verdict of EXPOSED servers is unchanged; servers that are not exposed get a lite scan. |
| `-UseSSL` | Use HTTPS for WinRM. |
| `-Port` | Override the WinRM port (default 5985 or 5986 with UseSSL). |
| `-RemoteBatchTimeoutSec` | Overall deadline for all remote servers, including those still queued. 0 (default) = automatic: enough for every batch of -ThrottleLimit servers to use the 15-minute per-server limit, at least 1 hour. Servers not finished by the deadline are reported as CHECK MANUALLY. |
| `-PreCheck` | OPT-IN. Fast parallel TCP test of WinRM ports 5985/5986 before scanning. Unreachable servers are reported at once as CHECK MANUALLY. A server with WinRM on a non-default port is reported as unreachable by mistake: do not use -PreCheck there. |
| `-PreCheckTimeoutSec` | Seconds -PreCheck waits for the connection tests (default 3). |
| `-SkipStale` | OPT-IN, only with -DiscoverADServers. Skips AD accounts whose LastLogonDate is older than -StaleDays. |
| `-StaleDays` | Days without logon that make an AD account stale (default 60). Also used for the stale count shown by -DiscoverADServers. |
| `-OpenReport` | Opens Report.html when the scan finishes, without asking. With -LiveReport it opens at the first refresh. |
| `-NoPrompt` | Never asks to open the report (for scheduled tasks). Implied by -RMM and non-interactive sessions. |
| `-RMM` | Exit codes: 2 = at least one INVESTIGATE / PATCH REQUIRED / ESCALATE, 1 = anything else that is not PATCHED or NOT EXPOSED, 0 = all clear. |

## Notes and change log

```text
Author : Peter Schmidt
Version: 8.1.6 (2026-12-12)  - v7.2 (Thomas Friis: speed, exports, deep hunt) + v3.4 (Peter Schmidt: all three CVEs)
Changes: 8.0 - Merge of v7.2 and v3.4. iis2bleed (CVE-2026-145705) validated by OS build with its own fix table and
               counted in the verdict for every IIS server; "fixed by / needs KB" per CVE in report, CSV and
               Missing-Updates.csv (iis2bleed rows added); static machine key detection; OOB update pending restart
               also marks iis2bleed as restart pending; threat hunt: Defender + w3wp child processes in the quick
               hunt, IIS native module check in both hunts, iis2bleed-style log pattern built in, unsourced default
               log patterns removed, log hits are leads (no longer INVESTIGATE on their own).
         8.1.6 - Review of 8.1.5. Kept: Forms + access rules on the same site, unreadable System.Web.dll = UNKNOWN,
               deep hunt cap keeps HIGH findings and counts totals, -UseSSL / -Port, remote deadline, validated
               -HttpSysMinUBR, AssessmentRequired.csv, unique report folder, RMM exit 1 on no results, hotpatch and
               unmapped-build iis2bleed evidence = UNKNOWN. Reverted: install time = earliest exact record again;
               superseding .NET update used for the restart check again; installed .NET update waiting for restart =
               REBOOT REQUIRED (not PATCH REQUIRED); CBS install-pending counts as installed; -Fast skips the feature
               query on every server; PATCHED - VERIFY BASELINE only with -Conservative; iis2bleed verdict IIS-only.
               New: iis2bleed workaround detection (EnableHttp2Tls / EnableHttp2Cleartext / EnableHttp3), non-IIS
               HTTP.sys services named on servers without IIS, automatic remote deadline (-RemoteBatchTimeoutSec 0).
         8.1.5 - Fail-closed inventory and patch evidence, hunt coverage, WinRM transport and bounded remote jobs.
         8.1.4 - Fix: "Argument types do not match" on every server (managed module merge, PS 5.1). Script errors are no
               longer labelled as connection problems.
         8.1.3 - Scan errors show the script line where they happened.
         8.1.2 - -DeepHunt is now the quick hunt plus more: same shell/recon list for w3wp.exe child processes,
               same Defender rule (IIS/web shell/backdoor names HIGH, other detections LEAD instead of HIGH),
               -MaxEvents 20000 by default for both hunts, cheap pre-filter before XML parsing in -DeepHunt too;
               Defender and w3wp findings from -DeepHunt are also listed in the report details.
         8.1.1 - After a hunt shorter than 30 days, the console and the report recommend a second run with
               -HuntDays 30 and show the exact command (same switches; only the IIS servers when there are 50 or fewer).
         8.1   - New checks: Forms + <authorization> deny rules (CVE-2026-105519 condition), ViewState MAC switched off in
               the registry, machine key fingerprints and keys shared across servers, encrypted machineKey sections,
               LocalSystem app pools, HTTP/2 and HTTP/3 settings. Hunt: IIS native modules judged by signature
               (Microsoft-signed = info, other vendor = lead, unsigned/invalid = strong), web files changed within 2 h of an
               update install kept apart, Temporary ASP.NET Files, event 1316, IIS config history, services/tasks/accounts,
               non-Microsoft managed modules. Report: "How to validate" guide and Defender KQL guide; KQL folder copied.
         8.0.2 - A Windows fix shown by the OS build counts as active even when another update has a reboot pending;
               Missing-Updates.csv merges the CVE-2026-105519 and iis2bleed rows when one Windows update fixes both;
               headline says "protected against every IIS flaw they are exposed to"; quick hunt pre-filters
               process events before XML parsing.
         8.0.1 - Review fixes: -RMM -DeepHunt incomplete hunt gives exit 1 without -Conservative (as documented); hunt
               columns in Summary.csv also for -ThreatHunt; quick hunt web-file scan covers all virtual directories;
               invalid -HuntPattern stops the run with a clear error; 4688/Sysmon cap reported; one Get-MpThreat call;
               web.config read once for Forms + machine key; -Fast skips the iis2bleed KB lookup when the build decides;
               newer "Security Update (KB...)" titles recognised for "fixed by".
         7.2 - -ExportMissing: Missing-Updates.csv (one row per server and missing update) + Missing-Servers.txt.
         7.1 - -ComputerName accepts wildcard patterns such as '*-dp0*' (resolved against Active Directory).
         7.0 - Status bar fixed (bar widths were written with a decimal comma in Danish/European locales and ignored by the
               browser); bar and legend now include servers that could not be assessed; new -FullExport (every result as CSV)
               and -CsvDelimiter (use ';' for Excel in Danish locale).
         5.0 - Default run = v3.3. New opt-in switches: -Fast, -PreCheck, -SkipStale, -DeepHunt, -Conservative/-TrustEmbeddedBaselines, -LiveReport.
               Fixes: Forms detection also matches single quotes and checks ALL virtual directories; unreadable UBR
               gives UNKNOWN instead of VULNERABLE; log hunt no longer aborts a whole folder on one locked file.
         3.3 - Report: clearer fix columns (name, update type and CVE), column legend, exploitation
               status in header; NemesIIS marked as used in ransomware campaigns (CISA, 2026-12-11)
         3.2 - Adds CVE-2026-105519 (IIS out-of-band, 2026-12-10): OS build check, KB evidence, Forms auth
               detection, combined verdict; NemesIIS status updated to exploited / CISA KEV
         3.1 - Report redesign (status headline, combined restart column, author/version in report);
               PATCHED - VERIFY removed: unproven restart = REBOOT REQUIRED, other gaps listed but not blocking;
               exact install time from WU history, System event 19, Setup event 2 and CBS registry; restart history (event 1074);
               report view filter: IIS installed (default) / IIS + ASP.NET / IIS unknown / all servers
         3.0 - Rewrite: file-version patch check, exposure logic, parallel WinRM, manual-check list
Fix matrix: Microsoft .NET Framework release of 2026-12-08 as tabulated by Cycode
  https://cycode.com/blog/nemesiis-cve-2026-142748/
  https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748
Out-of-band matrix (CVE-2026-105519): fixed builds from the CVE record, KBs from Microsoft release notes
  https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519
Cross-check the matrix against MSRC before using results as compliance evidence.
Remote targets need WinRM (5985/5986) and local administrator rights.
```

## Files in this folder

- `Invoke-NemesIISScan.ps1`: the script, unchanged.
- `README.md`: the full GitHub README as it was for this version.
- `README-from-help.md`: the same generated summary as the other version folders.
- `KQL\`: the Defender advanced hunting queries the report links to.
