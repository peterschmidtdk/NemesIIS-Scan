#Requires -Version 5.1
<#
.SYNOPSIS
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

.DESCRIPTION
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

.PARAMETER ComputerName
    Targets. Defaults to the local computer. Plain names are used as given. A name with * or ? is a PATTERN, e.g. '*-dp0*' or
    'WEB-??', and is resolved against Active Directory (needs the ActiveDirectory module): enabled computer accounts with
    OperatingSystem 'Windows Server*' whose Name or DNSHostName matches. -SearchBase limits the search and -SkipStale/-StaleDays
    apply. Plain names and patterns can be mixed. A pattern that matches nothing is reported; if nothing matches at all the
    script stops instead of scanning the local server.
.PARAMETER DiscoverADServers
    Adds all enabled computer accounts with OperatingSystem "Windows Server*" (needs RSAT AD module).
.PARAMETER SearchBase
    Optional OU distinguished name to limit AD discovery.
.PARAMETER ThrottleLimit
    Parallel WinRM sessions (default 16).
.PARAMETER ThreatHunt
    Optional triage, see TARGETS/DEPTH above. Strong signals give INVESTIGATE; log hits and changed files are leads.
.PARAMETER HuntPattern
    Optional extra regex for the IIS/HTTPERR log search (your own IoCs). Always combined with the built-in
    iis2bleed-style pattern (8.3 short name ~1 answered 404/206). No public request IoCs exist for NemesIIS or
    CVE-2026-105519, so log hits are leads, never proof.
.PARAMETER HttpSysMinUBR
    Optional hashtable of OS build -> minimum UBR of the December 2026 cumulative update (iis2bleed), for example
    @{ '17763' = 9623; '26100-Server' = 34029 }. Build 26100 must say -Server or -Client. Overrides the built-in table.
.PARAMETER ReportView
    Which servers the HTML report shows when opened: IIS (default: IIS confirmed installed), Exposed
    (IIS + classic ASP.NET confirmed), Unknown (IIS or exposure could not be determined) or All.
    The reader can switch views in the report;
    the CSV and JSON exports always contain every server.
.PARAMETER DeepHunt
    OPT-IN (implies -ThreatHunt). Bounded, read-only hunt taken from the v4 assessment: fast streaming log scan
    with limits, w3wp.exe child processes (Sysmon 1 / Security 4688), local Defender detections, IIS native modules
    outside the IIS folder, ASP.NET 1309,
    SHA256 of recently changed web files in ALL virtual directories, time correlation, a coverage table and
    Findings.csv / Coverage.csv. Raw request lines are never exported (hash only). A clean result is not proof
    of no compromise. Without -DeepHunt, -ThreatHunt runs the quick hunt (see -ThreatHunt).
.PARAMETER MaxLogFiles
    -DeepHunt only. Maximum number of log files scanned per server (default 500).
.PARAMETER MaxLogMB
    -DeepHunt only. Maximum MB read per log file (default 100). Larger files are scanned up to the limit and marked LIMITED.
.PARAMETER MaxWebFiles
    -DeepHunt only. Maximum recently changed web files listed/hashed per server (default 1000).
.PARAMETER MaxEvents
    Both hunts. Maximum events read per event query, newest first (default 20000). Busy servers can roll their
    Security log faster; a capped read is reported (LIMITED / hunt note).
.PARAMETER Conservative
    OPT-IN. Never claims PATCHED on the embedded (provisional) baselines alone: a fully patched and restarted
    server is reported as 'PATCHED - VERIFY BASELINE' until you validate the thresholds with MSRC and add
    -TrustEmbeddedBaselines. With -RMM, an incomplete -DeepHunt also gives exit code 1.
.PARAMETER TrustEmbeddedBaselines
    Only meaningful together with -Conservative: you confirm the embedded KB/build thresholds were validated.
.PARAMETER LiveReport
    OPT-IN. Reports while the scan runs: every finished server is written at once to Live\<server>.json and
    Live-Summary.csv, and Report.html is refreshed during the scan (auto-refresh every few seconds).
.PARAMETER LiveInterval
    Minimum seconds between Report.html refreshes with -LiveReport (default 15).
.PARAMETER FullExport
    OPT-IN. Writes Full-Results.csv (every property of every server, one row each) and Full\<Table>.csv for every list in the
    result (Files, KBEvidence, OobEvidence, Sites, AppPools, Workers, RebootHistory, HuntLogHits, HuntWebFiles, HuntFindings,
    HuntCoverage, ManualChecks, Notes). The normal reports are written as before.
.PARAMETER ExportMissing
    OPT-IN. Writes Missing-Updates.csv (Priority, ComputerName, Exposure, Action, Update, CVE, KB, Status, CurrentVersion,
    RequiredVersion, OS, Build, LastBoot, RebootPending, FormsAuth, Exchange, SharePoint, Detail) and Missing-Servers.txt.
    Status is MISSING (installed version below the fix), NO FIX MAPPED (no fix known for this OS/.NET version, escalate) or,
    with -IncludeRestartNeeded, INSTALLED - RESTART NEEDED.
.PARAMETER MissingScope
    With -ExportMissing: All (default) lists every server with a missing update, Exposed only servers with IIS + ASP.NET.
.PARAMETER IncludeRestartNeeded
    With -ExportMissing: also list EXPOSED servers where the fix is installed but not yet active (restart needed).
.PARAMETER CsvDelimiter
    Delimiter for all CSV files: ',' (default, as v3.3) or ';' (Excel with Danish/European regional settings).
.PARAMETER Fast
    OPT-IN. Speed mode, see SYNOPSIS for exactly what is skipped or bounded. The verdict of EXPOSED servers is unchanged;
    servers that are not exposed get a lite scan.
.PARAMETER UseSSL
    Use HTTPS for WinRM.
.PARAMETER Port
    Override the WinRM port (default 5985 or 5986 with UseSSL).
.PARAMETER RemoteBatchTimeoutSec
    Overall deadline for all remote servers, including those still queued. 0 (default) = automatic: enough for every
    batch of -ThrottleLimit servers to use the 15-minute per-server limit, at least 1 hour. Servers not finished by the
    deadline are reported as CHECK MANUALLY.
.PARAMETER PreCheck
    OPT-IN. Fast parallel TCP test of WinRM ports 5985/5986 before scanning. Unreachable servers are reported at once as
    CHECK MANUALLY. A server with WinRM on a non-default port is reported as unreachable by mistake: do not use -PreCheck there.
.PARAMETER PreCheckTimeoutSec
    Seconds -PreCheck waits for the connection tests (default 3).
.PARAMETER SkipStale
    OPT-IN, only with -DiscoverADServers. Skips AD accounts whose LastLogonDate is older than -StaleDays.
.PARAMETER StaleDays
    Days without logon that make an AD account stale (default 60). Also used for the stale count shown by -DiscoverADServers.
.PARAMETER OpenReport
    Opens Report.html when the scan finishes, without asking. With -LiveReport it opens at the first refresh.
.PARAMETER NoPrompt
    Never asks to open the report (for scheduled tasks). Implied by -RMM and non-interactive sessions.
.PARAMETER RMM
    Exit codes: 2 = at least one INVESTIGATE / PATCH REQUIRED / ESCALATE, 1 = anything else that is not
    PATCHED or NOT EXPOSED, 0 = all clear.

.EXAMPLE
    .\Invoke-NemesIISScan.ps1
.EXAMPLE
    .\Invoke-NemesIISScan.ps1 -DiscoverADServers -ThrottleLimit 32 -ThreatHunt
.EXAMPLE
    .\Invoke-NemesIISScan.ps1 -ComputerName web01,web02 -Credential (Get-Credential) -OutputPath D:\Reports
.EXAMPLE
    # Same as v3.3 plus the bounded v4-style hunt, live progress files and a report that refreshes during the scan
    .\Invoke-NemesIISScan.ps1 -DiscoverADServers -DeepHunt -LiveReport -OpenReport
.EXAMPLE
    # Never claim PATCHED on provisional thresholds; exit code for an RMM tool
    .\Invoke-NemesIISScan.ps1 -ComputerName web01,web02 -Conservative -RMM
.EXAMPLE
    # Fast fleet scan: skip stale AD accounts, test connectivity first, lite scan of non-IIS servers
    .\Invoke-NemesIISScan.ps1 -DiscoverADServers -SkipStale -PreCheck -Fast -ThrottleLimit 32

.NOTES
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
#>
[CmdletBinding()]
param(
    [string[]]$ComputerName,
    [switch]$DiscoverADServers,
    [string]$SearchBase,
    [pscredential]$Credential,
    [string]$OutputPath = (Join-Path (Get-Location) ('NemesIIS-Scan-{0:yyyyMMdd-HHmmssfff}' -f (Get-Date))),
    [ValidateRange(1, 64)][int]$ThrottleLimit = 16,
    [ValidateSet('IIS', 'Exposed', 'Unknown', 'All')][string]$ReportView = 'IIS',
    [switch]$ThreatHunt,
    [ValidateRange(1, 90)][int]$HuntDays = 14,
    [string]$HuntPattern = '',
    [hashtable]$HttpSysMinUBR = @{},
    [switch]$DeepHunt,
    [ValidateRange(10, 10000)][int]$MaxLogFiles = 500,
    [ValidateRange(1, 1000)][int]$MaxLogMB = 100,
    [ValidateRange(10, 20000)][int]$MaxWebFiles = 1000,
    [ValidateRange(50, 100000)][int]$MaxEvents = 20000,
    [switch]$Conservative,
    [switch]$TrustEmbeddedBaselines,
    [switch]$LiveReport,
    [switch]$FullExport,
    [switch]$ExportMissing,
    [ValidateSet('All', 'Exposed')][string]$MissingScope = 'All',
    [switch]$IncludeRestartNeeded,
    [ValidateSet(',', ';')][string]$CsvDelimiter = ',',
    [switch]$Fast,
    [switch]$UseSSL,
    [ValidateRange(1,65535)][int]$Port,
    [ValidateRange(0, 604800)][int]$RemoteBatchTimeoutSec = 0,
    [switch]$PreCheck,
    [ValidateRange(1, 30)][int]$PreCheckTimeoutSec = 3,
    [switch]$SkipStale,
    [ValidateRange(1, 3650)][int]$StaleDays = 60,
    [ValidateRange(5, 600)][int]$LiveInterval = 15,
    [switch]$OpenReport,
    [switch]$NoPrompt,
    [switch]$RMM
)

#region Reference data ------------------------------------------------------------------------------
$Meta = [ordered]@{
    Tool          = 'NemesIIS Scan'
    Subtitle      = 'NemesIIS, IIS access bypass and iis2bleed: exposure, patch & reboot check'
    ScriptVersion = '8.1.6'
    VersionDate   = '2026-12-11'
    Author        = 'Peter Schmidt'
    CVE           = 'CVE-2026-142748'
    Name          = 'NemesIIS'
    CVSS          = '9.8 (CVSS 3.1). Exploited in the wild; CISA KEV since 2026-12-09, flagged by CISA as used in ransomware campaigns'
    Released      = '2026-12-08'
    Summary       = 'Unauthenticated code injection in the ASP.NET runtime compilation pipeline of .NET Framework 3.5 and 4.6.2-4.8.1. One crafted HTTP request to an ASP.NET application hosted on IIS runs code with the application pool identity. Reproduced against a default IIS + ASP.NET install with the unchanged Default Web Site. ASP.NET Core and .NET 5+ are not affected.'
    Remediation   = 'No workaround published. Install the 2026-12-08 .NET Framework update for the OS and .NET version, then reboot (or at minimum recycle every ASP.NET application pool) so w3wp.exe loads the fixed System.Web.dll.'
    Secondary     = 'Checked together with CVE-2026-105519 (IIS access bypass) and CVE-2026-145705 (iis2bleed, HTTP.sys); see below.'
    MatrixSource  = 'Cycode NemesIIS write-up (retrieved 2026-12-09), reflecting the MSRC 2026-12-08 release. Verify against MSRC.'
    Cve2          = 'CVE-2026-105519'
    Cve2Name      = 'IIS path equivalence (out-of-band)'
    Cve2CVSS      = '8.1 (CVSS 3.1), Microsoft severity Critical. Exploited in the wild; CISA KEV since 2026-12-10'
    Cve2Released  = '2026-12-10'
    Cve2Summary   = 'Improper resolution of path equivalence in IIS. An unauthenticated attacker can bypass application access restrictions with crafted requests; depending on the app this exposes data or protected functions, causes denial of service or leads to remote code execution. Exploitable where an ASP.NET application uses Forms authentication with configuration-based access restrictions.'
    Cve2Remediation = 'Install the 2026-12-10 out-of-band Windows cumulative update (or any later cumulative update) and restart. Separate from the 2026-12-08 .NET Framework update: both are needed.'
    Cve2Source    = 'KB numbers from Microsoft customer guidance for the out-of-band IIS update (2026-12-10); fixed builds from the CVE record. Verify builds against MSRC.'
    Cve3          = 'CVE-2026-145705'
    Cve3Name      = 'iis2bleed (HTTP.sys out-of-bounds read)'
    Cve3CVSS      = '7.5 (CVSS 3.1), Microsoft severity Important. Researchers chained it to remote code execution by leaking the ASP.NET machine key.'
    Cve3Released  = '2026-12-08'
    Cve3Summary   = 'Out-of-bounds read in the Windows HTTP.sys kernel driver (HTTP/2 and HTTP/3 range responses). An unauthenticated attacker can read server memory; on IIS with ASP.NET this can expose the machine key and lead to code execution. Microsoft lists Server 2019, 2022, 2025 and supported Windows 10/11; Server 2016 is not listed.'
    Cve3Remediation = 'Install the 2026-12-08 Windows cumulative update (or the 2026-12-10 out-of-band update, which includes it) and restart.'
    Cve3Source    = 'Fixed builds and KBs from Microsoft release notes as listed by Kudelski Security, Cybaverse and others (retrieved 2026-12-11). Verify against MSRC.'
    PostExploit   = 'Both flaws were exploited before many servers were patched. If you suspect activity on an exposed server: investigate whether ASP.NET machine keys or other secrets were exposed, and rotate compromised keys using Microsoft-supported guidance. Attackers can use stolen keys to keep access after patching. Rotation can break authentication and protected app data, so plan it, and it does not remove an attacker on its own: investigate and remediate the server. Defender: Exploit:Win32/IISMemLeak.BT (AV) and MDE alerts such as Possible IIS web shell and Suspicious IIS worker process behavior.'
}
$PatchDate = [datetime]'2026-12-08'

# CVE-2026-105519: fixed by the 2026-12-10 out-of-band Windows cumulative update. MinUBR = first fixed OS build revision.
# Sku: Server / Client / Any (build 26100 is both Server 2025 and Windows 11 24H2 with different fixed builds).
$OobMatrix = @(
    [ordered]@{ Build = 14393; Sku = 'Any';    OS = 'Server 2016 / Win10 1607'; KB = 'KB5143581'; AltKB = '';          MinUBR = 9784 }
    [ordered]@{ Build = 17763; Sku = 'Any';    OS = 'Server 2019 / Win10 1809'; KB = 'KB5143582'; AltKB = '';          MinUBR = 9625 }
    [ordered]@{ Build = 19044; Sku = 'Client'; OS = 'Win10 21H2';               KB = 'KB5143583'; AltKB = '';          MinUBR = 7943 }
    [ordered]@{ Build = 19045; Sku = 'Client'; OS = 'Win10 22H2';               KB = 'KB5143583'; AltKB = '';          MinUBR = 7943 }
    [ordered]@{ Build = 20348; Sku = 'Server'; OS = 'Server 2022';              KB = 'KB5143584'; AltKB = '';          MinUBR = 6019 }
    [ordered]@{ Build = 26100; Sku = 'Server'; OS = 'Server 2025';              KB = 'KB5143580'; AltKB = 'KB5143588'; MinUBR = 34034 }
    [ordered]@{ Build = 26100; Sku = 'Client'; OS = 'Win11 24H2';               KB = 'KB5143579'; AltKB = 'KB5143587'; MinUBR = 10251 }
    [ordered]@{ Build = 26200; Sku = 'Client'; OS = 'Win11 25H2';               KB = 'KB5143579'; AltKB = 'KB5143587'; MinUBR = 10251 }
    [ordered]@{ Build = 26300; Sku = 'Client'; OS = 'Win11 26H2';               KB = 'KB5143579'; AltKB = 'KB5143587'; MinUBR = 10251 }
    [ordered]@{ Build = 28000; Sku = 'Client'; OS = 'Win11 26H1';               KB = 'KB5143578'; AltKB = '';          MinUBR = 3782 }
)

# CVE-2026-145705 (iis2bleed): fixed by the 2026-12-08 Windows cumulative update. MinUBR 0 = fixed build not published
# for that OS; the script then relies on the KB record or on the CVE-2026-105519 build (cumulative, includes it).
$HttpMatrix = @(
    [ordered]@{ Build = 14393; Sku = 'Any';    OS = 'Server 2016 / Win10 1607'; KB = '';          AltKB = '';          MinUBR = 0;     NotAffected = $true }
    [ordered]@{ Build = 17763; Sku = 'Any';    OS = 'Server 2019 / Win10 1809'; KB = 'KB5134640'; AltKB = '';          MinUBR = 9623;  NotAffected = $false }
    [ordered]@{ Build = 19044; Sku = 'Client'; OS = 'Win10 21H2';               KB = '';          AltKB = '';          MinUBR = 0;     NotAffected = $false }
    [ordered]@{ Build = 19045; Sku = 'Client'; OS = 'Win10 22H2';               KB = '';          AltKB = '';          MinUBR = 0;     NotAffected = $false }
    [ordered]@{ Build = 20348; Sku = 'Server'; OS = 'Server 2022';              KB = 'KB5133464'; AltKB = '';          MinUBR = 6016;  NotAffected = $false }
    [ordered]@{ Build = 26100; Sku = 'Server'; OS = 'Server 2025';              KB = 'KB5134635'; AltKB = 'KB5134633'; MinUBR = 34029; NotAffected = $false }
    [ordered]@{ Build = 26100; Sku = 'Client'; OS = 'Win11 24H2';               KB = 'KB5135566'; AltKB = 'KB5135659'; MinUBR = 0;     NotAffected = $false }
    [ordered]@{ Build = 26200; Sku = 'Client'; OS = 'Win11 25H2';               KB = 'KB5135566'; AltKB = 'KB5135659'; MinUBR = 0;     NotAffected = $false }
    [ordered]@{ Build = 26300; Sku = 'Client'; OS = 'Win11 26H2';               KB = 'KB5135566'; AltKB = 'KB5135659'; MinUBR = 0;     NotAffected = $false }
    [ordered]@{ Build = 28000; Sku = 'Client'; OS = 'Win11 26H1';               KB = '';          AltKB = '';          MinUBR = 0;     NotAffected = $false }
)

# One row per OS build and .NET family. Family: 2.0 = .NET 3.5 (CLR 2), 4.7 = 4.6.2-4.7.2, 4.8, 4.8.1.
# KB '=4x' means .NET 3.5 is fixed by the same KB as the installed 4.x row.
$Matrix = @(
    [ordered]@{ Build = 14393; OS = 'Server 2016 / Win10 1607';        Family = '4.8';   KB = 'KB5137295'; Fixed = '4.8.4813.0' }
    [ordered]@{ Build = 14393; OS = 'Server 2016 / Win10 1607';        Family = '4.7';   KB = 'KB5134786'; Fixed = '4.7.4152.0' }
    [ordered]@{ Build = 14393; OS = 'Server 2016 / Win10 1607';        Family = '2.0';   KB = 'KB5134786'; Fixed = '2.0.50727.8990' }
    [ordered]@{ Build = 17763; OS = 'Server 2019 / Win10 1809';        Family = '4.8';   KB = 'KB5137289'; Fixed = '4.8.4813.0' }
    [ordered]@{ Build = 17763; OS = 'Server 2019 / Win10 1809';        Family = '4.7';   KB = 'KB5137290'; Fixed = '4.7.4152.0' }
    [ordered]@{ Build = 17763; OS = 'Server 2019 / Win10 1809';        Family = '2.0';   KB = '=4x';       Fixed = '2.0.50727.9077' }
    [ordered]@{ Build = 19044; OS = 'Win10 21H2';                      Family = '4.8.1'; KB = 'KB5137285'; Fixed = '4.8.9366.0' }
    [ordered]@{ Build = 19044; OS = 'Win10 21H2';                      Family = '4.8';   KB = 'KB5137288'; Fixed = '4.8.4813.0' }
    [ordered]@{ Build = 19044; OS = 'Win10 21H2';                      Family = '2.0';   KB = '=4x';       Fixed = '2.0.50727.9192' }
    [ordered]@{ Build = 19045; OS = 'Win10 22H2';                      Family = '4.8.1'; KB = 'KB5137285'; Fixed = '4.8.9366.0' }
    [ordered]@{ Build = 19045; OS = 'Win10 22H2';                      Family = '4.8';   KB = 'KB5137288'; Fixed = '4.8.4813.0' }
    [ordered]@{ Build = 19045; OS = 'Win10 22H2';                      Family = '2.0';   KB = '=4x';       Fixed = '2.0.50727.9192' }
    [ordered]@{ Build = 20348; OS = 'Server 2022';                     Family = '4.8.1'; KB = 'KB5137284'; Fixed = '4.8.9366.0' }
    [ordered]@{ Build = 20348; OS = 'Server 2022';                     Family = '4.8';   KB = 'KB5137287'; Fixed = '4.8.4813.0' }
    [ordered]@{ Build = 20348; OS = 'Server 2022';                     Family = '2.0';   KB = '=4x';       Fixed = '2.0.50727.9192' }
    [ordered]@{ Build = 22631; OS = 'Win11 23H2';                      Family = '4.8.1'; KB = 'KB5137286'; Fixed = '4.8.9366.0' }
    [ordered]@{ Build = 22631; OS = 'Win11 23H2';                      Family = '2.0';   KB = '=4x';       Fixed = '2.0.50727.9192' }
    [ordered]@{ Build = 26100; OS = 'Server 2025 / Win11 24H2';        Family = '4.8.1'; KB = 'KB5137282'; Fixed = '4.8.9366.0' }
    [ordered]@{ Build = 26100; OS = 'Server 2025 / Win11 24H2';        Family = '2.0';   KB = '=4x';       Fixed = '2.0.50727.9192' }
    [ordered]@{ Build = 26200; OS = 'Win11 25H2';                      Family = '4.8.1'; KB = 'KB5137282'; Fixed = '4.8.9366.0' }
    [ordered]@{ Build = 26200; OS = 'Win11 25H2';                      Family = '2.0';   KB = '=4x';       Fixed = '2.0.50727.9192' }
    # Build numbers for 26H1/26H2 carried over from v2.4 of this script - verify before relying on them.
    [ordered]@{ Build = 28000; OS = 'Win11 26H1 (build unverified)';   Family = '4.8.1'; KB = 'KB5137297'; Fixed = '4.8.9366.0' }
    [ordered]@{ Build = 28000; OS = 'Win11 26H1 (build unverified)';   Family = '2.0';   KB = 'KB5138063'; Fixed = '2.0.50727.9192' }
    [ordered]@{ Build = 26300; OS = 'Win11 26H2 (build unverified)';   Family = '4.8.1'; KB = 'KB5137299'; Fixed = '4.8.10011.0' }
    [ordered]@{ Build = 26300; OS = 'Win11 26H2 (build unverified)';   Family = '2.0';   KB = '=4x';       Fixed = '2.0.50727.9192' }
)

# Report order = priority order.
$ActionOrder = [string[]]@('INVESTIGATE', 'PATCH REQUIRED', 'ESCALATE', 'REBOOT REQUIRED', 'CHECK MANUALLY',
    'NOT EXPOSED - PATCH IN CYCLE', 'PATCHED - VERIFY BASELINE', 'PATCHED', 'NOT EXPOSED')
$ActionHelp = [ordered]@{
    'INVESTIGATE'                 = 'Threat hunt found a strong signal: Defender detection, w3wp.exe starting a shell, or an IIS native module outside the IIS folder. Triage before anything else.'
    'PATCH REQUIRED'              = 'A fix the server is exposed to is missing: NemesIIS (.NET update) or CVE-2026-105519 (Windows out-of-band) on IIS + ASP.NET, or iis2bleed (Windows cumulative update) on any IIS server.'
    'ESCALATE'                    = 'The server is exposed but no fix is mapped for this OS or .NET version (e.g. 2012 R2, .NET below 4.6.2).'
    'REBOOT REQUIRED'             = 'Fix installed, but not proven active: reboot pending, no reboot since the patch, w3wp older than the patch, or the restart time cannot be proven.'
    'CHECK MANUALLY'              = 'Not reachable or not enough data to decide.'
    'NOT EXPOSED - PATCH IN CYCLE'= 'A fix is missing, but the server is not exposed to that flaw (no IIS, or IIS without classic ASP.NET). Patch in the normal cycle.'
    'PATCHED - VERIFY BASELINE'   = '-Conservative: every relevant fix installed and active against the EMBEDDED thresholds, which are provisional. Validate them with MSRC, then add -TrustEmbeddedBaselines.'
    'PATCHED'                     = 'IIS present and every fix it is exposed to is installed and active (restart proven).'
    'NOT EXPOSED'                 = 'No IIS, and all fixes are installed anyway.'
}
#endregion

#region Remote scan (runs on each target) -----------------------------------------------------------
$Scan = {
    param([string]$MatrixJson, [string]$HttpSysJson, [bool]$Hunt, [int]$HuntDays, [string]$HuntPattern, [string]$PatchDateText, [string]$OobJson,
          [bool]$Deep = $false, [int]$MaxLogFiles = 500, [int]$MaxLogMB = 100, [int]$MaxWebFiles = 1000, [int]$MaxEvents = 20000, [bool]$Fast = $false, [string]$HttpJson = '[]')

    $ErrorActionPreference = 'Stop'
    $swScan = [Diagnostics.Stopwatch]::StartNew()
    $dFindings = New-Object System.Collections.Generic.List[object]   # -DeepHunt only
    $dCoverage = New-Object System.Collections.Generic.List[object]   # -DeepHunt only
    $dFindingCap = 2500
    $manual = New-Object System.Collections.Generic.List[string]
    $notes  = New-Object System.Collections.Generic.List[string]
    # Windows PowerShell 5.1 emits a JSON array as one object; enumerate explicitly.
    $matrixRaw = ConvertFrom-Json -InputObject $MatrixJson
    $matrix = @(foreach ($m in $matrixRaw) { $m })
    $oobRaw = ConvertFrom-Json -InputObject $OobJson
    $oobMatrix = @(foreach ($m in $oobRaw) { $m })
    $httpRaw = ConvertFrom-Json -InputObject $HttpJson
    $httpMatrix = @(foreach ($m in $httpRaw) { $m })
    $httpMin = $HttpSysJson | ConvertFrom-Json
    $patchDate = [datetime]::ParseExact($PatchDateText, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)

    function Get-Family([version]$v) {
        if ($v.Major -eq 2) { return '2.0' }
        if ($v.Major -eq 4 -and $v.Minor -in 6, 7) { return '4.7' }
        # 4.8 file builds below 9000 are .NET 4.8, 9000+ are 4.8.1 (10000+ is the 26H2 servicing line of 4.8.1).
        if ($v.Major -eq 4 -and $v.Minor -eq 8) { if ($v.Build -ge 9000) { return '4.8.1' } else { return '4.8' } }
        return 'other'
    }

    # ---- Operating system -------------------------------------------------------------------------
    $os    = Get-CimInstance Win32_OperatingSystem
    $build = [int]$os.BuildNumber
    $ubr   = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name UBR -ErrorAction SilentlyContinue).UBR
    $isServer = $os.ProductType -ne 1
    $boot  = $os.LastBootUpTime
    $rows  = @($matrix | Where-Object { [int]$_.Build -eq $build })
    if (-not $rows.Count) {
        $manual.Add("OS build $build is not in the CVE-2026-142748 fix matrix (out of support such as 2012 R2, or newer than the matrix). Confirm fix/ESU availability on MSRC.")
    }

    # ---- Windows features -------------------------------------------------------------------------
    $features = $null
    if ($Fast) {
        # -Fast: Get-WindowsFeature / Get-WindowsOptionalFeature are slow. The W3SVC service, the InetStp key and
        # InetStp\Components decide instead (an empty, non-null list means "feature query intentionally skipped").
        # Skipped on every server: the time saved is mostly on the many servers without IIS (8.1.5 had this inverted).
        $features = @()
    }
    else { try {
        if ($isServer -and (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue)) {
            $features = @(Get-WindowsFeature -Name Web-Server, Web-Asp-Net, Web-Asp-Net45, NET-Framework-Core -ErrorAction Stop |
                Where-Object Installed | ForEach-Object Name)
        }
        else {
            $map = @{ 'IIS-WebServer' = 'Web-Server'; 'IIS-ASPNET' = 'Web-Asp-Net'; 'IIS-ASPNET45' = 'Web-Asp-Net45'; 'NetFx3' = 'NET-Framework-Core' }
            $features = @(foreach ($k in $map.Keys) {
                $f = Get-WindowsOptionalFeature -Online -FeatureName $k -ErrorAction Stop
                if ($f -and $f.State -eq 'Enabled') { $map[$k] }
            })
        }
    }
    catch { $features = $null; $notes.Add("Feature inventory failed: $($_.Exception.Message)") } }

    # ---- IIS --------------------------------------------------------------------------------------
    $svc     = Get-Service W3SVC -ErrorAction SilentlyContinue
    $inetStp = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\InetStp' -ErrorAction SilentlyContinue
    $iisInstalled = if ($svc -or $inetStp -or ($features -contains 'Web-Server')) { 'YES' } elseif ($null -ne $features) { 'NO' } else { 'UNKNOWN' }
    $iisRunning   = if ($svc) { if ($svc.Status -eq 'Running') { 'YES' } else { 'NO' } } elseif ($iisInstalled -eq 'NO') { 'NO' } else { 'UNKNOWN' }
    $iisVersion   = if ($inetStp) { '{0}.{1}' -f $inetStp.MajorVersion, $inetStp.MinorVersion } else { '' }

    # ---- Classic ASP.NET --------------------------------------------------------------------------
    $aspSignals = New-Object System.Collections.Generic.List[string]
    foreach ($f in 'Web-Asp-Net45', 'Web-Asp-Net') { if ($features -contains $f) { $aspSignals.Add("feature $f") } }
    $comp = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\InetStp\Components' -ErrorAction SilentlyContinue
    foreach ($c in 'ASPNET45', 'ASPNET') { if ($comp -and $comp.$c -eq 1) { $aspSignals.Add("InetStp $c") } }

    $sites = @(); $pools = @(); $mwaOK = $false
    if ($iisInstalled -eq 'YES') {
        try {
            [void][Reflection.Assembly]::LoadFrom((Join-Path $env:windir 'System32\inetsrv\Microsoft.Web.Administration.dll'))
            $sm = New-Object Microsoft.Web.Administration.ServerManager
            try {
                $handlers = $sm.GetApplicationHostConfiguration().GetSection('system.webServer/handlers').GetCollection()
                $handlerCount = @($handlers | Where-Object {
                    "$($_['type'])" -like 'System.Web.UI.PageHandlerFactory*' -or "$($_['scriptProcessor'])" -like '*aspnet_isapi.dll' }).Count
                if ($handlerCount) { $aspSignals.Add("$handlerCount ASP.NET page handler(s)") }

                $pools = @(foreach ($p in $sm.ApplicationPools) {
                    $st = try { "$($p.State)" } catch { 'Unknown' }
                    [pscustomobject]@{
                        Name     = $p.Name
                        Runtime  = if ($p.ManagedRuntimeVersion) { $p.ManagedRuntimeVersion } else { 'No Managed Code' }
                        Pipeline = "$($p.ManagedPipelineMode)"
                        Identity = "$($p.ProcessModel.IdentityType)"
                        State    = $st
                    }
                })
                $sites = @(foreach ($s in $sm.Sites) {
                    $st   = try { "$($s.State)" } catch { 'Unknown' }
                    $root = $s.Applications['/']
                    $path = if ($root -and $root.VirtualDirectories['/']) { [Environment]::ExpandEnvironmentVariables($root.VirtualDirectories['/'].PhysicalPath) } else { '' }
                    # Every virtual directory of every application, not only the '/' root (apps can live elsewhere).
                    $allPaths = @(foreach ($a in $s.Applications) { foreach ($vd in $a.VirtualDirectories) {
                        $vp = [Environment]::ExpandEnvironmentVariables("$($vd.PhysicalPath)"); if ($vp) { $vp } } }) | Sort-Object -Unique
                    [pscustomobject]@{
                        Name         = $s.Name
                        State        = $st
                        Bindings     = (@($s.Bindings | ForEach-Object { '{0} {1}' -f $_.Protocol, $_.BindingInformation }) -join '; ')
                        AllPaths     = [string[]]@($allPaths)
                        PhysicalPath = $path
                        AppPools     = (@($s.Applications | ForEach-Object { $_.ApplicationPoolName } | Sort-Object -Unique) -join ', ')
                        LogDirectory = [Environment]::ExpandEnvironmentVariables("$($s.LogFile.Directory)")
                    }
                })
            }
            finally { $sm.Dispose() }
            $mwaOK = $true
        }
        catch {
            $manual.Add("IIS configuration could not be read ($($_.Exception.Message)). Check handler mappings, app pools and sites in IIS Manager.")
        }
    }

    $aspNet = if ($aspSignals.Count) { 'YES' }
              elseif ($iisInstalled -eq 'NO') { 'NO' }
              elseif ($mwaOK -and $null -ne $features) { 'NO' }
              else { 'UNKNOWN' }

    $exposure = if ($iisInstalled -eq 'NO') { 'NOT EXPOSED - no IIS' }
                elseif ($iisInstalled -eq 'YES' -and $aspNet -eq 'YES' -and $iisRunning -eq 'YES') { 'EXPOSED - IIS running + ASP.NET' }
                elseif ($iisInstalled -eq 'YES' -and $aspNet -eq 'YES') { 'EXPOSED - IIS + ASP.NET (W3SVC not running)' }
                elseif ($iisInstalled -eq 'YES' -and $aspNet -eq 'NO') { 'NOT EXPOSED - IIS without classic ASP.NET' }
                else { 'UNKNOWN' }
    if ($exposure -eq 'UNKNOWN') {
        $manual.Add('Could not determine whether IIS and classic ASP.NET are installed. Check roles Web-Server, Web-Asp-Net45 and Web-Asp-Net.')
    }

    # -Fast: a server that is not exposed only needs the cheap checks (file versions + OS build). The expensive
    # install-time / restart / worker / Forms evidence only changes the verdict of EXPOSED servers.
    $lite = $Fast -and ("$exposure" -like 'NOT EXPOSED*')

    # ---- .NET Framework ---------------------------------------------------------------------------
    $rel = [int](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction SilentlyContinue).Release
    $net4 = if ($rel -ge 533320) { '4.8.1' } elseif ($rel -ge 528040) { '4.8' } elseif ($rel -ge 461808) { '4.7.2' }
            elseif ($rel -ge 394802) { '4.6.2-4.7.1' } elseif ($rel) { "older ($rel)" } else { 'not installed' }
    $net35 = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5' -ErrorAction SilentlyContinue).Install -eq 1

    # ---- System.Web.dll file versions (authoritative) ---------------------------------------------
    $fileFailures = 0
    $paths = New-Object System.Collections.Generic.List[string]
    foreach ($arch in 'Framework', 'Framework64') {
        foreach ($rt in 'v2.0.50727', 'v4.0.30319') {
            $p = Join-Path $env:windir "Microsoft.NET\$arch\$rt\System.Web.dll"
            try { if (Test-Path -LiteralPath $p -ErrorAction Stop) { $paths.Add($p) } } catch { $fileFailures++; $manual.Add("Could not check $p") }
        }
    }
    foreach ($g in 'assembly\GAC_32\System.Web', 'assembly\GAC_64\System.Web', 'Microsoft.NET\assembly\GAC_32\System.Web', 'Microsoft.NET\assembly\GAC_64\System.Web') {
        $p = Join-Path $env:windir $g
        try { if (Test-Path -LiteralPath $p -ErrorAction Stop) { Get-ChildItem -LiteralPath $p -Filter System.Web.dll -Recurse -File -ErrorAction Stop | ForEach-Object { $paths.Add($_.FullName) } } }
        catch { $fileFailures++; $manual.Add("Could not enumerate $p") }
    }
    $files = @(foreach ($p in ($paths | Sort-Object -Unique)) {
        try {
            $vi  = (Get-Item -LiteralPath $p).VersionInfo
            $v   = [version]('{0}.{1}.{2}.{3}' -f $vi.FileMajorPart, $vi.FileMinorPart, $vi.FileBuildPart, $vi.FilePrivatePart)
            $fam = Get-Family $v
            $row = $rows | Where-Object Family -eq $fam | Select-Object -First 1
            [pscustomobject]@{
                Path         = $p
                Family       = $fam
                Version      = "$v"
                FixedVersion = if ($row) { $row.Fixed } else { '' }
                Status       = if (-not $row) { 'NO FIX MAPPED' } elseif ($v -ge [version]$row.Fixed) { 'FIXED' } else { 'VULNERABLE' }
            }
        }
        catch { $fileFailures++; $manual.Add("Could not read the file version of $p") }
    })
    $fileStatus = if (-not $files.Count) { 'UNKNOWN' }
                  elseif ($files.Status -contains 'VULNERABLE') { 'VULNERABLE' }
                  elseif ($files.Status -contains 'NO FIX MAPPED') { 'NO FIX MAPPED' }
                  elseif ($fileFailures) { 'UNKNOWN' }
                  else { 'FIXED' }
    if (-not $files.Count) { $manual.Add('No readable System.Web.dll found. Verify the .NET Framework installation manually.') }

    # ---- Required KBs for the families actually present -------------------------------------------
    $fams = @($files | ForEach-Object Family | Sort-Object -Unique)
    $fourRow = $rows | Where-Object { $_.Family -in $fams -and $_.Family -ne '2.0' } | Select-Object -First 1
    $requiredKB = @(foreach ($f in $fams) {
        $r0 = $rows | Where-Object Family -eq $f | Select-Object -First 1
        if ($r0) { if ($r0.KB -eq '=4x') { if ($fourRow) { $fourRow.KB } } else { $r0.KB } }
    }) | Sort-Object -Unique

    # ---- Update evidence: when was the fix installed? -----------------------------------------------
    # Exact-time sources: WU agent history, System event 19 (WindowsUpdateClient), Setup event 2 (CBS
    # servicing) and the CBS package InstallTime in the registry. Get-HotFix only records a date.
    # The earliest exact time per KB is used: it marks when the update was staged, which is what a later
    # reboot has to follow. (CBS may log "Installed" during the reboot itself.)
    $cache = @{ Hotfix = $null; Cbs = $null }   # loaded once, only when needed (a hashtable, so functions can fill it)
    function Get-HotFixList {
        # Get-HotFix (WMI) is slow, so it is loaded lazily.
        if ($null -eq $cache.Hotfix) {
            try { $cache.Hotfix = @(Get-HotFix | Select-Object HotFixID, Description, InstalledOn) }
            catch { $cache.Hotfix = @(); $notes.Add('Get-HotFix failed') }
        }
        return $cache.Hotfix
    }
    # -Fast reads only recent history/events (everything since 45 days before the fix shipped).
    $evCutoff = $patchDate.AddDays(-45)

    $wuHistory = @()
    if (-not $lite) {
        try {
            $searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
            $n = $searcher.GetTotalHistoryCount()
            if ($n -gt 0) {
                if ($Fast) {
                    # Newest first: read in blocks of 100 and stop once a whole block is older than the cutoff.
                    $acc = New-Object System.Collections.Generic.List[object]; $idx = 0
                    while ($idx -lt $n) {
                        $take = [Math]::Min(100, $n - $idx)
                        $batch = @($searcher.QueryHistory($idx, $take))
                        if (-not $batch.Count) { break }
                        $newest = [datetime]::MinValue
                        foreach ($h in $batch) {
                            $hd = $h.Date.ToLocalTime(); if ($hd -gt $newest) { $newest = $hd }
                            if ($h.Operation -eq 1 -and $h.ResultCode -in 2, 3) { $acc.Add([pscustomobject]@{ Title = $h.Title; Date = $hd }) }
                        }
                        if ($newest -lt $evCutoff) { break }
                        $idx += $take
                    }
                    $wuHistory = $acc.ToArray()
                }
                else {
                    $wuHistory = @($searcher.QueryHistory(0, $n) | Where-Object { $_.Operation -eq 1 -and $_.ResultCode -in 2, 3 } |
                        ForEach-Object { [pscustomobject]@{ Title = $_.Title; Date = $_.Date.ToLocalTime() } })
                }
            }
        }
        catch { $notes.Add("Windows Update history unavailable: $($_.Exception.Message)") }
    }

    $wuEvents = @(); $setupEvents = @()
    if (-not $lite) {
        $f19 = @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WindowsUpdateClient'; Id = 19 }
        $fSetup = @{ LogName = 'Setup'; Id = 2 }
        if ($Fast) { $f19.StartTime = $evCutoff; $fSetup.StartTime = $evCutoff }
        try {
            $wuEvents = @(Get-WinEvent -FilterHashtable $f19 -MaxEvents 3000 -ErrorAction Stop |
                ForEach-Object { [pscustomobject]@{ Title = $_.Message; Date = $_.TimeCreated } })
        }
        catch { }   # none logged, or log rolled over
        try {
            $setupEvents = @(Get-WinEvent -FilterHashtable $fSetup -MaxEvents 3000 -ErrorAction Stop |
                ForEach-Object { [pscustomobject]@{ Title = $_.Message; Date = $_.TimeCreated } })
        }
        catch { }
    }

    function ConvertTo-UInt32($v) { [BitConverter]::ToUInt32([BitConverter]::GetBytes([int32]$v), 0) }
    function Get-CbsPackages {
        # Thousands of registry keys: loaded once, and only when a KB has to be looked up there.
        if ($null -eq $cache.Cbs) {
            try {
                $cbsRoot = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages'
                $cache.Cbs = @(Get-ChildItem -LiteralPath $cbsRoot | ForEach-Object {
                    # RegistryKey.GetValue is much faster than Get-ItemProperty across thousands of packages.
                    $text = '{0} {1} {2}' -f $_.PSChildName, $_.GetValue('InstallName'), $_.GetValue('InstallLocation')
                    if ($text -match 'KB\d{6,7}') {
                        $hi = $_.GetValue('InstallTimeHigh'); $lo = $_.GetValue('InstallTimeLow'); $t = $null
                        if ($null -ne $hi -and $null -ne $lo) {
                            $t = [datetime]::FromFileTime(([int64](ConvertTo-UInt32 $hi) -shl 32) -bor [int64](ConvertTo-UInt32 $lo))
                        }
                        [pscustomobject]@{ Title = $text; State = $_.GetValue('CurrentState'); Date = $t }
                    }
                })
            }
            catch { $cache.Cbs = @(); $notes.Add('CBS package inventory incomplete') }
        }
        return $cache.Cbs
    }

    # Install-time evidence for one KB from every source. Used for the .NET KBs and the out-of-band Windows KB.
    $getEvidence = {
        param($kb)
        $rx = "(?<![0-9])$kb(?![0-9])"
        $times = New-Object System.Collections.Generic.List[object]
        $srcList = @(
            @{ Name = 'WU history';     Items = $wuHistory }
            @{ Name = 'System event 19'; Items = $wuEvents }
            @{ Name = 'Setup event 2';   Items = $setupEvents }
            @{ Name = 'CBS package';     Items = { @(Get-CbsPackages | Where-Object { $_.State -in 112, 96 }) } }   # 112 Installed, 96 Install pending (waits for restart); loaded lazily
        )
        $found = @{}
        foreach ($src in $srcList) {
            $items = $src.Items
            if ($items -is [scriptblock]) { $items = if ($Fast -and $times.Count) { @() } else { @(& $items) } }   # -Fast: skip CBS when an exact time is known
            $hit = @($items | Where-Object { $_.Title -match $rx -and $_.Date } | Sort-Object Date -Descending | Select-Object -First 1)
            if ($hit.Count) { $times.Add([pscustomobject]@{ Source = $src.Name; Date = [datetime]$hit[0].Date }); $found[$src.Name] = $true }
        }
        $hf = if ($Fast -and $times.Count) { @() } else { @(Get-HotFixList | Where-Object HotFixID -eq $kb) }   # -Fast: skip slow WMI when an exact time is known
        $exact = @($times | Sort-Object Date)
        $at = $null; $srcText = ''
        if ($exact.Count) {
            # Earliest exact record = when the update was installed. Later records (Setup event 2, CBS install time) are
            # often written during the restart that completes the update, i.e. after the last boot; using them made
            # correctly restarted servers look unrestarted (8.1.5).
            $at = $exact[0].Date
            $srcText = 'exact time: ' + (($exact | ForEach-Object { '{0} {1}' -f $_.Source, $_.Date.ToString('yyyy-MM-dd HH:mm') }) -join '; ')
        }
        elseif ($hf.Count -and $hf[0].InstalledOn) { $at = [datetime]$hf[0].InstalledOn; $srcText = 'Get-HotFix (date only)' }
        [pscustomobject]@{
            KB          = $kb
            Found       = [bool]($hf.Count -or $times.Count)
            InGetHotFix = [bool]$hf.Count
            InWUHistory = [bool]$found['WU history']
            InEventLog  = [bool]($found['System event 19'] -or $found['Setup event 2'])
            InCBS       = [bool]$found['CBS package']
            InstalledAt = $at
            Source      = $srcText
        }
    }
    $kbEvidence = @(if (-not $lite) { foreach ($kb in $requiredKB) { & $getEvidence $kb } })

    $patchAt = $null; $patchSrc = ''
    $dated = @($kbEvidence | Where-Object InstalledAt | Sort-Object InstalledAt -Descending)
    if ($dated.Count) {
        # The latest dated required KB; the restart must come after it.
        $patchAt = $dated[0].InstalledAt; $patchSrc = "$($dated[0].KB) - $($dated[0].Source)"
        if (@($dated | Where-Object { $_.Source -like "*date only*" }).Count) { $patchSrc += " (date only evidence present)" }
        if ($requiredKB.Count -gt $dated.Count) { $notes.Add("Install time found for $($dated.Count) of $($requiredKB.Count) required .NET KB(s); the restart check uses $($dated[0].KB).") }
    }
    else {
        # KB not visible: a later .NET cumulative update may have superseded it. Use the first one dated 2026-12 or later.
        $netCU = @(@($wuHistory) + @($wuEvents) | Where-Object {
            $_.Title -match '(\d{4})-(\d{2}) Cumulative Update[^\r\n]*\.NET Framework' -and
            ([int]$Matches[1] * 100 + [int]$Matches[2]) -ge ($patchDate.Year * 100 + $patchDate.Month) } | Sort-Object Date)
        # The fixed System.Web.dll files decide that the fix is present; this time only tells whether a restart followed.
        # Without it, every server patched by a later monthly .NET update would show REBOOT REQUIRED for good (8.1.5).
        if ($netCU.Count) { $patchAt = [datetime]$netCU[-1].Date; $patchSrc = "exact time: superseding .NET update - $(($netCU[-1].Title -split "`n")[0].Trim())" }
    }

    # ---- CVE-2026-105519: out-of-band Windows cumulative update, checked by OS build --------------
    # UBR (the revision after the build number) is the authoritative check: any later cumulative update also raises it.
    $sku = if ($isServer) { 'Server' } else { 'Client' }
    $oobRow = @($oobMatrix | Where-Object { [int]$_.Build -eq $build -and $_.Sku -in $sku, 'Any' }) | Select-Object -First 1
    $oobStatus = 'NO FIX MAPPED'; $oobDetail = ''; $oobEvidence = @(); $oobAt = $null; $oobSrc = ''; $oobKb = ''
    if ($oobRow) {
        $oobKb = $oobRow.KB
        $oobEvidence = @(if (-not $lite) { foreach ($k in @($oobRow.KB, $oobRow.AltKB) | Where-Object { $_ }) { & $getEvidence $k } })
        $hotpatch = @($oobEvidence | Where-Object { $oobRow.AltKB -and $_.KB -eq $oobRow.AltKB -and $_.Found })
        if ($null -eq $ubr) { $oobStatus = 'UNKNOWN'; $oobDetail = 'OS build revision (UBR) could not be read'; $manual.Add('OS build revision (UBR) could not be read from the registry; CVE-2026-105519 status unknown. Check the build with winver / Get-ComputerInfo.') }
        elseif ([int]$ubr -ge [int]$oobRow.MinUBR) { $oobStatus = 'FIXED'; $oobDetail = "OS build $build.$ubr is at or above $build.$($oobRow.MinUBR)" }
        elseif ($hotpatch.Count) { $oobStatus = 'UNKNOWN'; $oobDetail = "Hotpatch $($oobRow.AltKB) evidence found; current activation unverified (build $build.$ubr)" }   # Server 2025 KB5143588, Win11 KB5143587
        else { $oobStatus = 'VULNERABLE'; $oobDetail = "OS build $build.$ubr is below $build.$($oobRow.MinUBR)" }
        $d = @($oobEvidence | Where-Object InstalledAt | Sort-Object InstalledAt -Descending)
        if ($d.Count) { $oobAt = $d[0].InstalledAt; $oobSrc = "$($d[0].KB) - $($d[0].Source)" }
    }
    else { $manual.Add("OS build $build ($sku) is not in the CVE-2026-105519 fix table (out of support, or newer than the table). Check MSRC for an update for this OS.") }

    # Recent restarts with who/what initiated them (System event 1074).
    $rebootHistory = @()
    if (-not $lite) { try {
        $rebootHistory = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'User32'; Id = 1074 } -MaxEvents 5 -ErrorAction Stop | ForEach-Object {
            [pscustomobject]@{ Time = $_.TimeCreated; Process = "$($_.Properties[0].Value)"; Reason = "$($_.Properties[2].Value)"; Type = "$($_.Properties[4].Value)"; User = "$($_.Properties[6].Value)" }
        })
    }
    catch { } }

    # ---- Reboot state -----------------------------------------------------------------------------
    $signals = New-Object System.Collections.Generic.List[string]
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $signals.Add('CBS') }
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $signals.Add('WindowsUpdate') }
    try {
        $ccm = Invoke-CimMethod -Namespace 'root\ccm\ClientSDK' -ClassName CCM_ClientUtilities -MethodName DetermineIfRebootPending -ErrorAction Stop
        if ($ccm.RebootPending -or $ccm.IsHardRebootPending) { $signals.Add('ConfigMgr') }
    }
    catch { }  # No ConfigMgr client
    $rebootPending = $signals.Count -gt 0
    # The OS build only moves to the fixed revision when the update completes at restart.
    if ($oobStatus -eq 'VULNERABLE' -and $rebootPending -and @($oobEvidence | Where-Object Found).Count) {
        $oobStatus = 'REBOOT PENDING'; $oobDetail += "; $oobKb installed, waiting for restart"
    }
    # PendingFileRenameOperations is set by many installers; reported, but not treated as a pending reboot on its own.
    if ((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue).PendingFileRenameOperations) {
        $signals.Add('PendingFileRename (info only)')
    }

    $rebootAfter = 'UNKNOWN'
    if ($patchAt) {
        if ($patchSrc -like '*date only*') {
            # Date-only evidence: decide on the calendar day; same day cannot be ordered.
            $rebootAfter = if ($boot.Date -gt $patchAt.Date) { 'YES' } elseif ($boot.Date -lt $patchAt.Date) { 'NO' } else { 'UNKNOWN' }
            if ($rebootAfter -eq 'UNKNOWN') { $manual.Add("Patch and last boot fall on the same day ($($boot.ToString('yyyy-MM-dd'))) and no exact install time was found (WU history, event logs, CBS). Reboot or recycle the app pools to be certain.") }
        }
        else { $rebootAfter = if ($boot -gt $patchAt) { 'YES' } else { 'NO' } }
    }
    elseif ($fileStatus -eq 'FIXED') {
        # The fix shipped 2026-12-08; fixed files on a server booted before that date were updated without a reboot since.
        if ($boot -lt $patchDate) { $rebootAfter = 'NO'; $patchSrc = 'inferred: fixed files, last boot before 2026-12-08' }
        elseif (-not $lite) { $manual.Add("Patch install time not found (no KB in Get-HotFix, WU history, event logs or CBS). Confirm the last reboot ($($boot.ToString('yyyy-MM-dd HH:mm'))) came after the .NET update, or recycle all ASP.NET app pools.") }
    }

    # ---- IIS worker processes ---------------------------------------------------------------------
    $staleBefore = if ($patchAt) { $patchAt } elseif ($fileStatus -eq 'FIXED') { $patchDate } else { $null }
    $workers = @()
    if (-not $lite) { try {
        $workers = @(Get-CimInstance Win32_Process -Filter "Name='w3wp.exe'" | ForEach-Object {
            $pool = if ($_.CommandLine -match '-ap\s+"([^"]+)"') { $Matches[1] } else { '' }
            [pscustomobject]@{
                PID                = $_.ProcessId
                AppPool            = $pool
                Started            = $_.CreationDate
                StartedBeforePatch = if ($staleBefore) { $_.CreationDate -lt $staleBefore } else { $null }
            }
        })
    }
    catch { $notes.Add('w3wp inventory failed') } }
    $staleW3wp = @($workers | Where-Object StartedBeforePatch -eq $true).Count

    # ---- Which update actually fixed it: latest December-or-later updates seen on the server ------------
    $monthOf = { param($t) if ($t -match '(\d{4})-(\d{2}) (Cumulative|Security)') { [int]$Matches[1] * 100 + [int]$Matches[2] } else { 0 } }
    $patchMonth = $patchDate.Year * 100 + $patchDate.Month
    $updSeen = @(@($wuHistory) + @($wuEvents) | Where-Object { $_.Title -match 'KB\d{6,7}' } | ForEach-Object {
        $kbn = [regex]::Match($_.Title, 'KB\d{6,7}').Value
        [pscustomobject]@{ KB = $kbn; Title = (($_.Title -split "`n")[0] -replace '^Installation Successful: Windows successfully installed the following update: ', '').Trim(); Date = $_.Date; Month = (& $monthOf $_.Title); IsNet = ($_.Title -match '\.NET Framework') }
    } | Sort-Object Date -Descending)
    $latestOsCu  = $updSeen | Where-Object { -not $_.IsNet -and $_.Month -ge $patchMonth -and $_.Title -match 'Cumulative Update|Security Update \(KB' } | Select-Object -First 1
    $latestNetCu = $updSeen | Where-Object { $_.IsNet -and $_.Month -ge $patchMonth } | Select-Object -First 1
    $kbWhen = { param($e) if ($e.InstalledAt) { ' (installed ' + ([datetime]$e.InstalledAt).ToString('yyyy-MM-dd HH:mm') + ')' } else { '' } }

    # NemesIIS (.NET): name the KB that put the fixed System.Web.dll in place.
    $netFound = @($kbEvidence | Where-Object Found)
    $netFixedBy = switch ($fileStatus) {
        'FIXED' {
            if ($netFound.Count) { (@($netFound | ForEach-Object { "$($_.KB)$(& $kbWhen $_)" }) -join ', ') + ' - .NET update 2026-12-08' }
            elseif ($latestNetCu) { "$($latestNetCu.KB) - later .NET update ($($latestNetCu.Title))" }
            elseif ($lite) { 'fixed System.Web.dll found (-Fast lite scan: KB not looked up)' }
            else { 'a later .NET update (fixed System.Web.dll found, KB not visible)' }
        }
        'VULNERABLE' { "Needs $(@($requiredKB) -join ' + ') or a later .NET update" }
        'NO FIX MAPPED' { 'No fix published for this OS / .NET version' }
        default { 'Unknown' }
    }

    # CVE-2026-105519 (Windows out-of-band).
    $oobFound = @($oobEvidence | Where-Object Found)
    $oobFixedBy = switch ($oobStatus) {
        'FIXED' {
            if ($oobFound.Count) { (@($oobFound | ForEach-Object { "$($_.KB)$(& $kbWhen $_)" }) -join ', ') + ' - out-of-band update 2026-12-10' }
            elseif ($latestOsCu) { "$($latestOsCu.KB) - later cumulative update (build $build.$ubr)" }
            else { "a later cumulative update (build $build.$ubr)" }
        }
        'REBOOT PENDING' { "$oobKb installed, restart pending" }
        'VULNERABLE' { "Needs $oobKb or a later cumulative update (build $($oobRow.Build).$($oobRow.MinUBR)+)" }
        'NO FIX MAPPED' { 'No fix published for this OS' }
        default { 'Unknown' }
    }

    # ---- CVE-2026-145705 (iis2bleed): HTTP.sys, fixed by the 2026-12-08 Windows cumulative update --------
    # Any build at or above the CVE-2026-105519 fixed build also has it, because that update is cumulative.
    $httpRow = @($httpMatrix | Where-Object { [int]$_.Build -eq $build -and $_.Sku -in $sku, 'Any' }) | Select-Object -First 1
    $httpStatus = 'NO FIX MAPPED'; $httpDetail = ''; $httpEvidence = @(); $httpKb = ''; $httpMinBuild = ''; $httpFixedBy = ''
    if ($httpRow -and $httpRow.NotAffected) {
        $httpStatus = 'NOT AFFECTED'; $httpDetail = "Microsoft does not list build $build for CVE-2026-145705"; $httpFixedBy = 'Not affected'
    }
    elseif ($httpRow -and $null -eq $ubr) {
        $httpStatus = 'UNKNOWN'; $httpDetail = 'OS build revision (UBR) could not be read'; $httpFixedBy = 'Unknown'
    }
    elseif ($httpRow) {
        $httpKb = $httpRow.KB
        $min = if ($httpMin."$build-$sku") { [int]$httpMin."$build-$sku" } elseif ($httpMin."$build") { [int]$httpMin."$build" } elseif ($httpRow.MinUBR) { [int]$httpRow.MinUBR } else { 0 }
        $buildDecides = ($min -and [int]$ubr -ge $min) -or ($oobRow -and [int]$ubr -ge [int]$oobRow.MinUBR)
        # -Fast lite: the KB record (CBS/Get-HotFix, slow) is only looked up for IIS servers whose OS build does not decide.
        if (-not $lite -or ($iisInstalled -eq 'YES' -and -not $buildDecides)) { $httpEvidence = @(foreach ($k in @($httpRow.KB, $httpRow.AltKB) | Where-Object { $_ }) { & $getEvidence $k }) }
        if ($min) { $httpMinBuild = "$build.$min" }
        $httpFound = @($httpEvidence | Where-Object Found)
        $httpHot = @($httpFound | Where-Object { $httpRow.AltKB -and $_.KB -eq $httpRow.AltKB })
        if ($min -and [int]$ubr -ge $min) { $httpStatus = 'FIXED'; $httpDetail = "OS build $build.$ubr is at or above $build.$min" }
        elseif ($oobRow -and [int]$ubr -ge [int]$oobRow.MinUBR) { $httpStatus = 'FIXED'; $httpDetail = "OS build $build.$ubr includes the 2026-12-10 cumulative out-of-band update" }
        elseif ($httpHot.Count) { $httpStatus = 'UNKNOWN'; $httpDetail = "Hotpatch $($httpRow.AltKB) evidence found; current activation unverified (build $build.$ubr)" }
        elseif (-not $min) {
            # Fixed build not published for this OS: fall back to the KB record.
            if ($httpFound.Count) { $httpStatus = 'UNKNOWN'; $httpDetail = "$httpKb installed; fixed build for $build not in the table" }
            else { $httpStatus = 'UNKNOWN'; $httpDetail = "Fixed build for $build not in the table and $(if ($httpKb) { $httpKb } else { 'the KB' }) not found" }
        }
        else {
            # Also pending when only the out-of-band update is waiting: it is cumulative and contains this fix.
            $httpStatus = if (($httpFound.Count -and $rebootPending) -or $oobStatus -eq 'REBOOT PENDING') { 'REBOOT PENDING' } else { 'VULNERABLE' }
            $httpDetail = "OS build $build.$ubr is below $build.$min"
        }
        $httpFixedBy = switch ($httpStatus) {
            'FIXED' {
                if ($httpFound.Count) { (@($httpFound | ForEach-Object { "$($_.KB)$(& $kbWhen $_)" }) -join ', ') + ' - cumulative update 2026-12-08' }
                elseif ($oobFound.Count -and $oobRow -and [int]$ubr -ge [int]$oobRow.MinUBR) { (@($oobFound | ForEach-Object { $_.KB }) -join ', ') + ' - out-of-band update 2026-12-10 (cumulative)' }
                elseif ($latestOsCu) { "$($latestOsCu.KB) - later cumulative update (build $build.$ubr)" }
                else { "a later cumulative update (build $build.$ubr)" }
            }
            'REBOOT PENDING' { if ($httpFound.Count) { "$httpKb installed, restart pending" } else { "$oobKb installed (includes this fix), restart pending" } }
            'VULNERABLE' { "Needs $(if ($httpKb) { $httpKb } else { 'the 2026-12-08 cumulative update' })$(if ($oobKb) { " or $oobKb" }) or a later cumulative update" }
            default { 'Unknown' }
        }
    }
    else { $httpDetail = "OS build $build is not in the CVE-2026-145705 table"; $httpFixedBy = 'Not listed by Microsoft (unsupported OS?)' }
    if ($httpStatus -in 'UNKNOWN', 'NO FIX MAPPED' -and $iisInstalled -ne 'NO') {
        $manual.Add("CVE-2026-145705 (iis2bleed): $httpDetail. Check MSRC for the fix for this OS and compare the OS build.")
    }

    # ---- Forms authentication (condition for CVE-2026-105519) -------------------------------------
    # Heuristic: web.config files in every virtual directory of the site (the root and each application) and up to 3 levels
    # below each. Inherited, location-based or encrypted configuration can be missed: NOT FOUND is not proof.
    # The same pass looks for static ASP.NET machine keys: a leaked static key (NemesIIS, iis2bleed) stays valid after patching.
    $formsSites = New-Object System.Collections.Generic.List[string]
    $mkFiles = New-Object System.Collections.Generic.List[string]
    $cfgSeen = @{}   # virtual directories overlap: each web.config is read once, the result is reused per site
    $authzSites = New-Object System.Collections.Generic.List[string]    # Forms + <authorization> deny rules = the CVE-2026-105519 condition
    $encKeyFiles = New-Object System.Collections.Generic.List[string]   # <machineKey> section encrypted: keys not readable here
    $macOffFiles = New-Object System.Collections.Generic.List[string]   # enableViewStateMac="false"
    $cfgModules = New-Object System.Collections.Generic.List[object]    # non-Microsoft managed modules in web.config
    $keyIds = @{}                                                       # fingerprints of static validation keys (never the key itself)
    $cfgTest = {
        param([string]$t)
        $kid = ''
        $km = [regex]::Match($t, '<machineKey[^>]*validationKey\s*=\s*["'']([0-9A-Fa-f]{16,})', 'IgnoreCase')
        if ($km.Success) {
            # First 16 hex characters of SHA-256 over the upper-case key: enough to spot the same key on several servers.
            $h = [Security.Cryptography.SHA256]::Create()
            try { $kid = ([BitConverter]::ToString($h.ComputeHash([Text.Encoding]::ASCII.GetBytes($km.Groups[1].Value.ToUpperInvariant())))).Replace('-', '').Substring(0, 16) }
            finally { $h.Dispose() }
        }
        $mods = @()
        foreach ($blk in [regex]::Matches($t, '<modules[^>]*>[\s\S]*?</modules>', 'IgnoreCase')) {
            foreach ($am in [regex]::Matches($blk.Value, '<add\s[^>]*type\s*=\s*["'']([^"'',]+)', 'IgnoreCase')) {
                $ty = $am.Groups[1].Value.Trim()
                if ($ty -notmatch '^(System|Microsoft)\.') { $mods += $ty }
            }
        }
        @{
            Forms  = [regex]::IsMatch($t, '<authentication[^>]*mode\s*=\s*["'']Forms["'']', 'IgnoreCase')
            Authz  = [regex]::IsMatch($t, '<authorization>[\s\S]*?<deny\s', 'IgnoreCase')
            Key    = [regex]::IsMatch($t, $mkRx, 'IgnoreCase')
            KeyId  = $kid
            KeyEnc = [regex]::IsMatch($t, '<machineKey\s[^>]*configProtectionProvider', 'IgnoreCase')
            MacOff = [regex]::IsMatch($t, 'enableViewStateMac\s*=\s*["'']false["'']', 'IgnoreCase')
            Mods   = $mods
        }
    }
    $mkRx = '<machineKey[^>]*(validationKey|decryptionKey)\s*=\s*["''](?!AutoGenerate)[0-9A-Fa-f]{16,}'
    foreach ($s in @($sites | Where-Object { -not $lite })) {
        $cfgRoots = @(@($s.AllPaths) + @($s.PhysicalPath) | Where-Object { $_ } | Sort-Object -Unique)
        $hit = $false; $authzHit = $false
        foreach ($cfgRoot in $cfgRoots) {
            if (-not (Test-Path -LiteralPath $cfgRoot)) { continue }
            try {
                foreach ($c in @(Get-ChildItem -LiteralPath $cfgRoot -Filter web.config -Recurse -Depth 3 -File -ErrorAction SilentlyContinue)) {
                    # One read per file for both tests. Double or single quotes around the value.
                    $res = $cfgSeen[$c.FullName]
                    if (-not $res) {
                        $txt = try { [IO.File]::ReadAllText($c.FullName) } catch { '' }
                        $res = & $cfgTest $txt
                        $cfgSeen[$c.FullName] = $res
                        if ($res.Key) { $mkFiles.Add($c.FullName) }
                        if ($res.KeyId) { $keyIds[$res.KeyId] = $true }
                        if ($res.KeyEnc) { $encKeyFiles.Add($c.FullName) }
                        if ($res.MacOff) { $macOffFiles.Add($c.FullName) }
                        foreach ($mt in $res.Mods) { $cfgModules.Add([pscustomobject]@{ File = $c.FullName; Type = $mt }) }
                    }
                    if ($res.Forms -and -not $hit) { $formsSites.Add($s.Name); $hit = $true }
                    if ($res.Authz -and -not $authzHit) { $authzSites.Add($s.Name); $authzHit = $true }
                }
            }
            catch { }
        }
    }
    $formsAuth = if ($lite) { 'SKIPPED (not exposed, -Fast)' } elseif ($formsSites.Count) { 'YES' } elseif ($iisInstalled -eq 'NO') { 'NO' } elseif ($mwaOK) { 'NOT FOUND' } else { 'UNKNOWN' }
    if ($formsSites.Count) { $notes.Add("Forms authentication found in: $($formsSites -join ', '). These sites match the exploitation condition for CVE-2026-105519.") }
    foreach ($fw in 'Framework', 'Framework64') {
        foreach ($cf in 'machine.config', 'web.config') {
            $p = Join-Path $env:windir "Microsoft.NET\$fw\v4.0.30319\Config\$cf"
            if (-not (Test-Path -LiteralPath $p)) { continue }
            $fr = & $cfgTest $(try { [IO.File]::ReadAllText($p) } catch { '' })
            if ($fr.Key) { $mkFiles.Add($p) }
            if ($fr.KeyId) { $keyIds[$fr.KeyId] = $true }
            if ($fr.KeyEnc) { $encKeyFiles.Add($p) }
        }
    }
    $staticKey = if ($mkFiles.Count) { 'YES' } elseif ($lite) { 'SKIPPED (not exposed, -Fast)' } elseif ($iisInstalled -eq 'NO') { 'NO' } elseif ($mwaOK) { 'NOT FOUND' } else { 'UNKNOWN' }
    if ($mkFiles.Count) { $notes.Add("Static ASP.NET machine key in: $($mkFiles -join ', '). If this server may have been compromised, rotate it: a leaked static key stays valid after patching.") }
    if ($encKeyFiles.Count) { $notes.Add("Encrypted <machineKey> section in: $($encKeyFiles -join ', '). The keys could not be checked; if they are static, the same advice applies.") }
    $formsAccessSites = @($authzSites | Where-Object { $formsSites -contains $_ })
    $formsAccess = if ($lite) { 'SKIPPED (not exposed, -Fast)' } elseif ($formsAccessSites.Count) { 'YES' } elseif ($formsSites.Count) { 'NO RULES FOUND' } else { 'n/a' }
    if ($formsAccessSites.Count) { $notes.Add("Forms authentication with <authorization> deny rules in: $($formsAccessSites -join ', '). These sites match the full exploitation condition for CVE-2026-105519; patch them first.") }

    # ViewState MAC: mandatory since .NET 4.5.2 unless switched off machine-wide in the registry (AspNetEnforceViewStateMac = 0).
    # Without MAC, forged ViewState needs no machine key at all.
    $vsMacOff = @(foreach ($k in 'HKLM:\SOFTWARE\Microsoft\.NETFramework\v4.0.30319', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\.NETFramework\v4.0.30319') {
        $v = (Get-ItemProperty -LiteralPath $k -Name AspNetEnforceViewStateMac -ErrorAction SilentlyContinue).AspNetEnforceViewStateMac
        if ($null -ne $v -and [int]$v -eq 0) { $k }
    })
    $viewStateMac = if ($vsMacOff.Count) { 'DISABLED (registry AspNetEnforceViewStateMac = 0)' } elseif ($macOffFiles.Count) { 'ENFORCED (web.config sets false, ignored by .NET 4.5.2+)' } else { 'ENFORCED' }
    if ($vsMacOff.Count) { $manual.Add("ViewState MAC is switched off machine-wide (AspNetEnforceViewStateMac = 0 in $($vsMacOff -join ', ')). Forged ViewState then needs no machine key. Remove the value unless an application really needs it.") }

    # App pools running as LocalSystem: a compromise of the site is a compromise of the server.
    $systemPools = @($pools | Where-Object { $_.Identity -eq 'LocalSystem' } | ForEach-Object Name)
    if ($systemPools.Count) { $notes.Add("App pool(s) running as LocalSystem: $($systemPools -join ', '). Any of these IIS flaws then gives full control of the server; use ApplicationPoolIdentity or a dedicated account.") }

    # HTTP.sys protocols (context for iis2bleed, which sits in HTTP/2 and HTTP/3 range handling). Not a mitigation.
    $hp = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters' -ErrorAction SilentlyContinue
    $regState = { param($v, $def) if ($null -ne $v) { if ([int]$v -eq 0) { 'off' } else { 'on' } } else { $def } }
    $h2Tls = & $regState $hp.EnableHttp2Tls 'default (on)'; $h2Clr = & $regState $hp.EnableHttp2Cleartext 'default'; $h3 = & $regState $hp.EnableHttp3 'default (OS dependent)'
    $httpProtocols = 'HTTP/2 over TLS: {0}; HTTP/2 cleartext: {1}; HTTP/3: {2}' -f $h2Tls, $h2Clr, $h3
    # The researchers' workaround when the update cannot be installed yet: EnableHttp2Tls = 0, EnableHttp2Cleartext = 0 and
    # HTTP/3 off. Read from the registry only; it takes effect after the HTTP service or server restarts.
    $httpWorkaround = if ($h2Tls -eq 'off' -and $h2Clr -eq 'off' -and $h3 -eq 'off') { 'ACTIVE' } elseif ($h2Tls -eq 'off' -or $h2Clr -eq 'off') { 'PARTIAL' } else { 'NO' }
    if ($httpStatus -eq 'VULNERABLE' -and $iisInstalled -ne 'NO') {
        switch ($httpWorkaround) {
            'ACTIVE'  { $httpFixedBy += ' (temporary workaround configured: HTTP/2 and HTTP/3 off)'; $notes.Add('iis2bleed: HTTP/2 and HTTP/3 are switched off in HTTP.sys (temporary workaround; effective after the HTTP service or server restarted). Still install the update and switch them back on.') }
            'PARTIAL' { $httpFixedBy += ' (workaround incomplete)'; $manual.Add("iis2bleed workaround incomplete: $httpProtocols. All of EnableHttp2Tls, EnableHttp2Cleartext and EnableHttp3 must be 0 (HTTP/3 is attackable too). Better: install the update.") }
        }
    }
    # Servers without IIS: name other web services that use HTTP.sys (context for iis2bleed; the verdict stays IIS-based).
    $httpSysApps = @()
    if ($iisInstalled -eq 'NO') {
        foreach ($svcPair in @(@('adfssrv', 'AD FS'), @('SQLServerReportingServices', 'SQL Server Reporting Services'), @('PowerBIReportServer', 'Power BI Report Server'),
                               @('ReportServer', 'Reporting Services (older)'))) {
            $sv = Get-Service -Name $svcPair[0] -ErrorAction SilentlyContinue
            if ($sv -and $sv.Status -eq 'Running') { $httpSysApps += $svcPair[1] }
        }
        if ($httpSysApps.Count -and $httpStatus -in 'VULNERABLE', 'UNKNOWN') {
            $notes.Add("iis2bleed: no IIS, but $($httpSysApps -join ', ') serve(s) HTTP through HTTP.sys. The researchers report that other HTTP.sys applications using HTTP/2 or HTTP/3 can be affected too; install the update with priority.")
        }
    }

    # ---- Context ----------------------------------------------------------------------------------
    $exchange   = Test-Path 'HKLM:\SOFTWARE\Microsoft\ExchangeServer\v15\Setup'
    $sharepoint = Test-Path 'HKLM:\SOFTWARE\Microsoft\Shared Tools\Web Server Extensions\16.0'
    if ($exchange -or $sharepoint) { $notes.Add('Exchange/SharePoint server: ASP.NET on .NET Framework, treat as high priority.') }
    if ($exposure -like 'EXPOSED*') {
        $notes.Add('NemesIIS and CVE-2026-105519 were exploited in the wild, and iis2bleed can leak the machine key. If this server was reachable from untrusted networks before patching, check for compromise and rotate ASP.NET machine keys after patching.')
    }
    $containerHost = [bool](Get-Service docker, containerd -ErrorAction SilentlyContinue)
    if ($containerHost) {
        $manual.Add('Container runtime present: host patching does not update .NET Framework inside Windows container images. Rebuild ASP.NET images from aspnet 4.8/4.8.1 tags dated 20261208 or later; .NET 3.5 images need the update installed in the Dockerfile.')
    }

    # ---- Optional threat hunt ---------------------------------------------------------------------
    # Kept as top-level properties: WinRM serialises nested objects only one level deep.
    # Default (-ThreatHunt) = v3.3 behaviour. -DeepHunt = bounded v4-style hunt with coverage reporting.
    $huntSince = $null; $huntLogHits = @(); $huntWebFiles = @(); $hunt1309 = $null; $huntStatus = 'NOT RUN'
    $huntDefender = @(); $huntW3wpChildren = @(); $huntModules = @(); $huntStrong = 0; $huntNotes = New-Object System.Collections.Generic.List[string]
    $huntTempAsp = @(); $huntTempAspCount = $null; $hunt1316 = $null; $huntCfgChanges = $null; $huntPersist = @(); $huntMgdMods = @(); $huntLeadExtra = 0
    $dState = @{ Capped = $false; High = 0; Lead = 0; Omitted = 0 }
    if ($Hunt) {
        $since = (Get-Date).AddDays(-$HuntDays)
        # Shared by the quick hunt and -DeepHunt, so both judge the same things the same way.
        # Shells and recon tools that w3wp.exe has no normal reason to start:
        $shellRx = '(?i)\\(cmd|powershell|pwsh|whoami|net1?|nltest|certutil|bitsadmin|rundll32|regsvr32|mshta|wscript|cscript|csc|curl|bash|schtasks|wmic|systeminfo|tasklist|quser|reg)\.exe$'
        # Defender threat names that point at IIS exploitation, web shells or backdoors (strong); other detections are leads.
        $defRx = 'IIS|WebShell|Webshell|Backdoor:(ASP|MSIL|Win)|HackTool|Exploit:'
        $logHits = New-Object System.Collections.Generic.List[object]
        $roots = @("$env:SystemDrive\inetpub\logs\LogFiles", "$env:windir\System32\LogFiles\HTTPERR") + @($sites | ForEach-Object LogDirectory) |
            Where-Object { $_ } | Sort-Object -Unique
        $webFiles = New-Object System.Collections.Generic.List[object]
        # When were updates installed? Web files changed within 2 hours of an install are most likely the update itself
        # (Exchange/SharePoint security updates and .NET updates rewrite files in web roots).
        $updTimes = New-Object System.Collections.Generic.List[datetime]
        foreach ($u in @($updSeen) + @($setupEvents)) { if ($u.Date) { $updTimes.Add([datetime]$u.Date) } }
        foreach ($e in @($kbEvidence) + @($oobEvidence) + @($httpEvidence)) { if ($e.InstalledAt) { $updTimes.Add([datetime]$e.InstalledAt) } }
        try {   # MSI-based updates (Exchange SU, SharePoint) log to the Application log, not to Windows Update history
            foreach ($ev in @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'MsiInstaller'; Id = 1022, 11707, 11728; StartTime = $since.AddDays(-1) } -MaxEvents 500 -ErrorAction Stop)) { $updTimes.Add($ev.TimeCreated) }
        }
        catch { }
        $nearUpdate = { param($t) if (-not $t) { return $false }; foreach ($u in $updTimes) { if ([Math]::Abs(([datetime]$t - $u).TotalMinutes) -le 120) { return $true } }; $false }
        $webExt = '.aspx', '.ashx', '.asmx', '.asax', '.ascx', '.svc', '.config', '.cs', '.vb', '.dll'
        $evt1309 = 0

        if (-not $Deep) {
            # ---- v3.3 hunt (a locked or unreadable file no longer aborts the whole folder) ----
            foreach ($root in $roots) {
                if (-not (Test-Path -LiteralPath $root)) { continue }
                $unreadable = 0
                try {
                    foreach ($lf in @(Get-ChildItem -LiteralPath $root -Filter *.log -Recurse -File -ErrorAction SilentlyContinue | Where-Object LastWriteTime -ge $since)) {
                        try {
                            $m = @(Select-String -LiteralPath $lf.FullName -Pattern $HuntPattern -ErrorAction Stop)
                            if ($m.Count) { $logHits.Add([pscustomobject]@{ File = $lf.FullName; Matches = $m.Count; FirstLine = $m[0].LineNumber }) }
                        }
                        catch { $unreadable++ }
                    }
                }
                catch { $manual.Add("Log hunt incomplete for $root") }
                if ($unreadable) { $manual.Add("Log hunt: $unreadable file(s) in $root could not be read (locked or access denied).") }
            }
            $seenWeb = @{}
            foreach ($s in $sites) {
                $perSite = 0
                foreach ($wp in @(@($s.AllPaths) + @($s.PhysicalPath) | Where-Object { $_ } | Sort-Object -Unique)) {
                    if ($perSite -ge 200 -or -not (Test-Path -LiteralPath $wp)) { continue }
                    try {
                        Get-ChildItem -LiteralPath $wp -Recurse -File -ErrorAction SilentlyContinue |
                            Where-Object { $_.Extension -in $webExt -and ($_.LastWriteTime -ge $since -or $_.CreationTime -ge $since) -and -not $seenWeb.ContainsKey($_.FullName) } |
                            Select-Object -First (200 - $perSite) |
                            ForEach-Object { $seenWeb[$_.FullName] = $true; $perSite++; $webFiles.Add([pscustomobject]@{ Site = $s.Name; File = $_.FullName; Created = $_.CreationTime; Modified = $_.LastWriteTime; DuringUpdate = [bool](& $nearUpdate $_.LastWriteTime) }) }
                    }
                    catch { $manual.Add("Web file scan incomplete for site $($s.Name) ($wp)") }
                }
            }
            $evt1309 = try { @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Id = 1309; StartTime = $since } -ErrorAction Stop).Count } catch { 0 }

            # Strong signal 1: Microsoft Defender detections on this server related to IIS exploits, webshells, backdoors.
            try {
                if (-not (Get-Command Get-MpThreatDetection -ErrorAction SilentlyContinue)) { throw 'Defender cmdlets not available' }
                # One Get-MpThreat call for all names instead of one per detection.
                $tName = @{}; foreach ($t in @(Get-MpThreat -ErrorAction SilentlyContinue)) { $tName["$($t.ThreatID)"] = "$($t.ThreatName)" }
                $huntDefender = @(Get-MpThreatDetection -ErrorAction Stop | Where-Object { $_.InitialDetectionTime -ge $since } | ForEach-Object {
                    [pscustomobject]@{ Time = $_.InitialDetectionTime; Threat = $tName["$($_.ThreatID)"]; Resources = (@($_.Resources) -join '; '); Action = "$($_.ActionSuccess)" }
                } | Where-Object { $_.Threat -match $defRx })
            }
            catch { $huntNotes.Add('Defender detections not available (Defender not running or another AV in use).') }

            # Strong signal 2: w3wp.exe starting shells or recon tools. Needs Security 4688 (with command line) or Sysmon 1.
            $sawProcLog = $false
            foreach ($spec in @(@{ Log = 'Security'; Id = 4688; Src = 'Security 4688'; P = 'ParentProcessName'; C = 'NewProcessName' },
                                @{ Log = 'Microsoft-Windows-Sysmon/Operational'; Id = 1; Src = 'Sysmon 1'; P = 'ParentImage'; C = 'Image' })) {
                try {
                    $ev = @(Get-WinEvent -FilterHashtable @{ LogName = $spec.Log; Id = $spec.Id; StartTime = $since } -MaxEvents $MaxEvents -ErrorAction Stop)
                    $sawProcLog = $true
                    if ($ev.Count -ge $MaxEvents) { $huntNotes.Add("$($spec.Src): only the newest $MaxEvents events were checked; older w3wp.exe child processes in the period may be missed. Raise -MaxEvents or use a shorter -HuntDays.") }
                    $huntW3wpChildren += @($ev | Where-Object {
                        # Only events whose fields mention w3wp.exe and a shell/recon tool are parsed as XML (slow).
                        $vals = @($_.Properties | ForEach-Object { "$($_.Value)" })
                        ($vals -match '(?i)\\w3wp\.exe$') -and ($vals -match $shellRx)
                    } | ForEach-Object {
                        $x = [xml]$_.ToXml(); $d = @{}
                        foreach ($n in @($x.Event.EventData.Data)) { if ($n.Name) { $d[[string]$n.Name] = [string]$n.'#text' } }
                        if ($d[$spec.P] -match '(?i)\\w3wp\.exe$' -and $d[$spec.C] -match $shellRx) {
                            [pscustomobject]@{ Time = $_.TimeCreated; Source = $spec.Src; Process = $d[$spec.C]; CommandLine = "$($d['CommandLine'])" }
                        }
                    })
                }
                catch { }   # no events (normal) or log not present
            }
            if (-not $sawProcLog) { $huntNotes.Add('No process creation events (Security 4688 or Sysmon 1) in the period: w3wp.exe child processes could not be checked. Check in Defender for Endpoint or your EDR.') }
        }
        else {
            # ---- -DeepHunt: bounded, read-only, every area reports its coverage -------------------
            function Add-DCov([string]$Area, [string]$State, [int]$Count, [string]$Detail) {
                $dCoverage.Add([pscustomobject]@{ Area = $Area; State = $State; Examined = $Count; Detail = $Detail })
                if ($State -in 'INCOMPLETE', 'LIMITED') { $manual.Add("Deep hunt - ${Area}: $State. $Detail") }
            }
            function Add-DFinding([string]$Type, [string]$Level, $When, [string]$Source, [string]$Detail, [string]$Rule, [string]$Sha) {
                if ($Level -eq 'HIGH') { $dState.High++ }; if ($Level -eq 'LEAD') { $dState.Lead++ }
                if ($dFindings.Count -ge $dFindingCap) {
                    $dState.Capped = $true; $dState.Omitted++
                    if ($Level -ne 'HIGH') { return }
                    $replace = -1
                    for ($i = $dFindings.Count - 1; $i -ge 0; $i--) { if ($dFindings[$i].Level -ne 'HIGH') { $replace = $i; break } }
                    if ($replace -lt 0) { return }; $dFindings.RemoveAt($replace)
                }
                $t = ''
                if ($When) { try { $t = ([datetime]$When).ToString('o') } catch { } }
                $dFindings.Add([pscustomobject]@{ Type = $Type; Level = $Level; Time = $t; Source = $Source; Detail = $Detail; Rule = $Rule; SHA256 = $Sha })
            }
            function ConvertTo-LogTime([string]$Line, [bool]$IsUtc) {
                # W3C logs: yyyy-MM-dd HH:mm:ss. IIS site logs are UTC; HTTPERR logs are written in local time.
                if ($Line -match '^(\d{4}-\d\d-\d\d)\s+(\d\d:\d\d:\d\d)\s') {
                    try {
                        $style = if ($IsUtc) { [Globalization.DateTimeStyles]::AssumeUniversal } else { [Globalization.DateTimeStyles]::AssumeLocal }
                        return ([datetime]::ParseExact("$($Matches[1]) $($Matches[2])", 'yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture, $style)).ToLocalTime()
                    }
                    catch { }
                }
                return $null
            }
            function Get-EventsSafe([hashtable]$Filter, [int]$Max) {
                # Get-WinEvent THROWS when nothing matches. That is a normal clean result, not an error.
                try { Get-WinEvent -FilterHashtable $Filter -MaxEvents $Max -ErrorAction Stop }
                catch {
                    if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*' -or $_.Exception.Message -like 'No events were found*') { return }
                    throw
                }
            }
            function Get-EventDataMap($Ev) {
                $d = @{}
                try {
                    [xml]$xml = $Ev.ToXml()
                    foreach ($node in @($xml.Event.EventData.Data)) { if ($node.Name) { $d[[string]$node.Name] = [string]$node.'#text' } }
                }
                catch { }
                return $d
            }

            # 1. IIS / HTTPERR logs: streaming scan, bounded by MaxLogFiles / MaxLogMB, raw lines are never exported.
            $rx = New-Object System.Text.RegularExpressions.Regex($HuntPattern, ([System.Text.RegularExpressions.RegexOptions]::IgnoreCase -bor [System.Text.RegularExpressions.RegexOptions]::Compiled))
            $buf = New-Object char[] 1048576
            $sha = [Security.Cryptography.SHA256]::Create()
            $logFiles = 0; $logScanned = 0; $logFail = 0; $logLimited = $false; $byteCap = [int64]$MaxLogMB * 1MB
            :allLogs foreach ($root in $roots) {
                if (-not (Test-Path -LiteralPath $root -PathType Container)) { continue }
                $isUtc = $root -notmatch 'HTTPERR'
                try { $cands = @(Get-ChildItem -LiteralPath $root -Filter *.log -Recurse -File -ErrorAction SilentlyContinue | Where-Object LastWriteTime -ge $since | Sort-Object LastWriteTime -Descending) }
                catch { $logFail++; continue }
                foreach ($lf in $cands) {
                    if ($logFiles -ge $MaxLogFiles) { $logLimited = $true; break allLogs }
                    $logFiles++
                    $fs = $null; $sr = $null
                    try {
                        $fs = [IO.File]::Open($lf.FullName, 'Open', 'Read', 'ReadWrite')   # IIS keeps the current log open for writing
                        $sr = New-Object System.IO.StreamReader -ArgumentList $fs
                        # Block-wise scan: one regex test per 1 MB block; lines are only split and numbered when the block matches.
                        $cnt = 0; $first = 0; $perFile = 0; $lineBase = 0; $carry = ''
                        $onHit = {
                            param($hitLine, $hitNo)
                            $cnt++; if (-not $first) { $first = $hitNo }
                            if ($perFile -lt 20) {
                                $perFile++
                                $digest = ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($hitLine)))).Replace('-', '').ToLowerInvariant()
                                Add-DFinding 'HTTP_PATTERN' 'LEAD' (ConvertTo-LogTime $hitLine $isUtc) $lf.FullName "line=$hitNo; matched regex; raw request not exported" $HuntPattern $digest
                            }
                        }
                        while (($read = $sr.Read($buf, 0, $buf.Length)) -gt 0) {
                            $text = $carry + [string]::new($buf, 0, $read)
                            $cut = $text.LastIndexOf([char]10)
                            if ($cut -lt 0) { $carry = $text; if ($carry.Length -gt 200000) { $carry = ''; $logLimited = $true }; continue }
                            $block = $text.Substring(0, $cut + 1); $carry = $text.Substring($cut + 1)
                            if ($rx.IsMatch($block)) {
                                $i = 0
                                foreach ($ln in $block.Split([char]10)) {
                                    $i++
                                    if ($ln.Length -gt 50000) { $logLimited = $true; continue }
                                    if ($rx.IsMatch($ln)) { . $onHit $ln ($lineBase + $i) }
                                }
                            }
                            $lineBase += $block.Length - $block.Replace("`n", '').Length
                            if ($fs.Position -gt $byteCap) { $logLimited = $true; break }
                        }
                        if ($carry.Length -and $rx.IsMatch($carry)) { . $onHit $carry ($lineBase + 1) }
                        if ($cnt) { $logHits.Add([pscustomobject]@{ File = $lf.FullName; Matches = $cnt; FirstLine = $first }) }
                        $logScanned++
                    }
                    catch { $logFail++ }
                    finally { if ($sr) { $sr.Dispose() }; if ($fs) { $fs.Dispose() } }
                }
            }
            $sha.Dispose()
            $logState = if ($logLimited) { 'LIMITED' } elseif ($logFail) { 'INCOMPLETE' } elseif (-not $logScanned) { 'UNAVAILABLE' } else { 'OK' }
            Add-DCov 'IIS/HTTPERR logs' $logState $logScanned "candidate files=$logFiles; unreadable=$logFail; limits: $MaxLogFiles files, $MaxLogMB MB per file; retention before the window unknown"

            # 2. Recently changed application files in ALL virtual directories (leads: deployments look the same).
            $webCount = 0; $webFail = 0; $webLimited = $false; $seenFiles = @{}
            :allWeb foreach ($s in $sites) {
                foreach ($p in @(@($s.AllPaths) + @($s.PhysicalPath) | Where-Object { $_ } | Sort-Object -Unique)) {
                    if (-not (Test-Path -LiteralPath $p -PathType Container)) { $webFail++; continue }
                    # Manual walk: skips reparse points, node_modules and .git; one unreadable folder does not stop the rest.
                    $stack = New-Object System.Collections.Generic.Stack[string]
                    $stack.Push($p)
                    while ($stack.Count) {
                        $dir = $stack.Pop()
                        try {
                            $di = New-Object System.IO.DirectoryInfo -ArgumentList $dir
                            foreach ($sub in $di.EnumerateDirectories()) {
                                if ($sub.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
                                if ($sub.Name -in 'node_modules', '.git') { continue }
                                $stack.Push($sub.FullName)
                            }
                            foreach ($f in $di.EnumerateFiles()) {
                                if ($webExt -notcontains $f.Extension.ToLowerInvariant()) { continue }
                                if (-not ($f.LastWriteTime -ge $since -or $f.CreationTime -ge $since)) { continue }
                                if ($seenFiles.ContainsKey($f.FullName)) { continue }
                                $seenFiles[$f.FullName] = $true
                                if ($webCount -ge $MaxWebFiles) { $webLimited = $true; break allWeb }
                                $webCount++
                                $digest = ''
                                if ($f.Length -le 20MB) { try { $digest = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256 -ErrorAction Stop).Hash } catch { $webFail++ } }
                                $duringUpd = [bool](& $nearUpdate $f.LastWriteTime)
                                $webFiles.Add([pscustomobject]@{ Site = $s.Name; File = $f.FullName; Created = $f.CreationTime; Modified = $f.LastWriteTime; SHA256 = $digest; DuringUpdate = $duringUpd })
                                Add-DFinding 'RECENT_WEB_FILE' $(if ($duringUpd) { 'INFO' } else { 'LEAD' }) $f.LastWriteTime $f.FullName "site=$($s.Name); created=$($f.CreationTime.ToString('o')); size=$($f.Length); $(if ($duringUpd) { 'changed within 2 h of an update install' } else { 'no update install near this time' })" 'recent application file' $digest
                            }
                        }
                        catch { $webFail++ }
                    }
                }
            }
            $webState = if ($webLimited) { 'LIMITED' } elseif ($webFail) { 'INCOMPLETE' } elseif (-not $sites.Count) { 'UNAVAILABLE' } else { 'OK' }
            Add-DCov 'Web file changes' $webState $webCount "failures=$webFail; limit $MaxWebFiles files; node_modules/.git/reparse points skipped; changes are deployment candidates, not proof of a web shell"

            # 3. Process creation by the IIS worker. Needs Sysmon or Security 4688 auditing and enough retention;
            #    no event does NOT mean no process was started.
            $procOk = 0
            foreach ($spec in @(@{ Area = 'Sysmon process creation'; Log = 'Microsoft-Windows-Sysmon/Operational'; Id = 1 }, @{ Area = 'Security 4688 process creation'; Log = 'Security'; Id = 4688 })) {
                $seen = 0; $state = 'OK'; $detail = ''
                try {
                    $evts = @(Get-EventsSafe @{ LogName = $spec.Log; Id = $spec.Id; StartTime = $since } $MaxEvents)
                    $seen = $evts.Count
                    if (-not $seen) { $state = 'UNAVAILABLE'; $detail = 'no events in the window (not installed, audit policy off, or log rolled over)' }
                    elseif ($seen -ge $MaxEvents) { $state = 'LIMITED'; $detail = "newest $MaxEvents events only"; $procOk++ }
                    else { $procOk++ }
                    foreach ($e in $evts) {
                        # Cheap test on the raw field values first; only candidate events are parsed as XML (slow).
                        $vals = @($e.Properties | ForEach-Object { "$($_.Value)" })
                        if (-not (($vals -match '(?i)\\w3wp\.exe$') -and ($vals -match $shellRx))) { continue }
                        $d = Get-EventDataMap $e
                        $parent = if ($d.ContainsKey('ParentImage')) { $d['ParentImage'] } elseif ($d.ContainsKey('ParentProcessName')) { $d['ParentProcessName'] } else { '' }
                        $image  = if ($d.ContainsKey('Image')) { $d['Image'] } elseif ($d.ContainsKey('NewProcessName')) { $d['NewProcessName'] } else { '' }
                        if ($parent -match '(?i)(^|\\)w3wp\.exe$' -and $image -match $shellRx) {
                            $huntW3wpChildren += [pscustomobject]@{ Time = $e.TimeCreated; Source = $spec.Log; Process = $image; CommandLine = "$($d['CommandLine'])" }
                            Add-DFinding 'IIS_CHILD_PROCESS' 'HIGH' $e.TimeCreated $spec.Log "parent=w3wp.exe; child=$(Split-Path -Leaf $image); event=$($e.RecordId)" 'web worker started a command interpreter or LOLBin' ''
                        }
                    }
                }
                catch { $state = 'UNAVAILABLE'; $detail = $_.Exception.Message }
                Add-DCov $spec.Area $state $seen $detail
            }
            if (-not $procOk) { $manual.Add('Deep hunt: no process-creation telemetry (Sysmon 1 / Security 4688) in the window, so w3wp.exe child processes could not be assessed. Check EDR/MDE.') }

            # 4. ASP.NET event 1309 (context only; also fires for harmless application errors).
            try {
                $ev1309 = @(Get-EventsSafe @{ LogName = 'Application'; Id = 1309; StartTime = $since } $MaxEvents)
                $evt1309 = $ev1309.Count
                Add-DCov 'ASP.NET 1309' $(if ($ev1309.Count -ge $MaxEvents) { 'LIMITED' } else { 'OK' }) $ev1309.Count 'Context only; includes benign application exceptions'
            }
            catch { Add-DCov 'ASP.NET 1309' 'UNAVAILABLE' 0 $_.Exception.Message }

            # 5. Local Defender telemetry. This is NOT a Microsoft Defender for Endpoint (cloud) query.
            try {
                if (-not (Get-Command Get-MpThreatDetection -ErrorAction SilentlyContinue)) { throw 'Defender cmdlets not available on this server' }
                $tName = @{}; foreach ($tn in @(Get-MpThreat -ErrorAction SilentlyContinue)) { $tName["$($tn.ThreatID)"] = "$($tn.ThreatName)" }
                $threats = @(Get-MpThreatDetection -ErrorAction Stop | Where-Object { $_.InitialDetectionTime -ge $since })
                foreach ($t in $threats) {
                    $nm = $tName["$($t.ThreatID)"]
                    # Same rule as the quick hunt: IIS/web shell/backdoor names are HIGH, any other detection is a LEAD.
                    $relevant = $nm -match $defRx
                    if ($relevant) { $huntDefender += [pscustomobject]@{ Time = $t.InitialDetectionTime; Threat = $nm; Resources = (@($t.Resources) -join '; '); Action = "$($t.ActionSuccess)" } }
                    Add-DFinding 'DEFENDER_DETECTION' $(if ($relevant) { 'HIGH' } else { 'LEAD' }) $t.InitialDetectionTime 'Microsoft Defender Antivirus' "Threat=$nm; ThreatID=$($t.ThreatID); ActionSuccess=$($t.ActionSuccess)" $(if ($relevant) { 'IIS/web shell/backdoor detection; correlate in the Defender portal' } else { 'detection not obviously IIS-related; check it' }) ''
                }
                Add-DCov 'Defender AV (local)' 'OK' $threats.Count "IIS-related (HIGH): $(@($huntDefender).Count); other (LEAD): $($threats.Count - @($huntDefender).Count). Local telemetry only, not MDE alerts"
            }
            catch { Add-DCov 'Defender AV (local)' 'UNAVAILABLE' 0 $_.Exception.Message }

            # 6. Time association between a HIGH finding and a log pattern hit (association, not proof).
            $highs = @($dFindings | Where-Object { $_.Level -eq 'HIGH' -and $_.Time })
            $lhits = @($dFindings | Where-Object { $_.Type -eq 'HTTP_PATTERN' -and $_.Time })
            $corr = 0
            foreach ($h in $highs) {
                if ($corr -ge 100) { break }
                foreach ($l in $lhits) {
                    if ([math]::Abs(([datetime]$h.Time - [datetime]$l.Time).TotalMinutes) -le 5) {
                        Add-DFinding 'TIME_CORRELATION' 'HIGH' $h.Time $h.Source "within 5 min of an HTTP log pattern hit (hash $($l.SHA256)); temporal association only" 'two independent telemetry sources' ''
                        $corr++; break
                    }
                }
            }
            if ($dState.Capped) { $manual.Add("Deep hunt: finding limit ($dFindingCap) reached; the list is truncated.") }
        }
        # ---- Both hunts: IIS native modules (a known IIS backdoor persistence method) --------------------------
        # The signature decides: Microsoft-signed (Exchange, ASP.NET Core module, WSMan...) = information; signed by
        # another vendor = lead; unsigned, invalid signature = strong signal. Modules in System32\inetsrv are IIS itself.
        $huntModulesAll = @(); $huntModuleLeads = @()
        try {
            $ahcPath = Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config'
            if (Test-Path -LiteralPath $ahcPath) {
                $ahc = [xml](Get-Content -LiteralPath $ahcPath -Raw -ErrorAction Stop)
                $allMods = @($ahc.configuration.'system.webServer'.globalModules.add)
                $huntModulesAll = @(foreach ($m in $allMods) {
                    $img = [Environment]::ExpandEnvironmentVariables("$($m.image)")
                    if (-not $img -or $img -match '(?i)^[A-Z]:\\Windows\\(System32|SysWOW64)\\inetsrv\\') { continue }
                    $exists = Test-Path -LiteralPath $img
                    $sig = if ($exists) { try { Get-AuthenticodeSignature -LiteralPath $img -ErrorAction Stop } catch { $null } } else { $null }
                    $signer = if ($sig -and $sig.SignerCertificate) { ($sig.SignerCertificate.Subject -replace '^CN=("?)([^,"]+)\1.*$', '$2') } else { '' }
                    $sigState = if (-not $exists) { 'FILE MISSING' } elseif (-not $sig) { 'NOT CHECKED' } else { "$($sig.Status)" }
                    $class = if ($sigState -eq 'Valid' -and "$($sig.SignerCertificate.Subject)" -match 'O=Microsoft Corporation') { 'MICROSOFT' }
                             elseif ($sigState -eq 'Valid') { 'VENDOR' }
                             elseif ($sigState -in 'FILE MISSING', 'NOT CHECKED') { 'CHECK' }
                             else { 'SUSPICIOUS' }
                    [pscustomobject]@{ Name = "$($m.name)"; Image = $img; Signer = $signer; Signature = $sigState; Class = $class
                                       Modified = $(if ($exists) { (Get-Item -LiteralPath $img).LastWriteTime } else { $null }) }
                })
                $huntModules = @($huntModulesAll | Where-Object Class -eq 'SUSPICIOUS')
                $huntModuleLeads = @($huntModulesAll | Where-Object { $_.Class -in 'VENDOR', 'CHECK' })
                # Managed modules registered server-wide (type names outside System.* / Microsoft.*).
                $huntMgdMods = @(@($ahc.configuration.'system.webServer'.modules.add) | Where-Object { $_.type -and "$($_.type)" -notmatch '^(System|Microsoft)\.' } |
                    ForEach-Object { [pscustomobject]@{ File = $ahcPath; Type = ("$($_.type)" -split ',')[0].Trim() } })
                if ($Deep) {
                    foreach ($mo in $huntModules) { Add-DFinding 'IIS_NATIVE_MODULE' 'HIGH' $mo.Modified $mo.Image "module=$($mo.Name); signature=$($mo.Signature); loaded into every IIS worker" 'unsigned or invalid IIS native module' '' }
                    foreach ($mo in $huntModuleLeads) { Add-DFinding 'IIS_NATIVE_MODULE' 'LEAD' $mo.Modified $mo.Image "module=$($mo.Name); signer=$($mo.Signer); signature=$($mo.Signature)" 'non-Microsoft or unverified IIS native module' '' }
                    Add-DCov 'IIS native modules' 'OK' $allMods.Count 'globalModules: Microsoft-signed = info, other vendor = LEAD, unsigned/invalid = HIGH'
                }
            }
        }
        catch {
            $huntNotes.Add('IIS global modules could not be read.')
            if ($Deep) { Add-DCov 'IIS native modules' 'UNAVAILABLE' 0 $_.Exception.Message }
        }
        # Merge server-wide and web.config managed modules without duplicates. Plain loop on purpose: concatenating
        # into Sort-Object -Unique failed on Windows PowerShell 5.1 with "Argument types do not match" (8.1-8.1.3).
        $mmSeen = @{}; $mmList = New-Object System.Collections.Generic.List[object]
        foreach ($mm in $huntMgdMods) {
            if (-not $mm) { continue }
            $mmKey = "$($mm.File)|$($mm.Type)"
            if (-not $mmSeen.ContainsKey($mmKey)) { $mmSeen[$mmKey] = $true; $mmList.Add($mm) }
        }
        foreach ($mm in $cfgModules) {
            if (-not $mm) { continue }
            $mmKey = "$($mm.File)|$($mm.Type)"
            if (-not $mmSeen.ContainsKey($mmKey)) { $mmSeen[$mmKey] = $true; $mmList.Add($mm) }
        }
        $huntMgdMods = $mmList.ToArray()

        # ---- Both hunts: compiled code in Temporary ASP.NET Files (NemesIIS = code injected through runtime compilation) ----
        # Noisy right after the .NET update (everything is recompiled), so these are leads: files with names ASP.NET does not use.
        $tmpCnt = 0; $tmpOdd = New-Object System.Collections.Generic.List[object]
        foreach ($fw in 'Framework', 'Framework64') {
            foreach ($rt in 'v2.0.50727', 'v4.0.30319') {
                $tdir = Join-Path $env:windir "Microsoft.NET\$fw\$rt\Temporary ASP.NET Files"
                if (-not (Test-Path -LiteralPath $tdir)) { continue }
                try {
                    foreach ($tf in @(Get-ChildItem -LiteralPath $tdir -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $since -or $_.CreationTime -ge $since })) {
                        $tmpCnt++
                        if ($tf.FullName -match '(?i)\\assembly\\dl3\\') { continue }   # shadow copies of the application's own bin folder
                        $odd = ($tf.Extension -in '.aspx', '.ashx', '.asmx', '.exe', '.ps1', '.bat', '.cmd', '.vbs', '.js') -or
                               ($tf.Extension -eq '.dll' -and $tf.Name -notmatch '^(App_Web_|App_Code|App_global|App_GlobalResources|App_LocalResources|App_Theme|App_Browsers|App_SubCode|App_Licenses|App_WebReferences)')
                        if ($odd -and $tmpOdd.Count -lt 50) { $tmpOdd.Add([pscustomobject]@{ File = $tf.FullName; Created = $tf.CreationTime; Modified = $tf.LastWriteTime; Size = $tf.Length }) }
                    }
                }
                catch { $huntNotes.Add("Temporary ASP.NET Files could not be read: $tdir") }
            }
        }
        $huntTempAsp = $tmpOdd.ToArray(); $huntTempAspCount = $tmpCnt
        if ($Deep) {
            foreach ($tf in $huntTempAsp) { Add-DFinding 'TEMP_ASPNET_FILE' 'LEAD' $tf.Modified $tf.File "size=$($tf.Size); file name not used by ASP.NET compilation" 'unusual file in Temporary ASP.NET Files' '' }
            Add-DCov 'Temporary ASP.NET Files' 'OK' $tmpCnt "files changed in the window: $tmpCnt; unusual names: $($huntTempAsp.Count)"
        }

        # ---- Both hunts: ViewState verification failures (forged ViewState, e.g. with a leaked or public machine key) ----
        $hunt1316 = try { @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Id = 1316; StartTime = $since } -MaxEvents 5000 -ErrorAction Stop | Where-Object { $_.Message -match '4009|[Vv]iew[Ss]tate' }).Count } catch { 0 }
        if ($Deep -and $hunt1316) { Add-DFinding 'VIEWSTATE_FAILURE' 'LEAD' $null 'Application log' "event 1316 (ViewState verification failed) x$hunt1316" 'forged ViewState attempts' '' }

        # ---- Both hunts: IIS configuration changes (applicationHost.config history snapshots) ----
        $histDir = Join-Path $env:SystemDrive 'inetpub\history'
        $huntCfgChanges = if (Test-Path -LiteralPath $histDir) { @(Get-ChildItem -LiteralPath $histDir -Directory -ErrorAction SilentlyContinue | Where-Object CreationTime -ge $since).Count } else { $null }
        if ($Deep -and $huntCfgChanges) { Add-DFinding 'IIS_CONFIG_CHANGE' 'LEAD' $null $histDir "$huntCfgChanges configuration snapshot(s) in the window" 'IIS configuration changed' '' }

        # ---- Both hunts: persistence created in the window (services, tasks, accounts, local group changes) ----
        $pers = New-Object System.Collections.Generic.List[object]
        foreach ($spec in @(@{ Log = 'System'; Id = 7045; Type = 'Service installed'; F = 0 }, @{ Log = 'Security'; Id = 4698; Type = 'Scheduled task created'; F = 4 },
                            @{ Log = 'Security'; Id = 4720; Type = 'Local account created'; F = 0 }, @{ Log = 'Security'; Id = 4732; Type = 'Added to local group'; F = 0 })) {
            try {
                foreach ($ev in @(Get-WinEvent -FilterHashtable @{ LogName = $spec.Log; Id = $spec.Id; StartTime = $since } -MaxEvents 200 -ErrorAction Stop)) {
                    $what = if ($spec.Id -eq 4732) { "$($ev.Properties[0].Value) -> $($ev.Properties[2].Value)" } else { "$($ev.Properties[$spec.F].Value)" }
                    $pers.Add([pscustomobject]@{ Time = $ev.TimeCreated; Type = $spec.Type; Detail = $what; DuringUpdate = [bool](& $nearUpdate $ev.TimeCreated) })
                }
            }
            catch { }   # none, or no access to the Security log
        }
        $huntPersist = $pers.ToArray()
        $persUnexpl = @($huntPersist | Where-Object { -not $_.DuringUpdate })
        if ($Deep -and $persUnexpl.Count) { foreach ($p in $persUnexpl | Select-Object -First 25) { Add-DFinding 'PERSISTENCE' 'LEAD' $p.Time $p.Type $p.Detail 'persistence created in the window' '' } }

        if (-not $Deep) {
            if ($huntDefender.Count)     { $manual.Add("THREAT HUNT: $($huntDefender.Count) Defender detection(s) related to IIS/webshells since $($since.ToString('yyyy-MM-dd')). Investigate before patching further; keep evidence.") }
            if ($huntW3wpChildren.Count) { $manual.Add("THREAT HUNT: w3wp.exe started $($huntW3wpChildren.Count) shell/recon process(es). Typical webshell activity; investigate.") }
            if ($huntModules.Count)      { $manual.Add("THREAT HUNT: unsigned or invalid IIS native module(s): $(@($huntModules | ForEach-Object { '{0} ({1}, {2})' -f $_.Name, $_.Image, $_.Signature }) -join '; '). HOW TO VALIDATE: no legitimate IIS module should be unsigned. Check the file in Defender for Endpoint (file page, prevalence, first seen), compare with a clean server of the same role, and check who registered it (applicationHost.config history). If unexplained: isolate the server and start incident response.") }
            if ($huntModuleLeads.Count)  { $manual.Add("Threat hunt: IIS native module(s) from another vendor or not verifiable: $(@($huntModuleLeads | ForEach-Object { '{0} ({1})' -f $_.Name, $(if ($_.Signer) { $_.Signer } else { $_.Signature }) }) -join '; '). HOW TO VALIDATE: match each to installed software (Programs and Features) and its vendor signature; a missing file is usually left-over configuration.") }
            if ($logHits.Count)          { $manual.Add("Threat hunt: $(($logHits | Measure-Object Matches -Sum).Sum) suspicious log line(s) in $($logHits.Count) file(s) (iis2bleed-style short-name requests or -HuntPattern). HOW TO VALIDATE: look at the client IPs and times; internet scanners produce the same pattern. It only matters if the same source then reaches pages that answer 200, or if it lines up with other findings.") }
        }
        $webUnexpl = @($webFiles | Where-Object { -not $_.DuringUpdate })
        if ($webFiles.Count) {
            $manual.Add("$($webFiles.Count) web file(s) created/changed in the last $HuntDays days; $($webFiles.Count - $webUnexpl.Count) within 2 h of an update install (most likely the update), $($webUnexpl.Count) not explained by an update. HOW TO VALIDATE the unexplained ones: match them to a deployment (change ticket, deploy tool, developer); open new .aspx/.ashx/.asmx files and look for code that runs commands or evaluates request data (Process.Start, cmd.exe, eval, Assembly.Load, Request.Form fed into execution); check the file in Defender for Endpoint (which process wrote it: w3wp.exe writing script files is a strong sign).")
        }
        if ($huntTempAsp.Count) { $manual.Add("Threat hunt: $($huntTempAsp.Count) file(s) with unusual names in Temporary ASP.NET Files (of $huntTempAspCount changed in the period). HOW TO VALIDATE: ASP.NET only writes App_Web_*.dll and similar there; scripts, executables or oddly named DLLs are not normal. Check them in Defender for Endpoint and compare with a clean server.") }
        if ($hunt1316) { $manual.Add("Threat hunt: $hunt1316 ViewState verification failure(s) (event 1316). HOW TO VALIDATE: a few after a key change or app pool recycle are normal; bursts from one source suggest forged ViewState. If a static machine key is in use, treat it as possibly leaked and rotate it.") }
        if ($huntCfgChanges) { $manual.Add("Threat hunt: IIS configuration changed $huntCfgChanges time(s) in the period (inetpub\history). HOW TO VALIDATE: compare the snapshots with the current applicationHost.config (new modules, handlers, virtual directories) and match them to planned changes.") }
        if ($persUnexpl.Count) { $manual.Add("Threat hunt: $($persUnexpl.Count) service/task/account/group change(s) not near an update install: $(@($persUnexpl | Select-Object -First 5 | ForEach-Object { '{0}: {1}' -f $_.Type, $_.Detail }) -join '; '). HOW TO VALIDATE: match each to a known admin action or software install; new local accounts and admin group members on a web server need an owner.") }
        if ($huntMgdMods.Count) { $notes.Add("Non-Microsoft managed IIS modules: $(@($huntMgdMods | ForEach-Object Type | Sort-Object -Unique) -join ', '). Usually part of the application; confirm with its owner.") }
        $huntSince = $since; $huntLogHits = $logHits.ToArray(); $huntWebFiles = $webFiles.ToArray(); $hunt1309 = $evt1309

        $nHigh = $dState.High
        $nLead = $dState.Lead
        $covBad = @($dCoverage | Where-Object { $_.State -in 'INCOMPLETE', 'UNAVAILABLE', 'LIMITED' -and $_.Area -notmatch 'process creation' }).Count
        if ($Deep -and -not $procOk) { $covBad++ }; if ($dState.Capped) { $covBad++ }
        # Strong signals only: log pattern hits and changed files are leads (v8.0; in v3.3-v7.2 a log hit alone gave INVESTIGATE).
        $huntStrong = if ($Deep) { $nHigh } else { $huntDefender.Count + $huntW3wpChildren.Count + $huntModules.Count }
        # Leads: things that need a look but have common harmless causes.
        $huntLeadExtra = $logHits.Count + $webUnexpl.Count + $huntModuleLeads.Count + $huntTempAsp.Count + [int]($hunt1316 -gt 0) + [int]($huntCfgChanges -gt 0) + $persUnexpl.Count
        $huntStatus = if ($huntStrong) { 'INVESTIGATE' }
                      elseif (-not $Deep) { if ($huntLeadExtra) { 'TRIAGE LEADS' } else { 'NO INDICATORS OBSERVED' } }
                      elseif ($nLead) { 'TRIAGE LEADS' }
                      elseif ($covBad) { 'INCOMPLETE / NO INDICATORS OBSERVED' }
                      else { 'NO INDICATORS OBSERVED (BOUNDED)' }
    }

    [pscustomobject]@{
        ComputerName     = $env:COMPUTERNAME
        ScanTime         = Get-Date
        OS               = $os.Caption
        Build            = "$build.$ubr"
        MatrixOS         = if ($rows.Count) { $rows[0].OS } else { 'Not in fix matrix' }
        IISInstalled     = $iisInstalled
        IISRunning       = $iisRunning
        IISVersion       = $iisVersion
        AspNet           = $aspNet
        AspNetSignals    = ($aspSignals -join '; ')
        Exposure         = $exposure
        NetFramework4    = $net4
        NetFx35          = $net35
        Exchange         = $exchange
        SharePoint       = $sharepoint
        ContainerHost    = $containerHost
        RequiredKB       = ($requiredKB -join ', ')
        KBEvidence       = $kbEvidence
        FileStatus       = $fileStatus
        Files            = $files
        PatchInstalledAt = $patchAt
        PatchTimeSource  = $patchSrc
        LastBoot         = $boot
        UptimeDays       = [math]::Round(((Get-Date) - $boot).TotalDays, 1)
        RebootPending    = $rebootPending
        RebootSignals    = ($signals -join ', ')
        RebootAfterPatch = $rebootAfter
        RebootHistory    = $rebootHistory
        W3wpCount        = $workers.Count
        StaleW3wp        = $staleW3wp
        Workers          = $workers
        OobKB            = $oobKb
        OobMinBuild      = if ($oobRow) { "$build.$($oobRow.MinUBR)" } else { '' }
        OobStatus        = $oobStatus
        OobDetail        = $oobDetail
        OobEvidence      = $oobEvidence
        OobInstalledAt   = $oobAt
        OobTimeSource    = $oobSrc
        FormsAuth        = $formsAuth
        FormsAuthSites   = ($formsSites -join ', ')
        HttpSys          = $httpStatus
        HttpSysDetail    = $httpDetail
        HttpKB           = $httpKb
        HttpMinBuild     = $httpMinBuild
        HttpEvidence     = $httpEvidence
        NetFixedBy       = $netFixedBy
        OobFixedBy       = $oobFixedBy
        HttpFixedBy      = $httpFixedBy
        StaticMachineKey = $staticKey
        MachineKeyFiles  = ($mkFiles -join '; ')
        MachineKeyIds    = (@($keyIds.Keys | Sort-Object) -join '; ')
        EncryptedMachineKey = ($encKeyFiles -join '; ')
        FormsAccessRules = $formsAccess
        FormsAccessSites = ($formsAccessSites -join ', ')
        ViewStateMac     = $viewStateMac
        SystemAppPools   = ($systemPools -join ', ')
        HttpProtocols    = $httpProtocols
        HttpWorkaround   = $httpWorkaround
        HttpSysApps      = ($httpSysApps -join ', ')
        HuntTempAspNet   = $huntTempAsp
        HuntTempAspNetCount = $huntTempAspCount
        HuntEvent1316    = $hunt1316
        HuntConfigChanges = $huntCfgChanges
        HuntPersistence  = $huntPersist
        HuntManagedModules = $huntMgdMods
        HuntLeadCount    = $huntLeadExtra
        HuntDefender     = $huntDefender
        HuntW3wpChildren = $huntW3wpChildren
        HuntModules      = $huntModules
        HuntModulesAll   = $huntModulesAll
        HuntStrong       = $huntStrong
        HuntNotes        = $huntNotes.ToArray()
        Sites            = $sites
        AppPools         = $pools
        HuntEnabled      = $Hunt
        HuntSince        = $huntSince
        HuntLogHits      = $huntLogHits
        HuntWebFiles     = $huntWebFiles
        HuntEvent1309    = $hunt1309
        ScanSeconds      = [math]::Round($swScan.Elapsed.TotalSeconds, 1)
        FastLite         = $lite
        HuntDeep         = $Deep
        HuntCompleteness = if (-not $Deep -or -not $Hunt) { "NOT ASSESSED" } elseif ($covBad) { "INCOMPLETE" } else { "BOUNDED" }
        HuntHighTotal    = $dState.High
        HuntLeadTotal    = $dState.Lead
        HuntOmitted      = $dState.Omitted
        HuntStatus       = $huntStatus
        HuntFindings     = $dFindings.ToArray()
        HuntCoverage     = $dCoverage.ToArray()
        ManualChecks     = $manual.ToArray()
        Notes            = $notes.ToArray()
        ScanError        = $null
    }
}
#endregion

#region Evaluation and reporting --------------------------------------------------------------------
function Format-ScanError {
    # Error text plus where in this script it happened, so a scan failure can be traced to a line.
    # Remote errors carry the line number inside the scan block; it is converted to the line in this file.
    param($Err)
    if (-not $Err) { return 'No result returned' }
    $msg = if ($Err.Exception) { $Err.Exception.Message } else { "$Err" }
    $ln = $null; $txt = ''
    $ri = if ($Err.Exception -and $Err.Exception.PSObject.Properties['SerializedRemoteInvocationInfo']) { $Err.Exception.SerializedRemoteInvocationInfo } else { $null }
    if ($ri -and $ri.ScriptLineNumber) { $ln = [int]$ri.ScriptLineNumber + $Scan.StartPosition.StartLine - 1; $txt = "$($ri.Line)" }
    elseif ($Err.InvocationInfo -and $Err.InvocationInfo.ScriptLineNumber) { $ln = $Err.InvocationInfo.ScriptLineNumber; $txt = "$($Err.InvocationInfo.Line)" }
    if ($ln) { $txt = $txt.Trim(); if ($txt.Length -gt 140) { $txt = $txt.Substring(0, 140) + '...' }; "$msg [script line $ln : $txt]" } else { $msg }
}

function New-ErrorResult {
    param([string]$Target, [string]$Message)
    [pscustomobject]@{
        ComputerName = $Target; ScanTime = Get-Date; OS = ''; Build = ''; MatrixOS = ''
        IISInstalled = 'UNKNOWN'; IISRunning = 'UNKNOWN'; IISVersion = ''; AspNet = 'UNKNOWN'; AspNetSignals = ''; Exposure = 'UNKNOWN'
        NetFramework4 = ''; NetFx35 = $null; Exchange = $null; SharePoint = $null; ContainerHost = $null
        RequiredKB = ''; KBEvidence = @(); FileStatus = 'UNKNOWN'; Files = @(); PatchInstalledAt = $null; PatchTimeSource = ''
        LastBoot = $null; UptimeDays = $null; RebootPending = $null; RebootSignals = ''; RebootAfterPatch = 'UNKNOWN'; RebootHistory = @()
        W3wpCount = $null; StaleW3wp = $null; Workers = @(); HttpSys = 'UNKNOWN'; HttpSysDetail = ''
        HttpKB = ''; HttpMinBuild = ''; HttpEvidence = @(); NetFixedBy = ''; OobFixedBy = ''; HttpFixedBy = ''; StaticMachineKey = 'UNKNOWN'; MachineKeyFiles = ''
        MachineKeyIds = ''; EncryptedMachineKey = ''; FormsAccessRules = 'UNKNOWN'; FormsAccessSites = ''; ViewStateMac = 'UNKNOWN'; SystemAppPools = ''; HttpProtocols = ''; HttpWorkaround = ''; HttpSysApps = ''
        HuntTempAspNet = @(); HuntTempAspNetCount = $null; HuntEvent1316 = $null; HuntConfigChanges = $null; HuntPersistence = @(); HuntManagedModules = @(); HuntLeadCount = 0
        HuntDefender = @(); HuntW3wpChildren = @(); HuntModules = @(); HuntModulesAll = @(); HuntStrong = 0; HuntNotes = @()
        OobKB = ''; OobMinBuild = ''; OobStatus = 'UNKNOWN'; OobDetail = ''; OobEvidence = @(); OobInstalledAt = $null; OobTimeSource = ''; FormsAuth = 'UNKNOWN'; FormsAuthSites = ''
        Sites = @(); AppPools = @(); HuntEnabled = $false; HuntSince = $null; HuntLogHits = @(); HuntWebFiles = @(); HuntEvent1309 = $null
        ScanSeconds = $null; FastLite = $false; HuntDeep = $false; HuntStatus = 'NOT RUN'; HuntFindings = @(); HuntCoverage = @()
        # The connection hint only fits connection problems; a scan error inside the script is a script problem.
        ManualChecks = @($(if ($Message -match 'WinRM|Connecting to remote server|Kerberos|Access is denied|0x8009|5985|5986|PreCheck') { "Not assessed: $Message. Check DNS, WinRM (5985/5986), firewall and credentials, or run the script locally on the server." }
                           else { "Not assessed: the scan failed on the server: $Message. This is a script error, not a connection problem; please report it with the line number." }))
        Notes = @(); ScanError = $Message
    }
}

function Get-CveStates {
    # Per-CVE state for one server: VULN, NOFIX, REBOOT, OK, NA (not affected) or UNKNOWN.
    param($r)
    $kbSeen = @($r.KBEvidence | Where-Object { $_.Found }).Count -gt 0
    $net = switch ($r.FileStatus) {
        # .NET updates replace an in-use System.Web.dll at restart: installed + restart pending = REBOOT, not PATCH.
        'VULNERABLE'    { if ($r.RebootPending -and $kbSeen) { 'REBOOT' } else { 'VULN' } }
        'NO FIX MAPPED' { 'NOFIX' }
        # Only a proven restart after the .NET patch counts: w3wp.exe must have loaded the new System.Web.dll.
        'FIXED'         { if ($r.RebootPending -or $r.RebootAfterPatch -ne 'YES' -or $r.StaleW3wp -gt 0) { 'REBOOT' } else { 'OK' } }
        default         { 'UNKNOWN' }
    }
    $osState = { param($v) switch ($v) {
        'VULNERABLE'     { 'VULN' }
        'REBOOT PENDING' { 'REBOOT' }
        'NO FIX MAPPED'  { 'NOFIX' }
        'NOT AFFECTED'   { 'NA' }
        # FIXED = OS build at or above the fixed revision, which it only reaches once the update has completed at
        # restart (or a hotpatch, which needs none). A pending reboot from another update does not undo that.
        # An installed fix still waiting for its restart is reported by the scan as REBOOT PENDING.
        'FIXED'          { 'OK' }
        default          { 'UNKNOWN' }
    } }
    @{ Net = $net; Oob = (& $osState $r.OobStatus); Http = (& $osState $r.HttpSys) }
}

function Get-NemesAction {
    param($r)
    if ($r.ScanError) { return 'CHECK MANUALLY' }
    # Strong hunt signals only (Defender, w3wp child process, foreign IIS module, -DeepHunt HIGH). Log hits are leads.
    if ($r.HuntStrong -gt 0) { return 'INVESTIGATE' }
    if (@($r.HuntFindings | Where-Object { $_.Level -eq 'HIGH' }).Count) { return 'INVESTIGATE' }   # -DeepHunt only
    $st = Get-CveStates $r
    # Exposure differs per flaw: NemesIIS and CVE-2026-105519 need IIS + classic ASP.NET; iis2bleed needs IIS (HTTP.sys).
    $aspExposed = "$($r.Exposure)" -like 'EXPOSED*' -or $r.Exposure -eq 'UNKNOWN'
    $iisExposed = $r.IISInstalled -ne 'NO'
    # iis2bleed counts for servers with IIS: the published attack (web.config / machine key leak) is against IIS.
    # HTTP.sys is in every Windows version, so other servers missing the update get NOT EXPOSED - PATCH IN CYCLE.
    $relevant = @(); if ($aspExposed) { $relevant += $st.Net, $st.Oob }; if ($iisExposed) { $relevant += $st.Http }
    $other = @(); if (-not $aspExposed) { $other += $st.Net, $st.Oob }; if (-not $iisExposed) { $other += $st.Http }
    if ($relevant -contains 'VULN')    { return 'PATCH REQUIRED' }
    if ($relevant -contains 'NOFIX')   { return 'ESCALATE' }
    if ($relevant -contains 'UNKNOWN') { return 'CHECK MANUALLY' }
    if ($relevant -contains 'REBOOT')  { return 'REBOOT REQUIRED' }
    if ($other -contains 'VULN' -or $other -contains 'NOFIX' -or $other -contains 'UNKNOWN') { return 'NOT EXPOSED - PATCH IN CYCLE' }
    if (-not $iisExposed) { return 'NOT EXPOSED' }
    # -Conservative (opt-in): the embedded thresholds are provisional, so do not claim PATCHED until validated.
    if ($Conservative -and -not $TrustEmbeddedBaselines) { return 'PATCHED - VERIFY BASELINE' }
    return 'PATCHED'
}

function ConvertTo-HtmlText($v) { [System.Net.WebUtility]::HtmlEncode([string]$v) }
function Format-When($d) {
    if (-not $d) { return '' }
    $d = [datetime]$d
    if ($d.TimeOfDay.Ticks -eq 0) { $d.ToString('yyyy-MM-dd') } else { $d.ToString('yyyy-MM-dd HH:mm') }
}
function Get-Badge([string]$Text, [string]$Level) { '<span class="b {0}">{1}</span>' -f $Level, (ConvertTo-HtmlText $Text) }

function Get-ActionLevel([string]$a) {
    if ($a -in 'INVESTIGATE', 'PATCH REQUIRED', 'ESCALATE') { 'bad' }
    elseif ($a -in 'REBOOT REQUIRED', 'CHECK MANUALLY') { 'warn' }
    elseif ($a -in 'NOT EXPOSED - PATCH IN CYCLE', 'PATCHED - VERIFY BASELINE') { 'info' }
    else { 'good' }
}

function Get-RestartState($r) {
    # One combined restart verdict per server: label, level.
    if ($r.ScanError) { return @('Unknown', 'warn') }
    if ($r.RebootPending) { return @('Reboot pending', 'warn') }
    if ($r.FileStatus -eq 'FIXED') {
        $exposed = "$($r.Exposure)" -like 'EXPOSED*'
        if ($r.RebootAfterPatch -eq 'NO') { return @('Not restarted since patch', $(if ($exposed) { 'bad' } else { 'warn' })) }
        if ($r.StaleW3wp -gt 0) { return @("$($r.StaleW3wp) w3wp older than patch", 'warn') }
        if ($r.RebootAfterPatch -eq 'YES') { return @('Restarted after patch', 'good') }
        return @('Restart not proven', 'warn')
    }
    return @('n/a - .NET fix missing', 'mute')
}

function Get-FixCell {
    # Table cell for one CVE: a status badge, and under it the KB that fixed it ("by ...") or is needed ("needs ...").
    param([string]$Status, [string]$FixedBy, [string]$Tip)
    $badge = switch ($Status) {
        'FIXED'          { @('Patched', 'good') }
        'VULNERABLE'     { @('Not patched', 'bad') }
        'REBOOT PENDING' { @('Reboot pending', 'warn') }
        'NO FIX MAPPED'  { @('No fix available', 'bad') }
        'NOT AFFECTED'   { @('Not affected', 'mute') }
        default          { @('Unknown', 'warn') }
    }
    $kb = [regex]::Match("$FixedBy", 'KB\d{6,7}').Value
    $sub = switch ($Status) {
        'FIXED'          { if ($kb) { "by $kb" } else { 'by a later update' } }
        'VULNERABLE'     { if ($kb) { "needs $kb" } else { 'needs update' } }
        'REBOOT PENDING' { if ($kb) { "$kb installed" } else { 'installed' } }
        'NOT AFFECTED'   { 'not listed by Microsoft' }
        default          { '' }
    }
    '<td class="nw" title="{0}">{1}<span class="sub">{2}</span></td>' -f (ConvertTo-HtmlText ("$FixedBy`n$Tip".Trim())), (Get-Badge $badge[0] $badge[1]), (ConvertTo-HtmlText $sub)
}

function New-NemesHtml {
    param($Results, $Meta, $Matrix, $ActionOrder, $ActionHelp, [switch]$LocalOnly, [string]$View = 'IIS', $OobMatrix = @(), $HttpMatrix = @(), [switch]$Live, [int]$Expected = 0, [int]$RefreshSeconds = 10)
    $sb = New-Object System.Text.StringBuilder
    $css = @'
<style>
:root{--ink:#1b2a3a;--mute:#5b6b7c;--line:#dfe4ea;--bg:#f4f6f9;--good:#2e9d57;--warn:#e0a019;--bad:#d64545;--unk:#9aa5b1}
*{box-sizing:border-box}body{font:14px/1.45 "Segoe UI",Arial,sans-serif;margin:0;color:var(--ink);background:var(--bg)}
header{background:#14263a;color:#fff;padding:20px 20px}header h1{margin:0;font-size:24px}header p{margin:4px 0 0;color:#c4d0dc}
header .cve{display:inline-block;margin-top:10px;background:#c0392b;color:#fff;border-radius:4px;padding:3px 10px;font-weight:600;font-size:13px}
main{padding:20px 20px 40px;max-width:none;width:100%}section{background:#fff;border:1px solid var(--line);border-radius:8px;padding:16px 20px;margin:0 0 18px}
h2{font-size:17px;margin:0 0 12px}h3{font-size:14px;margin:14px 0 6px}
.headline{font-size:20px;margin:0 0 10px}.headline b{font-size:26px}
.bar{display:flex;height:26px;border-radius:6px;overflow:hidden;background:#eceff3}.bar span{display:flex;align-items:center;justify-content:center;color:#fff;font-weight:700;font-size:13px;min-width:28px}
.legend{display:flex;flex-wrap:wrap;gap:18px;margin:8px 0 0;color:var(--mute);font-size:13px}.legend i{display:inline-block;width:11px;height:11px;border-radius:3px;margin-right:6px;vertical-align:-1px}
.tiles{display:flex;flex-wrap:wrap;gap:10px;margin-top:18px}.tile{flex:0 1 190px;border-radius:8px;padding:10px 14px;cursor:pointer;border:2px solid transparent;user-select:none}
.tile strong{font-size:24px;margin-right:8px}.tile span{font-weight:600}.tile small{display:block;opacity:.85;font-size:12px;margin-top:2px}.tile.active{border-color:var(--ink)}
.facts{display:flex;flex-wrap:wrap;gap:22px;margin-top:14px;color:var(--mute);font-size:13px}.facts b{color:var(--ink);font-size:16px;margin-right:4px}
table{border-collapse:collapse;width:100%;font-size:13px}th,td{border-bottom:1px solid var(--line);padding:7px 8px;text-align:left;vertical-align:top}
th{background:#eef2f6;position:sticky;top:0;cursor:pointer;vertical-align:bottom}th small{display:block;font-weight:400;color:var(--mute);font-size:11px}tbody tr:hover td{background:#f8fafc}
.scroll{overflow-x:auto}.b{display:inline-block;padding:2px 9px;border-radius:10px;font-size:12px;font-weight:600;white-space:nowrap}
.bad{background:#fde2e1;color:#9b1c1c}.warn{background:#fef1c7;color:#8a4b08}.good{background:#dcf5e3;color:#14632f}.info{background:#dde9fd;color:#1d4ab0}.mute{background:#eceff3;color:#5b6b7c}
.iis-yes{background:#1d4ab0;color:#fff}.sub{display:block;font-size:12px;color:var(--mute);margin-top:3px}.nw{white-space:normal}td:first-child{white-space:nowrap}
tr.row-bad td:first-child{box-shadow:inset 4px 0 var(--bad)}tr.row-warn td:first-child{box-shadow:inset 4px 0 var(--warn)}tr.row-good td:first-child{box-shadow:inset 4px 0 var(--good)}tr.row-info td:first-child{box-shadow:inset 4px 0 #5b8def}
.toolbar{display:flex;flex-wrap:wrap;gap:12px;align-items:center;margin-bottom:10px}
.seg{display:inline-flex;border:1px solid var(--line);border-radius:6px;overflow:hidden}.seg button{border:0;background:#fff;padding:7px 12px;font:inherit;font-size:13px;color:var(--ink);cursor:pointer;border-right:1px solid var(--line)}.seg button:last-child{border-right:0}.seg button.on{background:#14263a;color:#fff}.seg button span{opacity:.7;margin-left:4px}
.hidden-note{font-size:12px;color:var(--mute);margin:6px 0 0}.hidden-note.warn-note{color:#8a4b08;font-weight:600}input[type=search]{padding:7px 10px;width:320px;border:1px solid var(--line);border-radius:6px}
details{border-top:1px solid var(--line);padding:8px 0}summary{cursor:pointer;font-weight:600}summary span{font-weight:400;color:var(--mute)}
ul{margin:4px 0 4px 18px;padding:0}li{margin:2px 0}.muted{color:var(--mute)}code{font-size:12px}
.kv{display:grid;grid-template-columns:110px 1fr;gap:4px 12px;max-width:1000px}.kv b{color:var(--mute);font-weight:600}
.callout{border-left:4px solid var(--warn);background:rgba(180,120,0,.08);padding:10px 14px;margin:8px 0 12px;border-radius:4px}.callout code{display:block;margin-top:6px;word-break:break-all}
.notice{background:#eef4ff;border-color:#b9cdf5;border-left:5px solid #1d4ab0}.notice code{background:#fff;padding:1px 6px;border-radius:4px}
footer{padding:0 20px 28px;color:var(--mute);font-size:12px}
@media print{body{background:#fff}th{position:static}.tile{cursor:default}.toolbar{display:none}section{break-inside:avoid}}
</style>
'@
    $js = @'
<script>
(function(){var q=document.getElementById('q'),act=null,rows=[].slice.call(document.querySelectorAll('#main tbody tr'));
var seg=document.getElementById('view'),view=seg.getAttribute('data-default'),note=document.getElementById('hiddenNote');
function unk(r){return r.getAttribute('data-iis')==='unknown'||r.getAttribute('data-exposed')==='unknown'}
function inView(r){return view==='All'||(view==='IIS'&&r.getAttribute('data-iis')==='yes')||(view==='Exposed'&&r.getAttribute('data-exposed')==='yes')||(view==='Unknown'&&unk(r))}
function apply(){var t=q.value.toLowerCase(),out=0,outUnk=0;rows.forEach(function(r){var v=inView(r);if(!v){out++;if(unk(r))outUnk++}var ok=v&&(!act||r.getAttribute('data-action')===act)&&r.textContent.toLowerCase().indexOf(t)>-1;r.style.display=ok?'':'none'});
var msg=out?out+' server(s) hidden by this view.':'';if(outUnk)msg+=' '+outUnk+' of them have unknown IIS status and may be affected: see "IIS unknown".';note.textContent=msg;note.classList.toggle('warn-note',outUnk>0);
[].forEach.call(seg.querySelectorAll('button'),function(b){b.classList.toggle('on',b.getAttribute('data-view')===view)})}
[].forEach.call(seg.querySelectorAll('button'),function(b){b.addEventListener('click',function(){view=b.getAttribute('data-view');apply()})});
q.addEventListener('input',apply);
[].forEach.call(document.querySelectorAll('.tile[data-action]'),function(el){el.addEventListener('click',function(){var a=el.getAttribute('data-action');act=(act===a)?null:a;
[].forEach.call(document.querySelectorAll('.tile'),function(x){x.classList.toggle('active',x.getAttribute('data-action')===act)});apply()})});
[].forEach.call(document.querySelectorAll('#main th'),function(th,i){th.addEventListener('click',function(){var tb=th.closest('table').tBodies[0],asc=th.getAttribute('data-asc')!=='1';th.setAttribute('data-asc',asc?'1':'0');
var rs=[].slice.call(tb.rows);rs.sort(function(a,b){var x=a.cells[i].getAttribute('data-sort')||a.cells[i].textContent,y=b.cells[i].getAttribute('data-sort')||b.cells[i].textContent;return (asc?1:-1)*x.localeCompare(y,undefined,{numeric:true})});rs.forEach(function(r){tb.appendChild(r)})})});
apply();
})();
</script>
'@
    $sorted = @($Results | Sort-Object @{ Expression = { [array]::IndexOf($ActionOrder, $_.Action) } }, ComputerName)
    $total  = $sorted.Count
    $count  = { param($f) @($sorted | Where-Object $f).Count }

    [void]$sb.Append('<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">')
    [void]$sb.AppendFormat('<meta name="author" content="{0}"><meta name="generator" content="{1} v{2}">', (ConvertTo-HtmlText $Meta.Author), $Meta.Tool, $Meta.ScriptVersion)
    if ($Live) { [void]$sb.AppendFormat('<meta http-equiv="refresh" content="{0}">', $RefreshSeconds) }
    [void]$sb.AppendFormat('<title>{0} - {1}</title>{2}</head><body>', $Meta.Tool, (Get-Date -Format 'yyyy-MM-dd'), $css)
    [void]$sb.AppendFormat('<header><h1>{0}</h1><p>{1} &middot; generated {2} &middot; {3} server(s) &middot; v{4} by {8}</p><span class="cve">{6} ({5}) &middot; CVSS 9.8 &middot; exploited, ransomware &middot; .NET update {7}</span> <span class="cve">IIS access bypass ({9}) &middot; CVSS 8.1 &middot; exploited &middot; Windows update {10}</span> <span class="cve">iis2bleed ({11}) &middot; CVSS 7.5 &middot; RCE chain shown &middot; Windows update {12}</span></header><main>',
        $Meta.Tool, (ConvertTo-HtmlText $Meta.Subtitle), (Get-Date -Format 'yyyy-MM-dd HH:mm'), $total, $Meta.ScriptVersion, $Meta.CVE, $Meta.Name, $Meta.Released, (ConvertTo-HtmlText $Meta.Author), $Meta.Cve2, $Meta.Cve2Released, $Meta.Cve3, $Meta.Cve3Released)

    if ($Live) {
        [void]$sb.AppendFormat('<section class="notice"><b>Scan in progress.</b> {0} of {1} server(s) reported so far. This page refreshes itself every {2} seconds (filters reset on refresh) and is replaced by the final report when the scan ends.</section>',
            $total, $(if ($Expected) { $Expected } else { '?' }), $RefreshSeconds)
    }

    # ---- Scope notice for a single local scan ----
    if ($LocalOnly) {
        [void]$sb.AppendFormat('<section class="notice"><b>Local server scan only.</b> This report covers <b>{0}</b>, the server the script ran on. To assess more servers, run it with a server list or AD discovery:<br><code>.\Invoke-NemesIISScan.ps1 -ComputerName web01,web02</code> &nbsp;or&nbsp; <code>.\Invoke-NemesIISScan.ps1 -DiscoverADServers [-SearchBase "OU=Servers,DC=contoso,DC=local"]</code></section>',
            (ConvertTo-HtmlText $env:COMPUTERNAME))
    }

    # ---- Headline: how many exposed servers are actually protected ----
    # Denominator: servers with IIS confirmed. Each is exposed to iis2bleed, and to the other two when classic ASP.NET is on.
    $exposed = @($sorted | Where-Object { $_.IISInstalled -eq 'YES' })
    $unassessed = & $count { $_.ScanError -or ($_.IISInstalled -ne 'YES' -and $_.IISInstalled -ne 'NO') }
    $segments = @(
        @{ Label = 'Protected (every fix it is exposed to active)'; Color = 'var(--good)'; N = @($exposed | Where-Object { $_.Action -in 'PATCHED', 'NOT EXPOSED - PATCH IN CYCLE' }).Count }
        @{ Label = 'Patched, baseline not validated (-Conservative)'; Color = '#5b8def'; N = @($exposed | Where-Object { $_.Action -eq 'PATCHED - VERIFY BASELINE' }).Count }
        @{ Label = 'Fixes installed, restart needed';         Color = 'var(--warn)'; N = @($exposed | Where-Object { $_.Action -eq 'REBOOT REQUIRED' }).Count }
        @{ Label = 'Not patched / no fix / investigate'; Color = 'var(--bad)'; N = @($exposed | Where-Object { $_.Action -in 'PATCH REQUIRED', 'ESCALATE', 'INVESTIGATE' }).Count }
        @{ Label = 'IIS, verdict undetermined';                    Color = 'var(--unk)';  N = @($exposed | Where-Object { $_.Action -eq 'CHECK MANUALLY' }).Count }
        @{ Label = 'Not assessed (unreachable / IIS status unknown)'; Color = 'repeating-linear-gradient(45deg,#aab4c0,#aab4c0 5px,#dfe4ea 5px,#dfe4ea 10px)'; N = $unassessed }
    )
    # The bar covers every server that has IIS plus every server that could not be assessed (it may be exposed too).
    $barTotal = $exposed.Count + $unassessed
    $inv = [Globalization.CultureInfo]::InvariantCulture   # CSS needs a decimal point, whatever the locale
    [void]$sb.Append('<section><h2>Status</h2>')
    if ($exposed.Count) {
        [void]$sb.AppendFormat('<p class="headline"><b>{0} of {1}</b> server(s) with IIS protected against every IIS flaw they are exposed to</p>', $segments[0].N, $exposed.Count)
    }
    else { [void]$sb.Append('<p class="headline">No server with IIS confirmed.</p>') }
    if ($unassessed) { [void]$sb.AppendFormat('<p class="muted">{0} more server(s) could not be assessed (unreachable, or IIS status unknown) and may also be exposed: hatched grey below, see Manual checks.</p>', $unassessed) }
    if ($barTotal) {
        [void]$sb.Append('<div class="bar">')
        foreach ($s in $segments) { if ($s.N) { [void]$sb.AppendFormat('<span style="width:{0}%;background:{1}" title="{2}">{3}</span>', ([math]::Round(100 * $s.N / $barTotal, 2)).ToString($inv), $s.Color, $s.Label, $s.N) } }
        [void]$sb.Append('</div><div class="legend">')
        foreach ($s in $segments) { if ($s.N -or $s.Label -like 'Protected*') { [void]$sb.AppendFormat('<span><i style="background:{0}"></i>{1}: <b>{2}</b></span>', $s.Color, $s.Label, $s.N) } }
        [void]$sb.Append('</div>')
    }

    [void]$sb.Append('<div class="tiles">')
    foreach ($a in $ActionOrder) {
        $n = & $count { $_.Action -eq $a }
        if (-not $n) { continue }
        [void]$sb.AppendFormat('<div class="tile {0}" data-action="{1}" title="Click to filter"><strong>{2}</strong><span>{1}</span><small>{3}</small></div>',
            (Get-ActionLevel $a), (ConvertTo-HtmlText $a), $n, (ConvertTo-HtmlText $ActionHelp[$a]))
    }
    [void]$sb.Append('</div><div class="facts">')
    $facts = [ordered]@{
        'servers scanned'          = $total
        'with IIS'                 = & $count { $_.IISInstalled -eq 'YES' }
        'missing NemesIIS fix (.NET)'        = & $count { $_.FileStatus -eq 'VULNERABLE' }
        'missing IIS bypass fix (Windows)'   = & $count { $_.OobStatus -eq 'VULNERABLE' }
        'missing iis2bleed fix (Windows)'    = & $count { $_.HttpSys -eq 'VULNERABLE' }
        'static machine key'                 = & $count { $_.StaticMachineKey -eq 'YES' }
        'machine key shared across servers'  = & $count { $_.SharedMachineKey }
        'Forms + access rules (105519)'      = & $count { $_.FormsAccessRules -eq 'YES' }
        'ViewState MAC switched off'         = & $count { "$($_.ViewStateMac)" -like 'DISABLED*' }
        'LocalSystem app pools'              = & $count { $_.SystemAppPools }
        'reboot pending'           = & $count { $_.RebootPending -eq $true }
        'unreachable'              = & $count { $_.ScanError }
        'open manual checks'       = (@($sorted | ForEach-Object { @($_.ManualChecks).Count }) | Measure-Object -Sum).Sum
    }
    foreach ($k in $facts.Keys) { [void]$sb.AppendFormat('<span><b>{0}</b>{1}</span>', $facts[$k], $k) }
    [void]$sb.Append('</div></section>')

    # ---- Server table ----
    $nIIS = & $count { $_.IISInstalled -eq 'YES' }
    $nExp = & $count { "$($_.Exposure)" -like 'EXPOSED*' }
    $nUnk = & $count { $_.IISInstalled -eq 'UNKNOWN' -or $_.Exposure -eq 'UNKNOWN' }
    [void]$sb.AppendFormat('<section><h2>Servers</h2><div class="toolbar"><div class="seg" id="view" data-default="{0}" title="Only servers with IIS can be attacked through NemesIIS"><button data-view="IIS">IIS installed<span>{1}</span></button><button data-view="Exposed">IIS + ASP.NET (affected)<span>{2}</span></button><button data-view="Unknown">IIS unknown<span>{4}</span></button><button data-view="All">All servers<span>{3}</span></button></div><input type="search" id="q" placeholder="Filter by server, OS, KB, status..."><span class="muted">Click a tile to filter by action, a header to sort.</span></div><p class="hidden-note" id="hiddenNote"></p><div class="scroll"><table id="main"><thead><tr>',
        $View, $nIIS, $nExp, $total, $nUnk)
    $heads = @('Server', 'Action', 'IIS', 'ASP.NET', 'OS', '.NET<small>version</small>',
        'NemesIIS fix<small>.NET update &middot; CVE-2026-142748</small>', 'IIS bypass fix<small>Windows update &middot; CVE-2026-105519</small>',
        'iis2bleed fix<small>Windows update &middot; CVE-2026-145705</small>', 'Restart<small>after .NET patch &middot; last boot</small>', 'Open<small>checks</small>')
    $showHunt = @($sorted | Where-Object { $_.HuntEnabled }).Count -gt 0
    if ($showHunt) { $heads += 'Threat hunt<small>leads, not proof</small>' }
    foreach ($h in $heads) { [void]$sb.AppendFormat('<th>{0}</th>', $h) }
    [void]$sb.Append('</tr></thead><tbody>')
    foreach ($r in $sorted) {
        $lvl = Get-ActionLevel $r.Action
        $expShort = if ("$($r.Exposure)" -like 'EXPOSED*') { 'exposed' } elseif ("$($r.Exposure)" -like 'NOT EXPOSED*') { 'not exposed' } else { 'exposure unknown' }
        $iis = if ($r.IISInstalled -eq 'YES') { if ($r.IISRunning -eq 'YES') { Get-Badge 'Running' 'iis-yes' } else { Get-Badge 'Stopped' 'info' } }
               elseif ($r.IISInstalled -eq 'NO') { Get-Badge 'None' 'mute' } else { Get-Badge 'Unknown' 'warn' }
        $asp = switch ($r.AspNet) { 'YES' { Get-Badge 'Yes' 'info' } 'NO' { Get-Badge 'No' 'mute' } default { Get-Badge 'Unknown' 'warn' } }
        $osShort = ("$($r.OS)" -replace '^Microsoft Windows\s*', '' -replace '\s+(Datacenter|Standard|Essentials|Enterprise|Pro)\b.*$', '')
        $verTip = ConvertTo-HtmlText ((@($r.Files) | ForEach-Object { '{0}  {1}  (fixed {2})' -f $_.Version, $_.Family, $_.FixedVersion } | Sort-Object -Unique) -join "`n")
        $rs = Get-RestartState $r
        $mc = @($r.ManualChecks).Count

        # Views show confirmed states only; undetermined servers have their own view (and a warning when hidden).
        $rowIIS = switch ($r.IISInstalled) { 'YES' { 'yes' } 'NO' { 'no' } default { 'unknown' } }
        $rowExp = if ("$($r.Exposure)" -like 'EXPOSED*') { 'yes' } elseif ($r.Exposure -eq 'UNKNOWN') { 'unknown' } else { 'no' }
        [void]$sb.AppendFormat('<tr class="row-{0}" data-action="{1}" data-iis="{2}" data-exposed="{3}">', $lvl, (ConvertTo-HtmlText $r.Action), $rowIIS, $rowExp)
        [void]$sb.AppendFormat('<td class="nw"><b>{0}</b><span class="sub">{1}</span></td>', (ConvertTo-HtmlText $r.ComputerName), $expShort)
        [void]$sb.AppendFormat('<td data-sort="{0}">{1}</td>', [array]::IndexOf($ActionOrder, $r.Action), (Get-Badge $r.Action $lvl))
        [void]$sb.AppendFormat('<td>{0}</td><td class="nw">{1}{2}</td>', $iis, $asp, $(if ($r.FormsAuth -eq 'YES') { '<span class="sub">Forms auth</span>' } else { '' }))
        [void]$sb.AppendFormat('<td class="nw">{0}<span class="sub">{1}</span></td>', (ConvertTo-HtmlText $osShort), (ConvertTo-HtmlText $r.Build))
        [void]$sb.AppendFormat('<td class="nw">{0}{1}</td>', (ConvertTo-HtmlText $r.NetFramework4), $(if ($r.NetFx35) { '<span class="sub">+ 3.5</span>' } else { '' }))
        # One cell per CVE: status plus the KB that fixed it (or the one that is needed). Full text on hover.
        $netDisp = if ($r.FileStatus -eq 'VULNERABLE' -and $r.RebootPending -and @($r.KBEvidence | Where-Object Found).Count) { 'REBOOT PENDING' } else { "$($r.FileStatus)" }
        [void]$sb.Append((Get-FixCell $netDisp $r.NetFixedBy ([System.Net.WebUtility]::HtmlDecode($verTip))))
        [void]$sb.Append((Get-FixCell "$($r.OobStatus)" $r.OobFixedBy $r.OobDetail))
        [void]$sb.Append((Get-FixCell "$($r.HttpSys)" $r.HttpFixedBy $r.HttpSysDetail))
        # Restart column also carries the last boot and uptime (no separate Last boot column, keeps the table narrow).
        $bootLine = if ($r.LastBoot) { 'boot {0} &middot; up {1} d' -f (Format-When $r.LastBoot), $r.UptimeDays } else { '' }
        $patchLine = if ($r.PatchInstalledAt) { 'patch {0}{1}<br>' -f (Format-When $r.PatchInstalledAt), $(if ("$($r.PatchTimeSource)" -like '*date only*') { ' (date only)' } else { '' }) } else { '' }
        [void]$sb.AppendFormat('<td class="nw" data-sort="{0}">{1}<span class="sub">{2}{3}</span></td>', $(if ($r.LastBoot) { ([datetime]$r.LastBoot).ToString('s') } else { '' }), (Get-Badge $rs[0] $rs[1]), $patchLine, $bootLine)
        [void]$sb.AppendFormat('<td>{0}</td>', $(if ($mc) { Get-Badge $mc 'warn' } else { '' }))
        if ($showHunt) {
            $hl = if (-not $r.HuntEnabled) { 'mute' } elseif ($r.HuntStatus -eq 'INVESTIGATE') { 'bad' } elseif ($r.HuntStatus -like 'NO *') { 'good' } else { 'warn' }
            [void]$sb.AppendFormat('<td class="nw">{0}</td>', $(if ($r.HuntEnabled) { Get-Badge "$($r.HuntStatus)" $hl } else { '' }))
        }
        [void]$sb.Append('</tr>')
    }
    [void]$sb.Append('</tbody></table></div><p class="muted"><b>NemesIIS fix</b>: the 2026-12-08 .NET Framework update, checked by the System.Web.dll file version. <b>IIS bypass fix</b>: the 2026-12-10 out-of-band Windows update, checked by the OS build. <b>iis2bleed fix</b>: the 2026-12-08 Windows cumulative update, checked by the OS build (the 2026-12-10 update includes it); applies to every server with IIS. &quot;by KB&quot; = the update that installed the fix; &quot;needs KB&quot; = the update to install. Hover a cell for details; full evidence per server is under Server details.</p></section>')

    # ---- How to validate INVESTIGATE / leads ----
    if (@($sorted | Where-Object { $_.HuntEnabled }).Count) {
        [void]$sb.Append('<section><h2>How to validate threat hunt findings</h2>')
        if ($script:huntRerun) {
            [void]$sb.AppendFormat('<div class="callout"><b>Recommended: run the hunt again with 30 days.</b> This hunt covered {0} days (back to {1:yyyy-MM-dd}). iis2bleed was reported to Microsoft on 21 November, and CVE-2026-105519 was exploited before its fix with no known start date. Event logs may not reach that far back; the IIS logs usually do.<br><code>{2}</code></div>',
                $HuntDays, (Get-Date).AddDays(-$HuntDays), (ConvertTo-HtmlText $script:huntRerun))
        }
        [void]$sb.Append('<p class="muted">The hunt looks for traces an attacker leaves, not for the exploit itself. A finding is a reason to look, not proof; a clean result is not proof the server was not compromised. You get close to certain only by combining these checks with EDR data (Defender for Endpoint timeline) for the same server and time.</p>')
        [void]$sb.Append('<table><tr><th>Finding</th><th>Common harmless cause</th><th>How to check</th><th>What confirms compromise</th></tr>')
        foreach ($g in @(
            @('Defender detection (strong)', 'Test files (EICAR), a scanner run by your own team', 'Open the alert in the Defender portal: file, process tree, remediation status, other devices with the same file', 'Web shell or backdoor family name, file in a web root or Temporary ASP.NET Files, created by w3wp.exe'),
            @('w3wp.exe started cmd / powershell / whoami ... (strong)', 'An application that legitimately calls a tool (rare; ask the app owner)', 'Command line, app pool, time; the same in the Defender timeline; compare with a clean server running the same app', 'Recon commands (whoami, net, nltest), downloads (certutil, curl), encoded PowerShell, new accounts'),
            @('Unsigned or invalid IIS native module (strong)', 'Very rare: an in-house module never signed', 'File properties, Digital Signatures; Defender file page (first seen, prevalence); applicationHost.config history: when it was added', 'No owner, recent file time, low prevalence, not present on a clean server of the same role'),
            @('IIS module from another vendor (lead)', 'Monitoring, load balancing or auth products', 'Match to installed software and vendor signature', 'Vendor not installed, signer unknown'),
            @('Changed web files not near an update (lead)', 'Deployments, configuration edits, Exchange/SharePoint updates installed by hand', 'Match to a deployment; open new .aspx/.ashx/.asmx files; Defender: which process wrote the file', 'w3wp.exe wrote a script file; code that runs commands or evaluates request data'),
            @('Unusual files in Temporary ASP.NET Files (lead)', 'Recompilation after the .NET update or an app pool recycle', 'Look at name, time and size; check in Defender; compare with a clean server', 'Scripts or executables there, DLLs loaded by w3wp.exe that no other server has'),
            @('ViewState failures, event 1316 (lead)', 'A changed machine key, web farm with mismatched keys', 'Source IPs and pages in the event; is a static key in use (see Server details)', 'Bursts from one source, followed by w3wp.exe child processes or new files'),
            @('Log pattern hits (lead)', 'Internet scanners probing 8.3 short names', 'Source IPs, later requests from the same IP that got 200', 'The same source then reaching pages successfully, or lining up with other findings'),
            @('Services, tasks, accounts not near an update (lead)', 'Admin work, software installs', 'Match each to a change or ticket', 'Unknown local admin accounts, tasks running scripts from temp or web folders')
        )) { [void]$sb.AppendFormat('<tr><td>{0}</td><td>{1}</td><td>{2}</td><td>{3}</td></tr>', (ConvertTo-HtmlText $g[0]), (ConvertTo-HtmlText $g[1]), (ConvertTo-HtmlText $g[2]), (ConvertTo-HtmlText $g[3])) }
        [void]$sb.Append('</table><p><b>If compromise is confirmed or cannot be ruled out:</b> isolate the server (Defender: Isolate device), keep evidence (do not reimage first), rotate the ASP.NET machine keys and any credentials used on the server, and start incident response. Microsoft notes that rotating keys alone does not remove a backdoor and recommends considering a rebuild of compromised web-facing servers.</p></section>')
    }

    # ---- Defender for Endpoint hunting queries (KQL files shipped next to the script) ----
    [void]$sb.Append('<section><h2>Defender for Endpoint hunting queries</h2>')
    [void]$sb.Append('<p>The <code>KQL</code> folder next to the script (copied into this report folder when present) holds advanced hunting queries for the same flaws. They search 30 days of Defender for Endpoint data for every onboarded server, which an attacker on the server cannot clean up. Run them in the Defender portal: <b>Investigation &amp; response &gt; Hunting &gt; Advanced hunting</b>, paste the query, run. Start with 00 to see whether the data is there.</p>')
    [void]$sb.Append('<table><tr><th>File</th><th>Finds</th></tr>')
    foreach ($q in @(
        @('00-Prerequisites-Onboarding.kql', 'Which servers are onboarded, sensor health, last seen, internet-facing; run first'),
        @('01-W3wp-ChildProcesses.kql', 'Shells and recon tools started by IIS worker processes (strong)'),
        @('02-WebShell-FileWrites.kql', 'Script files written into web folders, especially by w3wp.exe'),
        @('03-TempAspNetFiles.kql', 'Files written to Temporary ASP.NET Files with unusual names'),
        @('04-IIS-Alerts.kql', 'Defender alerts for IIS web shells, suspicious worker behaviour, IISMemLeak and publicly disclosed machine keys'),
        @('05-W3wp-NetworkAndLsass.kql', 'IIS worker processes connecting to the internet or opening LSASS'),
        @('06-Config-Changes.kql', 'Changes to web.config, machine.config and applicationHost.config'),
        @('07-Persistence-IISServers.kql', 'New services, scheduled tasks and local accounts on IIS servers'),
        @('08-Vulnerable-Devices-TVM.kql', 'Devices Defender Vulnerability Management lists as exposed to the three CVEs (second opinion on patch state)')
    )) { [void]$sb.AppendFormat('<tr><td><a href="KQL/{0}"><code>{0}</code></a></td><td>{1}</td></tr>', $q[0], (ConvertTo-HtmlText $q[1])) }
    [void]$sb.Append('</table>')
    [void]$sb.Append('<h3>Licences needed</h3><ul><li><b>Servers:</b> Microsoft Defender for Servers Plan 1 or Plan 2 (Defender for Cloud, also for on-premises servers through Azure Arc), or Defender for Endpoint for Servers. Microsoft documents that Defender for Servers includes Defender for Endpoint Plan 2 capabilities for the server. Defender for Endpoint Plan 2 licences that come with Microsoft 365 E5 cover user devices, not servers.</li><li><b>Not enough:</b> Defender for Endpoint Plan 1, Microsoft 365 E3, and Defender for Business do not include advanced hunting over endpoint events.</li><li><b>Query 08:</b> the vulnerability tables come with Defender Vulnerability Management core, included with Defender for Endpoint Plan 2 and Defender for Servers. They can only be queried in Defender advanced hunting, not in Microsoft Sentinel.</li></ul>')
    [void]$sb.Append('<h3>Confirm in the tenant before trusting a clean result</h3><ul><li>Every IIS server appears in query 00 as Onboarded with sensor health Active, last seen today.</li><li>Microsoft Defender Antivirus runs in <b>active</b> mode on the IIS servers (passive mode, with another antivirus, means no antivirus detections and no &quot;Publicly disclosed ASP.NET machine key&quot; alert).</li><li>Your account can run advanced hunting and its device groups include the servers (Defender unified RBAC: security data read, or the Entra role Security Reader).</li><li>Data covers the time since before 2026-12-08: advanced hunting keeps 30 days; older activity needs Sentinel or another SIEM.</li><li>Recommended: tamper protection on, and the attack surface reduction rule <b>Block Webshell creation for Servers</b> in block or audit mode.</li></ul></section>')

    # ---- Manual checks ----
    $withManual = @($sorted | Where-Object { @($_.ManualChecks).Count })
    [void]$sb.Append('<section><h2>Manual checks</h2>')
    if ($withManual.Count) {
        [void]$sb.Append('<p class="muted">Items the scan could not determine. The NemesIIS verdict already accounts for them: an unproven restart gives REBOOT REQUIRED, an unreadable server gives CHECK MANUALLY. The rest (containers, hunt leads) are follow-ups. Also exported to ManualChecks.csv.</p>')
        foreach ($r in $withManual) {
            [void]$sb.AppendFormat('<h3>{0} {1}</h3><ul>', (ConvertTo-HtmlText $r.ComputerName), (Get-Badge $r.Action (Get-ActionLevel $r.Action)))
            foreach ($m in $r.ManualChecks) { [void]$sb.AppendFormat('<li>{0}</li>', (ConvertTo-HtmlText $m)) }
            [void]$sb.Append('</ul>')
        }
    }
    else { [void]$sb.Append('<p>None.</p>') }
    [void]$sb.Append('</section>')

    # ---- Server details ----
    [void]$sb.Append('<section><h2>Server details</h2>')
    foreach ($r in $sorted) {
        [void]$sb.AppendFormat('<details><summary>{0} <span>&middot; {1} &middot; {2}</span></summary>', (ConvertTo-HtmlText $r.ComputerName), (ConvertTo-HtmlText $r.Action), (ConvertTo-HtmlText $r.Exposure))
        if ($r.ScanError) { [void]$sb.AppendFormat('<p>{0}</p></details>', (Get-Badge ("Scan error: " + $r.ScanError) 'bad')); continue }
        [void]$sb.AppendFormat('<p>Fix matrix row: <b>{0}</b> &middot; ASP.NET signals: {1} &middot; IIS {2} &middot; Exchange: {3} &middot; SharePoint: {4} &middot; Container host: {5}</p>',
            (ConvertTo-HtmlText $r.MatrixOS), (ConvertTo-HtmlText $(if ($r.AspNetSignals) { $r.AspNetSignals } else { 'none' })), (ConvertTo-HtmlText $r.IISVersion), $r.Exchange, $r.SharePoint, $r.ContainerHost)
        if ($null -ne $r.ScanSeconds) { [void]$sb.AppendFormat('<p>Scan time: {0} s{1}</p>', $r.ScanSeconds, $(if ($r.FastLite) { ' &middot; -Fast lite scan: this server is not exposed, so install-time, restart, worker and Forms checks were skipped' } else { '' })) }
        [void]$sb.AppendFormat('<p>Patch time source: {0} &middot; Reboot signals: {1} &middot; Forms authentication: {2}{3} &middot; Static machine key: {4}</p>',
            (ConvertTo-HtmlText $(if ($r.PatchTimeSource) { $r.PatchTimeSource } else { 'not found' })), (ConvertTo-HtmlText $(if ($r.RebootSignals) { $r.RebootSignals } else { 'none' })),
            (ConvertTo-HtmlText $r.FormsAuth), $(if ($r.FormsAuthSites) { ' (' + (ConvertTo-HtmlText $r.FormsAuthSites) + ')' } else { '' }), (ConvertTo-HtmlText $(if ($r.MachineKeyFiles) { "YES ($($r.MachineKeyFiles))" } else { $r.StaticMachineKey })))
        [void]$sb.AppendFormat('<p>Forms + access rules (CVE-2026-105519 condition): {0}{1} &middot; ViewState MAC: {2} &middot; LocalSystem app pools: {3} &middot; Machine key fingerprint: {4}{5} &middot; {6}</p>',
            (ConvertTo-HtmlText $r.FormsAccessRules), $(if ($r.FormsAccessSites) { ' (' + (ConvertTo-HtmlText $r.FormsAccessSites) + ')' } else { '' }), (ConvertTo-HtmlText $r.ViewStateMac),
            (ConvertTo-HtmlText $(if ($r.SystemAppPools) { $r.SystemAppPools } else { 'none' })), (ConvertTo-HtmlText $(if ($r.MachineKeyIds) { $r.MachineKeyIds } else { 'none' })),
            $(if ($r.SharedMachineKey) { ' ' + (Get-Badge ('same key on ' + $r.SharedMachineKey) 'warn') } else { '' }),
            (ConvertTo-HtmlText ("$($r.HttpProtocols)" + $(if ($r.HttpWorkaround -in 'ACTIVE', 'PARTIAL') { " (iis2bleed workaround: $($r.HttpWorkaround.ToLower()))" } else { '' }) + $(if ($r.HttpSysApps) { "; other HTTP.sys services: $($r.HttpSysApps)" } else { '' }))))
        # Which update fixed which flaw, in one table.
        [void]$sb.Append('<h3>Fixed by</h3><table><tr><th>Flaw</th><th>Status</th><th>Fixed by / needed</th><th>How it was checked</th></tr>')
        $netDetail = (@($r.Files) | ForEach-Object { '{0} ({1}, fixed {2})' -f $_.Version, $_.Family, $_.FixedVersion } | Sort-Object -Unique) -join '; '
        foreach ($row in @(@('NemesIIS &middot; CVE-2026-142748', "$($r.FileStatus)", $r.NetFixedBy, "System.Web.dll: $netDetail"),
                           @('IIS access bypass &middot; CVE-2026-105519', "$($r.OobStatus)", $r.OobFixedBy, $r.OobDetail),
                           @('iis2bleed &middot; CVE-2026-145705', "$($r.HttpSys)", $r.HttpFixedBy, $r.HttpSysDetail))) {
            $lvl2 = switch ($row[1]) { 'FIXED' { 'good' } 'NOT AFFECTED' { 'mute' } 'VULNERABLE' { 'bad' } 'NO FIX MAPPED' { 'bad' } default { 'warn' } }
            [void]$sb.AppendFormat('<tr><td class="nw">{0}</td><td>{1}</td><td>{2}</td><td>{3}</td></tr>', $row[0], (Get-Badge $row[1] $lvl2), (ConvertTo-HtmlText $row[2]), (ConvertTo-HtmlText $row[3]))
        }
        [void]$sb.Append('</table>')
        [void]$sb.Append('<h3>System.Web.dll</h3><table><tr><th>Path</th><th>Family</th><th>Version</th><th>Fixed build</th><th>Status</th></tr>')
        foreach ($f in @($r.Files)) {
            [void]$sb.AppendFormat('<tr><td><code>{0}</code></td><td>{1}</td><td>{2}</td><td>{3}</td><td>{4}</td></tr>', (ConvertTo-HtmlText $f.Path), $f.Family, $f.Version, $f.FixedVersion,
                (Get-Badge $f.Status $(if ($f.Status -eq 'FIXED') { 'good' } else { 'bad' })))
        }
        [void]$sb.Append('</table>')
        if (@($r.KBEvidence).Count -or @($r.OobEvidence).Count -or @($r.HttpEvidence).Count) {
            [void]$sb.Append('<h3>Patch install vs. last boot</h3><table><tr><th>KB</th><th>Get-HotFix</th><th>WU history</th><th>Event log</th><th>CBS</th><th>Installed</th><th>Last boot</th><th>Rebooted after</th><th>Evidence</th></tr>')
            $yn = { param($v) if ($v) { '&#10003;' } else { '&ndash;' } }
            foreach ($e in @($r.KBEvidence) + @($r.OobEvidence) + @($r.HttpEvidence)) {
                $after = if (-not $e.InstalledAt) { Get-Badge 'Unknown' 'warn' }
                         elseif ("$($e.Source)" -like '*date only*') { if (([datetime]$r.LastBoot).Date -gt ([datetime]$e.InstalledAt).Date) { Get-Badge 'Yes' 'good' } elseif (([datetime]$r.LastBoot).Date -lt ([datetime]$e.InstalledAt).Date) { Get-Badge 'No' 'bad' } else { Get-Badge 'Same day' 'warn' } }
                         elseif ([datetime]$r.LastBoot -gt [datetime]$e.InstalledAt) { Get-Badge 'Yes' 'good' } else { Get-Badge 'No' 'bad' }
                [void]$sb.AppendFormat('<tr><td>{0}</td><td>{1}</td><td>{2}</td><td>{3}</td><td>{4}</td><td class="nw">{5}</td><td class="nw">{6}</td><td>{7}</td><td>{8}</td></tr>', $e.KB,
                    (& $yn $e.InGetHotFix), (& $yn $e.InWUHistory), (& $yn $e.InEventLog), (& $yn $e.InCBS), (Format-When $e.InstalledAt), (Format-When $r.LastBoot), $after, (ConvertTo-HtmlText $e.Source))
            }
            [void]$sb.Append('</table>')
        }
        if (@($r.Sites).Count) {
            [void]$sb.Append('<h3>Sites (confirm which bindings are internet-facing)</h3><table><tr><th>Site</th><th>State</th><th>Bindings</th><th>App pools</th><th>Path</th></tr>')
            foreach ($s in @($r.Sites)) { [void]$sb.AppendFormat('<tr><td>{0}</td><td>{1}</td><td>{2}</td><td>{3}</td><td><code>{4}</code></td></tr>', (ConvertTo-HtmlText $s.Name), $s.State, (ConvertTo-HtmlText $s.Bindings), (ConvertTo-HtmlText $s.AppPools), (ConvertTo-HtmlText $s.PhysicalPath)) }
            [void]$sb.Append('</table>')
        }
        if (@($r.RebootHistory).Count) {
            [void]$sb.Append('<h3>Recent restarts (System event 1074)</h3><table><tr><th>Time</th><th>Initiated by</th><th>User</th><th>Type</th><th>Reason</th></tr>')
            foreach ($h in @($r.RebootHistory)) { [void]$sb.AppendFormat('<tr><td class="nw">{0}</td><td>{1}</td><td>{2}</td><td>{3}</td><td>{4}</td></tr>', (Format-When $h.Time), (ConvertTo-HtmlText $h.Process), (ConvertTo-HtmlText $h.User), (ConvertTo-HtmlText $h.Type), (ConvertTo-HtmlText $h.Reason)) }
            [void]$sb.Append('</table>')
        }
        if (@($r.Workers).Count) {
            [void]$sb.Append('<h3>w3wp.exe</h3><table><tr><th>PID</th><th>App pool</th><th>Started</th><th>Started before patch</th></tr>')
            foreach ($w in @($r.Workers)) { [void]$sb.AppendFormat('<tr><td>{0}</td><td>{1}</td><td>{2}</td><td>{3}</td></tr>', $w.PID, (ConvertTo-HtmlText $w.AppPool), (Format-When $w.Started), $w.StartedBeforePatch) }
            [void]$sb.Append('</table>')
        }
        if ($r.HuntEnabled) {
            [void]$sb.AppendFormat('<h3>Threat hunt (since {0})</h3><p><b>Strong signals:</b> Defender detections: {1} &middot; w3wp.exe shell/recon processes: {2} &middot; unsigned/invalid IIS modules: {3}<br><b>Leads:</b> log hits: {4} &middot; changed web files: {5} &middot; ASP.NET event 1309: {6}</p>',
                (Format-When $r.HuntSince), @($r.HuntDefender).Count, @($r.HuntW3wpChildren).Count, @($r.HuntModules).Count, @($r.HuntLogHits).Count, @($r.HuntWebFiles).Count, "$($r.HuntEvent1309)")
            if (@($r.HuntDefender).Count) {
                [void]$sb.Append('<ul>'); foreach ($h in @($r.HuntDefender)) { [void]$sb.AppendFormat('<li>{0}: <b>{1}</b> ({2}) <code>{3}</code></li>', (Format-When $h.Time), (ConvertTo-HtmlText $h.Threat), (ConvertTo-HtmlText $h.Action), (ConvertTo-HtmlText $h.Resources)) }; [void]$sb.Append('</ul>')
            }
            if (@($r.HuntW3wpChildren).Count) {
                [void]$sb.Append('<ul>'); foreach ($h in @($r.HuntW3wpChildren) | Select-Object -First 25) { [void]$sb.AppendFormat('<li>{0} ({1}): <code>{2}</code></li>', (Format-When $h.Time), $h.Source, (ConvertTo-HtmlText $(if ($h.CommandLine) { $h.CommandLine } else { $h.Process }))) }; [void]$sb.Append('</ul>')
            }
            [void]$sb.AppendFormat('<p><b>More leads:</b> unusual files in Temporary ASP.NET Files: {0} (of {1} changed) &middot; ViewState failures (1316): {2} &middot; IIS config changes: {3} &middot; services/tasks/accounts not near an update: {4}</p>',
                @($r.HuntTempAspNet).Count, "$($r.HuntTempAspNetCount)", "$($r.HuntEvent1316)", "$($r.HuntConfigChanges)", @($r.HuntPersistence | Where-Object { -not $_.DuringUpdate }).Count)
            if (@($r.HuntModulesAll).Count) {
                [void]$sb.Append('<table><tr><th>IIS native module</th><th>File</th><th>Signer</th><th>Signature</th><th>Assessment</th></tr>')
                foreach ($h in @($r.HuntModulesAll)) {
                    $ml = switch ($h.Class) { 'MICROSOFT' { @('Microsoft-signed', 'good') } 'VENDOR' { @('Other vendor: check', 'warn') } 'CHECK' { @('Not verifiable: check', 'warn') } default { @('Unsigned/invalid', 'bad') } }
                    [void]$sb.AppendFormat('<tr><td>{0}</td><td><code>{1}</code></td><td>{2}</td><td>{3}</td><td>{4}</td></tr>', (ConvertTo-HtmlText $h.Name), (ConvertTo-HtmlText $h.Image), (ConvertTo-HtmlText $h.Signer), (ConvertTo-HtmlText $h.Signature), (Get-Badge $ml[0] $ml[1]))
                }
                [void]$sb.Append('</table>')
            }
            if (@($r.HuntTempAspNet).Count) {
                [void]$sb.Append('<p>Unusual files in Temporary ASP.NET Files:</p><ul>'); foreach ($h in @($r.HuntTempAspNet) | Select-Object -First 25) { [void]$sb.AppendFormat('<li><code>{0}</code> (modified {1})</li>', (ConvertTo-HtmlText $h.File), (Format-When $h.Modified)) }; [void]$sb.Append('</ul>')
            }
            if (@($r.HuntPersistence).Count) {
                [void]$sb.Append('<p>Services, tasks, accounts and group changes in the period:</p><ul>')
                foreach ($h in @($r.HuntPersistence) | Select-Object -First 25) { [void]$sb.AppendFormat('<li>{0} {1}: {2}{3}</li>', (Format-When $h.Time), (ConvertTo-HtmlText $h.Type), (ConvertTo-HtmlText $h.Detail), $(if ($h.DuringUpdate) { ' <span class="muted">(during an update install)</span>' } else { '' })) }
                [void]$sb.Append('</ul>')
            }
            if (@($r.HuntManagedModules).Count) {
                [void]$sb.Append('<p>Non-Microsoft managed modules:</p><ul>'); foreach ($h in @($r.HuntManagedModules)) { [void]$sb.AppendFormat('<li><b>{0}</b> in <code>{1}</code></li>', (ConvertTo-HtmlText $h.Type), (ConvertTo-HtmlText $h.File)) }; [void]$sb.Append('</ul>')
            }
            if (@($r.HuntNotes).Count) { [void]$sb.Append('<p class="muted">'); foreach ($n in @($r.HuntNotes)) { [void]$sb.AppendFormat('{0}<br>', (ConvertTo-HtmlText $n)) }; [void]$sb.Append('</p>') }
            if (@($r.HuntLogHits).Count) {
                [void]$sb.Append('<ul>'); foreach ($h in @($r.HuntLogHits)) { [void]$sb.AppendFormat('<li><code>{0}</code>: {1} hit(s), first line {2}</li>', (ConvertTo-HtmlText $h.File), $h.Matches, $h.FirstLine) }; [void]$sb.Append('</ul>')
            }
            if (@($r.HuntWebFiles).Count) {
                [void]$sb.Append('<p>Changed web files (unexplained first):</p><ul>')
                foreach ($h in @(@($r.HuntWebFiles | Where-Object { -not $_.DuringUpdate }) + @($r.HuntWebFiles | Where-Object { $_.DuringUpdate })) | Select-Object -First 40) { [void]$sb.AppendFormat('<li><code>{0}</code> (modified {1}){2}</li>', (ConvertTo-HtmlText $h.File), (Format-When $h.Modified), $(if ($h.DuringUpdate) { ' <span class="muted">within 2 h of an update install</span>' } else { ' ' + (Get-Badge 'not explained by an update' 'warn') })) }
                [void]$sb.Append('</ul>')
            }
            if ($r.HuntDeep) {
                [void]$sb.AppendFormat('<p>Deep hunt status: <b>{0}</b>. Hits and file changes are leads, not proof. A clean result is not proof of no compromise. Raw requests and machine keys are never exported.</p>', (ConvertTo-HtmlText $r.HuntStatus))
                if (@($r.HuntCoverage).Count) {
                    [void]$sb.Append('<h3>Hunt coverage</h3><table><tr><th>Area</th><th>State</th><th>Examined</th><th>Detail</th></tr>')
                    foreach ($c in @($r.HuntCoverage)) {
                        $cl = if ($c.State -eq 'OK') { 'good' } else { 'warn' }
                        [void]$sb.AppendFormat('<tr><td>{0}</td><td>{1}</td><td>{2}</td><td>{3}</td></tr>', (ConvertTo-HtmlText $c.Area), (Get-Badge $c.State $cl), $c.Examined, (ConvertTo-HtmlText $c.Detail))
                    }
                    [void]$sb.Append('</table>')
                }
            }
        }
        if (@($r.Notes).Count) { [void]$sb.Append('<h3>Notes</h3><ul>'); foreach ($n in $r.Notes) { [void]$sb.AppendFormat('<li>{0}</li>', (ConvertTo-HtmlText $n)) }; [void]$sb.Append('</ul>') }
        [void]$sb.Append('</details>')
    }
    [void]$sb.Append('</section>')

    # ---- Deep hunt findings (all servers) ----
    $allFind = @(foreach ($r in $sorted) { foreach ($f in @($r.HuntFindings)) {
        [pscustomobject]@{ Server = $r.ComputerName; Level = $f.Level; Time = $f.Time; Type = $f.Type; Source = $f.Source; Detail = $f.Detail } } })
    if ($allFind.Count) {
        $showMax = 300
        $rank = @{ HIGH = 0; LEAD = 1; CONTEXT = 2 }
        [void]$sb.AppendFormat('<section><h2>Threat-hunt findings</h2><p class="muted">{0} finding(s) from -DeepHunt, HIGH first{1}. Regex matches and recently changed files are leads, not confirmed attacks; a clean result is not proof of no compromise. Raw HTTP requests are not exported (hash only). The full list is in Findings.csv.</p><div class="scroll"><table><tr><th>Server</th><th>Severity</th><th>Time</th><th>Type</th><th>Source</th><th>Detail</th></tr>',
            $allFind.Count, $(if ($allFind.Count -gt $showMax) { ", first $showMax shown" } else { '' }))
        foreach ($f in @($allFind | Sort-Object @{ Expression = { $rank["$($_.Level)"] } }, Server, Time | Select-Object -First $showMax)) {
            $fl = if ($f.Level -eq 'HIGH') { 'bad' } else { 'info' }
            [void]$sb.AppendFormat('<tr><td class="nw">{0}</td><td>{1}</td><td class="nw">{2}</td><td>{3}</td><td><code>{4}</code></td><td>{5}</td></tr>',
                (ConvertTo-HtmlText $f.Server), (Get-Badge $f.Level $fl), (ConvertTo-HtmlText $f.Time), (ConvertTo-HtmlText $f.Type), (ConvertTo-HtmlText $f.Source), (ConvertTo-HtmlText $f.Detail))
        }
        [void]$sb.Append('</table></div></section>')
    }

    # ---- About: CVE, logic, matrix, limits ----
    [void]$sb.Append('<section><h2>About this check</h2><div class="kv">')
    foreach ($k in 'CVE', 'Name', 'CVSS', 'Released') { [void]$sb.AppendFormat('<b>{0}</b><span>{1}</span>', $k, (ConvertTo-HtmlText $Meta[$k])) }
    [void]$sb.AppendFormat('<b>Issue</b><span>{0}</span><b>Fix</b><span>{1}</span><b>Also</b><span>{2}</span></div>',
        (ConvertTo-HtmlText $Meta.Summary), (ConvertTo-HtmlText $Meta.Remediation), (ConvertTo-HtmlText $Meta.Secondary))
    [void]$sb.Append('<h3 style="margin-top:18px">Second CVE</h3><div class="kv">')
    [void]$sb.AppendFormat('<b>CVE</b><span>{0}</span><b>Name</b><span>{1}</span><b>CVSS</b><span>{2}</span><b>Released</b><span>{3}</span><b>Issue</b><span>{4}</span><b>Fix</b><span>{5}</span></div>',
        $Meta.Cve2, (ConvertTo-HtmlText $Meta.Cve2Name), (ConvertTo-HtmlText $Meta.Cve2CVSS), $Meta.Cve2Released, (ConvertTo-HtmlText $Meta.Cve2Summary), (ConvertTo-HtmlText $Meta.Cve2Remediation))
    [void]$sb.Append('<h3 style="margin-top:18px">Third CVE</h3><div class="kv">')
    [void]$sb.AppendFormat('<b>CVE</b><span>{0}</span><b>Name</b><span>{1}</span><b>CVSS</b><span>{2}</span><b>Released</b><span>{3}</span><b>Issue</b><span>{4}</span><b>Fix</b><span>{5}</span></div>',
        $Meta.Cve3, (ConvertTo-HtmlText $Meta.Cve3Name), (ConvertTo-HtmlText $Meta.Cve3CVSS), $Meta.Cve3Released, (ConvertTo-HtmlText $Meta.Cve3Summary), (ConvertTo-HtmlText $Meta.Cve3Remediation))
    [void]$sb.AppendFormat('<h3>After patching</h3><p>{0}</p>', (ConvertTo-HtmlText $Meta.PostExploit))
    [void]$sb.Append('<h3>How the verdict is made</h3><ul><li><b>Exposure per flaw</b>: NemesIIS and CVE-2026-105519 need IIS with classic ASP.NET (feature, InetStp component or PageHandlerFactory handler); iis2bleed needs IIS (HTTP.sys). Forms authentication is an extra risk marker for CVE-2026-105519.</li><li><b>.NET fix (CVE-2026-142748)</b> = every System.Web.dll at or above the fixed build for its .NET family. KB presence is supporting evidence only; later updates supersede it.</li><li><b>IIS bypass fix (CVE-2026-105519)</b> = OS build revision (UBR) at or above the fixed build, or the hotpatch installed. Any later cumulative update also passes.</li><li><b>iis2bleed fix (CVE-2026-145705)</b> = OS build at or above the 2026-12-08 fixed build, or at or above the CVE-2026-105519 build (cumulative), or the hotpatch. Server 2016 is not listed by Microsoft.</li><li><b>Fixed by</b> = the KB found in Windows Update history, the event logs, the CBS registry or Get-HotFix that brought the fix; if none is visible, the latest December-or-later update seen, else &quot;a later update&quot;.</li><li><b>Restarted</b> = no pending reboot, last boot after the .NET patch install, and no w3wp.exe older than it. The OS build only changes once the out-of-band update completes at restart.</li><li><b>PATCHED</b> requires every fix the server is exposed to installed and active. Anything undeterminable is listed under Manual checks, never assumed.</li></ul>')
    [void]$sb.Append('<h3>Actions</h3><ul>')
    foreach ($a in $ActionOrder) { [void]$sb.AppendFormat('<li>{0} {1}</li>', (Get-Badge $a (Get-ActionLevel $a)), (ConvertTo-HtmlText $ActionHelp[$a])) }
    [void]$sb.Append('</ul><h3>Fix matrix used</h3><table><tr><th>OS</th><th>Build</th><th>.NET family</th><th>KB</th><th>Fixed System.Web.dll</th></tr>')
    $famName = @{ '2.0' = '3.5 (CLR 2.0)'; '4.7' = '4.6.2 - 4.7.2'; '4.8' = '4.8'; '4.8.1' = '4.8.1' }
    foreach ($m in $Matrix) {
        [void]$sb.AppendFormat('<tr><td>{0}</td><td>{1}</td><td>{2}</td><td>{3}</td><td>{4}</td></tr>', (ConvertTo-HtmlText $m.OS), $m.Build, $famName[$m.Family],
            $(if ($m.KB -eq '=4x') { 'same KB as the 4.x row' } else { $m.KB }), $m.Fixed)
    }
    [void]$sb.AppendFormat('</table><p class="muted">Source: {0} Builds not in the matrix (for example Server 2012 R2) = no fix mapped; confirm on MSRC.</p>', (ConvertTo-HtmlText $Meta.MatrixSource))
    [void]$sb.Append('<p class="muted">Limits: patch and restart state only, not a compromise assessment. Internet exposure of bindings is not determined. A missing KB does not prove a missing fix; file versions decide.</p>')
    [void]$sb.Append('<h3>Fix matrix used: CVE-2026-105519 (out-of-band Windows update, 2026-12-10)</h3><table><tr><th>OS</th><th>Build</th><th>KB</th><th>Fixed OS build</th></tr>')
    foreach ($m in $OobMatrix) {
        [void]$sb.AppendFormat('<tr><td>{0}</td><td>{1}</td><td>{2}</td><td>{1}.{3}</td></tr>', (ConvertTo-HtmlText $m.OS), $m.Build, $(if ($m.AltKB) { "$($m.KB) (hotpatch $($m.AltKB))" } else { $m.KB }), $m.MinUBR)
    }
    [void]$sb.AppendFormat('</table><p class="muted">Source: {0}</p>', (ConvertTo-HtmlText $Meta.Cve2Source))
    [void]$sb.Append('<h3>Fix matrix used: CVE-2026-145705 iis2bleed (Windows cumulative update, 2026-12-08)</h3><table><tr><th>OS</th><th>Build</th><th>KB</th><th>Fixed OS build</th></tr>')
    foreach ($m in $HttpMatrix) {
        [void]$sb.AppendFormat('<tr><td>{0}</td><td>{1}</td><td>{2}</td><td>{3}</td></tr>', (ConvertTo-HtmlText $m.OS), $m.Build,
            $(if ($m.NotAffected) { 'not listed (not affected)' } elseif ($m.KB) { if ($m.AltKB) { "$($m.KB) (hotpatch $($m.AltKB))" } else { $m.KB } } else { 'see MSRC' }),
            $(if ($m.MinUBR) { "$($m.Build).$($m.MinUBR)" } elseif ($m.NotAffected) { '' } else { 'not published; KB record or CVE-2026-105519 build used' }))
    }
    [void]$sb.AppendFormat('</table><p class="muted">Source: {0}</p>', (ConvertTo-HtmlText $Meta.Cve3Source))
    [void]$sb.Append('<p class="muted">References: https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748 &middot; https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519 &middot; https://www.microsoft.com/en-us/msrc/blog/2026/12/customer-guidance-for-the-out-of-band-iis-security-update-cve-2026-105519 &middot; https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705 &middot; https://www.microsoft.com/en-us/security/blog/2025/02/06/code-injection-attacks-using-publicly-disclosed-asp-net-machine-keys/ &middot; https://cycode.com/blog/nemesiis-cve-2026-142748/</p></section>')
    [void]$sb.AppendFormat('</main><footer>{0} v{1} ({2}) &middot; Author: {3} &middot; generated on {4} by {5}</footer>',
        $Meta.Tool, $Meta.ScriptVersion, $Meta.VersionDate, (ConvertTo-HtmlText $Meta.Author), (ConvertTo-HtmlText $env:COMPUTERNAME), (ConvertTo-HtmlText "$env:USERDOMAIN\$env:USERNAME"))
    [void]$sb.Append($js + '</body></html>')
    $sb.ToString()
}
#endregion

# Stop here when dot-sourced (lets you reuse the functions, e.g. to rebuild a report from Details.json).
if ($MyInvocation.InvocationName -eq '.') { return }

#region Main -----------------------------------------------------------------------------------------
$timer = [Diagnostics.Stopwatch]::StartNew()
Write-Host "$($Meta.Tool) v$($Meta.ScriptVersion) ($($Meta.VersionDate)) - $($Meta.Subtitle)" -ForegroundColor Cyan
Write-Host "Author: $($Meta.Author)" -ForegroundColor DarkCyan

if ($DiscoverADServers) {
    Import-Module ActiveDirectory -ErrorAction Stop
    $adp = @{ Filter = 'Enabled -eq $true -and OperatingSystem -like "Windows Server*"'; Properties = 'DNSHostName', 'LastLogonDate'; ErrorAction = 'Stop' }
    if ($SearchBase) { $adp.SearchBase = $SearchBase }
    $ad = @(Get-ADComputer @adp)
    $staleAd = @($ad | Where-Object { $_.LastLogonDate -and $_.LastLogonDate -lt (Get-Date).AddDays(-$StaleDays) })
    Write-Host ("AD discovery: {0} enabled server accounts ({1} without logon in {2} days, likely stale)." -f $ad.Count, $staleAd.Count, $StaleDays) -ForegroundColor Cyan
    if ($SkipStale -and $staleAd.Count) {
        $staleDn = @($staleAd | ForEach-Object DistinguishedName)
        $ad = @($ad | Where-Object { $_.DistinguishedName -notin $staleDn })
        Write-Host ("  -SkipStale: {0} stale account(s) are NOT scanned ({1} remain)." -f $staleDn.Count, $ad.Count) -ForegroundColor Yellow
    }
    $ComputerName += @($ad | ForEach-Object { if ($_.DNSHostName) { $_.DNSHostName } else { $_.Name } })
}

# Wildcard patterns in -ComputerName ('*-dp0*', 'WEB-??') are resolved against Active Directory.
$patterns = @($ComputerName | Where-Object { $_ -and $_ -match '[\*\?]' } | ForEach-Object { $_.Trim() } | Sort-Object -Unique)
if ($patterns.Count) {
    $ComputerName = @($ComputerName | Where-Object { $_ -and $_ -notmatch '[\*\?]' })
    try { Import-Module ActiveDirectory -ErrorAction Stop }
    catch { throw "-ComputerName patterns ($($patterns -join ', ')) are resolved in Active Directory, but the ActiveDirectory module could not be loaded: $($_.Exception.Message)" }
    foreach ($pat in $patterns) {
        if ($pat -notmatch '^[A-Za-z0-9._*?-]+$') { throw "Invalid -ComputerName pattern '$pat'. Allowed: letters, digits, . _ - and the wildcards * and ?" }
        $pp = @{ Filter = 'Enabled -eq $true -and OperatingSystem -like "Windows Server*" -and (Name -like "' + $pat + '" -or DNSHostName -like "' + $pat + '")'
                 Properties = 'DNSHostName', 'LastLogonDate'; ErrorAction = 'Stop' }
        if ($SearchBase) { $pp.SearchBase = $SearchBase }
        $hits = @(Get-ADComputer @pp)
        if ($SkipStale) {
            $hitStale = @($hits | Where-Object { $_.LastLogonDate -and $_.LastLogonDate -lt (Get-Date).AddDays(-$StaleDays) })
            if ($hitStale.Count) { $hits = @($hits | Where-Object { $_.DistinguishedName -notin @($hitStale | ForEach-Object DistinguishedName) }) }
        }
        if ($hits.Count) { Write-Host ("Pattern '{0}': {1} server(s) matched in AD." -f $pat, $hits.Count) -ForegroundColor Cyan }
        else { Write-Warning "Pattern '$pat' matched no enabled Windows Server account in Active Directory." }
        $ComputerName += @($hits | ForEach-Object { if ($_.DNSHostName) { $_.DNSHostName } else { $_.Name } })
    }
    if (-not $ComputerName) { throw "No server matched the -ComputerName pattern(s): $($patterns -join ', ')" }
}
$localOnly = $false
if (-not $ComputerName) {
    if ($DiscoverADServers) { throw 'No servers discovered.' }
    $ComputerName = @($env:COMPUTERNAME)
    $localOnly = $true
}

$targets    = @($ComputerName | Where-Object { $_ } | ForEach-Object { $_.Trim() } | Sort-Object -Unique)
$localNames = @('.', 'localhost', $env:COMPUTERNAME)
if ($env:USERDNSDOMAIN) { $localNames += "$env:COMPUTERNAME.$env:USERDNSDOMAIN" }
$localTargets  = @($targets | Where-Object { $_ -in $localNames })
$remoteTargets = @($targets | Where-Object { $_ -notin $localNames })
if ($localOnly) {
    Write-Host "`nLOCAL SERVER SCAN: only $env:COMPUTERNAME is assessed." -ForegroundColor Yellow
    Write-Host '  To scan more servers, run with:' -ForegroundColor Yellow
    Write-Host '    -ComputerName web01,web02          (specific servers)' -ForegroundColor Yellow
    Write-Host '    -DiscoverADServers [-SearchBase]   (all enabled Windows Servers in AD)' -ForegroundColor Yellow
    Write-Host ''
}
else { Write-Host "Targets: $($targets.Count) ($($remoteTargets.Count) remote, throttle $ThrottleLimit)" -ForegroundColor Cyan }

# Hashtables must have string keys for ConvertTo-Json in Windows PowerShell 5.1.
$httpTable = @{}; foreach ($k in $HttpSysMinUBR.Keys) {
    $value = 0
    if ("$k" -notmatch '^\d+(-Server|-Client)?$' -or -not [int]::TryParse("$($HttpSysMinUBR[$k])", [ref]$value) -or $value -le 0) { throw "Invalid HttpSysMinUBR override: $k" }
    if ("$k" -eq '26100') { throw 'Build 26100 requires a SKU-specific override: 26100-Server or 26100-Client.' }
    $httpTable["$k"] = $value
}

# Built-in log pattern: iis2bleed-style requests for 8.3 short names (~1) answered 404 or 206 (W3C line). No public request
# IoCs exist for NemesIIS or CVE-2026-105519, so the earlier unsourced default patterns were removed in v8.0.
# -HuntPattern adds your own regex. Hits are leads only.
$shortNamePattern = '~[0-9][^ \r\n]* [^\r\n]* (404|206) '
$effectivePattern = if ($HuntPattern) { "$shortNamePattern|$HuntPattern" } else { $shortNamePattern }
# An invalid -HuntPattern used to surface only as "file(s) could not be read" on every server.
try { [void][regex]::new($effectivePattern) } catch { throw "-HuntPattern is not a valid regular expression: $($_.Exception.Message)" }
try { $null = New-Object System.Text.RegularExpressions.Regex($effectivePattern) } catch { throw "Invalid -HuntPattern regex: $($_.Exception.Message)" }
$huntOn = $ThreatHunt.IsPresent -or $DeepHunt.IsPresent
$scanArgs = @(($Matrix | ConvertTo-Json -Compress), ($httpTable | ConvertTo-Json -Compress), $huntOn, $HuntDays, $effectivePattern, $PatchDate.ToString('yyyy-MM-dd'), ($OobMatrix | ConvertTo-Json -Compress),
    $DeepHunt.IsPresent, $MaxLogFiles, $MaxLogMB, $MaxWebFiles, $MaxEvents, $Fast.IsPresent, ($HttpMatrix | ConvertTo-Json -Compress))

$results = New-Object System.Collections.Generic.List[object]

# ---- -LiveReport: write every finished server at once and refresh Report.html while the scan runs ------
$script:lastLive = [datetime]::MinValue
$script:liveOpened = $false
$liveExpected = $targets.Count
$liveReportFile = Join-Path $OutputPath 'Report.html'
if ($LiveReport) {
    New-Item -ItemType Directory -Path (Join-Path $OutputPath 'Live') -Force -ErrorAction Stop | Out-Null
    Write-Host "Live output: $OutputPath (Live-Summary.csv, Live\<server>.json, Report.html refreshes every $LiveInterval s)" -ForegroundColor Cyan
}
function Update-LiveReport {
    try {
        $snap = @($results | Sort-Object @{ Expression = { [array]::IndexOf($ActionOrder, $_.Action) } }, ComputerName)
        $tmp = "$liveReportFile.tmp"
        New-NemesHtml -Results $snap -Meta $Meta -Matrix $Matrix -ActionOrder $ActionOrder -ActionHelp $ActionHelp -LocalOnly:$localOnly -View $ReportView -OobMatrix $OobMatrix -HttpMatrix $HttpMatrix -Live -Expected $liveExpected -RefreshSeconds $LiveInterval |
            Set-Content -LiteralPath $tmp -Encoding UTF8
        Move-Item -LiteralPath $tmp -Destination $liveReportFile -Force
        $script:lastLive = Get-Date
        if ($OpenReport -and -not $script:liveOpened) {
            $script:liveOpened = $true
            try { Invoke-Item -LiteralPath $liveReportFile -ErrorAction Stop } catch { Write-Warning "Could not open the live report: $liveReportFile" }
        }
    }
    catch { Write-Warning "Live report refresh failed: $($_.Exception.Message)" }
}
function Save-LiveResult($r) {
    if (-not $LiveReport) { return }
    try {
        $safe = "$($r.ComputerName)" -replace '[^A-Za-z0-9._-]', '_'
        ConvertTo-Json -InputObject $r -Depth 6 | Set-Content -LiteralPath (Join-Path $OutputPath "Live\$safe.json") -Encoding UTF8
        [pscustomobject]@{ Time = (Get-Date).ToString('s'); ComputerName = $r.ComputerName; Action = $r.Action; Exposure = $r.Exposure; IISInstalled = $r.IISInstalled
            AspNet = $r.AspNet; DotNetFiles = $r.FileStatus; OsFix = $r.OobStatus; RebootPending = $r.RebootPending; HuntStatus = $r.HuntStatus; ScanSeconds = $r.ScanSeconds; ScanError = $r.ScanError } |
            Export-Csv -LiteralPath (Join-Path $OutputPath 'Live-Summary.csv') -NoTypeInformation -Encoding UTF8 -Delimiter $CsvDelimiter -Append
    }
    catch { Write-Warning "Live output failed for $($r.ComputerName): $($_.Exception.Message)" }
    if (((Get-Date) - $script:lastLive).TotalSeconds -ge $LiveInterval) { Update-LiveReport }
}
function Write-ServerLine($r) {
    $lvl = Get-ActionLevel $r.Action
    $col = @{ bad = 'Red'; warn = 'Yellow'; info = 'Cyan'; good = 'Green' }[$lvl]
    Write-Host ('  {0,-28} {1,-30} IIS:{2,-8} ASP.NET:{3,-8} .NET:{4,-14} OOB:{5,-15} iis2bleed:{6,-14} RebootPending:{7}' -f $r.ComputerName, $r.Action, $r.IISInstalled, $r.AspNet, $r.FileStatus, $r.OobStatus, $r.HttpSys, $r.RebootPending) -ForegroundColor $col
}

function Test-WinRMReachable([string[]]$Names, [int]$TimeoutSec, [int]$TargetPort) {
    # Tests TCP 5985/5986 for all names at once. Returns @{ name = $true/$false }. Assumes the default WinRM ports.
    $probes = @{}
    foreach ($n in $Names) {
        $probes[$n] = @(foreach ($probePort in @($TargetPort)) {
            $c = New-Object System.Net.Sockets.TcpClient
            try { [pscustomobject]@{ Client = $c; Task = $c.ConnectAsync($n, $probePort) } } catch { [pscustomobject]@{ Client = $c; Task = $null } }
        })
    }
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        $undecided = @($Names | Where-Object {
            $pl = @($probes[$_])
            -not @($pl | Where-Object { $_.Task -and $_.Task.Status -eq 'RanToCompletion' }).Count -and @($pl | Where-Object { $_.Task -and -not $_.Task.IsCompleted }).Count
        }).Count
        if (-not $undecided) { break }
        Start-Sleep -Milliseconds 100
    }
    $res = @{}
    foreach ($n in $Names) {
        $res[$n] = [bool](@($probes[$n] | Where-Object { $_.Task -and $_.Task.Status -eq 'RanToCompletion' -and $_.Client.Connected }).Count)
        foreach ($pr in $probes[$n]) { try { $pr.Client.Close() } catch { } }
    }
    return $res
}

$targetPort = if ($Port) { $Port } elseif ($UseSSL) { 5986 } else { 5985 }
if ($PreCheck -and $remoteTargets.Count) {
    Write-Host "Pre-check: testing WinRM port $targetPort on $($remoteTargets.Count) server(s), timeout $PreCheckTimeoutSec s ..." -ForegroundColor Cyan
    $reach = Test-WinRMReachable $remoteTargets $PreCheckTimeoutSec $targetPort
    $dead = @($remoteTargets | Where-Object { -not $reach[$_] })
    foreach ($d in $dead) {
        $r = New-ErrorResult $d "no answer on TCP $targetPort within $PreCheckTimeoutSec s (-PreCheck: server off, DNS or firewall problem)"
        $r | Add-Member -NotePropertyName Action -NotePropertyValue (Get-NemesAction $r) -Force
        $results.Add($r); Write-ServerLine $r; Save-LiveResult $r
    }
    $remoteTargets = @($remoteTargets | Where-Object { $reach[$_] })
    Write-Host ("Pre-check: {0} reachable, {1} not reachable (reported as CHECK MANUALLY)." -f $remoteTargets.Count, $dead.Count) -ForegroundColor Cyan
}

# -Fast: start the remote jobs first and scan the local server while they run.
$startRemoteFirst = $Fast -and $remoteTargets.Count
$runLocal = {
if ($localTargets.Count) {
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) { Write-Warning 'Local scan is not elevated; results will be incomplete. Run as administrator.' }
    try { $r = & $Scan @scanArgs } catch { $r = New-ErrorResult $env:COMPUTERNAME (Format-ScanError $_) }
    $r | Add-Member -NotePropertyName Action -NotePropertyValue (Get-NemesAction $r) -Force
    $results.Add($r); Write-ServerLine $r; Save-LiveResult $r
}
}
if (-not $startRemoteFirst) { & $runLocal }

if ($remoteTargets.Count) {
    $icm = @{
        ComputerName  = $remoteTargets; ScriptBlock = $Scan; ArgumentList = $scanArgs; ThrottleLimit = $ThrottleLimit; AsJob = $true
        SessionOption = $(if ($Fast) { New-PSSessionOption -OpenTimeout 30000 -OperationTimeout 900000 -NoMachineProfile } else { New-PSSessionOption -OpenTimeout 30000 -OperationTimeout 900000 })
    }
    if ($Credential) { $icm.Credential = $Credential }
    $icm.Port = $targetPort
    if ($UseSSL) { $icm.UseSSL = $true }
    $job = Invoke-Command @icm
    $batchTimeout = if ($RemoteBatchTimeoutSec) { $RemoteBatchTimeoutSec } else { [int][Math]::Max(3600, [Math]::Ceiling($remoteTargets.Count / $ThrottleLimit) * 960 + 600) }
    $remoteDeadline = (Get-Date).AddSeconds($batchTimeout)
    try {
    if ($startRemoteFirst) { & $runLocal }
    $seen = @{}
    do {
        foreach ($cj in @($job.ChildJobs | Where-Object { $_.State -notin 'NotStarted', 'Running' -and -not $seen.ContainsKey($_.Id) })) {
            $seen[$cj.Id] = $true
            $jobErr = $null
            $out = @(Receive-Job -Job $cj -ErrorAction SilentlyContinue -ErrorVariable jobErr)
            $r = $out | Where-Object { $_.PSObject.Properties['Exposure'] } | Select-Object -Last 1
            if (-not $r) {
                # Prefer the error record (it has the line number); connection failures only have the job reason.
                $msg = if ($jobErr) { Format-ScanError $jobErr[0] } elseif ($cj.JobStateInfo.Reason) { $cj.JobStateInfo.Reason.Message } else { 'No result returned' }
                $r = New-ErrorResult $cj.Location $msg
            }
            $r | Add-Member -NotePropertyName Action -NotePropertyValue (Get-NemesAction $r) -Force
            $results.Add($r); Write-ServerLine $r; Save-LiveResult $r
        }
        if ((Get-Date) -ge $remoteDeadline) {
            foreach ($cj in @($job.ChildJobs | Where-Object { -not $seen.ContainsKey($_.Id) })) {
                $seen[$cj.Id] = $true
                $r = New-ErrorResult $cj.Location "Remote batch deadline exceeded ($batchTimeout seconds; raise -RemoteBatchTimeoutSec)"
                $r | Add-Member -NotePropertyName Action -NotePropertyValue (Get-NemesAction $r) -Force
                $results.Add($r); Write-ServerLine $r; Save-LiveResult $r
            }
        }
        $done = $seen.Count
        $eta = if ($done) { [TimeSpan]::FromSeconds($timer.Elapsed.TotalSeconds / $done * ($remoteTargets.Count - $done)).ToString('hh\:mm\:ss') } else { 'calculating' }
        Write-Progress -Activity $Meta.Tool -Status "$done / $($remoteTargets.Count) remote servers | ETA $eta" -PercentComplete ([int](100 * $done / $remoteTargets.Count))
        if ($done -lt $remoteTargets.Count) { Start-Sleep -Seconds 2 }
    } while ($done -lt $remoteTargets.Count)
    Write-Progress -Activity $Meta.Tool -Completed
    } finally { Remove-Job $job -Force -ErrorAction SilentlyContinue }
}

# ---- -FullExport: every result as CSV ---------------------------------------------------------------
function ConvertTo-FlatValue($v, [string]$name, [bool]$top) {
    if ($null -eq $v) { return '' }
    if ($v -is [datetime]) { return $v.ToString('yyyy-MM-dd HH:mm:ss') }
    if ($v -is [string] -or $v -is [ValueType]) { return "$v" }
    if ($v -is [System.Collections.IEnumerable]) {
        $items = @($v)
        if (-not $items.Count) { return '' }
        $complex = @($items | Where-Object { $null -ne $_ -and $_ -isnot [string] -and $_ -isnot [ValueType] })
        if (-not $complex.Count) { return (@($items | ForEach-Object { ConvertTo-FlatValue $_ $name $false }) -join '; ') }
        if ($top) { return ('{0} row(s) - see Full\{1}.csv' -f $items.Count, $name) }
    }
    try { return (ConvertTo-Json -InputObject $v -Compress -Depth 4) } catch { return "$v" }
}
function ConvertTo-FlatRow($o, [string]$computer) {
    $row = [ordered]@{}
    if ($computer) { $row['ComputerName'] = $computer }
    foreach ($pr in $o.PSObject.Properties) {
        if ($pr.Name -in 'PSComputerName', 'RunspaceId', 'PSShowComputerName') { continue }
        if ($computer -and $pr.Name -eq 'ComputerName') { continue }
        $row[$pr.Name] = ConvertTo-FlatValue $pr.Value $pr.Name (-not $computer)
    }
    [pscustomobject]$row
}
function Write-FlatTable($Rows, [string]$Path) {
    $list = @($Rows)
    if (-not $list.Count) { return }
    $cols = New-Object System.Collections.Generic.List[string]
    foreach ($row in $list) { foreach ($pr in $row.PSObject.Properties) { if (-not $cols.Contains($pr.Name)) { $cols.Add($pr.Name) } } }
    $list | Select-Object -Property $cols.ToArray() | Export-Csv -LiteralPath $Path -NoTypeInformation -Encoding UTF8 -Delimiter $CsvDelimiter
}
function Export-FullDump($Results, [string]$Dir) {
    $sub = Join-Path $Dir 'Full'
    New-Item -ItemType Directory -Path $sub -Force | Out-Null
    # One row per server with every property; lists of objects are only counted here and written in full below.
    Write-FlatTable @($Results | ForEach-Object { ConvertTo-FlatRow $_ '' }) (Join-Path $Dir 'Full-Results.csv')
    foreach ($name in 'Files', 'KBEvidence', 'OobEvidence', 'HttpEvidence', 'Sites', 'AppPools', 'Workers', 'RebootHistory', 'HuntLogHits', 'HuntWebFiles', 'HuntFindings', 'HuntCoverage', 'HuntDefender', 'HuntW3wpChildren', 'HuntModules', 'HuntModulesAll', 'HuntTempAspNet', 'HuntPersistence', 'HuntManagedModules', 'ManualChecks', 'Notes') {
        $rows = @(foreach ($r in $Results) {
            foreach ($item in @($r.$name)) {
                if ($null -eq $item) { continue }
                if ($item -is [string]) { [pscustomobject]@{ ComputerName = $r.ComputerName; Value = $item } }
                else { ConvertTo-FlatRow $item $r.ComputerName }
            }
        })
        Write-FlatTable $rows (Join-Path $sub "$name.csv")
    }
}

function Export-MissingUpdates($Results, [string]$Dir) {
    $out = New-Object System.Collections.Generic.List[object]
    $notAssessed = 0
    $assessment = New-Object System.Collections.Generic.List[object]
    foreach ($r in $Results) {
        if ($r.ScanError) { $notAssessed++; $assessment.Add([pscustomobject]@{ ComputerName=$r.ComputerName; Reason=$r.ScanError }); continue }
        $st = Get-CveStates $r
        if ($st.Net -eq 'UNKNOWN' -or $st.Oob -eq 'UNKNOWN' -or $st.Http -eq 'UNKNOWN') { $notAssessed++; $assessment.Add([pscustomobject]@{ ComputerName=$r.ComputerName; Reason="Net=$($st.Net); Oob=$($st.Oob); Http=$($st.Http)" }) }
        $exp = "$($r.Exposure)" -like 'EXPOSED*'
        $iisExp = $r.IISInstalled -eq 'YES'
        if ($MissingScope -eq 'Exposed' -and -not ($exp -or $iisExp)) { continue }
        $prio = if ($exp) { 1 } elseif ($r.IISInstalled -eq 'YES') { 2 } else { 3 }
        $common = [ordered]@{ Priority = $prio; ComputerName = $r.ComputerName; Exposure = $r.Exposure; Action = $r.Action }
        $tail = [ordered]@{ OS = $r.OS; Build = $r.Build; LastBoot = $(if ($r.LastBoot) { ([datetime]$r.LastBoot).ToString('yyyy-MM-dd HH:mm') } else { '' })
                            RebootPending = $r.RebootPending; FormsAuth = $r.FormsAuth; Exchange = $r.Exchange; SharePoint = $r.SharePoint }
        $kinds = @(
            @{ State = $st.Net; Update = '.NET Framework update 2026-12-08'; CVE = 'CVE-2026-142748'; Kind = 'Net' }
            @{ State = $st.Oob; Update = 'Windows out-of-band update 2026-12-10'; CVE = 'CVE-2026-105519'; Kind = 'Oob' }
            @{ State = $st.Http; Update = 'Windows cumulative update 2026-12-08 (or the 2026-12-10 out-of-band update)'; CVE = 'CVE-2026-145705'; Kind = 'Http' }
        )
        $srvRows = New-Object System.Collections.Generic.List[object]
        foreach ($k in $kinds) {
            # -MissingScope Exposed: NemesIIS / CVE-2026-105519 rows only for IIS + ASP.NET, iis2bleed rows for any IIS server.
            if ($MissingScope -eq 'Exposed' -and (($k.Kind -eq 'Http' -and -not $iisExp) -or ($k.Kind -ne 'Http' -and -not $exp))) { continue }
            $kExp = if ($k.Kind -eq 'Http') { $iisExp } else { $exp }
            $status = switch ($k.State) {
                'VULN'   { 'MISSING' }
                'NOFIX'  { 'NO FIX MAPPED' }
                'REBOOT' { if ($IncludeRestartNeeded -and $kExp) { 'INSTALLED - RESTART NEEDED' } else { '' } }
                default  { '' }
            }
            if (-not $status) { continue }
            if ($k.Kind -eq 'Net') {
                $files = @($r.Files)
                $shown = @($files | Where-Object { $status -eq 'INSTALLED - RESTART NEEDED' -or $_.Status -ne 'FIXED' })
                $cur = (@($shown | ForEach-Object { '{0} ({1})' -f $_.Version, $_.Family } | Sort-Object -Unique) -join '; ')
                $req = (@($shown | ForEach-Object { $_.FixedVersion } | Where-Object { $_ } | Sort-Object -Unique) -join '; ')
                $kb = "$($r.RequiredKB)"; $detail = "System.Web.dll copies checked: $($files.Count); not fixed: $(@($files | Where-Object { $_.Status -ne 'FIXED' }).Count)"
            }
            elseif ($k.Kind -eq 'Oob') {
                $cur = "$($r.Build)"; $req = "$($r.OobMinBuild)"; $kb = "$($r.OobKB)"; $detail = "$($r.OobDetail)"
            }
            else {
                $cur = "$($r.Build)"; $req = "$($r.HttpMinBuild)"; $kb = "$($r.HttpKB)"; $detail = "$($r.HttpSysDetail)"
            }
            $row = [ordered]@{}
            foreach ($key in $common.Keys) { $row[$key] = $common[$key] }
            $row['Update'] = $k.Update; $row['CVE'] = $k.CVE; $row['KB'] = $kb; $row['Status'] = $status
            $row['CurrentVersion'] = $cur; $row['RequiredVersion'] = $req
            foreach ($key in $tail.Keys) { $row[$key] = $tail[$key] }
            $row['Detail'] = $detail
            $row['Kind'] = $k.Kind
            $srvRows.Add($row)
        }
        # The 2026-12-10 out-of-band update is cumulative and also fixes iis2bleed: one Windows row instead of two.
        $oRow = @($srvRows | Where-Object { $_['Kind'] -eq 'Oob' }) | Select-Object -First 1
        $hRow = @($srvRows | Where-Object { $_['Kind'] -eq 'Http' }) | Select-Object -First 1
        if ($oRow -and $hRow -and $oRow['Status'] -eq $hRow['Status']) {
            $oRow['Update'] = 'Windows out-of-band update 2026-12-10 (cumulative, also fixes iis2bleed)'
            $oRow['CVE'] = 'CVE-2026-105519; CVE-2026-145705'
            $oRow['Detail'] = "$($oRow['Detail']) | iis2bleed: $($hRow['Detail'])"
            [void]$srvRows.Remove($hRow)
        }
        foreach ($row in $srvRows) { $row.Remove('Kind'); $out.Add([pscustomobject]$row) }
    }
    if ($assessment.Count) { $assessment | Export-Csv -LiteralPath (Join-Path $Dir 'AssessmentRequired.csv') -NoTypeInformation -Encoding UTF8 -Delimiter $CsvDelimiter } else { ('"ComputerName"' + $CsvDelimiter + '"Reason"') | Set-Content -LiteralPath (Join-Path $Dir 'AssessmentRequired.csv') -Encoding UTF8 }
    $cols = 'Priority', 'ComputerName', 'Exposure', 'Action', 'Update', 'CVE', 'KB', 'Status', 'CurrentVersion', 'RequiredVersion', 'OS', 'Build', 'LastBoot', 'RebootPending', 'FormsAuth', 'Exchange', 'SharePoint', 'Detail'
    $sortedOut = @($out | Sort-Object Priority, ComputerName, Update)
    if ($sortedOut.Count) { $sortedOut | Select-Object $cols | Export-Csv -LiteralPath (Join-Path $Dir 'Missing-Updates.csv') -NoTypeInformation -Encoding UTF8 -Delimiter $CsvDelimiter }
    else { ('"' + ($cols -join ('"' + $CsvDelimiter + '"')) + '"') | Set-Content -LiteralPath (Join-Path $Dir 'Missing-Updates.csv') -Encoding UTF8 }
    @($sortedOut | ForEach-Object ComputerName | Sort-Object -Unique) | Set-Content -LiteralPath (Join-Path $Dir 'Missing-Servers.txt') -Encoding UTF8
    $srv = @($sortedOut | ForEach-Object ComputerName | Sort-Object -Unique).Count
    Write-Host ("Missing updates: {0} server(s), {1} row(s) -> Missing-Updates.csv + Missing-Servers.txt" -f $srv, $sortedOut.Count) -ForegroundColor $(if ($srv) { 'Yellow' } else { 'Green' })
    if ($notAssessed) { Write-Host ("  {0} server(s) could not be assessed (unreachable or unknown) and may not be in the list: see AssessmentRequired.csv and ManualChecks.csv" -f $notAssessed) -ForegroundColor Yellow }
}

# ---- Same static machine key on several servers (fingerprints only; the keys never leave the servers) --------
$keyMap = @{}
foreach ($r in $results) { foreach ($id in @("$($r.MachineKeyIds)" -split '; ' | Where-Object { $_ })) { if (-not $keyMap[$id]) { $keyMap[$id] = New-Object System.Collections.Generic.List[string] }; $keyMap[$id].Add($r.ComputerName) } }
foreach ($r in $results) {
    $others = @(foreach ($id in @("$($r.MachineKeyIds)" -split '; ' | Where-Object { $_ })) { $keyMap[$id] | Where-Object { $_ -ne $r.ComputerName } }) | Sort-Object -Unique
    $r | Add-Member -NotePropertyName SharedMachineKey -NotePropertyValue (@($others) -join ', ') -Force
    if (@($others).Count) { $r.ManualChecks = @(@($r.ManualChecks) + "Same static machine key as: $(@($others) -join ', '). Normal for a web farm; otherwise a key copied between servers (or from the internet) should be replaced. A key leaked from one server opens all of them.") }
}

# ---- Output ----------------------------------------------------------------------------------------
New-Item -ItemType Directory -Path $OutputPath -Force -ErrorAction Stop | Out-Null
$sorted = @($results | Sort-Object @{ Expression = { [array]::IndexOf($ActionOrder, $_.Action) } }, ComputerName)

$summaryProps = @('ComputerName', 'Action', 'IISInstalled', 'IISRunning', 'AspNet', 'Exposure', 'OS', 'Build', 'NetFramework4', 'NetFx35', 'RequiredKB',
    @{ n = 'KBFound'; e = { (@($_.KBEvidence | ForEach-Object { '{0}={1}' -f $_.KB, ($_.Found) }) -join '; ') } },
    'FileStatus', @{ n = 'SystemWebVersions'; e = { (@($_.Files | ForEach-Object { '{0} ({1})' -f $_.Version, $_.Family } | Sort-Object -Unique) -join '; ') } },
    'PatchInstalledAt', 'PatchTimeSource', 'OobKB', 'OobMinBuild', 'OobStatus', 'OobDetail', 'OobInstalledAt', 'FormsAuth', 'FormsAuthSites', 'LastBoot', 'UptimeDays', 'RebootPending', 'RebootSignals', 'RebootAfterPatch', 'W3wpCount', 'StaleW3wp',
    @{ n = 'NemesIIS_FixedBy'; e = { $_.NetFixedBy } }, @{ n = 'IISBypass_FixedBy'; e = { $_.OobFixedBy } },
    @{ n = 'iis2bleed_Status'; e = { $_.HttpSys } }, @{ n = 'iis2bleed_KB'; e = { $_.HttpKB } }, @{ n = 'iis2bleed_MinBuild'; e = { $_.HttpMinBuild } },
    @{ n = 'iis2bleed_FixedBy'; e = { $_.HttpFixedBy } }, @{ n = 'iis2bleed_Detail'; e = { $_.HttpSysDetail } }, @{ n = 'iis2bleed_Workaround'; e = { $_.HttpWorkaround } }, @{ n = 'HttpSysServices'; e = { $_.HttpSysApps } },
    'StaticMachineKey', 'MachineKeyFiles', 'MachineKeyIds', 'SharedMachineKey', 'EncryptedMachineKey', 'FormsAccessRules', 'FormsAccessSites', 'ViewStateMac', 'SystemAppPools', 'HttpProtocols', 'Exchange', 'SharePoint', 'ContainerHost',
    @{ n = 'ManualChecks'; e = { @($_.ManualChecks) -join ' | ' } }, 'ScanError',
    @{ n = 'ScanTool'; e = { '{0} v{1} ({2})' -f $Meta.Tool, $Meta.ScriptVersion, $Meta.Author } })
if ($Fast) { $summaryProps += 'ScanSeconds', 'FastLite' }   # extra columns only with -Fast
if ($huntOn) {
    # Extra columns only when a hunt ran (-ThreatHunt or -DeepHunt).
    $summaryProps += 'HuntStatus', 'HuntCompleteness', 'HuntHighTotal', 'HuntLeadTotal', 'HuntOmitted', @{ n = 'HuntHigh'; e = { @($_.HuntFindings | Where-Object Level -eq 'HIGH').Count } }, @{ n = 'HuntLeads'; e = { @($_.HuntFindings | Where-Object Level -eq 'LEAD').Count } }, @{ n = 'HuntLogHitFiles'; e = { @($_.HuntLogHits).Count } }, @{ n = 'HuntStrong'; e = { $_.HuntStrong } }, @{ n = 'HuntDefender'; e = { @($_.HuntDefender).Count } }, @{ n = 'HuntW3wpChildren'; e = { @($_.HuntW3wpChildren).Count } }, @{ n = 'HuntModules'; e = { @($_.HuntModules | ForEach-Object Name) -join '; ' } }, 'HuntLeadCount', @{ n = 'HuntTempAspNet'; e = { @($_.HuntTempAspNet).Count } }, @{ n = 'HuntEvent1316'; e = { $_.HuntEvent1316 } }, @{ n = 'HuntConfigChanges'; e = { $_.HuntConfigChanges } }, @{ n = 'HuntPersistence'; e = { @($_.HuntPersistence | Where-Object { -not $_.DuringUpdate }).Count } }
}
$sorted | Select-Object $summaryProps | Export-Csv (Join-Path $OutputPath 'Summary.csv') -NoTypeInformation -Encoding UTF8 -Delimiter $CsvDelimiter

@(foreach ($r in $sorted) { foreach ($m in @($r.ManualChecks)) { [pscustomobject]@{ ComputerName = $r.ComputerName; Action = $r.Action; Check = $m; Owner = ''; Resolved = '' } } }) |
    Export-Csv (Join-Path $OutputPath 'ManualChecks.csv') -NoTypeInformation -Encoding UTF8 -Delimiter $CsvDelimiter

if ($DeepHunt) {
    # Stable headers even when empty.
    $findCols = 'ComputerName', 'Type', 'Level', 'Time', 'Source', 'Detail', 'Rule', 'SHA256'
    $covCols  = 'ComputerName', 'Area', 'State', 'Examined', 'Detail'
    $allFind = @(foreach ($r in $sorted) { foreach ($f in @($r.HuntFindings)) { [pscustomobject]@{ ComputerName = $r.ComputerName; Type = $f.Type; Level = $f.Level; Time = $f.Time; Source = $f.Source; Detail = $f.Detail; Rule = $f.Rule; SHA256 = $f.SHA256 } } })
    $allCov  = @(foreach ($r in $sorted) { foreach ($c in @($r.HuntCoverage)) { [pscustomobject]@{ ComputerName = $r.ComputerName; Area = $c.Area; State = $c.State; Examined = $c.Examined; Detail = $c.Detail } } })
    if ($allFind.Count) { $allFind | Select-Object $findCols | Export-Csv (Join-Path $OutputPath 'Findings.csv') -NoTypeInformation -Encoding UTF8 -Delimiter $CsvDelimiter }
    else { ('"' + ($findCols -join ('"' + $CsvDelimiter + '"')) + '"') | Set-Content (Join-Path $OutputPath 'Findings.csv') -Encoding UTF8 }
    if ($allCov.Count) { $allCov | Select-Object $covCols | Export-Csv (Join-Path $OutputPath 'Coverage.csv') -NoTypeInformation -Encoding UTF8 -Delimiter $CsvDelimiter }
    else { ('"' + ($covCols -join ('"' + $CsvDelimiter + '"')) + '"') | Set-Content (Join-Path $OutputPath 'Coverage.csv') -Encoding UTF8 }
}

ConvertTo-Json -InputObject @($sorted) -Depth 6 | Set-Content (Join-Path $OutputPath 'Details.json') -Encoding UTF8
if ($ExportMissing) {
    try { Export-MissingUpdates $sorted $OutputPath }
    catch { Write-Warning "Missing-updates export failed: $($_.Exception.Message)" }
}
if ($FullExport) {
    try { Export-FullDump $sorted $OutputPath; Write-Host "Full export: $(Join-Path $OutputPath 'Full-Results.csv') + $(Join-Path $OutputPath 'Full\*.csv')" -ForegroundColor Cyan }
    catch { Write-Warning "Full export failed: $($_.Exception.Message)" }
}
# ---- Hunt window shorter than 30 days: suggest a second run --------------------------------------------
# The default 14 days reaches back to before NemesIIS was reported (2 December) but not to iis2bleed (reported
# 21 November), and CVE-2026-105519 was exploited before its fix with no known start date. A 30-day run covers that.
# The command reuses this run's switches and, when there are 50 IIS servers or fewer, targets only those.
$script:huntRerun = ''
if ($huntOn -and $HuntDays -lt 30) {
    $q = { param($v) "'" + ("$v" -replace "'", "''") + "'" }
    $iisHosts = @($sorted | Where-Object { $_.IISInstalled -ne 'NO' } | ForEach-Object ComputerName | Sort-Object -Unique)
    $targetOnly = $iisHosts.Count -ge 1 -and $iisHosts.Count -le 50 -and -not ($iisHosts.Count -eq 1 -and $localOnly)
    $parts = New-Object System.Collections.Generic.List[string]
    $parts.Add('.\' + $(if ($PSCommandPath) { Split-Path -Leaf $PSCommandPath } else { 'Invoke-NemesIISScan.ps1' }))
    if ($targetOnly) { $parts.Add('-ComputerName ' + (@($iisHosts | ForEach-Object { & $q $_ }) -join ', ')) }
    foreach ($k in @($PSBoundParameters.Keys)) {
        if ($k -in 'HuntDays', 'OutputPath', 'Credential', 'OpenReport') { continue }
        if ($targetOnly -and $k -in 'ComputerName', 'DiscoverADServers', 'SearchBase', 'SkipStale', 'StaleDays') { continue }
        $v = $PSBoundParameters[$k]
        if ($v -is [System.Management.Automation.SwitchParameter]) { if ($v.IsPresent) { $parts.Add("-$k") }; continue }
        if ($v -is [hashtable]) { $parts.Add("-$k @{" + (@(foreach ($hk in $v.Keys) { "'$hk' = $($v[$hk])" }) -join '; ') + '}'); continue }
        if ($v -is [array]) { $parts.Add("-$k " + (@($v | ForEach-Object { & $q $_ }) -join ', ')); continue }
        if ($v -is [int] -or $v -is [bool]) { $parts.Add("-$k $v"); continue }
        $parts.Add("-$k " + (& $q $v))
    }
    $parts.Add('-HuntDays 30')
    if ($Credential) { $parts.Add('-Credential $cred') }
    $script:huntRerun = $parts -join ' '
}

# Ship the Defender KQL files with the report, so its links work.
$kqlSrc = Join-Path $PSScriptRoot 'KQL'
if ($PSScriptRoot -and (Test-Path -LiteralPath $kqlSrc)) {
    try { Copy-Item -LiteralPath $kqlSrc -Destination $OutputPath -Recurse -Force -ErrorAction Stop } catch { Write-Warning "KQL files not copied: $($_.Exception.Message)" }
}
New-NemesHtml -Results $sorted -Meta $Meta -Matrix $Matrix -ActionOrder $ActionOrder -ActionHelp $ActionHelp -LocalOnly:$localOnly -View $ReportView -OobMatrix $OobMatrix -HttpMatrix $HttpMatrix |
    Set-Content (Join-Path $OutputPath 'Report.html') -Encoding UTF8

Write-Host "`nSummary ($($sorted.Count) servers, $($timer.Elapsed.ToString('hh\:mm\:ss'))):" -ForegroundColor Cyan
foreach ($a in $ActionOrder) {
    $n = @($sorted | Where-Object Action -eq $a).Count
    if ($n) { Write-Host ('  {0,-30} {1}' -f $a, $n) -ForegroundColor (@{ bad = 'Red'; warn = 'Yellow'; info = 'Cyan'; good = 'Green' }[(Get-ActionLevel $a)]) }
}
Write-Host "Reports: $((Resolve-Path $OutputPath).Path)" -ForegroundColor Cyan
if ($localOnly) { Write-Host 'Note: local server scan only. Use -ComputerName or -DiscoverADServers to assess more servers.' -ForegroundColor Yellow }
if ($script:huntRerun -and -not $RMM) {
    Write-Host ("`nRecommended: the threat hunt covered {0} days (back to {1:yyyy-MM-dd}). iis2bleed was reported to Microsoft on 21 November" -f $HuntDays, (Get-Date).AddDays(-$HuntDays)) -ForegroundColor Yellow
    Write-Host 'and CVE-2026-105519 was exploited before its fix, so run the hunt once more with 30 days:' -ForegroundColor Yellow
    Write-Host "  $script:huntRerun" -ForegroundColor White
    if ($Credential) { Write-Host '  (set $cred = Get-Credential first)' -ForegroundColor DarkGray }
}

# ---- Offer to open the HTML report ------------------------------------------------------------------
$reportFile = Join-Path (Resolve-Path $OutputPath).Path 'Report.html'
$interactive = [Environment]::UserInteractive -and $Host.Name -ne 'ServerRemoteHost' -and
    -not ([Environment]::GetCommandLineArgs() | Where-Object { $_ -match '^-NonI' })
$open = $OpenReport.IsPresent
if (-not $open -and -not $NoPrompt -and -not $RMM -and $interactive) {
    $answer = Read-Host "`nOpen the HTML report now? [Y/n]"
    $open = $answer -eq '' -or $answer -match '^(y|yes|j|ja)$'
}
if ($open -and -not $script:liveOpened) {
    try { Invoke-Item -LiteralPath $reportFile -ErrorAction Stop }
    catch { Write-Warning "Could not open the report on this server (no browser or Server Core?). Copy it from: $reportFile" }
}

if ($RMM) {
    if (-not $sorted.Count) { exit 1 }
    if (@($sorted | Where-Object Action -in 'INVESTIGATE', 'PATCH REQUIRED', 'ESCALATE').Count) { exit 2 }
    if (@($sorted | Where-Object Action -notin 'PATCHED', 'NOT EXPOSED').Count) { exit 1 }
    if ($DeepHunt -and @($sorted | Where-Object { $_.HuntCompleteness -ne 'BOUNDED' }).Count) { exit 1 }
    exit 0
}
#endregion
