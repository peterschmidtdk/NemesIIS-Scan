#Requires -Version 5.1
<#
.SYNOPSIS
    NemesIIS Scan - exposure, patch & reboot check for three IIS flaws from December 2026:
    NemesIIS (CVE-2026-142748), IIS access bypass (CVE-2026-105519) and iis2bleed (CVE-2026-145705).

.DESCRIPTION
    For each target the scan answers five questions and writes an HTML, CSV and JSON report:

      1. Exposed?        NemesIIS and CVE-2026-105519: IIS with classic ASP.NET (.NET Framework).
                         iis2bleed: IIS (HTTP.sys).
      2. Which fix?      CVE-2026-142748: OS build + .NET family -> KB and fixed System.Web.dll build.
                         CVE-2026-105519: OS build -> out-of-band KB (2026-12-10) and fixed OS build.
                         CVE-2026-145705: OS build -> cumulative update KB (2026-12-08) and fixed OS build.
      3. Fix on disk?    System.Web.dll file versions and the OS build revision (UBR). These are the
                         authoritative checks and also recognise later updates that supersede the KBs.
                         Per flaw the report names the KB that brought the fix, or the KB still needed.
      4. Fix in memory?  Last boot vs. patch install time, pending-reboot signals, w3wp start times.
      5. Gaps?           Anything that could not be determined goes into a per-server
                         "manual checks" list instead of being guessed.

    A server is PATCHED only when every fix it is exposed to is installed and active. Forms
    authentication (condition for CVE-2026-105519) and static ASP.NET machine keys (stay valid after
    a leak) are detected in web.config / machine.config as extra risk markers.

.PARAMETER ComputerName
    Targets. Defaults to the local computer.
.PARAMETER DiscoverADServers
    Adds all enabled computer accounts with OperatingSystem "Windows Server*" (needs RSAT AD module).
.PARAMETER SearchBase
    Optional OU distinguished name to limit AD discovery.
.PARAMETER ThrottleLimit
    Parallel WinRM sessions (default 16).
.PARAMETER ThreatHunt
    Optional triage for signs of compromise in the last -HuntDays days.
    Strong signals (any hit = INVESTIGATE): Microsoft Defender detections related to IIS/webshells,
    w3wp.exe starting shells or recon tools (needs Security 4688 with command line, or Sysmon), and
    IIS native modules loaded from outside the IIS folder.
    Leads (manual checks): iis2bleed-style requests for 8.3 short names (~1) with 404/206 in the IIS
    logs, web files created/changed in the period, ASP.NET event 1309, and -HuntPattern hits.
.PARAMETER HuntPattern
    Optional extra regex for the IIS/HTTPERR log search, for IoCs you have from your own sources.
.PARAMETER HttpSysMinUBR
    Optional override: hashtable of OS build -> minimum UBR for the iis2bleed fix, for builds where
    the script's table has no fixed build, for example @{ 19045 = 7900 }.
.PARAMETER ReportView
    Which servers the HTML report shows when opened: IIS (default: IIS confirmed installed), Exposed
    (IIS + classic ASP.NET confirmed), Unknown (IIS or exposure could not be determined) or All.
    The reader can switch views in the report;
    the CSV and JSON exports always contain every server.
.PARAMETER OpenReport
    Opens Report.html when the scan finishes, without asking.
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

.NOTES
    Author : Peter Schmidt
    Version: 3.4 (2026-12-11)
    Changes: 3.4 - All three CVEs validated: iis2bleed (CVE-2026-145705) by OS build; per CVE the report names
                   the KB/update that fixed it (or the one that is needed); static machine key detection;
                   threat hunt rebuilt (Defender detections, w3wp child processes, IIS native modules,
                   iis2bleed-style log entries); custom log pattern now optional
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
    iis2bleed matrix (CVE-2026-145705): KBs and fixed builds from the 2026-12-08 release notes (via Kudelski, Cybaverse)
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
    [string]$OutputPath = (Join-Path (Get-Location) ('NemesIIS-Scan-{0:yyyyMMdd-HHmm}' -f (Get-Date))),
    [ValidateRange(1, 64)][int]$ThrottleLimit = 16,
    [ValidateSet('IIS', 'Exposed', 'Unknown', 'All')][string]$ReportView = 'IIS',
    [switch]$ThreatHunt,
    [ValidateRange(1, 90)][int]$HuntDays = 14,
    [string]$HuntPattern = '',
    [hashtable]$HttpSysMinUBR = @{},
    [switch]$OpenReport,
    [switch]$NoPrompt,
    [switch]$RMM
)

#region Reference data ------------------------------------------------------------------------------
$Meta = [ordered]@{
    Tool          = 'NemesIIS Scan'
    Subtitle      = 'NemesIIS, IIS access bypass and iis2bleed: exposure, patch & reboot check'
    ScriptVersion = '3.4'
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
    'NOT EXPOSED - PATCH IN CYCLE', 'PATCHED', 'NOT EXPOSED')
$ActionHelp = [ordered]@{
    'INVESTIGATE'                 = 'Threat hunt found a strong signal: Defender detection, w3wp.exe starting a shell, or a non-Microsoft IIS module. Triage before anything else.'
    'PATCH REQUIRED'              = 'A fix the server is exposed to is missing: NemesIIS (.NET update), CVE-2026-105519 (Windows out-of-band) or iis2bleed (Windows cumulative update).'
    'ESCALATE'                    = 'IIS + ASP.NET present but no fix is mapped for this OS or .NET version (e.g. 2012 R2, .NET below 4.6.2).'
    'REBOOT REQUIRED'             = 'Fix installed, but not proven active: reboot pending, no reboot since the patch, w3wp older than the patch, or the restart time cannot be proven.'
    'CHECK MANUALLY'              = 'Not reachable or not enough data to decide.'
    'NOT EXPOSED - PATCH IN CYCLE'= 'A fix is missing, but the server is not exposed to that flaw (no IIS, or IIS without classic ASP.NET). Patch in the normal cycle.'
    'PATCHED'                     = 'IIS present and every fix it is exposed to is installed and active (restart proven).'
    'NOT EXPOSED'                 = 'No IIS, and all fixes are installed anyway.'
}
#endregion

#region Remote scan (runs on each target) -----------------------------------------------------------
$Scan = {
    param([string]$MatrixJson, [string]$HttpSysJson, [bool]$Hunt, [int]$HuntDays, [string]$HuntPattern, [string]$PatchDateText, [string]$OobJson, [string]$HttpJson)

    $ErrorActionPreference = 'Stop'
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
    try {
        if ($isServer -and (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue)) {
            $features = @(Get-WindowsFeature -Name Web-Server, Web-Asp-Net, Web-Asp-Net45, NET-Framework-Core |
                Where-Object Installed | ForEach-Object Name)
        }
        else {
            $map = @{ 'IIS-WebServer' = 'Web-Server'; 'IIS-ASPNET' = 'Web-Asp-Net'; 'IIS-ASPNET45' = 'Web-Asp-Net45'; 'NetFx3' = 'NET-Framework-Core' }
            $features = @(foreach ($k in $map.Keys) {
                $f = Get-WindowsOptionalFeature -Online -FeatureName $k -ErrorAction SilentlyContinue
                if ($f -and $f.State -eq 'Enabled') { $map[$k] }
            })
        }
    }
    catch { $notes.Add("Feature inventory failed: $($_.Exception.Message)") }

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
                    [pscustomobject]@{
                        Name         = $s.Name
                        State        = $st
                        Bindings     = (@($s.Bindings | ForEach-Object { '{0} {1}' -f $_.Protocol, $_.BindingInformation }) -join '; ')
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

    # ---- .NET Framework ---------------------------------------------------------------------------
    $rel = [int](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction SilentlyContinue).Release
    $net4 = if ($rel -ge 533320) { '4.8.1' } elseif ($rel -ge 528040) { '4.8' } elseif ($rel -ge 461808) { '4.7.2' }
            elseif ($rel -ge 394802) { '4.6.2-4.7.1' } elseif ($rel) { "older ($rel)" } else { 'not installed' }
    $net35 = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5' -ErrorAction SilentlyContinue).Install -eq 1

    # ---- System.Web.dll file versions (authoritative) ---------------------------------------------
    $paths = New-Object System.Collections.Generic.List[string]
    foreach ($arch in 'Framework', 'Framework64') {
        foreach ($rt in 'v2.0.50727', 'v4.0.30319') {
            $p = Join-Path $env:windir "Microsoft.NET\$arch\$rt\System.Web.dll"
            if (Test-Path -LiteralPath $p) { $paths.Add($p) }
        }
    }
    foreach ($g in 'assembly\GAC_32\System.Web', 'assembly\GAC_64\System.Web', 'Microsoft.NET\assembly\GAC_32\System.Web', 'Microsoft.NET\assembly\GAC_64\System.Web') {
        $p = Join-Path $env:windir $g
        if (Test-Path -LiteralPath $p) {
            try { Get-ChildItem -LiteralPath $p -Filter System.Web.dll -Recurse -File | ForEach-Object { $paths.Add($_.FullName) } }
            catch { $manual.Add("Could not enumerate $p") }
        }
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
        catch { $manual.Add("Could not read the file version of $p") }
    })
    $fileStatus = if (-not $files.Count) { 'UNKNOWN' }
                  elseif ($files.Status -contains 'VULNERABLE') { 'VULNERABLE' }
                  elseif ($files.Status -contains 'NO FIX MAPPED') { 'NO FIX MAPPED' }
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
    $hotfix = @()
    try { $hotfix = @(Get-HotFix | Select-Object HotFixID, Description, InstalledOn) }
    catch { $notes.Add('Get-HotFix failed') }

    $wuHistory = @()
    try {
        $searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
        $n = $searcher.GetTotalHistoryCount()
        if ($n -gt 0) {
            $wuHistory = @($searcher.QueryHistory(0, $n) | Where-Object { $_.Operation -eq 1 -and $_.ResultCode -in 2, 3 } |
                ForEach-Object { [pscustomobject]@{ Title = $_.Title; Date = $_.Date.ToLocalTime() } })
        }
    }
    catch { $notes.Add("Windows Update history unavailable: $($_.Exception.Message)") }

    $wuEvents = @()
    try {
        $wuEvents = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WindowsUpdateClient'; Id = 19 } -MaxEvents 3000 -ErrorAction Stop |
            ForEach-Object { [pscustomobject]@{ Title = $_.Message; Date = $_.TimeCreated } })
    }
    catch { }   # none logged, or log rolled over
    $setupEvents = @()
    try {
        $setupEvents = @(Get-WinEvent -FilterHashtable @{ LogName = 'Setup'; Id = 2 } -MaxEvents 3000 -ErrorAction Stop |
            ForEach-Object { [pscustomobject]@{ Title = $_.Message; Date = $_.TimeCreated } })
    }
    catch { }

    function ConvertTo-UInt32($v) { [BitConverter]::ToUInt32([BitConverter]::GetBytes([int32]$v), 0) }
    $cbsPkgs = @()
    try {
        $cbsRoot = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages'
        $cbsPkgs = @(Get-ChildItem -LiteralPath $cbsRoot | ForEach-Object {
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
    catch { $notes.Add('CBS package inventory incomplete') }

    # Install-time evidence for one KB from every source. Used for the .NET KBs and the out-of-band Windows KB.
    $getEvidence = {
        param($kb)
        $rx = "(?<![0-9])$kb(?![0-9])"
        $times = New-Object System.Collections.Generic.List[object]
        $srcList = @(
            @{ Name = 'WU history';     Items = $wuHistory }
            @{ Name = 'System event 19'; Items = $wuEvents }
            @{ Name = 'Setup event 2';   Items = $setupEvents }
            @{ Name = 'CBS package';     Items = @($cbsPkgs | Where-Object { $_.State -in 112, 96 }) }   # 112 Installed, 96 Install pending
        )
        $found = @{}
        foreach ($src in $srcList) {
            $hit = @($src.Items | Where-Object { $_.Title -match $rx -and $_.Date } | Sort-Object Date -Descending | Select-Object -First 1)
            if ($hit.Count) { $times.Add([pscustomobject]@{ Source = $src.Name; Date = [datetime]$hit[0].Date }); $found[$src.Name] = $true }
        }
        $hf = @($hotfix | Where-Object HotFixID -eq $kb)
        $exact = @($times | Sort-Object Date)
        $at = $null; $srcText = ''
        if ($exact.Count) {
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
    $kbEvidence = @(foreach ($kb in $requiredKB) { & $getEvidence $kb })

    $patchAt = $null; $patchSrc = ''
    $dated = @($kbEvidence | Where-Object InstalledAt | Sort-Object InstalledAt -Descending)
    if ($dated.Count) { $patchAt = $dated[0].InstalledAt; $patchSrc = "$($dated[0].KB) - $($dated[0].Source)" }
    else {
        # KB not visible: a later .NET cumulative update may have superseded it. Use the first one dated 2026-12 or later.
        $netCU = @(@($wuHistory) + @($wuEvents) | Where-Object {
            $_.Title -match '(\d{4})-(\d{2}) Cumulative Update[^\r\n]*\.NET Framework' -and
            ([int]$Matches[1] * 100 + [int]$Matches[2]) -ge ($patchDate.Year * 100 + $patchDate.Month) } | Sort-Object Date)
        if ($netCU.Count) { $patchAt = [datetime]$netCU[0].Date; $patchSrc = "exact time: superseding .NET update - $(($netCU[0].Title -split "`n")[0].Trim())" }
    }

    # ---- CVE-2026-105519: out-of-band Windows cumulative update, checked by OS build --------------
    # UBR (the revision after the build number) is the authoritative check: any later cumulative update also raises it.
    $sku = if ($isServer) { 'Server' } else { 'Client' }
    $oobRow = @($oobMatrix | Where-Object { [int]$_.Build -eq $build -and $_.Sku -in $sku, 'Any' }) | Select-Object -First 1
    $oobStatus = 'NO FIX MAPPED'; $oobDetail = ''; $oobEvidence = @(); $oobAt = $null; $oobSrc = ''; $oobKb = ''
    if ($oobRow) {
        $oobKb = $oobRow.KB
        $oobEvidence = @(foreach ($k in @($oobRow.KB, $oobRow.AltKB) | Where-Object { $_ }) { & $getEvidence $k })
        $hotpatch = @($oobEvidence | Where-Object { $oobRow.AltKB -and $_.KB -eq $oobRow.AltKB -and $_.Found })
        if ([int]$ubr -ge [int]$oobRow.MinUBR) { $oobStatus = 'FIXED'; $oobDetail = "OS build $build.$ubr is at or above $build.$($oobRow.MinUBR)" }
        elseif ($hotpatch.Count) { $oobStatus = 'FIXED'; $oobDetail = "Hotpatch $($oobRow.AltKB) installed (build $build.$ubr)" }   # Server 2025 KB5143588, Win11 KB5143587
        else { $oobStatus = 'VULNERABLE'; $oobDetail = "OS build $build.$ubr is below $build.$($oobRow.MinUBR)" }
        $d = @($oobEvidence | Where-Object InstalledAt | Sort-Object InstalledAt -Descending)
        if ($d.Count) { $oobAt = $d[0].InstalledAt; $oobSrc = "$($d[0].KB) - $($d[0].Source)" }
    }
    else { $manual.Add("OS build $build ($sku) is not in the CVE-2026-105519 fix table (out of support, or newer than the table). Check MSRC for an update for this OS.") }

    # Recent restarts with who/what initiated them (System event 1074).
    $rebootHistory = @()
    try {
        $rebootHistory = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'User32'; Id = 1074 } -MaxEvents 5 -ErrorAction Stop | ForEach-Object {
            [pscustomobject]@{ Time = $_.TimeCreated; Process = "$($_.Properties[0].Value)"; Reason = "$($_.Properties[2].Value)"; Type = "$($_.Properties[4].Value)"; User = "$($_.Properties[6].Value)" }
        })
    }
    catch { }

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
        else { $manual.Add("Patch install time not found (no KB in Get-HotFix, WU history, event logs or CBS). Confirm the last reboot ($($boot.ToString('yyyy-MM-dd HH:mm'))) came after the .NET update, or recycle all ASP.NET app pools.") }
    }

    # ---- IIS worker processes ---------------------------------------------------------------------
    $staleBefore = if ($patchAt) { $patchAt } elseif ($fileStatus -eq 'FIXED') { $patchDate } else { $null }
    $workers = @()
    try {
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
    catch { $notes.Add('w3wp inventory failed') }
    $staleW3wp = @($workers | Where-Object StartedBeforePatch -eq $true).Count

    # ---- Which update actually fixed it: latest December-or-later updates seen on the server ------------
    $monthOf = { param($t) if ($t -match '(\d{4})-(\d{2}) (Cumulative|Security)') { [int]$Matches[1] * 100 + [int]$Matches[2] } else { 0 } }
    $patchMonth = $patchDate.Year * 100 + $patchDate.Month
    $updSeen = @(@($wuHistory) + @($wuEvents) | Where-Object { $_.Title -match 'KB\d{6,7}' } | ForEach-Object {
        $kb = [regex]::Match($_.Title, 'KB\d{6,7}').Value
        [pscustomobject]@{ KB = $kb; Title = (($_.Title -split "`n")[0] -replace '^Installation Successful: Windows successfully installed the following update: ', '').Trim(); Date = $_.Date; Month = & $monthOf $_.Title; IsNet = $_.Title -match '\.NET Framework' }
    } | Sort-Object Date -Descending)
    $latestOsCu  = $updSeen | Where-Object { -not $_.IsNet -and $_.Month -ge $patchMonth -and $_.Title -match 'Cumulative Update' } | Select-Object -First 1
    $latestNetCu = $updSeen | Where-Object { $_.IsNet -and $_.Month -ge $patchMonth } | Select-Object -First 1
    $kbWhen = { param($e) if ($e.InstalledAt) { ' (installed ' + ([datetime]$e.InstalledAt).ToString('yyyy-MM-dd HH:mm') + ')' } else { '' } }

    # NemesIIS (.NET): name the KB that put the fixed System.Web.dll in place.
    $netFound = @($kbEvidence | Where-Object Found)
    $netFixedBy = switch ($fileStatus) {
        'FIXED' {
            if ($netFound.Count) { (@($netFound | ForEach-Object { "$($_.KB)$(& $kbWhen $_)" }) -join ', ') + ' - .NET update 2026-12-08' }
            elseif ($latestNetCu) { "$($latestNetCu.KB) - later .NET update ($($latestNetCu.Title))" }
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
    elseif ($httpRow) {
        $httpKb = $httpRow.KB
        $httpEvidence = @(foreach ($k in @($httpRow.KB, $httpRow.AltKB) | Where-Object { $_ }) { & $getEvidence $k })
        $min = if ($httpMin."$build") { [int]$httpMin."$build" } elseif ($httpRow.MinUBR) { [int]$httpRow.MinUBR } else { 0 }
        if ($min) { $httpMinBuild = "$build.$min" }
        $httpFound = @($httpEvidence | Where-Object Found)
        $httpHot = @($httpFound | Where-Object { $httpRow.AltKB -and $_.KB -eq $httpRow.AltKB })
        if ($min -and [int]$ubr -ge $min) { $httpStatus = 'FIXED'; $httpDetail = "OS build $build.$ubr is at or above $build.$min" }
        elseif ($oobRow -and [int]$ubr -ge [int]$oobRow.MinUBR) { $httpStatus = 'FIXED'; $httpDetail = "OS build $build.$ubr includes the 2026-12-10 cumulative out-of-band update" }
        elseif ($httpHot.Count) { $httpStatus = 'FIXED'; $httpDetail = "Hotpatch $($httpRow.AltKB) installed (build $build.$ubr)" }
        elseif (-not $min) {
            # Fixed build not published for this OS: fall back to the KB record.
            if ($httpFound.Count) { $httpStatus = if ($rebootPending) { 'REBOOT PENDING' } else { 'FIXED' }; $httpDetail = "$httpKb installed; fixed build for $build not in the table" }
            else { $httpStatus = 'UNKNOWN'; $httpDetail = "Fixed build for $build not in the table and $httpKb not found" }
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
            'VULNERABLE' { "Needs $httpKb$(if ($oobKb) { " or $oobKb" }) or a later cumulative update" }
            default { 'Unknown' }
        }
    }
    else { $httpDetail = "OS build $build is not in the CVE-2026-145705 table"; $httpFixedBy = 'Not listed by Microsoft (unsupported OS?)' }
    if ($httpStatus -in 'UNKNOWN', 'NO FIX MAPPED' -and $iisInstalled -ne 'NO') {
        $manual.Add("CVE-2026-145705 (iis2bleed): $httpDetail. Check MSRC for the fix for this OS and compare the OS build.")
    }

    # ---- Forms authentication (condition for CVE-2026-105519) -------------------------------------
    # Heuristic: web.config files in each site root and up to 3 levels below. Apps outside the site folder are not checked.
    # The same pass looks for static ASP.NET machine keys: a leaked static key (NemesIIS, iis2bleed) stays valid after patching.
    $formsSites = New-Object System.Collections.Generic.List[string]
    $mkFiles = New-Object System.Collections.Generic.List[string]
    $mkRx = '<machineKey[^>]*(validationKey|decryptionKey)\s*=\s*"(?!AutoGenerate)[0-9A-Fa-f]{16,}'
    foreach ($s in $sites) {
        if (-not $s.PhysicalPath -or -not (Test-Path -LiteralPath $s.PhysicalPath)) { continue }
        try {
            $formsHit = $false
            foreach ($c in @(Get-ChildItem -LiteralPath $s.PhysicalPath -Filter web.config -Recurse -Depth 3 -File -ErrorAction SilentlyContinue)) {
                if (-not $formsHit -and (Select-String -LiteralPath $c.FullName -Pattern '<authentication[^>]*mode\s*=\s*"Forms"' -Quiet)) { $formsSites.Add($s.Name); $formsHit = $true }
                if (Select-String -LiteralPath $c.FullName -Pattern $mkRx -Quiet) { $mkFiles.Add($c.FullName) }
            }
        }
        catch { }
    }
    foreach ($fw in 'Framework', 'Framework64') {
        foreach ($cf in 'machine.config', 'web.config') {
            $p = Join-Path $env:windir "Microsoft.NET\$fw\v4.0.30319\Config\$cf"
            if ((Test-Path -LiteralPath $p) -and (Select-String -LiteralPath $p -Pattern $mkRx -Quiet)) { $mkFiles.Add($p) }
        }
    }
    $staticKey = if ($mkFiles.Count) { 'YES' } elseif ($iisInstalled -eq 'NO') { 'NO' } elseif ($mwaOK) { 'NOT FOUND' } else { 'UNKNOWN' }
    if ($mkFiles.Count) { $notes.Add("Static ASP.NET machine key in: $($mkFiles -join ', '). If this server may have been compromised, rotate it: a leaked static key stays valid after patching.") }
    $formsAuth = if ($formsSites.Count) { 'YES' } elseif ($iisInstalled -eq 'NO') { 'NO' } elseif ($mwaOK) { 'NOT FOUND' } else { 'UNKNOWN' }
    if ($formsSites.Count) { $notes.Add("Forms authentication found in: $($formsSites -join ', '). These sites match the exploitation condition for CVE-2026-105519.") }

    # ---- Context ----------------------------------------------------------------------------------
    $exchange   = Test-Path 'HKLM:\SOFTWARE\Microsoft\ExchangeServer\v15\Setup'
    $sharepoint = Test-Path 'HKLM:\SOFTWARE\Microsoft\Shared Tools\Web Server Extensions\16.0'
    if ($exchange -or $sharepoint) { $notes.Add('Exchange/SharePoint server: ASP.NET on .NET Framework, treat as high priority.') }
    if ($exposure -like 'EXPOSED*') {
        $notes.Add('Both CVEs were exploited in the wild. If this server was reachable from untrusted networks before patching, check for compromise and rotate ASP.NET machine keys after patching.')
    }
    $containerHost = [bool](Get-Service docker, containerd -ErrorAction SilentlyContinue)
    if ($containerHost) {
        $manual.Add('Container runtime present: host patching does not update .NET Framework inside Windows container images. Rebuild ASP.NET images from aspnet 4.8/4.8.1 tags dated 20261208 or later; .NET 3.5 images need the update installed in the Dockerfile.')
    }

    # ---- Optional threat hunt (triage, not forensics) -----------------------------------------------
    # Strong signals (any hit = INVESTIGATE): Defender detections, w3wp.exe starting shells, non-Microsoft
    # IIS native modules. Weak signals (manual review): iis2bleed-style requests in IIS logs, changed web
    # files, an optional custom log pattern, ASP.NET event 1309.
    # Kept as top-level properties: WinRM serialises nested objects only one level deep.
    $huntSince = $null; $huntLogHits = @(); $huntWebFiles = @(); $hunt1309 = $null
    $huntDefender = @(); $huntW3wpChildren = @(); $huntModules = @(); $huntStrong = 0; $huntNotes = @()
    if ($Hunt) {
        $since = (Get-Date).AddDays(-$HuntDays)
        $hn = New-Object System.Collections.Generic.List[string]

        # 1. Microsoft Defender detections on this server (IIS exploit, webshells, backdoors).
        try {
            $huntDefender = @(Get-MpThreatDetection -ErrorAction Stop | Where-Object { $_.InitialDetectionTime -ge $since } | ForEach-Object {
                $t = Get-MpThreat -ThreatID $_.ThreatID -ErrorAction SilentlyContinue
                [pscustomobject]@{ Time = $_.InitialDetectionTime; Threat = "$($t.ThreatName)"; Resources = (@($_.Resources) -join '; '); Action = "$($_.ActionSuccess)" }
            } | Where-Object { $_.Threat -match 'IIS|WebShell|Webshell|Backdoor:(ASP|MSIL|Win)|HackTool|Exploit:' })
        }
        catch { $hn.Add('Defender detections not available (Defender not running or another AV in use).') }

        # 2. w3wp.exe starting shells or recon tools. Needs process creation auditing (4688 with command line)
        #    or Sysmon; without either this check cannot see anything.
        $shellRx = '\\(cmd|powershell|pwsh|whoami|net1?|nltest|certutil|bitsadmin|rundll32|regsvr32|mshta|wscript|cscript|csc|curl|bash)\.exe$'
        $sawProcLog = $false
        try {
            $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4688; StartTime = $since } -MaxEvents 20000 -ErrorAction Stop)
            $sawProcLog = $true
            $huntW3wpChildren += @($ev | ForEach-Object { $x = [xml]$_.ToXml(); $d = @{}; foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
                if ($d['ParentProcessName'] -match '\\w3wp\.exe$' -and $d['NewProcessName'] -match $shellRx) {
                    [pscustomobject]@{ Time = $_.TimeCreated; Source = 'Security 4688'; Process = $d['NewProcessName']; CommandLine = "$($d['CommandLine'])" } } })
        }
        catch { }
        try {
            $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 1; StartTime = $since } -MaxEvents 20000 -ErrorAction Stop)
            $sawProcLog = $true
            $huntW3wpChildren += @($ev | ForEach-Object { $x = [xml]$_.ToXml(); $d = @{}; foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
                if ($d['ParentImage'] -match '\\w3wp\.exe$' -and $d['Image'] -match $shellRx) {
                    [pscustomobject]@{ Time = $_.TimeCreated; Source = 'Sysmon 1'; Process = $d['Image']; CommandLine = "$($d['CommandLine'])" } } })
        }
        catch { }
        if (-not $sawProcLog) { $hn.Add('No process creation events (Security 4688 or Sysmon) in the period: w3wp.exe child processes could not be checked. Check in Defender for Endpoint or your EDR.') }

        # 3. IIS native modules loaded from outside the IIS folder (a known IIS backdoor persistence method).
        try {
            $ahc = [xml](Get-Content -LiteralPath (Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config') -Raw -ErrorAction Stop)
            $huntModules = @($ahc.configuration.'system.webServer'.globalModules.add | Where-Object {
                $img = [Environment]::ExpandEnvironmentVariables("$($_.image)")
                $img -and $img -notmatch '^[A-Za-z]:\\Windows\\(System32|SysWOW64)\\inetsrv\\' -and $img -notmatch '\\Microsoft\.NET\\Framework(64)?\\'
            } | ForEach-Object { [pscustomobject]@{ Name = $_.name; Image = [Environment]::ExpandEnvironmentVariables("$($_.image)") } })
        }
        catch { if ($iisInstalled -eq 'YES') { $hn.Add('IIS global modules could not be read.') } }

        # 4. IIS logs: requests for 8.3 short file names (~1) answered with 404 or 206, as used by iis2bleed,
        #    plus an optional custom pattern. Leads only: scanners produce the same requests.
        $logHits = New-Object System.Collections.Generic.List[object]
        $shortRx = '~[0-9][^ ]* .* (404|206) '
        $roots = @("$env:SystemDrive\inetpub\logs\LogFiles", "$env:windir\System32\LogFiles\HTTPERR") + @($sites | ForEach-Object LogDirectory) |
            Where-Object { $_ } | Sort-Object -Unique
        foreach ($root in $roots) {
            if (-not (Test-Path -LiteralPath $root)) { continue }
            try {
                Get-ChildItem -LiteralPath $root -Filter *.log -Recurse -File | Where-Object LastWriteTime -ge $since | ForEach-Object {
                    $m1 = @(Select-String -LiteralPath $_.FullName -Pattern $shortRx)
                    $m2 = if ($HuntPattern) { @(Select-String -LiteralPath $_.FullName -Pattern $HuntPattern) } else { @() }
                    if ($m1.Count) { $logHits.Add([pscustomobject]@{ File = $_.FullName; Check = 'short name ~1 with 404/206 (iis2bleed-style)'; Matches = $m1.Count; FirstLine = $m1[0].LineNumber }) }
                    if ($m2.Count) { $logHits.Add([pscustomobject]@{ File = $_.FullName; Check = 'custom -HuntPattern'; Matches = $m2.Count; FirstLine = $m2[0].LineNumber }) }
                }
            }
            catch { $manual.Add("Log hunt incomplete for $root") }
        }

        # 5. Web files created or changed in the period (webshell drop).
        $webFiles = New-Object System.Collections.Generic.List[object]
        $webExt = '.aspx', '.ashx', '.asmx', '.asax', '.ascx', '.svc', '.config', '.cs', '.vb', '.dll'
        foreach ($s in $sites) {
            if (-not $s.PhysicalPath -or -not (Test-Path -LiteralPath $s.PhysicalPath)) { continue }
            try {
                Get-ChildItem -LiteralPath $s.PhysicalPath -Recurse -File -ErrorAction SilentlyContinue |
                    Where-Object { $_.Extension -in $webExt -and ($_.LastWriteTime -ge $since -or $_.CreationTime -ge $since) } | Select-Object -First 200 |
                    ForEach-Object { $webFiles.Add([pscustomobject]@{ Site = $s.Name; File = $_.FullName; Created = $_.CreationTime; Modified = $_.LastWriteTime }) }
            }
            catch { $manual.Add("Web root scan incomplete for site $($s.Name)") }
        }
        $evt1309 = try { @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Id = 1309; StartTime = $since } -ErrorAction Stop).Count } catch { 0 }

        $huntStrong = $huntDefender.Count + $huntW3wpChildren.Count + $huntModules.Count
        if ($huntDefender.Count)     { $manual.Add("THREAT HUNT: $($huntDefender.Count) Defender detection(s) related to IIS/webshells since $($since.ToString('yyyy-MM-dd')). Investigate before patching further; keep evidence.") }
        if ($huntW3wpChildren.Count) { $manual.Add("THREAT HUNT: w3wp.exe started $($huntW3wpChildren.Count) shell/recon process(es). Typical webshell activity; investigate.") }
        if ($huntModules.Count)      { $manual.Add("THREAT HUNT: IIS native module(s) loaded from outside the IIS folder: $(@($huntModules | ForEach-Object Name) -join ', '). Verify each is legitimate.") }
        if ($logHits.Count)          { $manual.Add("Threat hunt: $(($logHits | Measure-Object Matches -Sum).Sum) suspicious log line(s) in $($logHits.Count) file(s). Review; scanners cause similar entries.") }
        if ($webFiles.Count)         { $manual.Add("Threat hunt: $($webFiles.Count) web file(s) created/changed in the last $HuntDays days. Confirm they are legitimate deployments (webshell check).") }
        $huntSince = $since; $huntLogHits = $logHits.ToArray(); $huntWebFiles = $webFiles.ToArray(); $hunt1309 = $evt1309; $huntNotes = $hn.ToArray()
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
        HuntDefender     = $huntDefender
        HuntW3wpChildren = $huntW3wpChildren
        HuntModules      = $huntModules
        HuntStrong       = $huntStrong
        HuntNotes        = $huntNotes
        Sites            = $sites
        AppPools         = $pools
        HuntEnabled      = $Hunt
        HuntSince        = $huntSince
        HuntLogHits      = $huntLogHits
        HuntWebFiles     = $huntWebFiles
        HuntEvent1309    = $hunt1309
        ManualChecks     = $manual.ToArray()
        Notes            = $notes.ToArray()
        ScanError        = $null
    }
}
#endregion

#region Evaluation and reporting --------------------------------------------------------------------
function New-ErrorResult {
    param([string]$Target, [string]$Message)
    [pscustomobject]@{
        ComputerName = $Target; ScanTime = Get-Date; OS = ''; Build = ''; MatrixOS = ''
        IISInstalled = 'UNKNOWN'; IISRunning = 'UNKNOWN'; IISVersion = ''; AspNet = 'UNKNOWN'; AspNetSignals = ''; Exposure = 'UNKNOWN'
        NetFramework4 = ''; NetFx35 = $null; Exchange = $null; SharePoint = $null; ContainerHost = $null
        RequiredKB = ''; KBEvidence = @(); FileStatus = 'UNKNOWN'; Files = @(); PatchInstalledAt = $null; PatchTimeSource = ''
        LastBoot = $null; UptimeDays = $null; RebootPending = $null; RebootSignals = ''; RebootAfterPatch = 'UNKNOWN'; RebootHistory = @()
        W3wpCount = $null; StaleW3wp = $null; Workers = @(); HttpSys = 'UNKNOWN'; HttpSysDetail = ''
        OobKB = ''; OobMinBuild = ''; OobStatus = 'UNKNOWN'; OobDetail = ''; OobEvidence = @(); OobInstalledAt = $null; OobTimeSource = ''; FormsAuth = 'UNKNOWN'; FormsAuthSites = ''
        HttpKB = ''; HttpMinBuild = ''; HttpEvidence = @(); NetFixedBy = ''; OobFixedBy = ''; HttpFixedBy = ''; StaticMachineKey = 'UNKNOWN'; MachineKeyFiles = ''
        HuntDefender = @(); HuntW3wpChildren = @(); HuntModules = @(); HuntStrong = 0; HuntNotes = @()
        Sites = @(); AppPools = @(); HuntEnabled = $false; HuntSince = $null; HuntLogHits = @(); HuntWebFiles = @(); HuntEvent1309 = $null
        ManualChecks = @("Not assessed: $Message. Check DNS, WinRM (5985/5986), firewall and credentials, or run the script locally on the server.")
        Notes = @(); ScanError = $Message
    }
}

function Get-CveStates {
    # Per-CVE state for one server: VULN, NOFIX, REBOOT, OK, NA (not affected) or UNKNOWN.
    param($r)
    $kbSeen = @($r.KBEvidence | Where-Object { $_.Found }).Count -gt 0
    $net = switch ($r.FileStatus) {
        'VULNERABLE'    { if ($r.RebootPending -and $kbSeen) { 'REBOOT' } else { 'VULN' } }
        'NO FIX MAPPED' { 'NOFIX' }
        # Only a proven restart after the .NET patch counts: w3wp.exe must have loaded the new System.Web.dll.
        'FIXED'         { if ($r.RebootPending -or $r.RebootAfterPatch -ne 'YES' -or $r.StaleW3wp -gt 0) { 'REBOOT' } else { 'OK' } }
        default         { 'UNKNOWN' }
    }
    $os = { param($v) switch ($v) {
        'VULNERABLE'     { 'VULN' }
        'REBOOT PENDING' { 'REBOOT' }
        'NO FIX MAPPED'  { 'NOFIX' }
        'NOT AFFECTED'   { 'NA' }
        # The OS build only reaches the fixed revision after the update completes at restart.
        'FIXED'          { if ($r.RebootPending) { 'REBOOT' } else { 'OK' } }
        default          { 'UNKNOWN' }
    } }
    @{ Net = $net; Oob = (& $os $r.OobStatus); Http = (& $os $r.HttpSys) }
}

function Get-NemesAction {
    param($r)
    if ($r.ScanError) { return 'CHECK MANUALLY' }
    if ($r.HuntStrong -gt 0) { return 'INVESTIGATE' }
    $st = Get-CveStates $r
    # Exposure differs per flaw: NemesIIS and CVE-2026-105519 need IIS + classic ASP.NET; iis2bleed needs IIS (HTTP.sys).
    $aspExposed = "$($r.Exposure)" -like 'EXPOSED*' -or $r.Exposure -eq 'UNKNOWN'
    $iisExposed = $r.IISInstalled -ne 'NO'
    $relevant = @(); if ($aspExposed) { $relevant += $st.Net, $st.Oob }; if ($iisExposed) { $relevant += $st.Http }
    $other = @(); if (-not $aspExposed) { $other += $st.Net, $st.Oob }; if (-not $iisExposed) { $other += $st.Http }
    if ($relevant -contains 'VULN')    { return 'PATCH REQUIRED' }
    if ($relevant -contains 'NOFIX')   { return 'ESCALATE' }
    if ($relevant -contains 'UNKNOWN') { return 'CHECK MANUALLY' }
    if ($relevant -contains 'REBOOT')  { return 'REBOOT REQUIRED' }
    if ($other -contains 'VULN' -or $other -contains 'NOFIX' -or $other -contains 'UNKNOWN') { return 'NOT EXPOSED - PATCH IN CYCLE' }
    if ($iisExposed) { return 'PATCHED' }
    return 'NOT EXPOSED'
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
    elseif ($a -eq 'NOT EXPOSED - PATCH IN CYCLE') { 'info' }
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
    param($Results, $Meta, $Matrix, $ActionOrder, $ActionHelp, [switch]$LocalOnly, [string]$View = 'IIS', $OobMatrix = @(), $HttpMatrix = @())
    $sb = New-Object System.Text.StringBuilder
    $css = @'
<style>
:root{--ink:#1b2a3a;--mute:#5b6b7c;--line:#dfe4ea;--bg:#f4f6f9;--good:#2e9d57;--warn:#e0a019;--bad:#d64545;--unk:#9aa5b1}
*{box-sizing:border-box}body{font:14px/1.45 "Segoe UI",Arial,sans-serif;margin:0;color:var(--ink);background:var(--bg)}
header{background:#14263a;color:#fff;padding:20px 32px}header h1{margin:0;font-size:24px}header p{margin:4px 0 0;color:#c4d0dc}
header .cve{display:inline-block;margin-top:10px;background:#c0392b;color:#fff;border-radius:4px;padding:3px 10px;font-weight:600;font-size:13px}
main{padding:20px 32px 40px;max-width:1640px}section{background:#fff;border:1px solid var(--line);border-radius:8px;padding:16px 20px;margin:0 0 18px}
h2{font-size:17px;margin:0 0 12px}h3{font-size:14px;margin:14px 0 6px}
.headline{font-size:20px;margin:0 0 10px}.headline b{font-size:26px}
.bar{display:flex;height:26px;border-radius:6px;overflow:hidden;background:#eceff3}.bar span{display:flex;align-items:center;justify-content:center;color:#fff;font-weight:700;font-size:13px;min-width:28px}
.legend{display:flex;flex-wrap:wrap;gap:18px;margin:8px 0 0;color:var(--mute);font-size:13px}.legend i{display:inline-block;width:11px;height:11px;border-radius:3px;margin-right:6px;vertical-align:-1px}
.tiles{display:flex;flex-wrap:wrap;gap:10px;margin-top:18px}.tile{flex:0 1 190px;border-radius:8px;padding:10px 14px;cursor:pointer;border:2px solid transparent;user-select:none}
.tile strong{font-size:24px;margin-right:8px}.tile span{font-weight:600}.tile small{display:block;opacity:.85;font-size:12px;margin-top:2px}.tile.active{border-color:var(--ink)}
.facts{display:flex;flex-wrap:wrap;gap:22px;margin-top:14px;color:var(--mute);font-size:13px}.facts b{color:var(--ink);font-size:16px;margin-right:4px}
table{border-collapse:collapse;width:100%;font-size:13px}th,td{border-bottom:1px solid var(--line);padding:8px 7px;text-align:left;vertical-align:top}
th{background:#eef2f6;position:sticky;top:0;cursor:pointer;white-space:nowrap;vertical-align:bottom}th small{display:block;font-weight:400;color:var(--mute);font-size:11px}tbody tr:hover td{background:#f8fafc}
.scroll{overflow-x:auto}.b{display:inline-block;padding:2px 9px;border-radius:10px;font-size:12px;font-weight:600;white-space:nowrap}
.bad{background:#fde2e1;color:#9b1c1c}.warn{background:#fef1c7;color:#8a4b08}.good{background:#dcf5e3;color:#14632f}.info{background:#dde9fd;color:#1d4ab0}.mute{background:#eceff3;color:#5b6b7c}
.iis-yes{background:#1d4ab0;color:#fff}.sub{display:block;font-size:12px;color:var(--mute);margin-top:3px}.nw{white-space:nowrap}
tr.row-bad td:first-child{box-shadow:inset 4px 0 var(--bad)}tr.row-warn td:first-child{box-shadow:inset 4px 0 var(--warn)}tr.row-good td:first-child{box-shadow:inset 4px 0 var(--good)}tr.row-info td:first-child{box-shadow:inset 4px 0 #5b8def}
.toolbar{display:flex;flex-wrap:wrap;gap:12px;align-items:center;margin-bottom:10px}
.seg{display:inline-flex;border:1px solid var(--line);border-radius:6px;overflow:hidden}.seg button{border:0;background:#fff;padding:7px 12px;font:inherit;font-size:13px;color:var(--ink);cursor:pointer;border-right:1px solid var(--line)}.seg button:last-child{border-right:0}.seg button.on{background:#14263a;color:#fff}.seg button span{opacity:.7;margin-left:4px}
.hidden-note{font-size:12px;color:var(--mute);margin:6px 0 0}.hidden-note.warn-note{color:#8a4b08;font-weight:600}input[type=search]{padding:7px 10px;width:320px;border:1px solid var(--line);border-radius:6px}
details{border-top:1px solid var(--line);padding:8px 0}summary{cursor:pointer;font-weight:600}summary span{font-weight:400;color:var(--mute)}
ul{margin:4px 0 4px 18px;padding:0}li{margin:2px 0}.muted{color:var(--mute)}code{font-size:12px}
.kv{display:grid;grid-template-columns:110px 1fr;gap:4px 12px;max-width:1000px}.kv b{color:var(--mute);font-weight:600}
.notice{background:#eef4ff;border-color:#b9cdf5;border-left:5px solid #1d4ab0}.notice code{background:#fff;padding:1px 6px;border-radius:4px}
footer{padding:0 32px 28px;color:var(--mute);font-size:12px}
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
    [void]$sb.AppendFormat('<title>{0} - {1}</title>{2}</head><body>', $Meta.Tool, (Get-Date -Format 'yyyy-MM-dd'), $css)
    [void]$sb.AppendFormat('<header><h1>{0}</h1><p>{1} &middot; generated {2} &middot; {3} server(s) &middot; v{4} by {8}</p><span class="cve">{6} ({5}) &middot; CVSS 9.8 &middot; exploited, ransomware &middot; .NET update {7}</span> <span class="cve">IIS access bypass ({9}) &middot; CVSS 8.1 &middot; exploited &middot; Windows update {10}</span> <span class="cve">iis2bleed ({11}) &middot; CVSS 7.5 &middot; RCE chain shown &middot; Windows update {12}</span></header><main>',
        $Meta.Tool, (ConvertTo-HtmlText $Meta.Subtitle), (Get-Date -Format 'yyyy-MM-dd HH:mm'), $total, $Meta.ScriptVersion, $Meta.CVE, $Meta.Name, $Meta.Released, (ConvertTo-HtmlText $Meta.Author), $Meta.Cve2, $Meta.Cve2Released, $Meta.Cve3, $Meta.Cve3Released)

    # ---- Scope notice for a single local scan ----
    if ($LocalOnly) {
        [void]$sb.AppendFormat('<section class="notice"><b>Local server scan only.</b> This report covers <b>{0}</b>, the server the script ran on. To assess more servers, run it with a server list or AD discovery:<br><code>.\Invoke-NemesIISScan.ps1 -ComputerName web01,web02</code> &nbsp;or&nbsp; <code>.\Invoke-NemesIISScan.ps1 -DiscoverADServers [-SearchBase "OU=Servers,DC=contoso,DC=local"]</code></section>',
            (ConvertTo-HtmlText $env:COMPUTERNAME))
    }

    # ---- Headline: how many exposed servers are actually protected ----
    # Denominator: servers with IIS confirmed. Each is exposed to iis2bleed, and to the other two when classic ASP.NET is on.
    $exposed = @($sorted | Where-Object { $_.IISInstalled -eq 'YES' })
    $segments = @(
        @{ Label = 'Protected (every relevant fix active)'; Color = 'var(--good)'; N = @($exposed | Where-Object { $_.Action -in 'PATCHED', 'NOT EXPOSED - PATCH IN CYCLE' }).Count }
        @{ Label = 'Fixes installed, restart needed';         Color = 'var(--warn)'; N = @($exposed | Where-Object { $_.Action -eq 'REBOOT REQUIRED' }).Count }
        @{ Label = 'Not patched / no fix / investigate'; Color = 'var(--bad)'; N = @($exposed | Where-Object { $_.Action -in 'PATCH REQUIRED', 'ESCALATE', 'INVESTIGATE' }).Count }
        @{ Label = 'Undetermined';                    Color = 'var(--unk)';  N = @($exposed | Where-Object { $_.Action -eq 'CHECK MANUALLY' }).Count }
    )
    [void]$sb.Append('<section><h2>Status</h2>')
    if ($exposed.Count) {
        [void]$sb.AppendFormat('<p class="headline"><b>{0} of {1}</b> server(s) with IIS protected against all three IIS flaws</p><div class="bar">', $segments[0].N, $exposed.Count)
        foreach ($s in $segments) { if ($s.N) { [void]$sb.AppendFormat('<span style="width:{0}%;background:{1}" title="{2}">{3}</span>', [math]::Round(100 * $s.N / $exposed.Count, 2), $s.Color, $s.Label, $s.N) } }
        [void]$sb.Append('</div><div class="legend">')
        foreach ($s in $segments) { [void]$sb.AppendFormat('<span><i style="background:{0}"></i>{1}: <b>{2}</b></span>', $s.Color, $s.Label, $s.N) }
        [void]$sb.Append('</div>')
    }
    else { [void]$sb.Append('<p class="headline">No server with IIS found.</p>') }
    $unassessed = & $count { $_.ScanError -or $_.Exposure -eq 'UNKNOWN' }
    if ($unassessed) { [void]$sb.AppendFormat('<p class="muted">+ {0} server(s) could not be assessed and may also be exposed (see Manual checks).</p>', $unassessed) }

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
        [void]$sb.Append((Get-FixCell $netDisp $r.NetFixedBy $verTip))
        [void]$sb.Append((Get-FixCell "$($r.OobStatus)" $r.OobFixedBy $r.OobDetail))
        [void]$sb.Append((Get-FixCell "$($r.HttpSys)" $r.HttpFixedBy $r.HttpSysDetail))
        # Restart column also carries the last boot and uptime (no separate Last boot column, keeps the table narrow).
        $bootLine = if ($r.LastBoot) { 'boot {0} &middot; up {1} d' -f (Format-When $r.LastBoot), $r.UptimeDays } else { '' }
        $patchLine = if ($r.PatchInstalledAt) { 'patch {0}{1}<br>' -f (Format-When $r.PatchInstalledAt), $(if ("$($r.PatchTimeSource)" -like '*date only*') { ' (date only)' } else { '' }) } else { '' }
        [void]$sb.AppendFormat('<td class="nw" data-sort="{0}">{1}<span class="sub">{2}{3}</span></td>', $(if ($r.LastBoot) { ([datetime]$r.LastBoot).ToString('s') } else { '' }), (Get-Badge $rs[0] $rs[1]), $patchLine, $bootLine)
        [void]$sb.AppendFormat('<td>{0}</td></tr>', $(if ($mc) { Get-Badge $mc 'warn' } else { '' }))
    }
    [void]$sb.Append('</tbody></table></div><p class="muted"><b>NemesIIS fix</b>: the 2026-12-08 .NET Framework update, checked by the System.Web.dll file version. <b>IIS bypass fix</b>: the 2026-12-10 out-of-band Windows update, checked by the OS build. <b>iis2bleed fix</b>: the 2026-12-08 Windows cumulative update, checked by the OS build (the 2026-12-10 update includes it). &quot;by KB&quot; = the update that installed the fix; &quot;needs KB&quot; = the update to install. Hover a cell for details; full evidence per server is under Server details.</p></section>')

    # ---- Manual checks ----
    $withManual = @($sorted | Where-Object { @($_.ManualChecks).Count })
    [void]$sb.Append('<section><h2>Manual checks</h2>')
    if ($withManual.Count) {
        [void]$sb.Append('<p class="muted">Items the scan could not determine. The NemesIIS verdict already accounts for them: an unproven restart gives REBOOT REQUIRED, an unreadable server gives CHECK MANUALLY. The rest (HTTP.sys, containers, hunt findings) are follow-ups. Also exported to ManualChecks.csv.</p>')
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
        [void]$sb.AppendFormat('<p>Patch time source: {0} &middot; Reboot signals: {1} &middot; Forms authentication: {2}{3} &middot; Static machine key: {4}</p>',
            (ConvertTo-HtmlText $(if ($r.PatchTimeSource) { $r.PatchTimeSource } else { 'not found' })), (ConvertTo-HtmlText $(if ($r.RebootSignals) { $r.RebootSignals } else { 'none' })),
            (ConvertTo-HtmlText $r.FormsAuth), $(if ($r.FormsAuthSites) { ' (' + (ConvertTo-HtmlText $r.FormsAuthSites) + ')' } else { '' }), (ConvertTo-HtmlText $(if ($r.MachineKeyFiles) { "YES ($($r.MachineKeyFiles))" } else { $r.StaticMachineKey })))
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
            [void]$sb.AppendFormat('<h3>Threat hunt (since {0})</h3><p><b>Strong signals:</b> Defender detections: {1} &middot; w3wp.exe shell/recon processes: {2} &middot; non-Microsoft IIS modules: {3}<br><b>Leads:</b> suspicious log lines: {4} &middot; changed web files: {5} &middot; ASP.NET event 1309: {6}</p>',
                (Format-When $r.HuntSince), @($r.HuntDefender).Count, @($r.HuntW3wpChildren).Count, @($r.HuntModules).Count, (@($r.HuntLogHits) | Measure-Object Matches -Sum).Sum, @($r.HuntWebFiles).Count, "$($r.HuntEvent1309)")
            if (@($r.HuntDefender).Count) {
                [void]$sb.Append('<ul>'); foreach ($h in @($r.HuntDefender)) { [void]$sb.AppendFormat('<li>{0}: <b>{1}</b> ({2}) <code>{3}</code></li>', (Format-When $h.Time), (ConvertTo-HtmlText $h.Threat), (ConvertTo-HtmlText $h.Action), (ConvertTo-HtmlText $h.Resources)) }; [void]$sb.Append('</ul>')
            }
            if (@($r.HuntW3wpChildren).Count) {
                [void]$sb.Append('<ul>'); foreach ($h in @($r.HuntW3wpChildren) | Select-Object -First 25) { [void]$sb.AppendFormat('<li>{0} ({1}): <code>{2}</code></li>', (Format-When $h.Time), $h.Source, (ConvertTo-HtmlText $(if ($h.CommandLine) { $h.CommandLine } else { $h.Process }))) }; [void]$sb.Append('</ul>')
            }
            if (@($r.HuntModules).Count) {
                [void]$sb.Append('<ul>'); foreach ($h in @($r.HuntModules)) { [void]$sb.AppendFormat('<li>Module <b>{0}</b>: <code>{1}</code></li>', (ConvertTo-HtmlText $h.Name), (ConvertTo-HtmlText $h.Image)) }; [void]$sb.Append('</ul>')
            }
            if (@($r.HuntLogHits).Count) {
                [void]$sb.Append('<ul>'); foreach ($h in @($r.HuntLogHits)) { [void]$sb.AppendFormat('<li><code>{0}</code>: {1} line(s), {2}, first line {3}</li>', (ConvertTo-HtmlText $h.File), $h.Matches, (ConvertTo-HtmlText $h.Check), $h.FirstLine) }; [void]$sb.Append('</ul>')
            }
            if (@($r.HuntNotes).Count) { [void]$sb.Append('<p class="muted">'); foreach ($n in @($r.HuntNotes)) { [void]$sb.AppendFormat('{0}<br>', (ConvertTo-HtmlText $n)) }; [void]$sb.Append('</p>') }
            if (@($r.HuntWebFiles).Count) {
                [void]$sb.Append('<ul>'); foreach ($h in @($r.HuntWebFiles) | Select-Object -First 25) { [void]$sb.AppendFormat('<li><code>{0}</code> (modified {1})</li>', (ConvertTo-HtmlText $h.File), (Format-When $h.Modified)) }; [void]$sb.Append('</ul>')
            }
        }
        if (@($r.Notes).Count) { [void]$sb.Append('<h3>Notes</h3><ul>'); foreach ($n in $r.Notes) { [void]$sb.AppendFormat('<li>{0}</li>', (ConvertTo-HtmlText $n)) }; [void]$sb.Append('</ul>') }
        [void]$sb.Append('</details>')
    }
    [void]$sb.Append('</section>')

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
    [void]$sb.Append('<p class="muted">References: https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748 &middot; https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519 &middot; https://www.microsoft.com/en-us/msrc/blog/2026/12/customer-guidance-for-the-out-of-band-iis-security-update-cve-2026-105519 &middot; https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705 &middot; https://cycode.com/blog/nemesiis-cve-2026-142748/</p></section>')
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
    $staleAd = @($ad | Where-Object { $_.LastLogonDate -and $_.LastLogonDate -lt (Get-Date).AddDays(-60) })
    Write-Host ("AD discovery: {0} enabled server accounts ({1} without logon in 60 days, likely stale)." -f $ad.Count, $staleAd.Count) -ForegroundColor Cyan
    $ComputerName += @($ad | ForEach-Object { if ($_.DNSHostName) { $_.DNSHostName } else { $_.Name } })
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
$httpTable = @{}; foreach ($k in $HttpSysMinUBR.Keys) { $httpTable["$k"] = $HttpSysMinUBR[$k] }
$scanArgs = @(($Matrix | ConvertTo-Json -Compress), ($httpTable | ConvertTo-Json -Compress), $ThreatHunt.IsPresent, $HuntDays, $HuntPattern, $PatchDate.ToString('yyyy-MM-dd'), ($OobMatrix | ConvertTo-Json -Compress), ($HttpMatrix | ConvertTo-Json -Compress))

$results = New-Object System.Collections.Generic.List[object]
function Write-ServerLine($r) {
    $lvl = Get-ActionLevel $r.Action
    $col = @{ bad = 'Red'; warn = 'Yellow'; info = 'Cyan'; good = 'Green' }[$lvl]
    Write-Host ('  {0,-28} {1,-30} IIS:{2,-8} ASP.NET:{3,-8} .NET:{4,-14} OOB:{5,-15} iis2bleed:{6,-14} RebootPending:{7}' -f $r.ComputerName, $r.Action, $r.IISInstalled, $r.AspNet, $r.FileStatus, $r.OobStatus, $r.HttpSys, $r.RebootPending) -ForegroundColor $col
}

if ($localTargets.Count) {
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) { Write-Warning 'Local scan is not elevated; results will be incomplete. Run as administrator.' }
    try { $r = & $Scan @scanArgs } catch { $r = New-ErrorResult $env:COMPUTERNAME $_.Exception.Message }
    $r | Add-Member -NotePropertyName Action -NotePropertyValue (Get-NemesAction $r) -Force
    $results.Add($r); Write-ServerLine $r
}

if ($remoteTargets.Count) {
    $icm = @{
        ComputerName  = $remoteTargets; ScriptBlock = $Scan; ArgumentList = $scanArgs; ThrottleLimit = $ThrottleLimit; AsJob = $true
        SessionOption = (New-PSSessionOption -OpenTimeout 30000 -OperationTimeout 900000)
    }
    if ($Credential) { $icm.Credential = $Credential }
    $job  = Invoke-Command @icm
    $seen = @{}
    do {
        foreach ($cj in @($job.ChildJobs | Where-Object { $_.State -notin 'NotStarted', 'Running' -and -not $seen.ContainsKey($_.Id) })) {
            $seen[$cj.Id] = $true
            $jobErr = $null
            $out = @(Receive-Job -Job $cj -ErrorAction SilentlyContinue -ErrorVariable jobErr)
            $r = $out | Where-Object { $_.PSObject.Properties['Exposure'] } | Select-Object -Last 1
            if (-not $r) {
                $msg = if ($cj.JobStateInfo.Reason) { $cj.JobStateInfo.Reason.Message } elseif ($jobErr) { "$($jobErr[0])" } else { 'No result returned' }
                $r = New-ErrorResult $cj.Location $msg
            }
            $r | Add-Member -NotePropertyName Action -NotePropertyValue (Get-NemesAction $r) -Force
            $results.Add($r); Write-ServerLine $r
        }
        $done = $seen.Count
        $eta = if ($done) { [TimeSpan]::FromSeconds($timer.Elapsed.TotalSeconds / $done * ($remoteTargets.Count - $done)).ToString('hh\:mm\:ss') } else { 'calculating' }
        Write-Progress -Activity $Meta.Tool -Status "$done / $($remoteTargets.Count) remote servers | ETA $eta" -PercentComplete ([int](100 * $done / $remoteTargets.Count))
        if ($done -lt $remoteTargets.Count) { Start-Sleep -Seconds 2 }
    } while ($done -lt $remoteTargets.Count)
    Write-Progress -Activity $Meta.Tool -Completed
    Remove-Job $job -Force
}

# ---- Output ----------------------------------------------------------------------------------------
New-Item -ItemType Directory -Path $OutputPath -Force -ErrorAction Stop | Out-Null
$sorted = @($results | Sort-Object @{ Expression = { [array]::IndexOf($ActionOrder, $_.Action) } }, ComputerName)

$sorted | Select-Object ComputerName, Action, IISInstalled, IISRunning, AspNet, Exposure, OS, Build, NetFramework4, NetFx35, RequiredKB,
    @{ n = 'KBFound'; e = { (@($_.KBEvidence | ForEach-Object { '{0}={1}' -f $_.KB, ($_.Found) }) -join '; ') } },
    FileStatus, @{ n = 'SystemWebVersions'; e = { (@($_.Files | ForEach-Object { '{0} ({1})' -f $_.Version, $_.Family } | Sort-Object -Unique) -join '; ') } },
    PatchInstalledAt, PatchTimeSource, OobKB, OobMinBuild, OobStatus, OobDetail, OobInstalledAt, FormsAuth, FormsAuthSites, LastBoot, UptimeDays, RebootPending, RebootSignals, RebootAfterPatch, W3wpCount, StaleW3wp,
    @{ n = 'NemesIIS_FixedBy'; e = { $_.NetFixedBy } }, @{ n = 'IISBypass_FixedBy'; e = { $_.OobFixedBy } },
    @{ n = 'iis2bleed_Status'; e = { $_.HttpSys } }, @{ n = 'iis2bleed_KB'; e = { $_.HttpKB } }, @{ n = 'iis2bleed_MinBuild'; e = { $_.HttpMinBuild } }, @{ n = 'iis2bleed_FixedBy'; e = { $_.HttpFixedBy } }, @{ n = 'iis2bleed_Detail'; e = { $_.HttpSysDetail } },
    StaticMachineKey, MachineKeyFiles, HuntStrong, Exchange, SharePoint, ContainerHost,
    @{ n = 'ManualChecks'; e = { @($_.ManualChecks) -join ' | ' } }, ScanError,
    @{ n = 'ScanTool'; e = { '{0} v{1} ({2})' -f $Meta.Tool, $Meta.ScriptVersion, $Meta.Author } } |
    Export-Csv (Join-Path $OutputPath 'Summary.csv') -NoTypeInformation -Encoding UTF8

@(foreach ($r in $sorted) { foreach ($m in @($r.ManualChecks)) { [pscustomobject]@{ ComputerName = $r.ComputerName; Action = $r.Action; Check = $m; Owner = ''; Resolved = '' } } }) |
    Export-Csv (Join-Path $OutputPath 'ManualChecks.csv') -NoTypeInformation -Encoding UTF8

ConvertTo-Json -InputObject @($sorted) -Depth 6 | Set-Content (Join-Path $OutputPath 'Details.json') -Encoding UTF8
New-NemesHtml -Results $sorted -Meta $Meta -Matrix $Matrix -ActionOrder $ActionOrder -ActionHelp $ActionHelp -LocalOnly:$localOnly -View $ReportView -OobMatrix $OobMatrix -HttpMatrix $HttpMatrix |
    Set-Content (Join-Path $OutputPath 'Report.html') -Encoding UTF8

Write-Host "`nSummary ($($sorted.Count) servers, $($timer.Elapsed.ToString('hh\:mm\:ss'))):" -ForegroundColor Cyan
foreach ($a in $ActionOrder) {
    $n = @($sorted | Where-Object Action -eq $a).Count
    if ($n) { Write-Host ('  {0,-30} {1}' -f $a, $n) -ForegroundColor (@{ bad = 'Red'; warn = 'Yellow'; info = 'Cyan'; good = 'Green' }[(Get-ActionLevel $a)]) }
}
Write-Host "Reports: $((Resolve-Path $OutputPath).Path)" -ForegroundColor Cyan
if ($localOnly) { Write-Host 'Note: local server scan only. Use -ComputerName or -DiscoverADServers to assess more servers.' -ForegroundColor Yellow }

# ---- Offer to open the HTML report ------------------------------------------------------------------
$reportFile = Join-Path (Resolve-Path $OutputPath).Path 'Report.html'
$interactive = [Environment]::UserInteractive -and $Host.Name -ne 'ServerRemoteHost' -and
    -not ([Environment]::GetCommandLineArgs() | Where-Object { $_ -match '^-NonI' })
$open = $OpenReport.IsPresent
if (-not $open -and -not $NoPrompt -and -not $RMM -and $interactive) {
    $answer = Read-Host "`nOpen the HTML report now? [Y/n]"
    $open = $answer -eq '' -or $answer -match '^(y|yes|j|ja)$'
}
if ($open) {
    try { Invoke-Item -LiteralPath $reportFile -ErrorAction Stop }
    catch { Write-Warning "Could not open the report on this server (no browser or Server Core?). Copy it from: $reportFile" }
}

if ($RMM) {
    if (@($sorted | Where-Object Action -in 'INVESTIGATE', 'PATCH REQUIRED', 'ESCALATE').Count) { exit 2 }
    if (@($sorted | Where-Object Action -notin 'PATCHED', 'NOT EXPOSED').Count) { exit 1 }
    exit 0
}
#endregion
