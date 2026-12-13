# NemesIIS Scan: from 7.2 to 8.1.6

Version 7.2 by Thomas Friis is the base of 8.x. Everything in 7.2 is still there and still opt-in: `-Fast`, `-PreCheck`, `-SkipStale`, `-LiveReport`, `-DeepHunt`, `-Conservative`, `-FullExport`, `-ExportMissing` and `-CsvDelimiter`. This document is for anyone who knows or runs 7.2: what changed, what to watch for when upgrading, and what each 8.x version did.

For how to use the tool, see the main `README.md`.

## The short version

- 8.x checks all three December 2026 IIS flaws properly: NemesIIS (CVE-2026-142748), the IIS access bypass (CVE-2026-105519) and iis2bleed (CVE-2026-145705). In 7.2, iis2bleed was only an estimate and didn't count in the verdict.
- The report says which KB fixed each flaw, or which one is still needed.
- New configuration checks: Forms + access rules, machine keys, ViewState protection, LocalSystem app pools, HTTP/2 and HTTP/3.
- The threat hunt looks for more and raises fewer false alarms: log hits alone no longer give INVESTIGATE.
- New: `-UseSSL`, `-Port`, `-RemoteBatchTimeoutSec`, a `KQL` folder with Defender queries, and an optional GUI launcher.
- Use 8.1.6. Versions 8.1 to 8.1.3 fail on every server in Windows PowerShell 5.1, and 8.1.5 can give wrong results (see the version list).

## Before you upgrade from 7.2

These change what you get from the same command, so check them if you compare results or use the output in automation.

- **More servers can show PATCH REQUIRED.** iis2bleed now counts for every server with IIS. An IIS server missing the 8 December Windows update was PATCHED in 7.2 and is PATCH REQUIRED in 8.x.
- **Fewer INVESTIGATE results.** A log-pattern hit alone, or a Defender detection unrelated to IIS, is now a lead (TRIAGE LEADS), not INVESTIGATE.
- **The default log pattern changed.** The 7.2 patterns (`%E2%80%A8|%E2%80%A9|WEB~[0-9]+\.CON`, and `%252e%252e|%255c` with `-DeepHunt`) had no published source and are gone. The built-in pattern looks for iis2bleed-style short-name requests. `-HuntPattern` now adds to it instead of replacing it.
- **`-DeepHunt` reads more events.** `-MaxEvents` is 20,000 by default (was 2,000) and applies to both hunts; the maximum is 100,000.
- **New columns in `Summary.csv`** (fixed-by per CVE, iis2bleed status, machine key, Forms + access rules, ViewState, LocalSystem pools, HTTP settings, more hunt counts). Existing columns keep their names, but scripts that read columns by position need checking.
- **`Missing-Updates.csv` has iis2bleed rows**, merged with the CVE-2026-105519 row when one Windows update fixes both. A new file, `AssessmentRequired.csv`, lists servers that couldn't be fully assessed.
- **`-RMM` exit codes:** an incomplete `-DeepHunt` now gives exit 1 without `-Conservative`, and a run with no results gives exit 1.
- **`-HttpSysMinUBR`** is now checked: values must be numbers, and build 26100 must be given as `'26100-Server'` or `'26100-Client'`.
- **The report folder name** includes seconds, so two runs in the same minute no longer share a folder.
- **Reports from the GUI launcher** go to `Documents\NemesIIS-Scan-Reports` by default, not the current folder.

## New and changed parameters

| Parameter | 7.2 | 8.1.6 |
|---|---|---|
| `-UseSSL` | not available | WinRM over HTTPS (port 5986) |
| `-Port` | not available | WinRM port, when it isn't the default |
| `-RemoteBatchTimeoutSec` | not available | Deadline for all remote servers; 0 (default) = automatic, at least 1 hour |
| `-HuntPattern` | default pattern shown above | empty; adds to the built-in iis2bleed-style pattern |
| `-MaxEvents` | 2,000, `-DeepHunt` only | 20,000, both hunts |
| `-HttpSysMinUBR` | build to UBR, not checked | checked; `26100-Server` / `26100-Client` |

No parameters were removed.

## Everything that changed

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

## Version by version

| Version | What changed |
|---|---|
| 8.0 | Merge of 7.2 and 3.4: iis2bleed in the default verdict, "fixed by KB" per CVE, static machine keys, stronger quick hunt (Defender, `w3wp.exe` child processes, IIS modules), built-in iis2bleed log pattern, log hits become leads. |
| 8.0.1 | Review fixes: `-RMM -DeepHunt` exit code, hunt columns with `-ThreatHunt`, web files in every virtual directory, invalid `-HuntPattern` stops the run, faster Defender lookup, each web.config read once, `-Fast` skips needless KB lookups. |
| 8.0.2 | A Windows fix shown by the OS build counts as active despite unrelated pending reboots; merged Missing-Updates rows; clearer headline; faster process-event filtering. |
| 8.1 | Configuration checks (Forms + access rules, ViewState, machine key fingerprints, encrypted keys, LocalSystem pools, HTTP/2 and HTTP/3), IIS modules judged by signature, changed files during update installs kept apart, new hunt leads, "How to validate" guide, Defender section and `KQL` folder. **Fails in PowerShell 5.1, do not use.** |
| 8.1.1 | Recommends a second hunt with 30 days and prints the command. **Same 5.1 failure as 8.1.** |
| 8.1.2 | `-DeepHunt` uses the same rules as the quick hunt; `-MaxEvents` 20,000 for both. **Same 5.1 failure as 8.1.** |
| 8.1.3 | Scan errors show the script line. **Same 5.1 failure as 8.1.** |
| 8.1.4 | Fixes the 5.1 failure ("Argument types do not match"); script errors are no longer labelled as connection problems. |
| 8.1.5 | `-UseSSL`, `-Port`, remote deadline, `AssessmentRequired.csv`, safer handling of unreadable files and hotpatches. **Also changes that gave wrong results** (false REBOOT REQUIRED and PATCH REQUIRED, VERIFY BASELINE by default, iis2bleed on servers without IIS, slower `-Fast`). |
| 8.1.6 | Keeps the good parts of 8.1.5 and reverts the rest; iis2bleed workaround detection; other HTTP.sys services named on servers without IIS; automatic remote deadline. |
| Launcher 1.0 | Optional `Start-NemesIISScan.ps1`: presets, explained options, exact command, test connection, OU picker. |

Every version is kept, with its own README, in the `Versions` folder.

## Not changed since 7.2

- `PATCHED - VERIFY BASELINE` only with `-Conservative`.
- `-Fast` skips the slow Windows feature query on all servers.
- The install time is the earliest exact record.
- A newer .NET update counts for the restart check.
- Requirements: Windows PowerShell 5.1, local administrator on the targets, WinRM, and the RSAT AD module for AD discovery and wildcards.

## Credits

Version 7.x by Thomas Friis. Versions 3.x and 8.x by Peter Schmidt ([msdigest.net](https://msdigest.net)).
