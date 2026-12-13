# NemesIIS Scan launcher (Start-NemesIISScan.ps1)

`Start-NemesIISScan.ps1` is an optional window for running [NemesIIS Scan](README.md). You pick the options, see the exact command, and start the scan. The launcher doesn't scan anything itself: it starts `Invoke-NemesIISScan.ps1` in a new PowerShell window with the command it shows. Everything the launcher does, the command line can do too, so RMM, scheduled tasks and Server Core keep using the script directly.

Version 1.0, for NemesIIS Scan 8.1.6. It also works with older versions of the scan script; options a version doesn't have are greyed out.

![NemesIIS Scan launcher](launcher-preview.png)

*Mockup of the launcher with sample data (preset "All servers (AD)"). The real window uses standard Windows controls and scrolls when it's smaller than the screen.*

## The short version

1. Put `Start-NemesIISScan.ps1` in the same folder as `Invoke-NemesIISScan.ps1`.
2. Open Windows PowerShell 5.1 as administrator and run `.\Start-NemesIISScan.ps1`.
3. Pick a preset, adjust the options, check the command at the bottom, and click **Start scan**.

## Requirements

| Requirement | Why |
|---|---|
| Windows PowerShell 5.1 with a desktop | The window uses WPF. Not for Server Core; run it from an admin workstation or jump host. |
| Run as administrator | Needed to scan the local server. Remote servers use the rights of your account (or the credentials you give) on those servers. |
| RSAT Active Directory module | Only for AD discovery, server names with `*` or `?`, and the OU picker. |
| `Invoke-NemesIISScan.ps1` | In the same folder, or give its path with `-ScanScript`. |

## Starting it

```powershell
# From the folder with both scripts, in Windows PowerShell 5.1 as administrator
.\Start-NemesIISScan.ps1

# Scan script elsewhere, or reports in another folder
.\Start-NemesIISScan.ps1 -ScanScript 'D:\Tools\NemesIIS-Scan\Invoke-NemesIISScan.ps1' -ReportsRoot 'D:\Reports\NemesIIS'
```

- **Not running as administrator:** the launcher asks whether to restart itself elevated. Choose No to continue; scans of remote servers still work.
- **Downloaded from GitHub:** Windows may block both scripts. Unblock them once with `Get-ChildItem *.ps1 | Unblock-File`, or allow them under your execution policy.
- **Started from the ISE or another host:** the launcher reopens itself in a normal PowerShell window, which WPF needs.

## The window

### Preset

| Preset | What it sets |
|---|---|
| Quick local check | This server only, no hunt, no exports |
| All servers (AD) | AD discovery, skip stale computers, Fast, WinRM pre-check, 32 servers in parallel, quick hunt, missing-updates list, live report |
| Patch list for the update team | AD discovery (unless you chose names), Fast, pre-check, missing-updates list including servers that only need a restart, CSV with semicolons |
| Incident triage | Server names (type them in), deep hunt over 30 days, 8 servers in parallel, live report, pre-check |

A preset only fills in the options; you can change anything afterwards.

### Targets

- **This server only**, **Server names** or **All Windows servers in AD**.
- Server names can be separated by commas, spaces or new lines. Names with `*` or `?` (for example `web*`) are looked up in AD.
- **Browse** next to the OU field lists the OUs in AD, with a filter. Leave the field empty for the whole domain.
- **Skip AD computers with no logon for N days** leaves out old computer accounts.
- **Use other credentials:** the scan window asks for them when it starts. They're never saved.

### Speed and connection

- **Fast:** same verdicts for exposed servers, a lighter scan of the rest.
- **Pre-check WinRM port first:** servers without an open WinRM port are reported at once as CHECK MANUALLY instead of waiting for a timeout.
- **WinRM over HTTPS** and **Port:** for WinRM on 5986 or another port. HTTPS needs certificates that match the server names.
- **Parallel servers:** 16 by default; 8 to 12 is recommended with the deep hunt.

### Threat hunt

- **Off**, **Quick** (`-ThreatHunt`) or **Deep** (`-DeepHunt`, with hashes, time correlation and a coverage table).
- **Days back:** 14 by default. The launcher recommends 30, because iis2bleed was reported to Microsoft on 21 November and CVE-2026-105519 was exploited before its fix.
- **Own log pattern:** an optional regular expression added to the built-in one. It's checked before the scan starts.

A clean hunt is not proof that a server wasn't compromised; see the main README.

### Exports and report

- **Missing-updates list** (`Missing-Updates.csv`), optionally including servers that only need a restart, for all servers or only exposed ones.
- **Full export** (every field as CSV), **Live report** while scanning, and **Conservative** (`PATCHED - VERIFY BASELINE` until you have validated the fix tables).
- **CSV separator:** choose `;` for Excel with Danish (or other non-English) regional settings.
- **Report opens with:** the first filter in the report (IIS, Exposed, Unknown or All).
- **Open the report when done**, or never ask.
- **Reports folder:** each scan gets its own subfolder (`NemesIIS-Scan-<date-time>`).

### Bottom of the window

| Button | What it does |
|---|---|
| Test connection | Checks the WinRM port on the selected servers, without scanning. Shows how many answered and lists those that didn't. It doesn't test rights or Kerberos; the scan does that. |
| Copy command | Copies the command shown, for a ticket, a runbook or to run by hand. |
| Save as .ps1 | Saves the command as a small script. It creates a new report folder each time it runs, so it can be used in a scheduled task. |
| Open last report | Opens the report of the last scan started from the launcher, or the newest one in the reports folder. |
| Start scan | Starts the scan in a new PowerShell window, where you follow the progress. The launcher shows when the scan has finished. |

Errors (in red) block the start until they're fixed: for example a missing server name, a number out of range, a missing AD module or an invalid log pattern. Warnings (in yellow) don't block: a hunt shorter than 30 days, too many parallel servers with the deep hunt, or HTTPS certificates.

## Where things are saved

| What | Where |
|---|---|
| Reports | `Documents\NemesIIS-Scan-Reports` by default (change it in the window or with `-ReportsRoot`). Kept out of the script folder, so report data with real server names doesn't end up in a repository. |
| Launcher settings | `%APPDATA%\NemesIIS-Scan\launcher.json` on the computer you run it on. Includes the options, and server names and OU if you entered them. Delete the file to start fresh. |
| Credentials | Never saved. |

## Scheduled tasks

1. Set up the scan in the launcher and click **Save as .ps1**.
2. Create a scheduled task that runs `powershell.exe -NoProfile -ExecutionPolicy Bypass -File "<saved script>.ps1"` with highest privileges.
3. Run the task as an account that is local administrator on the target servers, and remove `-Credential $cred` from the saved script: a scheduled task can't answer a credential prompt.

## Troubleshooting

| Problem | What to do |
|---|---|
| Nothing happens, or an error about WPF or STA | Run it from Windows PowerShell 5.1 (`powershell.exe`), not PowerShell 7 or Server Core. |
| "Invoke-NemesIISScan.ps1 was not found" | Put both scripts in the same folder, or use `-ScanScript`. |
| Browse and AD options are greyed out or give an error | Install the RSAT Active Directory module (`Install-WindowsFeature RSAT-AD-PowerShell` on a server, or RSAT on Windows 11). |
| An option is greyed out | The scan script next to the launcher is an older version without that option; the tooltip says which version. |
| Test connection says servers don't answer | Check DNS, the firewall and WinRM on those servers (`Enable-PSRemoting`), or use HTTPS or the right port. |
| The scan window closes or shows an error | The scan window stays open after the scan, so read the error there. A script error shows the script line; report it with that line. |
| "Open last report" finds nothing | The scan hasn't written its report yet, or it was started outside the launcher with another output folder. |

## Author

**Peter Schmidt**, [msdigest.net](https://msdigest.net)
