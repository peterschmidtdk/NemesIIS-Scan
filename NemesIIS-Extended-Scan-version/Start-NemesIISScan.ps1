#Requires -Version 5.1
<#
.SYNOPSIS
    NemesIIS Scan launcher - a window to choose the scan options, see the exact command and start it.

.DESCRIPTION
    Start-NemesIISScan.ps1 is an optional GUI for Invoke-NemesIISScan.ps1 (same folder). It does not scan anything
    itself: it builds the command line, shows it, and starts the scan script in a new PowerShell window. The scan
    script keeps working on its own (RMM, scheduled tasks, Server Core); the launcher only needs a desktop.

    - Presets for common runs, every option explained in the window.
    - The command field shows exactly what will run; copy it or save it as a .ps1 for a scheduled task.
    - Checks before starting: names, numbers, your -HuntPattern regex, AD module for AD discovery and wildcards.
    - Test connection: WinRM port check of the selected servers, without scanning.
    - OU picker for -SearchBase (needs the RSAT Active Directory module).
    - Options the scan script does not support (older versions) are greyed out.
    - Reports go to Documents\NemesIIS-Scan-Reports by default, so customer data does not end up in the script or
      repository folder.
    - The last settings are kept in %APPDATA%\NemesIIS-Scan\launcher.json on this computer. Credentials are never saved.

.PARAMETER ScanScript
    Path to Invoke-NemesIISScan.ps1. Default: the copy next to this launcher.

.PARAMETER ReportsRoot
    Folder for the report folders. Default: Documents\NemesIIS-Scan-Reports.

.EXAMPLE
    .\Start-NemesIISScan.ps1

.NOTES
    Author : Peter Schmidt
    Version: 1.0 (2026-12-13) - for NemesIIS Scan 8.1.6 (works with older versions; unsupported options are disabled)
    Needs  : Windows PowerShell 5.1 with a desktop (WPF). Run as administrator to scan the local server.
#>
[CmdletBinding()]
param(
    [string]$ScanScript = (Join-Path $PSScriptRoot 'Invoke-NemesIISScan.ps1'),
    [string]$ReportsRoot = (Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'NemesIIS-Scan-Reports')
)

$ErrorActionPreference = 'Stop'
$LauncherVersion = '1.0'

# ---- WPF needs a single-threaded apartment; Windows PowerShell 5.1 consoles are STA, the ISE and some hosts are not ----
if ([Threading.Thread]::CurrentThread.ApartmentState -ne 'STA') {
    Start-Process -FilePath 'powershell.exe' -ArgumentList @('-NoProfile', '-STA', '-File', "`"$PSCommandPath`"")
    return
}

Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase

function Show-Message([string]$Text, [string]$Icon = 'Information', [string]$Buttons = 'OK') {
    [System.Windows.MessageBox]::Show($Text, 'NemesIIS Scan launcher', $Buttons, $Icon)
}

# ---- The scan script must be there ----------------------------------------------------------------------------------
if (-not (Test-Path -LiteralPath $ScanScript)) {
    [void](Show-Message "Invoke-NemesIISScan.ps1 was not found:`n$ScanScript`n`nPut the launcher in the same folder as the scan script, or use -ScanScript." 'Error')
    return
}
$ScanScript = (Resolve-Path -LiteralPath $ScanScript).Path
$scanText = Get-Content -LiteralPath $ScanScript -Raw
$scanVersion = if ($scanText -match "ScriptVersion\s*=\s*'([^']+)'") { $Matches[1] } else { 'unknown' }
# Which parameters does this version of the scan script have? Options it lacks are disabled in the window.
$scanParams = @()
try { $scanParams = @((Get-Command -Name $ScanScript -ErrorAction Stop).Parameters.Keys) } catch { }
if (-not $scanParams.Count) { $scanParams = @([regex]::Matches($scanText, '\[(?:switch|string|int|string\[\]|hashtable|pscredential)\]\$(\w+)') | ForEach-Object { $_.Groups[1].Value }) }
function Test-ScanParam([string]$Name) { $scanParams -contains $Name }

# ---- Administrator? Needed to scan the local server (remote servers use the account's rights there) ------------------
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    $ans = Show-Message "The launcher is not running as administrator.`n`nScanning this server needs administrator rights. Restart the launcher as administrator?`n`n(No = continue; remote scans use the rights of your account on the target servers.)" 'Question' 'YesNo'
    if ("$ans" -eq 'Yes') {
        try {
            Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList @('-NoProfile', '-STA', '-File', "`"$PSCommandPath`"", '-ScanScript', "`"$ScanScript`"", '-ReportsRoot', "`"$ReportsRoot`"")
            return
        }
        catch { [void](Show-Message 'Restart as administrator was cancelled. Continuing without administrator rights.' 'Warning') }
    }
}

$hasAD = [bool](Get-Module -ListAvailable -Name ActiveDirectory)

# =====================================================================================================================
# Window layout
# =====================================================================================================================
[xml]$xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="NemesIIS Scan launcher" Width="760" Height="860" MinWidth="640" MinHeight="600"
        WindowStartupLocation="CenterScreen" FontFamily="Segoe UI" FontSize="12">
  <Window.Resources>
    <Style TargetType="GroupBox"><Setter Property="Margin" Value="0,0,0,8"/><Setter Property="Padding" Value="8,6"/></Style>
    <Style TargetType="CheckBox"><Setter Property="Margin" Value="0,3,14,3"/><Setter Property="VerticalAlignment" Value="Center"/></Style>
    <Style TargetType="RadioButton"><Setter Property="Margin" Value="0,3,14,3"/><Setter Property="VerticalAlignment" Value="Center"/></Style>
    <Style TargetType="TextBox"><Setter Property="Margin" Value="0,2,6,2"/><Setter Property="Padding" Value="3,2"/><Setter Property="VerticalContentAlignment" Value="Center"/></Style>
    <Style TargetType="Button"><Setter Property="Margin" Value="0,2,6,2"/><Setter Property="Padding" Value="10,3"/></Style>
    <Style TargetType="TextBlock" x:Key="Hint"><Setter Property="Foreground" Value="#666666"/><Setter Property="TextWrapping" Value="Wrap"/><Setter Property="Margin" Value="0,1,0,3"/></Style>
  </Window.Resources>
  <DockPanel Margin="10">
    <StackPanel DockPanel.Dock="Top" Margin="0,0,0,8">
      <TextBlock x:Name="lblTitle" FontSize="16" FontWeight="SemiBold" Text="NemesIIS Scan launcher"/>
      <TextBlock x:Name="lblScript" Style="{StaticResource Hint}"/>
    </StackPanel>
    <StackPanel DockPanel.Dock="Bottom">
      <TextBlock Text="Command that will run" FontWeight="SemiBold" Margin="0,4,0,2"/>
      <TextBox x:Name="txtCommand" IsReadOnly="True" TextWrapping="Wrap" FontFamily="Consolas" Height="70" VerticalScrollBarVisibility="Auto" Margin="0"/>
      <TextBlock x:Name="lblErrors" Foreground="#B00020" TextWrapping="Wrap" Margin="0,4,0,0"/>
      <TextBlock x:Name="lblWarnings" Foreground="#8A5A00" TextWrapping="Wrap" Margin="0,2,0,0"/>
      <DockPanel Margin="0,6,0,0">
        <TextBlock x:Name="lblStatus" DockPanel.Dock="Left" VerticalAlignment="Center" Style="{StaticResource Hint}"/>
        <StackPanel Orientation="Horizontal" HorizontalAlignment="Right">
          <Button x:Name="btnTest" Content="Test connection"/>
          <Button x:Name="btnCopy" Content="Copy command"/>
          <Button x:Name="btnSave" Content="Save as .ps1"/>
          <Button x:Name="btnOpenReport" Content="Open last report"/>
          <Button x:Name="btnStart" Content="Start scan" FontWeight="SemiBold" Margin="0,2,0,2"/>
        </StackPanel>
      </DockPanel>
    </StackPanel>
    <ScrollViewer VerticalScrollBarVisibility="Auto">
      <StackPanel Margin="0,0,6,0">
        <GroupBox Header="Preset">
          <StackPanel>
            <WrapPanel>
              <Button x:Name="btnPresetLocal" Content="Quick local check"/>
              <Button x:Name="btnPresetAD" Content="All servers (AD)"/>
              <Button x:Name="btnPresetPatch" Content="Patch list for the update team"/>
              <Button x:Name="btnPresetIncident" Content="Incident triage"/>
            </WrapPanel>
            <TextBlock Style="{StaticResource Hint}" Text="A preset fills in the options below; you can change everything afterwards."/>
          </StackPanel>
        </GroupBox>

        <GroupBox Header="Targets">
          <StackPanel>
            <WrapPanel>
              <RadioButton x:Name="rbLocal" GroupName="tgt" Content="This server only" IsChecked="True"/>
              <RadioButton x:Name="rbList" GroupName="tgt" Content="Server names"/>
              <RadioButton x:Name="rbAD" GroupName="tgt" Content="All Windows servers in AD"/>
            </WrapPanel>
            <TextBlock Text="Server names (comma, space or one per line; * and ? are looked up in AD, for example web*)" Style="{StaticResource Hint}"/>
            <TextBox x:Name="txtComputers" Height="46" TextWrapping="Wrap" AcceptsReturn="True" VerticalScrollBarVisibility="Auto"/>
            <TextBlock Text="AD: limit to an OU (empty = whole domain)" Style="{StaticResource Hint}"/>
            <DockPanel>
              <Button x:Name="btnBrowseOU" DockPanel.Dock="Right" Content="Browse..." Margin="0,2,0,2"/>
              <TextBox x:Name="txtSearchBase"/>
            </DockPanel>
            <WrapPanel>
              <CheckBox x:Name="chkSkipStale" Content="Skip AD computers with no logon for"/>
              <TextBox x:Name="txtStaleDays" Width="40" Text="60"/>
              <TextBlock Text="days" VerticalAlignment="Center" Margin="0,0,14,0"/>
              <CheckBox x:Name="chkCredential" Content="Use other credentials (asked when the scan starts, never saved)"/>
            </WrapPanel>
          </StackPanel>
        </GroupBox>

        <GroupBox Header="Speed and connection">
          <StackPanel>
            <WrapPanel>
              <CheckBox x:Name="chkFast" Content="Fast (same verdicts for exposed servers, lighter scan of the rest)"/>
              <CheckBox x:Name="chkPreCheck" Content="Pre-check WinRM port first"/>
            </WrapPanel>
            <WrapPanel>
              <CheckBox x:Name="chkUseSSL" Content="WinRM over HTTPS"/>
              <TextBlock Text="Port" VerticalAlignment="Center" Margin="0,0,4,0"/>
              <TextBox x:Name="txtPort" Width="55" ToolTip="Empty = 5985, or 5986 with HTTPS"/>
              <TextBlock Text="Parallel servers" VerticalAlignment="Center" Margin="10,0,4,0"/>
              <TextBox x:Name="txtThrottle" Width="40" Text="16"/>
            </WrapPanel>
            <TextBlock Style="{StaticResource Hint}" Text="Pre-check marks servers without an open WinRM port as CHECK MANUALLY at once instead of waiting for a timeout. HTTPS needs certificates that match the server names."/>
          </StackPanel>
        </GroupBox>

        <GroupBox Header="Threat hunt">
          <StackPanel>
            <WrapPanel>
              <RadioButton x:Name="rbHuntOff" GroupName="hunt" Content="Off" IsChecked="True"/>
              <RadioButton x:Name="rbHuntQuick" GroupName="hunt" Content="Quick (-ThreatHunt)"/>
              <RadioButton x:Name="rbHuntDeep" GroupName="hunt" Content="Deep (-DeepHunt: hashes, correlation, coverage)"/>
            </WrapPanel>
            <WrapPanel>
              <TextBlock Text="Days back" VerticalAlignment="Center" Margin="0,0,4,0"/>
              <TextBox x:Name="txtHuntDays" Width="40" Text="14"/>
              <TextBlock Text="Own log pattern (regex, optional)" VerticalAlignment="Center" Margin="10,0,4,0"/>
              <TextBox x:Name="txtHuntPattern" Width="250"/>
            </WrapPanel>
            <TextBlock Style="{StaticResource Hint}" Text="The hunt looks for traces of an attack (Defender detections, shells started by IIS, unknown modules, changed files). A clean result is not proof that a server was not compromised."/>
          </StackPanel>
        </GroupBox>

        <GroupBox Header="Exports and report">
          <StackPanel>
            <WrapPanel>
              <CheckBox x:Name="chkExportMissing" Content="Missing-updates list"/>
              <CheckBox x:Name="chkIncludeRestart" Content="include servers that only need a restart"/>
              <TextBlock Text="Scope" VerticalAlignment="Center" Margin="0,0,4,0"/>
              <ComboBox x:Name="cmbMissingScope" Width="85" SelectedIndex="0"><ComboBoxItem Content="All"/><ComboBoxItem Content="Exposed"/></ComboBox>
            </WrapPanel>
            <WrapPanel>
              <CheckBox x:Name="chkFullExport" Content="Full export (every field as CSV)"/>
              <CheckBox x:Name="chkLiveReport" Content="Live report while scanning"/>
              <CheckBox x:Name="chkConservative" Content="Conservative (PATCHED - VERIFY BASELINE)"/>
            </WrapPanel>
            <WrapPanel>
              <TextBlock Text="CSV separator" VerticalAlignment="Center" Margin="0,0,4,0"/>
              <ComboBox x:Name="cmbDelimiter" Width="110" SelectedIndex="0" Margin="0,2,14,2"><ComboBoxItem Content=", (comma)"/><ComboBoxItem Content="; (Excel, Danish)"/></ComboBox>
              <TextBlock Text="Report opens with" VerticalAlignment="Center" Margin="0,0,4,0"/>
              <ComboBox x:Name="cmbView" Width="90" SelectedIndex="0" Margin="0,2,14,2"><ComboBoxItem Content="IIS"/><ComboBoxItem Content="Exposed"/><ComboBoxItem Content="Unknown"/><ComboBoxItem Content="All"/></ComboBox>
              <CheckBox x:Name="chkOpenReport" Content="Open the report when done" IsChecked="True"/>
            </WrapPanel>
            <TextBlock Text="Reports folder (a new subfolder per scan)" Style="{StaticResource Hint}"/>
            <TextBox x:Name="txtReportsRoot"/>
          </StackPanel>
        </GroupBox>
      </StackPanel>
    </ScrollViewer>
  </DockPanel>
</Window>
'@

$window = [Windows.Markup.XamlReader]::Load((New-Object System.Xml.XmlNodeReader $xaml))
$ui = @{}
foreach ($n in @($xaml.SelectNodes('//*[@*[local-name()="Name"]]') | ForEach-Object { $_.GetAttribute('Name', 'http://schemas.microsoft.com/winfx/2006/xaml') })) {
    if ($n) { $ui[$n] = $window.FindName($n) }
}
$ui.lblTitle.Text = "NemesIIS Scan launcher $LauncherVersion"
$ui.lblScript.Text = "Scan script: $ScanScript (version $scanVersion)$(if (-not $isAdmin) { '  -  not running as administrator' })"
$ui.txtReportsRoot.Text = $ReportsRoot

# ---- Options the scan script version does not support: greyed out -------------------------------------------------
$paramOf = @{ chkSkipStale = 'SkipStale'; txtStaleDays = 'StaleDays'; chkFast = 'Fast'; chkPreCheck = 'PreCheck'; chkUseSSL = 'UseSSL'
              txtPort = 'Port'; rbHuntDeep = 'DeepHunt'; chkExportMissing = 'ExportMissing'; chkIncludeRestart = 'IncludeRestartNeeded'
              cmbMissingScope = 'MissingScope'; chkFullExport = 'FullExport'; chkLiveReport = 'LiveReport'; chkConservative = 'Conservative'
              cmbDelimiter = 'CsvDelimiter'; cmbView = 'ReportView' }
foreach ($k in $paramOf.Keys) {
    if (-not (Test-ScanParam $paramOf[$k])) { $ui[$k].IsEnabled = $false; $ui[$k].ToolTip = "Not supported by scan script version $scanVersion" }
}

# =====================================================================================================================
# Settings (this computer only; credentials are never saved)
# =====================================================================================================================
$settingsDir = Join-Path $env:APPDATA 'NemesIIS-Scan'
$settingsFile = Join-Path $settingsDir 'launcher.json'
$saveKeys = 'rbLocal', 'rbList', 'rbAD', 'txtComputers', 'txtSearchBase', 'chkSkipStale', 'txtStaleDays', 'chkCredential', 'chkFast', 'chkPreCheck',
            'chkUseSSL', 'txtPort', 'txtThrottle', 'rbHuntOff', 'rbHuntQuick', 'rbHuntDeep', 'txtHuntDays', 'txtHuntPattern', 'chkExportMissing',
            'chkIncludeRestart', 'cmbMissingScope', 'chkFullExport', 'chkLiveReport', 'chkConservative', 'cmbDelimiter', 'cmbView', 'chkOpenReport', 'txtReportsRoot'

function Save-Settings {
    $o = [ordered]@{}
    foreach ($k in $saveKeys) {
        $c = $ui[$k]
        $o[$k] = if ($c -is [System.Windows.Controls.TextBox]) { $c.Text } elseif ($c -is [System.Windows.Controls.ComboBox]) { $c.SelectedIndex } else { [bool]$c.IsChecked }
    }
    try {
        if (-not (Test-Path -LiteralPath $settingsDir)) { [void](New-Item -ItemType Directory -Path $settingsDir) }
        $o | ConvertTo-Json | Set-Content -LiteralPath $settingsFile -Encoding UTF8
    }
    catch { }   # settings are a convenience; never block a scan on them
}

function Restore-Settings {
    if (-not (Test-Path -LiteralPath $settingsFile)) { return }
    try {
        $o = Get-Content -LiteralPath $settingsFile -Raw | ConvertFrom-Json
        foreach ($k in $saveKeys) {
            $v = $o.$k
            if ($null -eq $v -or -not $ui[$k].IsEnabled) { continue }
            $c = $ui[$k]
            if ($c -is [System.Windows.Controls.TextBox]) { $c.Text = "$v" }
            elseif ($c -is [System.Windows.Controls.ComboBox]) { $c.SelectedIndex = [int]$v }
            else { $c.IsChecked = [bool]$v }
        }
    }
    catch { }
}

# =====================================================================================================================
# Command building and checks
# =====================================================================================================================
function ConvertTo-Quoted([string]$s) { "'" + ($s -replace "'", "''") + "'" }

function Get-Names {
    @($ui.txtComputers.Text -split '[\s,;]+' | Where-Object { $_ } | Select-Object -Unique)
}

function Get-IntOrNull([string]$s) { $v = 0; if ([int]::TryParse($s.Trim(), [ref]$v)) { $v } else { $null } }

function Get-ScanCommand {
    # Returns @{ Text; Args; Errors; Warnings; OutputPath }. Text is what the user sees and copies; Args is the same as
    # a parameter list for the new PowerShell window.
    param([switch]$NewOutputPath)
    $errs = New-Object System.Collections.Generic.List[string]
    $warn = New-Object System.Collections.Generic.List[string]
    $parts = New-Object System.Collections.Generic.List[string]

    # Targets
    $names = Get-Names
    if ($ui.rbList.IsChecked) {
        if (-not $names.Count) { $errs.Add('Enter at least one server name, or choose "This server only".') }
        else {
            $parts.Add('-ComputerName ' + (@($names | ForEach-Object { ConvertTo-Quoted $_ }) -join ', '))
            if (@($names | Where-Object { $_ -match '[*?]' }).Count -and -not $hasAD) { $errs.Add('Names with * or ? are looked up in AD, but the RSAT Active Directory module is not installed.') }
        }
    }
    elseif ($ui.rbAD.IsChecked) {
        $parts.Add('-DiscoverADServers')
        if (-not $hasAD) { $errs.Add('AD discovery needs the RSAT Active Directory module (Install-WindowsFeature RSAT-AD-PowerShell, or RSAT on Windows 11).') }
    }
    if (($ui.rbAD.IsChecked -or ($ui.rbList.IsChecked -and @($names | Where-Object { $_ -match '[*?]' }).Count)) -and $ui.txtSearchBase.Text.Trim()) {
        $parts.Add('-SearchBase ' + (ConvertTo-Quoted $ui.txtSearchBase.Text.Trim()))
    }
    if ($ui.chkSkipStale.IsChecked -and -not $ui.rbLocal.IsChecked -and $ui.chkSkipStale.IsEnabled) {
        $parts.Add('-SkipStale')
        $sd = Get-IntOrNull $ui.txtStaleDays.Text
        if ($null -eq $sd -or $sd -lt 1) { $errs.Add('Stale days must be a whole number of 1 or more.') } elseif ($sd -ne 60) { $parts.Add("-StaleDays $sd") }
    }

    # Speed and connection
    $remote = -not $ui.rbLocal.IsChecked
    if ($ui.chkFast.IsChecked -and $ui.chkFast.IsEnabled) { $parts.Add('-Fast') }
    if ($ui.chkPreCheck.IsChecked -and $ui.chkPreCheck.IsEnabled -and $remote) { $parts.Add('-PreCheck') }
    if ($ui.chkUseSSL.IsChecked -and $ui.chkUseSSL.IsEnabled -and $remote) { $parts.Add('-UseSSL'); $warn.Add('HTTPS: the server names must match the WinRM certificates on the servers.') }
    if ($ui.txtPort.Text.Trim() -and $ui.txtPort.IsEnabled -and $remote) {
        $p = Get-IntOrNull $ui.txtPort.Text
        if ($null -eq $p -or $p -lt 1 -or $p -gt 65535) { $errs.Add('Port must be a number from 1 to 65535.') } else { $parts.Add("-Port $p") }
    }
    $th = Get-IntOrNull $ui.txtThrottle.Text
    if ($null -eq $th -or $th -lt 1 -or $th -gt 64) { $errs.Add('Parallel servers must be a number from 1 to 64.') }
    elseif ($th -ne 16 -and $remote) { $parts.Add("-ThrottleLimit $th") }

    # Threat hunt
    if (-not $ui.rbHuntOff.IsChecked) {
        $parts.Add($(if ($ui.rbHuntDeep.IsChecked) { '-DeepHunt' } else { '-ThreatHunt' }))
        $hd = Get-IntOrNull $ui.txtHuntDays.Text
        if ($null -eq $hd -or $hd -lt 1 -or $hd -gt 90) { $errs.Add('Days back must be a number from 1 to 90.') }
        else {
            if ($hd -ne 14) { $parts.Add("-HuntDays $hd") }
            if ($hd -lt 30) { $warn.Add("The hunt looks back $hd days (to $((Get-Date).AddDays(-$hd).ToString('yyyy-MM-dd'))). iis2bleed was reported on 21 November and CVE-2026-105519 was exploited before its fix: 30 days is recommended, at least for servers reachable from the internet.") }
        }
        $pat = $ui.txtHuntPattern.Text
        if ($pat.Trim()) {
            try { [void][regex]::new($pat); $parts.Add('-HuntPattern ' + (ConvertTo-Quoted $pat)) } catch { $errs.Add("Own log pattern is not a valid regular expression: $($_.Exception.Message)") }
        }
        if ($ui.rbHuntDeep.IsChecked -and $th -and $th -gt 12 -and $remote) { $warn.Add('Deep hunt: 8 to 12 parallel servers is recommended; more can overload the servers and this computer.') }
    }

    # Exports and report
    if ($ui.chkExportMissing.IsChecked -and $ui.chkExportMissing.IsEnabled) {
        $parts.Add('-ExportMissing')
        if ($ui.chkIncludeRestart.IsChecked -and $ui.chkIncludeRestart.IsEnabled) { $parts.Add('-IncludeRestartNeeded') }
        if ($ui.cmbMissingScope.SelectedIndex -eq 1 -and $ui.cmbMissingScope.IsEnabled) { $parts.Add("-MissingScope 'Exposed'") }
    }
    if ($ui.chkFullExport.IsChecked -and $ui.chkFullExport.IsEnabled) { $parts.Add('-FullExport') }
    if ($ui.chkLiveReport.IsChecked -and $ui.chkLiveReport.IsEnabled) { $parts.Add('-LiveReport') }
    if ($ui.chkConservative.IsChecked -and $ui.chkConservative.IsEnabled) { $parts.Add('-Conservative') }
    if ($ui.cmbDelimiter.SelectedIndex -eq 1 -and $ui.cmbDelimiter.IsEnabled) { $parts.Add("-CsvDelimiter ';'") }
    $views = 'IIS', 'Exposed', 'Unknown', 'All'
    if ($ui.cmbView.SelectedIndex -gt 0 -and $ui.cmbView.IsEnabled) { $parts.Add("-ReportView '$($views[$ui.cmbView.SelectedIndex])'") }
    $parts.Add($(if ($ui.chkOpenReport.IsChecked) { '-OpenReport' } else { '-NoPrompt' }))

    # Output folder: a new, predictable subfolder, so the launcher can find the report afterwards
    $root = $ui.txtReportsRoot.Text.Trim()
    if (-not $root) { $errs.Add('Choose a reports folder.') }
    $stamp = if ($NewOutputPath -or -not $script:previewStamp) { (Get-Date).ToString('yyyyMMdd-HHmmss') } else { $script:previewStamp }
    $script:previewStamp = $stamp
    $out = if ($root) { Join-Path $root "NemesIIS-Scan-$stamp" } else { '' }
    if ($out) { $parts.Add('-OutputPath ' + (ConvertTo-Quoted $out)) }

    if ($ui.chkCredential.IsChecked) { $parts.Add('-Credential $cred') }
    if ($ui.chkCredential.IsChecked -and $ui.rbLocal.IsChecked) { $warn.Add('Other credentials are only used for remote servers; the local scan runs as you.') }

    $cmdLine = '& ' + (ConvertTo-Quoted $ScanScript) + ' ' + ($parts -join ' ')
    $text = if ($ui.chkCredential.IsChecked) { '$cred = Get-Credential; ' + $cmdLine } else { $cmdLine }
    @{ Text = $text; Errors = $errs; Warnings = $warn; OutputPath = $out }
}

function Update-Command {
    if ($script:suspendUpdate) { return }
    $c = Get-ScanCommand
    $ui.txtCommand.Text = $c.Text
    $ui.lblErrors.Text = ($c.Errors -join "`n")
    $ui.lblWarnings.Text = ($c.Warnings -join "`n")
    $ui.btnStart.IsEnabled = -not $c.Errors.Count
    $ui.btnSave.IsEnabled = -not $c.Errors.Count
    # Field availability follows the target choice
    $ui.txtComputers.IsEnabled = [bool]$ui.rbList.IsChecked
    $ui.txtSearchBase.IsEnabled = -not $ui.rbLocal.IsChecked
    $ui.btnBrowseOU.IsEnabled = (-not $ui.rbLocal.IsChecked) -and $hasAD
    $ui.btnTest.IsEnabled = -not $ui.rbLocal.IsChecked
    $ui.txtHuntDays.IsEnabled = -not $ui.rbHuntOff.IsChecked
    $ui.txtHuntPattern.IsEnabled = -not $ui.rbHuntOff.IsChecked
}

# =====================================================================================================================
# Presets
# =====================================================================================================================
function Set-Preset([string]$Name) {
    $script:suspendUpdate = $true
    try {
        foreach ($k in 'chkFast', 'chkPreCheck', 'chkSkipStale', 'chkExportMissing', 'chkIncludeRestart', 'chkFullExport', 'chkLiveReport', 'chkConservative', 'chkUseSSL') { $ui[$k].IsChecked = $false }
        $ui.rbHuntOff.IsChecked = $true; $ui.txtHuntDays.Text = '14'; $ui.txtThrottle.Text = '16'; $ui.cmbDelimiter.SelectedIndex = 0; $ui.cmbView.SelectedIndex = 0
        switch ($Name) {
            'Local' { $ui.rbLocal.IsChecked = $true }
            'AD' {
                $ui.rbAD.IsChecked = $true; $ui.chkSkipStale.IsChecked = $true; $ui.chkFast.IsChecked = $true; $ui.chkPreCheck.IsChecked = $true
                $ui.txtThrottle.Text = '32'; $ui.rbHuntQuick.IsChecked = $true; $ui.chkExportMissing.IsChecked = $true; $ui.chkLiveReport.IsChecked = $true
            }
            'Patch' {
                if ($ui.rbLocal.IsChecked) { $ui.rbAD.IsChecked = $true }
                $ui.chkSkipStale.IsChecked = $true; $ui.chkFast.IsChecked = $true; $ui.chkPreCheck.IsChecked = $true; $ui.txtThrottle.Text = '32'
                $ui.chkExportMissing.IsChecked = $true; $ui.chkIncludeRestart.IsChecked = $true; $ui.cmbDelimiter.SelectedIndex = 1
            }
            'Incident' {
                $ui.rbList.IsChecked = $true; $ui.rbHuntDeep.IsChecked = $true; $ui.txtHuntDays.Text = '30'; $ui.txtThrottle.Text = '8'
                $ui.chkLiveReport.IsChecked = $true; $ui.chkPreCheck.IsChecked = $true
            }
        }
        # A preset never switches on an option this scan version lacks
        foreach ($k in $paramOf.Keys) { if (-not $ui[$k].IsEnabled -and $ui[$k] -is [System.Windows.Controls.Primitives.ToggleButton]) { $ui[$k].IsChecked = $false } }
        if ($ui.rbHuntDeep.IsChecked -and -not $ui.rbHuntDeep.IsEnabled) { $ui.rbHuntQuick.IsChecked = $true }
    }
    finally { $script:suspendUpdate = $false }
    Update-Command
    if ($Name -eq 'Incident') { [void]$ui.txtComputers.Focus() }
}

# =====================================================================================================================
# Test connection (WinRM port only, no scan)
# =====================================================================================================================
function Resolve-Targets {
    # Same target rules as the scan script: AD discovery or names (wildcards looked up in AD).
    $names = @()
    if ($ui.rbAD.IsChecked -or ($ui.rbList.IsChecked -and @(Get-Names | Where-Object { $_ -match '[*?]' }).Count)) {
        Import-Module ActiveDirectory -ErrorAction Stop
        $sb = $ui.txtSearchBase.Text.Trim()
        $adArgs = @{ Properties = 'DNSHostName', 'OperatingSystem', 'LastLogonDate' }
        if ($sb) { $adArgs.SearchBase = $sb }
        if ($ui.rbAD.IsChecked) {
            $comps = @(Get-ADComputer -Filter "Enabled -eq 'True' -and OperatingSystem -like '*Server*'" @adArgs)
        }
        else {
            $comps = @(foreach ($n in Get-Names) {
                if ($n -match '[*?]') { Get-ADComputer -Filter "Name -like '$($n -replace "'", "''")' -and Enabled -eq 'True'" @adArgs }
            })
        }
        if ($ui.chkSkipStale.IsChecked) {
            $sd = Get-IntOrNull $ui.txtStaleDays.Text; if (-not $sd) { $sd = 60 }
            $comps = @($comps | Where-Object { $_.LastLogonDate -and $_.LastLogonDate -ge (Get-Date).AddDays(-$sd) })
        }
        $names += @($comps | ForEach-Object { if ($_.DNSHostName) { $_.DNSHostName } else { $_.Name } })
    }
    if ($ui.rbList.IsChecked) { $names += @(Get-Names | Where-Object { $_ -notmatch '[*?]' }) }
    @($names | Sort-Object -Unique)
}

function Test-Targets {
    $port = Get-IntOrNull $ui.txtPort.Text
    if (-not $port) { $port = if ($ui.chkUseSSL.IsChecked) { 5986 } else { 5985 } }
    $window.Cursor = [System.Windows.Input.Cursors]::Wait
    try {
        $names = Resolve-Targets
        if (-not $names.Count) { [void](Show-Message 'No servers matched the current targets.' 'Warning'); return }
        $probes = @{}
        foreach ($n in $names) {
            $c = New-Object System.Net.Sockets.TcpClient
            $t = try { $c.ConnectAsync($n, $port) } catch { $null }
            $probes[$n] = @($c, $t)
        }
        $deadline = (Get-Date).AddSeconds(4)
        while ((Get-Date) -lt $deadline -and @($probes.Values | Where-Object { $_[1] -and -not $_[1].IsCompleted }).Count) { Start-Sleep -Milliseconds 100 }
        $ok = @(); $bad = @()
        foreach ($n in $names) {
            $t = $probes[$n][1]
            if ($t -and $t.IsCompleted -and -not $t.IsFaulted -and $probes[$n][0].Connected) { $ok += $n } else { $bad += $n }
            try { $probes[$n][0].Close() } catch { }
        }
        $msg = "WinRM port $port answered on $($ok.Count) of $($names.Count) server(s)."
        if ($bad.Count) { $msg += "`n`nNo answer within 4 seconds ($($bad.Count)):`n" + (($bad | Select-Object -First 40) -join "`n") + $(if ($bad.Count -gt 40) { "`n... and $($bad.Count - 40) more" } else { '' }) }
        $msg += "`n`nThis only tests the port. Rights and Kerberos are tested when the scan runs."
        [void](Show-Message $msg $(if ($bad.Count) { 'Warning' } else { 'Information' }))
    }
    catch { [void](Show-Message "Test failed: $($_.Exception.Message)" 'Error') }
    finally { $window.Cursor = $null }
}

# =====================================================================================================================
# OU picker
# =====================================================================================================================
function Show-OUPicker {
    try {
        Import-Module ActiveDirectory -ErrorAction Stop
        $window.Cursor = [System.Windows.Input.Cursors]::Wait
        $ous = @(Get-ADOrganizationalUnit -Filter * -Properties CanonicalName | Sort-Object CanonicalName | ForEach-Object {
            [pscustomobject]@{ Path = $_.CanonicalName; DN = $_.DistinguishedName } })
    }
    catch { $window.Cursor = $null; [void](Show-Message "Could not read the OUs from AD: $($_.Exception.Message)" 'Error'); return }
    $window.Cursor = $null
    [xml]$px = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Choose an OU" Width="560" Height="520" WindowStartupLocation="CenterOwner" FontFamily="Segoe UI" FontSize="12">
  <DockPanel Margin="10">
    <TextBlock DockPanel.Dock="Top" Text="Filter" Margin="0,0,0,2"/>
    <TextBox x:Name="txtFilter" DockPanel.Dock="Top" Margin="0,0,0,6" Padding="3,2"/>
    <StackPanel DockPanel.Dock="Bottom" Orientation="Horizontal" HorizontalAlignment="Right" Margin="0,8,0,0">
      <Button x:Name="btnOk" Content="Use this OU" Padding="10,3" Margin="0,0,6,0" IsDefault="True"/>
      <Button x:Name="btnCancel" Content="Cancel" Padding="10,3" IsCancel="True"/>
    </StackPanel>
    <ListBox x:Name="lstOU" DisplayMemberPath="Path"/>
  </DockPanel>
</Window>
'@
    $pw = [Windows.Markup.XamlReader]::Load((New-Object System.Xml.XmlNodeReader $px))
    $pw.Owner = $window
    $lst = $pw.FindName('lstOU'); $flt = $pw.FindName('txtFilter')
    $lst.ItemsSource = $ous
    # Closures keep $lst, $ous and $pw for the handlers, whatever scope WPF calls them from.
    $flt.Add_TextChanged({ $f = $flt.Text; $lst.ItemsSource = @($ous | Where-Object { $_.Path -like "*$f*" }) }.GetNewClosure())
    $pw.FindName('btnOk').Add_Click({ if ($lst.SelectedItem) { $pw.DialogResult = $true } }.GetNewClosure())
    $lst.Add_MouseDoubleClick({ if ($lst.SelectedItem) { $pw.DialogResult = $true } }.GetNewClosure())
    if ($pw.ShowDialog()) { $ui.txtSearchBase.Text = $lst.SelectedItem.DN }
}

# =====================================================================================================================
# Start, save, open report
# =====================================================================================================================
$script:lastOutput = ''

function Start-Scan {
    $c = Get-ScanCommand -NewOutputPath
    $ui.txtCommand.Text = $c.Text
    if ($c.Errors.Count) { [void](Show-Message ("Fix these first:`n`n" + ($c.Errors -join "`n")) 'Warning'); return }
    try { if (-not (Test-Path -LiteralPath $ui.txtReportsRoot.Text.Trim())) { [void](New-Item -ItemType Directory -Path $ui.txtReportsRoot.Text.Trim()) } }
    catch { [void](Show-Message "Could not create the reports folder: $($_.Exception.Message)" 'Error'); return }
    Save-Settings
    # The command runs in a new window, so its progress is visible as usual. -EncodedCommand avoids quoting problems.
    $full = "`$Host.UI.RawUI.WindowTitle = 'NemesIIS Scan'; Set-Location -LiteralPath $(ConvertTo-Quoted $ui.txtReportsRoot.Text.Trim()); $($c.Text)"
    $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($full))
    try {
        Start-Process -FilePath 'powershell.exe' -ArgumentList @('-NoProfile', '-NoExit', '-EncodedCommand', $enc) -WorkingDirectory $ui.txtReportsRoot.Text.Trim()
        $script:lastOutput = $c.OutputPath
        $ui.lblStatus.Text = "Scan started $(Get-Date -Format 'HH:mm'). Report folder: $($c.OutputPath)"
        $script:timer.Start()
    }
    catch { [void](Show-Message "Could not start the scan: $($_.Exception.Message)" 'Error') }
    Update-Command   # new timestamp for the next run
}

function Save-ScanScript {
    $c = Get-ScanCommand
    if ($c.Errors.Count) { [void](Show-Message ("Fix these first:`n`n" + ($c.Errors -join "`n")) 'Warning'); return }
    $dlg = New-Object Microsoft.Win32.SaveFileDialog
    $dlg.Filter = 'PowerShell script (*.ps1)|*.ps1'; $dlg.FileName = 'Run-NemesIISScan.ps1'
    if (-not $dlg.ShowDialog()) { return }
    # Saved scripts get a fresh report folder per run instead of the fixed one shown in the window.
    $root = $ui.txtReportsRoot.Text.Trim()
    $line = $c.Text -replace "-OutputPath '[^']*(?:''[^']*)*'", ("-OutputPath (Join-Path " + (ConvertTo-Quoted $root) + " ('NemesIIS-Scan-{0:yyyyMMdd-HHmmss}' -f (Get-Date)))")
    $body = @(
        '# Generated by the NemesIIS Scan launcher ' + $LauncherVersion + ' on ' + (Get-Date -Format 'yyyy-MM-dd HH:mm') + ' for scan script version ' + $scanVersion,
        '# Run in Windows PowerShell 5.1 as administrator. A new report folder is created for every run.',
        $(if ($ui.chkCredential.IsChecked) { '# Get-Credential asks for the account each time; for a scheduled task, run the task as that account and remove -Credential.' } else { $null }),
        $(if ($line.StartsWith('$cred = Get-Credential; ')) { '$cred = Get-Credential' + "`r`n" + $line.Substring(24) } else { $line })
    ) | Where-Object { $_ }
    try { [IO.File]::WriteAllText($dlg.FileName, (($body -join "`r`n") + "`r`n"), [Text.Encoding]::ASCII); $ui.lblStatus.Text = "Saved: $($dlg.FileName)" }
    catch { [void](Show-Message "Could not save: $($_.Exception.Message)" 'Error') }
}

function Open-LastReport {
    $report = $null
    if ($script:lastOutput) { $p = Join-Path $script:lastOutput 'Report.html'; if (Test-Path -LiteralPath $p) { $report = $p } }
    if (-not $report) {
        $root = $ui.txtReportsRoot.Text.Trim()
        if ($root -and (Test-Path -LiteralPath $root)) {
            $report = Get-ChildItem -LiteralPath $root -Directory -Filter 'NemesIIS-Scan-*' -ErrorAction SilentlyContinue |
                Sort-Object LastWriteTime -Descending | ForEach-Object { Join-Path $_.FullName 'Report.html' } |
                Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
        }
    }
    if ($report) { Start-Process -FilePath $report } else { [void](Show-Message 'No report found yet in the reports folder.' 'Information') }
}

# Watches the report folder of the last started scan and says when the report is there.
$script:timer = New-Object System.Windows.Threading.DispatcherTimer
$script:timer.Interval = [TimeSpan]::FromSeconds(5)
$script:timer.Add_Tick({
    if (-not $script:lastOutput) { $script:timer.Stop(); return }
    $p = Join-Path $script:lastOutput 'Summary.csv'   # written after the scan; Report.html may appear earlier with -LiveReport
    if (Test-Path -LiteralPath $p) { $ui.lblStatus.Text = "Scan finished $(Get-Date -Format 'HH:mm'). Report: $(Join-Path $script:lastOutput 'Report.html')"; $script:timer.Stop() }
})

# =====================================================================================================================
# Wire up
# =====================================================================================================================
foreach ($c in $ui.Values) {
    if ($c -is [System.Windows.Controls.TextBox] -and $c.Name -ne 'txtCommand') { $c.Add_TextChanged({ Update-Command }) }
    elseif ($c -is [System.Windows.Controls.Primitives.ToggleButton]) { $c.Add_Checked({ Update-Command }); $c.Add_Unchecked({ Update-Command }) }
    elseif ($c -is [System.Windows.Controls.ComboBox]) { $c.Add_SelectionChanged({ Update-Command }) }
}
$ui.btnPresetLocal.Add_Click({ Set-Preset 'Local' })
$ui.btnPresetAD.Add_Click({ Set-Preset 'AD' })
$ui.btnPresetPatch.Add_Click({ Set-Preset 'Patch' })
$ui.btnPresetIncident.Add_Click({ Set-Preset 'Incident' })
$ui.btnBrowseOU.Add_Click({ Show-OUPicker })
$ui.btnTest.Add_Click({ Test-Targets })
$ui.btnCopy.Add_Click({ [System.Windows.Clipboard]::SetText($ui.txtCommand.Text); $ui.lblStatus.Text = 'Command copied.' })
$ui.btnSave.Add_Click({ Save-ScanScript })
$ui.btnStart.Add_Click({ Start-Scan })
$ui.btnOpenReport.Add_Click({ Open-LastReport })
if (-not $hasAD) { $ui.btnBrowseOU.ToolTip = 'Needs the RSAT Active Directory module' }

$script:suspendUpdate = $true
Restore-Settings
$script:suspendUpdate = $false
Update-Command
[void]$window.ShowDialog()
