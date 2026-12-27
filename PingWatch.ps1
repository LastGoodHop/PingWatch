<#
.SYNOPSIS
    PingWatch - watches up to 20 hosts (ping or TCP port) and plays a gentle chime if any stop answering.

.DESCRIPTION
    Small Windows Forms utility for Windows PowerShell 5.1 (built into Windows 10/11)
    or PowerShell 7. No install and no admin rights needed. No programs are downloaded
    (one small text list may be, for the DNS redirect test - see ReadMe.txt).

    - 1 to 20 targets (default 2). Each is an IP address or host name (checked with ping),
      host:port (checked by opening a TCP connection), or dns / dns:server (times a DNS
      lookup sent straight to that DNS server), with an optional friendly name
    - The big status bar is the Start/Stop button for all targets; the tick box on each
      row pauses/resumes that target, even while running
    - DNS hijack check on every Start (does the DNS server answer made-up names?)
    - Spike, slow, down and incident lines note this PC's own traffic at the time
    - Help menu (F1) explains every feature
    - Each target raises the alarm only after N misses in a row, so one dropped
      packet is not an alarm
    - Optional slow-response warning: N replies in a row over a set number of ms
    - Gentle synthesized chimes (no sound files needed): down, slow, back up. Down and back
      up can be Chime, Bell, Beeps, Glide or a sound file of your own (More Settings). The
      down sound repeats on a schedule while any target is down. The Mute button turns all
      chimes off (and back on) at any time
    - Quiet Hours: no chimes between two times of day (status and log carry on)
    - Tray icon shows the worst state (gray / green / orange / red)
    - Plotter: live latency line graph of the last 10/20/50/100 checks per target
    - Jitter (how much latency varies between replies) in the graph, summary and CSV
    - Optional route trace when a target goes down, to show where replies stop
    - Every check is saved in the "history" folder (one CSV file per day, kept for a
      set number of days), so the graph and summary carry on across restarts
    - Summary (uptime, outages, latency, median/95th percentile, jitter, spikes) for this
      session, today, 7, 30 or 365 days, and a plain-text "ISP report" for a period
    - "Rows Are in Path Order": when several targets fail (or spike) together, one INCIDENT
      (or SPIKE) line says where along the path the problem starts
    - Graph scale "normal range" keeps rare spikes from flattening the graph
    - "Auto-Detect Path" builds a path-ordered target list: router (default gateway),
      cable modem if one answers, the provider's first router, then Cloudflare, Quad9, Google
    - "Start with Windows" adds/removes a shortcut in your Startup folder
    - Settings:  PingWatch.settings.json  } in the same folder as this script
    - Event log: PingWatch.log            } (state changes only; rolls over to
                                            PingWatch.old.log at 1 MB)
      If that folder can't be written to, both go to %LOCALAPPDATA%\PingWatch instead.

.NOTES
    Copyright (C) 2026 LastGoodHop
    https://github.com/LastGoodHop/PingWatch

    This program is free software: you can redistribute it and/or modify it under the
    terms of the GNU General Public License, version 3, as published by the Free Software
    Foundation. It is distributed in the hope that it will be useful, but WITHOUT ANY
    WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A
    PARTICULAR PURPOSE. See the GNU General Public License for more details: LICENSE.txt,
    or https://www.gnu.org/licenses/

.PARAMETER Target
    One or more targets (IP, host name, host:port or dns), separated by commas (up to 20).
    When given, the saved target list is not overwritten. Only one PingWatch runs per
    folder, so to watch two sets of targets at once, use two folders.
.PARAMETER Interval
    Seconds between checks (1-3600).
.PARAMETER Threshold
    Misses in a row before the alarm sounds (1-100).
.PARAMETER AutoStart
    Start watching immediately.
.PARAMETER Minimized
    Start hidden in the notification area (tray).

.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -STA -File .\PingWatch.ps1 -Target 192.168.1.1,example.com:443 -AutoStart -Minimized
#>
[CmdletBinding()]
param(
    [string[]]$Target,
    [int]$Interval = 0,
    [int]$Threshold = 0,
    [switch]$AutoStart,
    [switch]$Minimized
)

# Dates and times are always written the same way (2026-12-23 18:34:05), whatever this PC's
# region is. Some regions use another time separator or calendar, and PingWatch then couldn't
# read its own history back. Decimal signs still follow the region.
$pwCulture = [System.Globalization.CultureInfo][System.Threading.Thread]::CurrentThread.CurrentCulture.Clone()
$pwCulture.DateTimeFormat = [System.Globalization.DateTimeFormatInfo][System.Globalization.CultureInfo]::InvariantCulture.DateTimeFormat.Clone()
[System.Threading.Thread]::CurrentThread.CurrentCulture = $pwCulture

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()
# An error inside a button, menu or timer must never silently end PingWatch (its console is
# hidden, so nobody would see it). Such errors go to Write-CrashLog and PingWatch carries on.
[System.Windows.Forms.Application]::SetUnhandledExceptionMode([System.Windows.Forms.UnhandledExceptionMode]::CatchException)
[System.Windows.Forms.Application]::add_ThreadException({ param($src, $evt) Write-CrashLog $evt.Exception 'window' })

$script:NativeType = $null
# Give this process its own taskbar identity (AppUserModelID). Without it Windows groups the
# window under powershell.exe and shows the PowerShell icon; with it the taskbar button uses
# PingWatch's own window icon. Must happen before any window is shown. The call is declared
# with Reflection.Emit rather than Add-Type, so nothing has to be compiled and startup stays fast.
try {
    $pwAsm = [System.Reflection.Emit.AssemblyBuilder]::DefineDynamicAssembly(
        (New-Object System.Reflection.AssemblyName 'PingWatchShell'), [System.Reflection.Emit.AssemblyBuilderAccess]::Run)
    $pwType = $pwAsm.DefineDynamicModule('PingWatchShell').DefineType('PingWatchShell.Native', 'Public, Class')
    $pwMethod = $pwType.DefinePInvokeMethod('SetCurrentProcessExplicitAppUserModelID', 'shell32.dll',
        [System.Reflection.MethodAttributes]'Public, Static, PinvokeImpl',
        [System.Reflection.CallingConventions]::Standard, [int], [Type[]]@([string]),
        [System.Runtime.InteropServices.CallingConvention]::Winapi, [System.Runtime.InteropServices.CharSet]::Unicode)
    $pwMethod.SetImplementationFlags([System.Reflection.MethodImplAttributes]::PreserveSig)
    # GetGuiResources: GDI and USER object counts for the daily health line
    $guiMethod = $pwType.DefinePInvokeMethod('GetGuiResources', 'user32.dll',
        [System.Reflection.MethodAttributes]'Public, Static, PinvokeImpl',
        [System.Reflection.CallingConventions]::Standard, [uint32], [Type[]]@([IntPtr], [uint32]),
        [System.Runtime.InteropServices.CallingConvention]::Winapi, [System.Runtime.InteropServices.CharSet]::Auto)
    $guiMethod.SetImplementationFlags([System.Reflection.MethodImplAttributes]::PreserveSig)
    # GetBestInterface: which network adapter Windows uses to reach an IPv4 address (a VPN's
    # adapter while one is connected), so PingWatch can use the DNS server Windows really uses
    $bestMethod = $pwType.DefinePInvokeMethod('GetBestInterface', 'iphlpapi.dll',
        [System.Reflection.MethodAttributes]'Public, Static, PinvokeImpl',
        [System.Reflection.CallingConventions]::Standard, [uint32], [Type[]]@([uint32], [uint32].MakeByRefType()),
        [System.Runtime.InteropServices.CallingConvention]::Winapi, [System.Runtime.InteropServices.CharSet]::Auto)
    $bestMethod.SetImplementationFlags([System.Reflection.MethodImplAttributes]::PreserveSig)
    $script:NativeType = $pwType.CreateType()
    [void]$script:NativeType.GetMethod('SetCurrentProcessExplicitAppUserModelID').Invoke($null, @('PingWatch.NetworkMonitor'))
} catch { }     # older Windows or a locked-down PC: the PowerShell icon stays, nothing else changes

# Windows PowerShell 5.1 has an old extended .Count property on System.Array that makes
# ConvertTo-Json write arrays as {"value":[...],"Count":n}. Remove it for this session
# only (PowerShell 7 no longer has it).
if ($PSVersionTable.PSVersion.Major -le 5) {
    Remove-TypeData -TypeName System.Array -ErrorAction SilentlyContinue
}

$MaxTargets = 20
$ScriptPath = $PSCommandPath
if (-not $ScriptPath) { $ScriptPath = $MyInvocation.MyCommand.Path }

# ------------------------------------------------------------------ settings
# Settings and log live next to the script. If that folder isn't writable
# (for example under Program Files), fall back to %LOCALAPPDATA%\PingWatch.
$AppDir = $PSScriptRoot
if (-not $AppDir) { $AppDir = Split-Path -Parent $ScriptPath }
$StorageFallback = $false
try {
    $probe = Join-Path $AppDir ('.pingwatch_write_test_' + [guid]::NewGuid().ToString('N'))
    [System.IO.File]::WriteAllText($probe, '')
    [System.IO.File]::Delete($probe)
} catch {
    $AppDir = Join-Path $env:LOCALAPPDATA 'PingWatch'
    $StorageFallback = $true
    if (-not (Test-Path -LiteralPath $AppDir)) { New-Item -ItemType Directory -Path $AppDir | Out-Null }
}
$SettingsPath = Join-Path $AppDir 'PingWatch.settings.json'
$LogPath      = Join-Path $AppDir 'PingWatch.log'
$LogOldPath   = Join-Path $AppDir 'PingWatch.old.log'
$LogMaxBytes  = 1MB
$CrashLogPath = Join-Path $AppDir 'PingWatch-crash.log'

# Records an unexpected error with everything needed to fix it: time, version, the error and
# where in the script it happened. Each different error is written once per run (at most 25),
# so a fault that repeats every tick can't fill the disk. The file rolls over at 512 KB.
$script:CrashSeen  = @{}
$script:CrashCount = 0
function Write-CrashLog($Err, [string]$Where) {
    try {
        $ex = $Err; $stack = ''
        if ($Err -is [System.Management.Automation.ErrorRecord]) { $ex = $Err.Exception; $stack = $Err.ScriptStackTrace }
        $msg = [string]$Err
        if ($ex -is [Exception]) { $msg = $ex.GetBaseException().Message }
        $key = "$Where|$msg"
        if ($script:CrashSeen.ContainsKey($key)) { $script:CrashSeen[$key]++; return }
        $script:CrashSeen[$key] = 1
        if ($script:CrashCount -ge 25) { return }
        $script:CrashCount++
        $text = ("==== {0:yyyy-MM-dd HH:mm:ss}  PingWatch {1}  PowerShell {2}  ({3})`r`n{4}`r`n{5}`r`n`r`n" -f
            (Get-Date), $AppVersion, $PSVersionTable.PSVersion, $Where, $ex, $stack)
        $fi = New-Object System.IO.FileInfo $CrashLogPath
        if ($fi.Exists -and $fi.Length -gt 512KB) { Move-Item -LiteralPath $CrashLogPath -Destination "$CrashLogPath.old" -Force }
        [System.IO.File]::AppendAllText($CrashLogPath, $text, (New-Object System.Text.UTF8Encoding($false)))
        if ($lstLog) { Write-Log "Internal error ($Where): $msg - details saved in PingWatch-crash.log" -ToFile }
    } catch { }
}

# an error while PingWatch is starting up: say so instead of vanishing. Once the window is
# running, errors are logged and PingWatch carries on.
$script:StartupDone = $false
trap {
    if ($script:StartupDone) { Write-CrashLog $_ 'running'; continue }
    Write-CrashLog $_ 'startup'
    try {
        [void][System.Windows.Forms.MessageBox]::Show("PingWatch couldn't start:`r`n`r`n$($_.Exception.Message)`r`n`r`nDetails were saved in PingWatch-crash.log beside PingWatch.ps1.", 'PingWatch',
            [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Error)
    } catch { }
    exit 1
}

# ------------------------------------------------------------------ one copy per folder
# Two copies sharing a folder would fight over its files (history, daily totals, settings) and
# double every chime. So only one copy may run per storage folder: a second one tells the
# first to come to the front - even from the notification area - and then quits. Copies in
# different folders have their own files and can run side by side.
$folderKey = ([System.BitConverter]::ToString(
    [System.Security.Cryptography.SHA1]::Create().ComputeHash(
        [System.Text.Encoding]::UTF8.GetBytes($AppDir.TrimEnd('\').ToLowerInvariant())))).Replace('-', '').Substring(0, 16)
$createdNew = $false
$script:InstanceMutex = New-Object System.Threading.Mutex($true, "Local\PingWatch-$folderKey", [ref]$createdNew)
$script:ShowSignal = New-Object System.Threading.EventWaitHandle($false, [System.Threading.EventResetMode]::AutoReset, "Local\PingWatch-show-$folderKey")
if (-not $createdNew) {
    # let the running copy take the foreground (this copy has it, having just been started)
    try {
        $fgAsm = [System.Reflection.Emit.AssemblyBuilder]::DefineDynamicAssembly(
            (New-Object System.Reflection.AssemblyName 'PingWatchForeground'), [System.Reflection.Emit.AssemblyBuilderAccess]::Run)
        $fgType = $fgAsm.DefineDynamicModule('PingWatchForeground').DefineType('PingWatchForeground.Native', 'Public, Class')
        $fgMethod = $fgType.DefinePInvokeMethod('AllowSetForegroundWindow', 'user32.dll',
            [System.Reflection.MethodAttributes]'Public, Static, PinvokeImpl',
            [System.Reflection.CallingConventions]::Standard, [bool], [Type[]]@([int]),
            [System.Runtime.InteropServices.CallingConvention]::Winapi, [System.Runtime.InteropServices.CharSet]::Auto)
        $fgMethod.SetImplementationFlags([System.Reflection.MethodImplAttributes]::PreserveSig)
        [void]$fgType.CreateType().GetMethod('AllowSetForegroundWindow').Invoke($null, @([int]-1))   # ASFW_ANY
    } catch { }
    [void]$script:ShowSignal.Set()
    exit
}

# Settings and the daily totals are written to a temporary file first and then swapped in,
# keeping the previous copy as .bak. A power outage mid-save can't leave a half-written file, and
# if a file is ever damaged anyway, PingWatch loads the .bak instead of starting from scratch.
function Write-TextFileSafely([string]$Path, [string]$Text) {
    $tmp = "$Path.tmp"
    $bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes($Text)
    $fs = New-Object System.IO.FileStream($tmp, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
    try { $fs.Write($bytes, 0, $bytes.Length); $fs.Flush($true) } finally { $fs.Dispose() }
    try {
        if (Test-Path -LiteralPath $Path) { [System.IO.File]::Replace($tmp, $Path, "$Path.bak") }
        else { [System.IO.File]::Move($tmp, $Path) }
    } catch {
        # a drive that can't swap files: keep a copy, then write in place
        if (Test-Path -LiteralPath $Path) { Copy-Item -LiteralPath $Path -Destination "$Path.bak" -Force }
        Move-Item -LiteralPath $tmp -Destination $Path -Force
    }
}

# reads a JSON file, falling back to its .bak; @{ Data; FromBackup; Damaged }
function Read-JsonSafely([string]$Path) {
    $result = @{ Data = $null; FromBackup = $false; Damaged = $false }
    foreach ($candidate in @($Path, "$Path.bak")) {
        if (-not (Test-Path -LiteralPath $candidate)) { continue }
        try {
            $raw = Get-Content -LiteralPath $candidate -Raw -ErrorAction Stop
            $data = $null
            if ($raw -and $raw.Trim()) { $data = $raw | ConvertFrom-Json -ErrorAction Stop }
            if ($null -ne $data) {
                $result.Data = $data
                $result.FromBackup = ($candidate -ne $Path)
                return $result
            }
        } catch { }
        if ($candidate -eq $Path) { $result.Damaged = $true }
    }
    return $result
}

$Settings = [ordered]@{
    Count         = 2
    Targets       = @()
    Names         = @()
    Enabled       = @()
    Interval      = 2
    TimeoutMs     = 1000
    Threshold     = 3
    RepeatSec     = 30
    Volume        = 'Medium'
    RecoveryChime = $true
    Notify        = $false     # Windows notifications for down / back up / slow / DNS hijacking
    CloseToTray   = $false     # X button: $false = exit PingWatch, $true = hide in the notification area
    SlowMs        = 0
    SlowChime     = $true
    QuietOn       = $false
    QuietFrom     = '22:00'
    QuietTo       = '07:00'
    PlotPoints    = 10
    ShowPlot      = $true
    TraceOnDown   = $true
    HistoryDays   = 31
    PathOrder     = $true
    SpikeMs       = 250
    PlotScale     = 'All'
    BusyMbps      = 0          # "Busy Line Over (Mb/s)": 0 = automatic (half the highest rate seen on the adapter)
    DownSound     = 'Chime'    # Chime, Bell, Beeps, Glide or Custom (DownSoundFile)
    UpSound       = 'Chime'    # the same choices for "back up"
    DownSoundFile = ''         # a .wav, .mp3 or .wma file of the user's own
    UpSoundFile   = ''
    LoadPeaks     = @()        # highest rates seen per network adapter, as "adapter-ids=in/out" (Mb/s)
}
$saved = $null
$script:SettingsNote = ''
if ((Test-Path -LiteralPath $SettingsPath) -or (Test-Path -LiteralPath "$SettingsPath.bak")) {
    $read = Read-JsonSafely $SettingsPath
    $saved = $read.Data
    if ($read.Damaged) {
        # keep the damaged file to look at later, rather than overwriting it
        try { Copy-Item -LiteralPath $SettingsPath -Destination (Join-Path $AppDir 'PingWatch.settings.damaged.json') -Force } catch { }
        if ($read.FromBackup) { $script:SettingsNote = 'The settings file was damaged, so the backup copy (PingWatch.settings.json.bak) was loaded.' }
        else { $script:SettingsNote = 'The settings file was damaged and there was no usable backup, so default settings are in use. The damaged file was kept as PingWatch.settings.damaged.json.' }
    }
    if ($saved) {
        try {
            foreach ($k in @($Settings.Keys)) {
                if ($saved.PSObject.Properties.Name -contains $k) { $Settings[$k] = $saved.$k }
            }
        } catch { }
    }
}

function ConvertTo-FixedArray($Value, $Fill, [int]$Length) {
    # repair settings saved in the broken {"value":[...],"Count":n} form
    if ($null -ne $Value -and $Value -isnot [array] -and $Value.PSObject.Properties['value'] -and $Value.PSObject.Properties['Count']) {
        $Value = $Value.value
    }
    $in  = @($Value)
    $out = New-Object object[] $Length
    for ($i = 0; $i -lt $Length; $i++) {
        if ($i -lt $in.Count -and $null -ne $in[$i]) { $out[$i] = $in[$i] } else { $out[$i] = $Fill }
    }
    return ,$out
}
$Settings['Targets'] = ConvertTo-FixedArray $Settings['Targets'] '' $MaxTargets
$Settings['Names']   = ConvertTo-FixedArray $Settings['Names'] '' $MaxTargets
$Settings['Enabled'] = ConvertTo-FixedArray $Settings['Enabled'] $true $MaxTargets
for ($i = 0; $i -lt $MaxTargets; $i++) {
    $Settings['Targets'][$i] = [string]$Settings['Targets'][$i]
    $Settings['Names'][$i]   = [string]$Settings['Names'][$i]
    $Settings['Enabled'][$i] = [bool]$Settings['Enabled'][$i]
}

# command-line targets (accepts "a,b,c" as one string, which is what -File passes)
$SaveSettings = -not $PSBoundParameters.ContainsKey('Target')
$cliTargets = @($Target | ForEach-Object { $_ -split '[,;\s]+' } | Where-Object { $_ })
$FirstRun = (@($Settings['Targets'] | Where-Object { [string]$_ -ne '' }).Count -eq 0) -and ($cliTargets.Count -eq 0)
if ($cliTargets.Count -gt 0) {
    $cliTargets = @($cliTargets | Select-Object -First $MaxTargets)
    for ($i = 0; $i -lt $MaxTargets; $i++) {
        if ($i -lt $cliTargets.Count) { $Settings['Targets'][$i] = [string]$cliTargets[$i] } else { $Settings['Targets'][$i] = '' }
        $Settings['Names'][$i] = ''
        $Settings['Enabled'][$i] = $true
    }
    $Settings['Count'] = [Math]::Max(1, $cliTargets.Count)
}
if ($Interval -gt 0)  { $Settings['Interval']  = [Math]::Min($Interval, 3600) }
if ($Threshold -gt 0) { $Settings['Threshold'] = [Math]::Min($Threshold, 100) }
$Settings['Count'] = [int][Math]::Min([Math]::Max([int]$Settings['Count'], 1), $MaxTargets)

$VolumeLevels = @{ 'Soft' = 0.20; 'Medium' = 0.45; 'Loud' = 0.85 }
if (-not $VolumeLevels.ContainsKey([string]$Settings['Volume'])) { $Settings['Volume'] = 'Medium' }
$SoundStyles = @('Chime', 'Bell', 'Beeps', 'Glide')            # built-in sounds; 'Custom' = a file
foreach ($k in @('DownSound', 'UpSound')) {
    if (@($SoundStyles + 'Custom') -notcontains [string]$Settings[$k]) { $Settings[$k] = 'Chime' }
}
# Windows' media player volume (0 to 1) for custom sound files, per Volume choice
$MediaVolumes = @{ 'Soft' = 0.3; 'Medium' = 0.6; 'Loud' = 1.0 }
$PlotChoices = @(10, 20, 50, 100)
if ($PlotChoices -notcontains [int]$Settings['PlotPoints']) { $Settings['PlotPoints'] = 10 }
$script:PlotPoints = [int]$Settings['PlotPoints']
$script:ShowPlot   = [bool]$Settings['ShowPlot']
$script:LayoutOverflow = $false
if (@('All', 'Normal') -notcontains [string]$Settings['PlotScale']) { $Settings['PlotScale'] = 'All' }
$script:PlotScale  = [string]$Settings['PlotScale']
$AppVersion = '1.0.0'    # shown in the title bar and Help > About as "v1.0.0"
$HistoryMax = 5000      # checks kept in memory per target for the graph and CSV export
$HistoryDir = Join-Path $AppDir 'history'
$DailyPath  = Join-Path $HistoryDir 'PingWatch-daily.json'
$TraceBuffer = New-Object byte[] 32

function Save-Settings {
    if (-not $script:SaveSettings) { return }
    try {
        # copy into plain arrays so nothing PowerShell-wrapped reaches ConvertTo-Json
        $out = [ordered]@{}
        foreach ($k in $Settings.Keys) { $out[$k] = $Settings[$k] }
        $out['Targets'] = [string[]]@($Settings['Targets'] | ForEach-Object { [string]$_ })
        $out['Names']   = [string[]]@($Settings['Names'] | ForEach-Object { [string]$_ })
        $out['Enabled'] = [bool[]]@($Settings['Enabled'] | ForEach-Object { [bool]$_ })
        if ($null -ne $script:LoadPeaks) {
            $inv = [Globalization.CultureInfo]::InvariantCulture
            $out['LoadPeaks'] = [string[]]@($script:LoadPeaks.Keys | ForEach-Object {
                '{0}={1}/{2}' -f $_, $script:LoadPeaks[$_].In.ToString('0.0', $inv), $script:LoadPeaks[$_].Out.ToString('0.0', $inv) })
        } else {
            $out['LoadPeaks'] = [string[]]@($Settings['LoadPeaks'] | Where-Object { $_ } | ForEach-Object { [string]$_ })
        }
        Write-TextFileSafely $SettingsPath ($out | ConvertTo-Json)
    } catch { }
}

function ConvertTo-TimeOfDay([string]$Text, [string]$Default) {
    try { return [DateTime]::Today.Add([TimeSpan]::Parse($Text)) }
    catch { return [DateTime]::Today.Add([TimeSpan]::Parse($Default)) }
}

# ------------------------------------------------------------------ TCP port checks
# A tiny C# helper times each TCP connect precisely (PowerShell can only check on it
# every 200 ms). It is compiled the first time a host:port target is started. If that
# fails, port checks still work but the timing is only approximate.
$TcpHelperSource = @'
using System;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Threading.Tasks;

public static class PingWatchTcp
{
    // Opens a TCP connection to address:port and closes it again.
    // The task's result is the connect time in milliseconds. It faults with the
    // socket error, or with a TimeoutException after timeoutMs.
    public static Task<long> Probe(IPAddress address, int port, int timeoutMs)
    {
        TcpClient client = new TcpClient(address.AddressFamily);
        Stopwatch watch = Stopwatch.StartNew();
        Task connect;
        try
        {
            connect = client.ConnectAsync(address, port);
        }
        catch (Exception ex)
        {
            client.Close();
            TaskCompletionSource<long> failed = new TaskCompletionSource<long>();
            failed.SetException(ex);
            return failed.Task;
        }
        // observe a late failure (after a timeout) so it is never left unobserved
        connect.ContinueWith(t => { t.Exception.Handle(x => true); }, TaskContinuationOptions.OnlyOnFaulted);
        Task timeout = Task.Delay(timeoutMs);
        return Task.WhenAny(connect, timeout).ContinueWith<long>(first =>
        {
            watch.Stop();
            client.Close();
            if (first.Result != connect) { throw new TimeoutException("timed out"); }
            if (connect.IsFaulted) { throw connect.Exception.GetBaseException(); }
            return watch.ElapsedMilliseconds;
        });
    }
}

public sealed class PingWatchDnsAnswer
{
    public long Ms;
    public int RCode;            // 0 ok, 2 server failure, 3 name does not exist, 5 refused
    public int Answers;
    public string FirstAddress;  // first A / AAAA record, or null
}

public static class PingWatchDns
{
    static readonly Random Rng = new Random();

    // Sends one DNS question (type A) straight to the server over UDP port 53, so the
    // Windows DNS cache is not involved, and times the answer.
    public static Task<PingWatchDnsAnswer> Query(IPAddress server, string name, int timeoutMs)
    {
        UdpClient udp = new UdpClient(server.AddressFamily);
        ushort id = (ushort)Rng.Next(1, 65535);
        Stopwatch watch;
        Task<UdpReceiveResult> receive;
        try
        {
            byte[] query = BuildQuery(id, name);
            udp.Connect(server, 53);
            watch = Stopwatch.StartNew();
            udp.Send(query, query.Length);
            receive = udp.ReceiveAsync();
        }
        catch (Exception ex)
        {
            udp.Close();
            TaskCompletionSource<PingWatchDnsAnswer> failed = new TaskCompletionSource<PingWatchDnsAnswer>();
            failed.SetException(ex);
            return failed.Task;
        }
        receive.ContinueWith(t => { t.Exception.Handle(x => true); }, TaskContinuationOptions.OnlyOnFaulted);
        Task timeout = Task.Delay(timeoutMs);
        return Task.WhenAny(receive, timeout).ContinueWith<PingWatchDnsAnswer>(first =>
        {
            watch.Stop();
            try
            {
                if (first.Result != receive) { throw new TimeoutException("timed out"); }
                if (receive.IsFaulted) { throw receive.Exception.GetBaseException(); }
                return Parse(receive.Result.Buffer, id, watch.ElapsedMilliseconds);
            }
            finally
            {
                udp.Close();
            }
        });
    }

    static byte[] BuildQuery(ushort id, string name)
    {
        System.Collections.Generic.List<byte> b = new System.Collections.Generic.List<byte>();
        b.Add((byte)(id >> 8)); b.Add((byte)(id & 0xFF));
        b.Add(0x01); b.Add(0x00);                    // standard query, recursion desired
        b.Add(0); b.Add(1);                          // one question
        b.Add(0); b.Add(0); b.Add(0); b.Add(0); b.Add(0); b.Add(0);
        foreach (string label in name.TrimEnd('.').Split('.'))
        {
            byte[] lb = System.Text.Encoding.ASCII.GetBytes(label);
            if (lb.Length == 0 || lb.Length > 63) { throw new ArgumentException("bad name to look up"); }
            b.Add((byte)lb.Length);
            b.AddRange(lb);
        }
        b.Add(0);
        b.Add(0); b.Add(1);                          // type A
        b.Add(0); b.Add(1);                          // class IN
        return b.ToArray();
    }

    static int SkipName(byte[] r, int p)
    {
        while (p < r.Length)
        {
            int len = r[p];
            if (len == 0) { return p + 1; }
            if ((len & 0xC0) == 0xC0) { return p + 2; }
            p += len + 1;
        }
        return p;
    }

    static PingWatchDnsAnswer Parse(byte[] r, ushort id, long ms)
    {
        if (r.Length < 12) { throw new InvalidOperationException("reply too short"); }
        if (((r[0] << 8) | r[1]) != id) { throw new InvalidOperationException("reply did not match the question"); }
        PingWatchDnsAnswer a = new PingWatchDnsAnswer();
        a.Ms = ms;
        a.RCode = r[3] & 0x0F;
        int qd = (r[4] << 8) | r[5];
        a.Answers = (r[6] << 8) | r[7];
        int p = 12;
        for (int i = 0; i < qd; i++) { p = SkipName(r, p) + 4; }
        for (int i = 0; i < a.Answers; i++)
        {
            p = SkipName(r, p);
            if (p + 10 > r.Length) { break; }
            int type = (r[p] << 8) | r[p + 1];
            int len = (r[p + 8] << 8) | r[p + 9];
            p += 10;
            if (p + len > r.Length) { break; }
            if (a.FirstAddress == null)
            {
                if (type == 1 && len == 4)
                {
                    a.FirstAddress = new IPAddress(new byte[] { r[p], r[p + 1], r[p + 2], r[p + 3] }).ToString();
                }
                else if (type == 28 && len == 16)
                {
                    byte[] v6 = new byte[16];
                    Array.Copy(r, p, v6, 0, 16);
                    a.FirstAddress = new IPAddress(v6).ToString();
                }
            }
            p += len;
        }
        return a;
    }
}
'@
$script:TcpHelper = $null    # $null = not tried yet, $true = ready, $false = unavailable
$script:TcpType   = $null
$script:DnsType   = $null
$DnsTestName = 'www.google.com'   # what a "dns" target looks up each check

function Initialize-TcpHelper {
    if ($null -ne $script:TcpHelper) { return }
    try {
        if (-not ('PingWatchTcp' -as [type])) {
            Add-Type -TypeDefinition $TcpHelperSource -Language CSharp -IgnoreWarnings -ErrorAction Stop
        }
        $script:TcpType = 'PingWatchTcp' -as [type]
        $script:DnsType = 'PingWatchDns' -as [type]
        $script:TcpHelper = [bool]$script:TcpType -and [bool]$script:DnsType
    } catch {
        $script:TcpHelper = $false
        Write-Log "Port checks will use approximate timing and DNS checks are off (helper not available: $($_.Exception.Message))"
    }
}

# "host", "host:port" or "[IPv6]:port". A bare IPv6 address (several colons) is a ping target.
# "dns" times this PC's own DNS server; "dns:1.1.1.1" times that DNS server instead.
function ConvertFrom-TargetText([string]$Text) {
    $t = $Text.Trim()
    if ($t -match '^dns(?::(.+))?$') {
        $srv = ''
        if ($Matches[1]) { $srv = $Matches[1].Trim().Trim('[', ']') }
        return @{ HostName = $srv; Port = 0; HasPort = $false; IsDns = $true; DnsServer = $srv }
    }
    if ($t -match '^\[(.+)\]:(\d{1,5})$')   { return @{ HostName = $Matches[1]; Port = [int]$Matches[2]; HasPort = $true; IsDns = $false; DnsServer = '' } }
    if ($t -match '^([^:\s]+):(\d{1,5})$')  { return @{ HostName = $Matches[1]; Port = [int]$Matches[2]; HasPort = $true; IsDns = $false; DnsServer = '' } }
    return @{ HostName = $t.Trim('[', ']'); Port = 0; HasPort = $false; IsDns = $false; DnsServer = '' }
}

# ------------------------------------------------------------------ sound
# Builds a soft bell-like chime as an in-memory 16-bit mono WAV.
# Each note: 10 ms fade-in, exponential decay, short fade-out (no clicks).
function New-ChimeWav {
    param([double[]]$Freqs, [double]$Level)
    $rate    = 16000
    $noteLen = [int](0.9 * $rate)
    $step    = [int](0.28 * $rate)
    $total   = $step * ($Freqs.Count - 1) + $noteLen
    $buf     = New-Object double[] $total
    $attack  = 160
    $release = 480
    $decay   = [Math]::Exp(-4.5 / $rate)

    for ($n = 0; $n -lt $Freqs.Count; $n++) {
        $w   = 2 * [Math]::PI * $Freqs[$n] / $rate
        # sine oscillators by recurrence: y[i] = 2cos(w) * y[i-1] - y[i-2]
        $c1  = 2 * [Math]::Cos($w);     $y1a = -[Math]::Sin($w);     $y1b = -[Math]::Sin(2 * $w)
        $c2  = 2 * [Math]::Cos(2 * $w); $y2a = -[Math]::Sin(2 * $w); $y2b = -[Math]::Sin(4 * $w)
        $env = 1.0
        $off = $n * $step
        for ($i = 0; $i -lt $noteLen; $i++) {
            $y1 = $c1 * $y1a - $y1b; $y1b = $y1a; $y1a = $y1
            $y2 = $c2 * $y2a - $y2b; $y2b = $y2a; $y2a = $y2
            $a = $env
            if ($i -lt $attack) { $a = $a * $i / $attack }
            $left = $noteLen - $i
            if ($left -lt $release) { $a = $a * $left / $release }
            $buf[$off + $i] += $a * ($y1 + 0.2 * $y2)
            $env *= $decay
        }
    }

    return ,(ConvertTo-WavBytes $buf $Level $rate)
}

# Normalizes a buffer of samples to $Level and wraps it as a 16-bit mono WAV file in memory.
function ConvertTo-WavBytes([double[]]$Buf, [double]$Level, [int]$rate) {
    $total = $Buf.Count
    $peak = 0.000001
    foreach ($v in $Buf) { if ($v -gt $peak) { $peak = $v } elseif (-$v -gt $peak) { $peak = -$v } }
    $scale = $Level * 32767 / $peak
    $pcm = New-Object int16[] $total
    for ($i = 0; $i -lt $total; $i++) { $pcm[$i] = [int16]($Buf[$i] * $scale) }

    $dataLen = $total * 2
    $ms    = New-Object System.IO.MemoryStream
    $bw    = New-Object System.IO.BinaryWriter($ms)
    $ascii = [System.Text.Encoding]::ASCII
    $bw.Write($ascii.GetBytes('RIFF')); $bw.Write([int32](36 + $dataLen)); $bw.Write($ascii.GetBytes('WAVE'))
    $bw.Write($ascii.GetBytes('fmt ')); $bw.Write([int32]16)
    $bw.Write([int16]1)                 # PCM
    $bw.Write([int16]1)                 # mono
    $bw.Write([int32]$rate)
    $bw.Write([int32]($rate * 2))       # byte rate
    $bw.Write([int16]2)                 # block align
    $bw.Write([int16]16)                # bits per sample
    $bw.Write($ascii.GetBytes('data')); $bw.Write([int32]$dataLen)
    $bw.Flush()
    $header = $ms.ToArray()
    $bw.Dispose()

    $bytes = New-Object byte[] (44 + $dataLen)
    [Array]::Copy($header, $bytes, 44)
    [Buffer]::BlockCopy($pcm, 0, $bytes, 44, $dataLen)
    return ,$bytes
}

# Builds a sound from notes. Each note: F (start Hz), F2 (end Hz: a glide when different),
# At (start, s), Len (s), Decay (fade per second, 0 = steady), Attack and Release (s), and
# Partials: pairs of (frequency ratio, loudness) - a bell has uneven ratios, a beep just 1.
function New-SoundWav([object[]]$Notes, [double]$Level) {
    $rate = 16000
    $end = 0.0
    foreach ($nt in $Notes) { $end = [Math]::Max($end, $nt.At + $nt.Len) }
    $buf = New-Object double[] ([int]($end * $rate) + 1)
    foreach ($nt in $Notes) {
        $n = [int]($nt.Len * $rate)
        $off = [int]($nt.At * $rate)
        $attack = [Math]::Max(1, [int]($nt.Attack * $rate))
        $release = [Math]::Max(1, [int]($nt.Release * $rate))
        $decay = [Math]::Exp(-$nt.Decay / $rate)
        $fmul = [Math]::Pow($nt.F2 / $nt.F, 1.0 / $n)          # exponential glide, 1 when steady
        $parts = @($nt.Partials)
        $ratios = New-Object double[] ($parts.Count / 2)
        $amps = New-Object double[] ($parts.Count / 2)
        for ($p = 0; $p -lt $ratios.Count; $p++) { $ratios[$p] = $parts[2 * $p]; $amps[$p] = $parts[2 * $p + 1] }
        $phase = New-Object double[] $ratios.Count
        $f = [double]$nt.F
        $env = 1.0
        $twoPiOverRate = 2 * [Math]::PI / $rate
        for ($i = 0; $i -lt $n; $i++) {
            $v = 0.0
            for ($p = 0; $p -lt $ratios.Count; $p++) {
                $phase[$p] += $twoPiOverRate * $f * $ratios[$p]
                $v += $amps[$p] * [Math]::Sin($phase[$p])
            }
            $a = $env
            if ($i -lt $attack) { $a = $a * $i / $attack }
            $left = $n - $i
            if ($left -lt $release) { $a = $a * $left / $release }
            $buf[$off + $i] += $a * $v
            $env *= $decay
            $f *= $fmul
        }
    }
    return ,(ConvertTo-WavBytes $buf $Level $rate)
}

# The built-in sounds. Each style has a falling "down" version and a rising "back up" one.
function New-BuiltInSound([string]$Kind, [string]$Style, [double]$Level) {
    $down = ($Kind -eq 'Down')
    switch ($Style) {
        'Bell' {
            # struck bell: uneven partials, a long ring
            $bell = @(1.0, 1.0, 2.0, 0.5, 2.76, 0.35, 5.4, 0.15)
            if ($down) { $notes = @(@{ F = 330.0; F2 = 330.0; At = 0.0; Len = 2.2; Decay = 2.0; Attack = 0.004; Release = 0.08; Partials = $bell }) }
            else {
                $notes = @(@{ F = 659.25; F2 = 659.25; At = 0.0; Len = 1.2; Decay = 3.0; Attack = 0.004; Release = 0.08; Partials = $bell },
                           @{ F = 987.77; F2 = 987.77; At = 0.22; Len = 1.4; Decay = 3.0; Attack = 0.004; Release = 0.08; Partials = $bell })
            }
        }
        'Beeps' {
            # short electronic beeps: three falling for down, two quick rising for back up
            $tone = @(1.0, 1.0, 3.0, 0.12)
            if ($down) { $fs = @(987.77, 987.77, 739.99); $gap = 0.2 } else { $fs = @(880.0, 1318.51); $gap = 0.15 }
            $notes = @()
            for ($j = 0; $j -lt $fs.Count; $j++) {
                $notes += @{ F = $fs[$j]; F2 = $fs[$j]; At = $j * $gap; Len = 0.12; Decay = 0.0; Attack = 0.005; Release = 0.015; Partials = $tone }
            }
        }
        'Glide' {
            # a smooth sweep: down an octave, or up an octave
            if ($down) { $f1 = 880.0; $f2 = 440.0 } else { $f1 = 440.0; $f2 = 880.0 }
            $notes = @(@{ F = $f1; F2 = $f2; At = 0.0; Len = 0.8; Decay = 0.6; Attack = 0.03; Release = 0.15; Partials = @(1.0, 1.0, 2.0, 0.15) })
        }
        default {
            # Chime: the original soft three-note bell
            if ($down) { $freqs = 784.0, 659.25, 523.25 } else { $freqs = 523.25, 659.25, 784.0 }
            return ,(New-ChimeWav -Freqs $freqs -Level $Level)
        }
    }
    return ,(New-SoundWav $notes $Level)
}

# ---- the user's own sound files, played with Windows' media player (it can play .mp3 and
# has a volume control, which the built-in WAV player doesn't). Long files stop after 15 s.
$CustomSoundMaxSec = 15
$script:MediaPlayer   = $null
$script:MediaKind     = ''
$script:MediaStopAt   = [DateTime]::MaxValue
$script:MissingNoted  = @{}

function Get-MediaPlayer {
    if ($script:MediaPlayer) { return $script:MediaPlayer }
    try {
        Add-Type -AssemblyName PresentationCore -ErrorAction Stop
        $mp = New-Object System.Windows.Media.MediaPlayer
        $mp.add_MediaOpened({
            # now the length is known: block other chimes until it finishes (at most 15 s)
            try {
                $secs = $CustomSoundMaxSec
                if ($script:MediaPlayer.NaturalDuration.HasTimeSpan) { $secs = [Math]::Min($CustomSoundMaxSec, $script:MediaPlayer.NaturalDuration.TimeSpan.TotalSeconds) }
                $script:ChimeUntil = $script:ChimeStarted.AddSeconds($secs)
                $script:MediaStopAt = $script:ChimeStarted.AddSeconds($CustomSoundMaxSec)
            } catch { }
        })
        $mp.add_MediaFailed({
            param($src, $evt)
            $kind = $script:MediaKind
            Write-Log ("Couldn't play the custom {0} sound ({1}); playing the built-in Chime instead" -f (Get-SoundLabel $kind).ToLower(), $evt.ErrorException.Message) -ToFile
            $script:ChimeUntil = [DateTime]::MinValue
            Invoke-SoundBytes $kind 'Chime' ([DateTime]::Now)
        })
        $script:MediaPlayer = $mp
    } catch {
        Write-Log "Custom sound files can't be played on this PC ($($_.Exception.Message)); using the built-in sounds" -ToFile
    }
    return $script:MediaPlayer
}

function Get-SoundLabel([string]$Kind) { if ($Kind -eq 'Down') { return 'Down' } return 'Back Up' }

# called every tick (watching or not): stops a long custom sound file at 15 seconds
function Step-CustomSound {
    if ($script:MediaPlayer -and [DateTime]::Now -ge $script:MediaStopAt) {
        $script:MediaStopAt = [DateTime]::MaxValue
        try { $script:MediaPlayer.Stop() } catch { }
    }
}

# a built-in sound, built once per kind, style and volume (building one takes up to a second)
function Get-SoundBytes([string]$Kind, [string]$Style) {
    $vol = [string]$Settings['Volume']
    $key = "$Kind|$Style|$vol"
    if (-not $script:SoundCache.ContainsKey($key)) {
        $level = $VolumeLevels[$vol]
        if ($Kind -eq 'Slow') { $script:SoundCache[$key] = New-ChimeWav -Freqs (659.25, 587.33) -Level ($level * 0.7) }   # E5 D5, softer
        else { $script:SoundCache[$key] = New-BuiltInSound $Kind $Style $level }
    }
    return ,$script:SoundCache[$key]
}

# builds the chosen sounds ahead of time, so an alarm never waits for them
$script:SoundsWarmAt = [DateTime]::Now.AddSeconds(3)
function Initialize-SoundCache {
    $script:SoundsWarmAt = [DateTime]::MaxValue
    try {
        foreach ($k in @('Down', 'Up', 'Slow')) {
            $style = 'Chime'
            if ($k -ne 'Slow') { $style = [string]$Settings["${k}Sound"] }
            if ($style -ne 'Custom') { [void](Get-SoundBytes $k $style) }
        }
    } catch { }
}

# plays a built-in sound
function Invoke-SoundBytes([string]$Kind, [string]$Style, [DateTime]$Now) {
    $bytes = Get-SoundBytes $Kind $Style
    if ($script:Player) { $script:Player.Stop(); $script:Player.Dispose() }
    $stream = New-Object System.IO.MemoryStream (,$bytes)
    $script:Player = New-Object System.Media.SoundPlayer($stream)
    $script:Player.Play()
    # 16-bit mono at 16 kHz = 32000 bytes per second after the 44-byte header
    $script:ChimeUntil = $Now.AddSeconds(($bytes.Length - 44) / 32000.0)
}

# plays the user's own file for Down or Up; $false if it can't (then the caller uses Chime)
function Invoke-CustomSound([string]$Kind, [DateTime]$Now) {
    $path = [string]$Settings["${Kind}SoundFile"]
    if (-not $path -or -not (Test-Path -LiteralPath $path)) {
        if (-not $script:MissingNoted.ContainsKey("$Kind|$path")) {
            $script:MissingNoted["$Kind|$path"] = $true
            Write-Log ("The custom {0} sound file wasn't found ({1}); playing the built-in Chime instead" -f (Get-SoundLabel $Kind).ToLower(), $path) -ToFile
        }
        return $false
    }
    $mp = Get-MediaPlayer
    if (-not $mp) { return $false }
    if ($script:Player) { try { $script:Player.Stop() } catch { } }
    $script:MediaKind = $Kind
    $mp.Volume = $MediaVolumes[[string]$Settings['Volume']]
    $mp.Open((New-Object System.Uri($path)))
    $mp.Play()
    # until the file reports its length (MediaOpened), assume 3 seconds
    $script:ChimeUntil = $Now.AddSeconds(3)
    $script:MediaStopAt = $Now.AddSeconds($CustomSoundMaxSec)
    return $true
}

$script:SoundCache   = @{}
$script:Player       = $null
$script:ChimeKind    = ''
$script:ChimeStarted = [DateTime]::MinValue
$script:ChimeUntil   = [DateTime]::MinValue
$ChimeQuietSec = 4                                   # same chime again within this many seconds is skipped
$ChimePriority = @{ 'Down' = 3; 'Slow' = 2; 'Up' = 1 }
$script:PendingChime = ''                            # more important chime waiting for the current one to finish
$script:Muted = $false                               # Mute button: no chimes at all (this session only)

# Plays a chime without cutting off one that is already playing, so several targets
# changing state at once give one clean chime instead of a stutter.
#   - nothing plays during quiet hours (except Test Sound)
#   - a chime still playing is never cut off; a more important one (Down > Slow > Up)
#     waits and plays as soon as it finishes
#   - the same chime asked for again within $ChimeQuietSec seconds is skipped
#     (-Repeat, used by the repeat timer, skips only this rule)
#   - -Force (Test Sound) always plays
function Invoke-Chime([string]$Kind, [switch]$Repeat, [switch]$Force) {
    $now = [DateTime]::Now
    if (-not $Force) {
        if ($script:Muted) { return }
        if (Test-QuietNow) { return }
        if ($now -lt $script:ChimeUntil) {
            if ($ChimePriority[$Kind] -gt $ChimePriority[$script:ChimeKind] -and
                ($script:PendingChime -eq '' -or $ChimePriority[$Kind] -gt $ChimePriority[$script:PendingChime])) {
                $script:PendingChime = $Kind
            }
            return
        } elseif (-not $Repeat -and $Kind -eq $script:ChimeKind -and
                  ($now - $script:ChimeStarted).TotalSeconds -lt $ChimeQuietSec) {
            return
        }
    }
    try {
        $script:ChimeKind    = $Kind
        $script:ChimeStarted = $now
        if ($script:MediaPlayer) { try { $script:MediaPlayer.Stop() } catch { } }
        $style = 'Chime'
        if ($Kind -eq 'Down' -or $Kind -eq 'Up') { $style = [string]$Settings["${Kind}Sound"] }
        if ($style -eq 'Custom') {
            if (Invoke-CustomSound $Kind $now) { return }
            $style = 'Chime'                    # file missing or unplayable
        }
        Invoke-SoundBytes $Kind $style $now
    } catch {
        Write-Log "Could not play sound: $($_.Exception.Message)"
    }
}

function Stop-Chime {
    if ($script:Player) { try { $script:Player.Stop() } catch { } }
    if ($script:MediaPlayer) { try { $script:MediaPlayer.Stop() } catch { } }
    $script:MediaStopAt = [DateTime]::MaxValue
    $script:ChimeUntil = [DateTime]::MinValue
    $script:PendingChime = ''
}

# called every tick: play a waiting chime once the current one has finished (+ a short gap)
function Invoke-PendingChime {
    if ($script:PendingChime -eq '') { return }
    if ([DateTime]::Now -lt $script:ChimeUntil.AddMilliseconds(250)) { return }
    $kind = $script:PendingChime
    $script:PendingChime = ''
    if ($kind -eq 'Down' -and -not (Test-AlarmActive)) { return }   # muted or recovered meanwhile
    Invoke-Chime $kind -Repeat
}

# ------------------------------------------------------------------ helpers
function Format-Duration([TimeSpan]$ts) {
    if ($ts.TotalDays -ge 1) { return ('{0}d {1:hh\:mm\:ss}' -f [int][Math]::Floor($ts.TotalDays), $ts) }
    return ('{0:hh\:mm\:ss}' -f $ts)
}

# The PingWatch icon: this PC, the router and the internet as three dots on a line, the last
# one pinging, in white on a tile that takes the status color (easy to spot at tray size).
# Drawn on a 64-unit grid and scaled, so the same drawing makes the 16 px tray icon and the
# 32 px window icon.
function New-PathIcon([System.Drawing.Color]$Color, [int]$Size) {
    $bmp = New-PathBitmap $Color $Size
    $icon = [System.Drawing.Icon]::FromHandle($bmp.GetHicon())
    $bmp.Dispose()
    return $icon
}

function New-PathBitmap([System.Drawing.Color]$Color, [int]$Size) {
    $bmp = New-Object System.Drawing.Bitmap $Size, $Size
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.Clear([System.Drawing.Color]::Transparent)
    $g.ScaleTransform(($Size / 64.0), ($Size / 64.0))
    $navy = [System.Drawing.Color]::FromArgb(22, 35, 63)
    $round = [System.Drawing.Drawing2D.LineCap]::Round

    # rounded tile: status color, navy outline
    $tile = New-Object System.Drawing.Drawing2D.GraphicsPath
    $tile.AddArc(2, 2, 28, 28, 180, 90)
    $tile.AddArc(34, 2, 28, 28, 270, 90)
    $tile.AddArc(34, 34, 28, 28, 0, 90)
    $tile.AddArc(2, 34, 28, 28, 90, 90)
    $tile.CloseFigure()
    $fill = New-Object System.Drawing.SolidBrush $Color
    $edge = New-Object System.Drawing.Pen $navy, 3
    $g.FillPath($fill, $tile)
    $g.DrawPath($edge, $tile)

    # the path in white: a line with three dots (this PC, router, internet)
    $white = [System.Drawing.Color]::White
    $line = New-Object System.Drawing.Pen $white, 4
    $line.StartCap = $round; $line.EndCap = $round
    $g.DrawLine($line, 12, 42, 50, 42)
    $nb = New-Object System.Drawing.SolidBrush $white
    $g.FillEllipse($nb, 6.5, 36.5, 11, 11)
    $g.FillEllipse($nb, 25.5, 36.5, 11, 11)
    $sb = New-Object System.Drawing.SolidBrush $white
    $g.FillEllipse($sb, 43.5, 35.5, 13, 13)

    # two signal arcs above the far end, the outer one fainter
    $arc1 = New-Object System.Drawing.Pen $white, 4
    $arc1.StartCap = $round; $arc1.EndCap = $round
    $g.DrawArc($arc1, 37.0, 27.38, 26.0, 26.0, 226.2, 87.6)
    $faint = [System.Drawing.Color]::FromArgb(170, 255, 255, 255)
    $arc2 = New-Object System.Drawing.Pen $faint, 4
    $arc2.StartCap = $round; $arc2.EndCap = $round
    $g.DrawArc($arc2, 29.0, 16.7, 42.0, 42.0, 224.4, 91.2)

    foreach ($d in @($tile, $fill, $edge, $line, $nb, $sb, $arc1, $arc2, $g)) { $d.Dispose() }
    return $bmp
}

$Colors = @{
    Off  = [System.Drawing.Color]::FromArgb(165, 165, 165)
    Idle = [System.Drawing.Color]::FromArgb(110, 110, 110)
    Up   = [System.Drawing.Color]::FromArgb(34, 139, 34)
    Warn = [System.Drawing.Color]::FromArgb(214, 120, 0)
    Down = [System.Drawing.Color]::FromArgb(178, 34, 34)
    Hint = [System.Drawing.Color]::FromArgb(0, 103, 192)
}
# one color per target row, used by the row number and the plotter line
$SeriesColors = @(
    [System.Drawing.Color]::FromArgb(31, 119, 180),
    [System.Drawing.Color]::FromArgb(255, 127, 14),
    [System.Drawing.Color]::FromArgb(44, 160, 44),
    [System.Drawing.Color]::FromArgb(148, 103, 189),
    [System.Drawing.Color]::FromArgb(140, 86, 75),
    [System.Drawing.Color]::FromArgb(227, 119, 194),
    [System.Drawing.Color]::FromArgb(23, 190, 207),
    [System.Drawing.Color]::FromArgb(188, 189, 34),
    [System.Drawing.Color]::FromArgb(127, 127, 127),
    [System.Drawing.Color]::FromArgb(214, 39, 40),
    # rows 11-20: darker, different hues, still readable on white
    [System.Drawing.Color]::FromArgb(31, 58, 147),
    [System.Drawing.Color]::FromArgb(128, 0, 0),
    [System.Drawing.Color]::FromArgb(0, 128, 128),
    [System.Drawing.Color]::FromArgb(128, 128, 0),
    [System.Drawing.Color]::FromArgb(199, 21, 133),
    [System.Drawing.Color]::FromArgb(0, 100, 0),
    [System.Drawing.Color]::FromArgb(139, 69, 19),
    [System.Drawing.Color]::FromArgb(106, 90, 205),
    [System.Drawing.Color]::FromArgb(204, 85, 0),
    [System.Drawing.Color]::FromArgb(40, 40, 40)
)
$Icons = @{}          # window and taskbar (32 px)
$TrayIcons = @{}      # notification area (16 px)
foreach ($k in $Colors.Keys) {
    $Icons[$k]     = New-PathIcon $Colors[$k] 32
    $TrayIcons[$k] = New-PathIcon $Colors[$k] 16
}

# ------------------------------------------------------------------ name and icon in notifications
# Windows heads PingWatch's notifications with its app ID (PingWatch.NetworkMonitor) unless a
# display name is registered for that ID. This registers "PingWatch" and the green icon for the
# current user only (HKCU, no administrator rights needed), and only writes when something is
# missing or different. The icon is saved beside the script as PingWatch-notify.png.
$NotifyKey      = 'HKCU:\Software\Classes\AppUserModelId\PingWatch.NetworkMonitor'
$NotifyIconPath = Join-Path $AppDir 'PingWatch-notify.png'
function Register-NotifyIdentity {
    try {
        if (-not (Test-Path -LiteralPath $NotifyIconPath)) {
            $bmp = New-PathBitmap $Colors['Up'] 96
            try { $bmp.Save($NotifyIconPath, [System.Drawing.Imaging.ImageFormat]::Png) } finally { $bmp.Dispose() }
        }
        if (-not (Test-Path -LiteralPath $NotifyKey)) { [void](New-Item -Path $NotifyKey -Force) }
        $cur = Get-ItemProperty -LiteralPath $NotifyKey -ErrorAction SilentlyContinue
        if ($cur.DisplayName -ne 'PingWatch') {
            [void](New-ItemProperty -LiteralPath $NotifyKey -Name 'DisplayName' -Value 'PingWatch' -PropertyType ExpandString -Force)
        }
        if ($cur.IconUri -ne $NotifyIconPath) {
            [void](New-ItemProperty -LiteralPath $NotifyKey -Name 'IconUri' -Value $NotifyIconPath -PropertyType ExpandString -Force)
        }
    } catch { }      # cosmetic only: notifications still work without it
}
Register-NotifyIdentity

# ------------------------------------------------------------------ Start with Windows
$StartupLnk = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::Startup)) 'PingWatch.lnk'

# True if PingWatch.lnk in the Startup folder launches this copy of the script.
function Test-StartupShortcut {
    if (-not $ScriptPath -or -not (Test-Path -LiteralPath $StartupLnk)) { return $false }
    try {
        $shell = New-Object -ComObject WScript.Shell
        $lnk = $shell.CreateShortcut($StartupLnk)
        return ($lnk.Arguments.IndexOf($ScriptPath, [StringComparison]::OrdinalIgnoreCase) -ge 0)
    } catch { return $false }
}

function Set-StartupShortcut([bool]$On) {
    try {
        if ($On) {
            $shell = New-Object -ComObject WScript.Shell
            $lnk = $shell.CreateShortcut($StartupLnk)
            # conhost.exe hosts the console itself, so -WindowStyle Hidden works even when
            # Windows Terminal is the default terminal (Windows 11), which would otherwise
            # leave an empty terminal window open
            $lnk.TargetPath = Join-Path $env:SystemRoot 'System32\conhost.exe'
            $lnk.Arguments = '"{0}" -NoProfile -ExecutionPolicy Bypass -STA -WindowStyle Hidden -File "{1}" -AutoStart -Minimized' -f (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'), $ScriptPath
            $lnk.WorkingDirectory = Split-Path -Parent $ScriptPath
            $lnk.WindowStyle = 7          # minimized
            $ico = Join-Path (Split-Path -Parent $ScriptPath) 'PingWatch.ico'
            if (Test-Path -LiteralPath $ico) { $lnk.IconLocation = "$ico,0" }
            $lnk.Description = 'PingWatch'
            $lnk.Save()
            Write-Log "Will start with Windows (shortcut: $StartupLnk)" -ToFile
        } elseif (Test-StartupShortcut) {
            Remove-Item -LiteralPath $StartupLnk -Force
            Write-Log 'Will no longer start with Windows' -ToFile
        }
    } catch {
        Write-Log "Could not change the Startup shortcut: $($_.Exception.Message)"
    }
}

# ------------------------------------------------------------------ window
$FormWidth     = 700     # window width with the graph hidden
$PlotFormWidth = 780     # window width with the graph shown
$TopY      = 30        # first row below the Settings menu bar
$RowTopMain = 150       # first target row
$RowTop    = $RowTopMain
$RowH          = 27

$form = New-Object System.Windows.Forms.Form
if ($AppVersion -match '^\d') { $AppTitle = "PingWatch v$AppVersion" } else { $AppTitle = "PingWatch $AppVersion" }
$form.Text = $AppTitle
$form.ClientSize = New-Object System.Drawing.Size($FormWidth, 500)
$form.FormBorderStyle = [System.Windows.Forms.FormBorderStyle]::FixedSingle
$form.MaximizeBox = $false
$form.StartPosition = [System.Windows.Forms.FormStartPosition]::CenterScreen
$form.Font = New-Object System.Drawing.Font('Segoe UI', 9)
$form.Icon = $Icons['Idle']

$toolTip = New-Object System.Windows.Forms.ToolTip
$toolTip.AutoPopDelay = 15000      # long enough to read the multi-line ones

function Add-Label([string]$Text, [int]$X, [int]$Y, [int]$W = 150, $Parent = $form) {
    $lbl = New-Object System.Windows.Forms.Label
    $lbl.Text = $Text
    $lbl.Location = New-Object System.Drawing.Point($X, $Y)
    $lbl.Size = New-Object System.Drawing.Size($W, 20)
    $Parent.Controls.Add($lbl)
    return $lbl
}
# a label only as wide as its text (1 px when blank); its height stays as set, so it never
# reaches into the control below it
function Set-LabelFit($Lbl, [int]$Slack = 2) {
    $w = 1
    if ($Lbl.Text) { $w = $Lbl.GetPreferredSize([System.Drawing.Size]::Empty).Width + $Slack }
    $Lbl.AutoSize = $false
    if ($Lbl.Width -ne $w) { $Lbl.Width = $w }
}
# a row's Check or Lost label: as wide as its text (1 px while blank), re-measured only when the
# text's length changes (the Lost figure changes on every check; a little slack covers "." vs
# digits). It is never hidden for being blank: the scrolling list moves only controls that are
# showing, so a label hidden during a scroll would come back out of line with its row.
$script:FitLen = @{}
function Update-RowLabelFit($Lbl, [string]$Key) {
    $len = $Lbl.Text.Length
    if ($script:FitLen[$Key] -ne $len) { $script:FitLen[$Key] = $len; Set-LabelFit $Lbl 8 }
}
function Add-Number([int]$X, [int]$Y, [int]$Min, [int]$Max, $Value, $Parent = $form) {
    $num = New-Object System.Windows.Forms.NumericUpDown
    $num.Location = New-Object System.Drawing.Point($X, $Y)
    $num.Size = New-Object System.Drawing.Size(62, 23)
    $num.Minimum = $Min
    $num.Maximum = $Max
    $num.Value = [decimal][Math]::Min([Math]::Max([double]$Value, $Min), $Max)
    $Parent.Controls.Add($num)
    return $num
}
function Add-Button([string]$Text, [int]$X, [int]$Y) {
    $btn = New-Object System.Windows.Forms.Button
    $btn.Text = $Text
    $btn.Location = New-Object System.Drawing.Point($X, $Y)
    $btn.Size = New-Object System.Drawing.Size(96, 30)
    $form.Controls.Add($btn)
    return $btn
}
function Add-TimePicker([int]$X, [int]$Y, [DateTime]$Value, $Parent = $form) {
    $dtp = New-Object System.Windows.Forms.DateTimePicker
    $dtp.Format = [System.Windows.Forms.DateTimePickerFormat]::Custom
    $dtp.CustomFormat = 'HH:mm'
    $dtp.ShowUpDown = $true
    $dtp.Location = New-Object System.Drawing.Point($X, $Y)
    $dtp.Size = New-Object System.Drawing.Size(62, 23)
    $dtp.Value = $Value
    $Parent.Controls.Add($dtp)
    return $dtp
}

# ---- the Settings menu bar (checkbox options and "More Settings...")
$menuBar = New-Object System.Windows.Forms.MenuStrip
$menuBar.ShowItemToolTips = $true
$form.MainMenuStrip = $menuBar
$form.Controls.Add($menuBar)

# ---- main window: only the everyday settings
$btnDetect    = Add-Button 'Auto-Detect Path...' 12 $TopY
$btnDetect.Size = New-Object System.Drawing.Size(160, 27)
$DetectTip = 'Find your router, cable modem and provider, add Cloudflare, Quad9 and Google, and fill in the targets in path order'
$toolTip.SetToolTip($btnDetect, $DetectTip)
$script:RedetectHint = $false     # orange: a VPN change left the targets set up for the other path
# stands out as the first thing to click: blue with white bold text (gray while disabled)
$btnDetect.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
$btnDetect.FlatAppearance.BorderSize = 0
$btnDetect.FlatAppearance.MouseOverBackColor = [System.Drawing.Color]::FromArgb(0, 84, 158)
$btnDetect.FlatAppearance.MouseDownBackColor = [System.Drawing.Color]::FromArgb(0, 66, 124)
$btnDetect.BackColor = $Colors['Hint']
$btnDetect.ForeColor = [System.Drawing.Color]::White
$btnDetect.Font = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Bold)
$btnDetect.Cursor = [System.Windows.Forms.Cursors]::Hand
$btnDetect.add_EnabledChanged({
    if ($btnDetect.Enabled) {
        if ($script:RedetectHint) { $btnDetect.BackColor = $Colors['Warn'] } else { $btnDetect.BackColor = $Colors['Hint'] }
        $btnDetect.ForeColor = [System.Drawing.Color]::White
    }
    else { $btnDetect.BackColor = [System.Drawing.Color]::FromArgb(200, 200, 200); $btnDetect.ForeColor = [System.Drawing.Color]::FromArgb(110, 110, 110) }
})

# second row: how many targets and how loud; third row: how often and how many misses
Set-LabelFit (Add-Label 'Number of Targets'          12  ($TopY + 36) 140)
$numCount     = Add-Number 152 ($TopY + 33) 1 $MaxTargets $Settings['Count']
Set-LabelFit (Add-Label 'Volume'                     230 ($TopY + 36) 125)
$cmbVolume = New-Object System.Windows.Forms.ComboBox
$cmbVolume.DropDownStyle = [System.Windows.Forms.ComboBoxStyle]::DropDownList
$cmbVolume.Location = New-Object System.Drawing.Point(356, ($TopY + 33))
$cmbVolume.Size = New-Object System.Drawing.Size(80, 23)
[void]$cmbVolume.Items.AddRange(@('Soft', 'Medium', 'Loud'))
$cmbVolume.SelectedItem = [string]$Settings['Volume']
$form.Controls.Add($cmbVolume)

Set-LabelFit (Add-Label 'Check Every (seconds)'      12  ($TopY + 68) 140)
$numInterval  = Add-Number 152 ($TopY + 65) 1 3600 $Settings['Interval']
Set-LabelFit (Add-Label 'Misses Before Alarm'        230 ($TopY + 68) 125)
$numThreshold = Add-Number 356 ($TopY + 65) 1 100 $Settings['Threshold']
# top row, beside Auto-Detect Path
$btnAdd = Add-Button 'Add Presets...' 180 $TopY
$btnAdd.Size = New-Object System.Drawing.Size(110, 27)
$toolTip.SetToolTip($btnAdd, "Add targets after your current ones:`r`n- Well-known internet checks: big companies' DNS servers and websites`r`n- Tailscale devices: from your Tailscale network (tailnet)")
$mnuAdd = New-Object System.Windows.Forms.ContextMenuStrip
$miAddWellKnown = New-Object System.Windows.Forms.ToolStripMenuItem('Well-Known Internet Checks...')
$miAddWellKnown.ToolTipText = "Fill the rows after your targets with checks of big companies' DNS servers and websites"
$miAddTailscale = New-Object System.Windows.Forms.ToolStripMenuItem('Tailscale Devices...')
$miAddTailscale.ToolTipText = 'Pick devices from your Tailscale network (tailnet) to watch'
[void]$mnuAdd.Items.Add($miAddWellKnown)
[void]$mnuAdd.Items.Add($miAddTailscale)

# ---- top right: the last outage at a glance
$pnlOutage = New-Object System.Windows.Forms.Panel
$pnlOutage.BorderStyle = [System.Windows.Forms.BorderStyle]::FixedSingle
$pnlOutage.BackColor = [System.Drawing.Color]::White
$pnlOutage.Location = New-Object System.Drawing.Point(532, $TopY)
# a bold title and three single lines, each cut short with "..." rather than wrapping;
# heights follow the real font size, so nothing is pushed out of sight at other display scalings
$OutTitleFont = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Bold)
$OutLineFont  = New-Object System.Drawing.Font('Segoe UI', 8.25)
$outTitleH = $OutTitleFont.Height + 1
$outLineH  = $OutLineFont.Height
$lblOutTitle = New-Object System.Windows.Forms.Label
$lblOutTitle.Location = New-Object System.Drawing.Point(5, 2)
$lblOutTitle.Size = New-Object System.Drawing.Size(224, $outTitleH)
$lblOutTitle.AutoEllipsis = $true
$lblOutTitle.Font = $OutTitleFont
$pnlOutage.Controls.Add($lblOutTitle)
$OutLines = @()
for ($i = 0; $i -lt 3; $i++) {
    $ol = New-Object System.Windows.Forms.Label
    $ol.Location = New-Object System.Drawing.Point(5, (2 + $outTitleH + $i * $outLineH))
    $ol.Size = New-Object System.Drawing.Size(224, $outLineH)
    $ol.AutoEllipsis = $true
    $ol.Font = $OutLineFont
    $ol.ForeColor = [System.Drawing.Color]::DimGray
    $pnlOutage.Controls.Add($ol)
    $OutLines += $ol
}
$pnlOutage.Size = New-Object System.Drawing.Size(236, (2 + $outTitleH + 3 * $outLineH + 4))
$form.Controls.Add($pnlOutage)
$OutageTip = "When the local network or the internet was last down (the big bar turned red).`r`nCounted from the history kept beside PingWatch. More detail: Summary... and the ISP report.`r`nLast line: how many times each target has gone DOWN since PingWatch was opened."
foreach ($c in @($pnlOutage, $lblOutTitle, $OutLines[0], $OutLines[1])) { $toolTip.SetToolTip($c, $OutageTip) }
$script:OutCountsTip = ''

# ---- "More Settings..." window: numbers that rarely change
$dlgSettings = New-Object System.Windows.Forms.Form
$dlgSettings.Text = 'PingWatch - More Settings'
$dlgSettings.FormBorderStyle = [System.Windows.Forms.FormBorderStyle]::FixedDialog
$dlgSettings.MaximizeBox = $false
$dlgSettings.MinimizeBox = $false
$dlgSettings.ShowInTaskbar = $false
$dlgSettings.StartPosition = [System.Windows.Forms.FormStartPosition]::CenterParent
$dlgSettings.Font = $form.Font
$dlgSettings.ClientSize = New-Object System.Drawing.Size(372, 318)

$dy = 14
[void](Add-Label 'Timeout (ms)'                   14 ($dy + 3) 190 $dlgSettings)
$numTimeout   = Add-Number 210 $dy 250 10000 $Settings['TimeoutMs'] $dlgSettings
$dy += 30
[void](Add-Label 'Repeat Alarm (s, 0 = once)'     14 ($dy + 3) 190 $dlgSettings)
$numRepeat    = Add-Number 210 $dy 0 3600 $Settings['RepeatSec'] $dlgSettings
$toolTip.SetToolTip($numRepeat, 'How often the Down sound plays again while anything is still down. 0 = play it once.')
$dy += 30

# Down Sound / Back Up Sound: four built-in sounds or a file of your own, each with a Play button
$SoundChoices = @('Chime', 'Bell', 'Beeps', 'Glide', 'Custom File...')
$script:SoundCombos = @{}
$script:SoundFileLabels = @{}
$script:SoundPrev = @{}
function Update-SoundFileLabel([string]$Kind) {
    $lbl = $script:SoundFileLabels[$Kind]
    $path = [string]$Settings["${Kind}SoundFile"]
    if ([string]$Settings["${Kind}Sound"] -eq 'Custom' -and $path) {
        $lbl.Text = 'File: ' + [System.IO.Path]::GetFileName($path) + ' (click to change)'
        $lbl.Cursor = [System.Windows.Forms.Cursors]::Hand
        $toolTip.SetToolTip($lbl, "$path`r`nClick to choose a different file.")
    } else {
        $lbl.Cursor = [System.Windows.Forms.Cursors]::Default
        $lbl.Text = ''
        $toolTip.SetToolTip($lbl, '')
    }
}
# asks for a sound file; $true if one was chosen
function Select-SoundFile([string]$Kind) {
    $ofd = New-Object System.Windows.Forms.OpenFileDialog
    $ofd.Title = 'PingWatch - Choose the {0} Sound' -f (Get-SoundLabel $Kind)
    $ofd.Filter = 'Sound files (*.wav;*.mp3;*.wma)|*.wav;*.mp3;*.wma|All files (*.*)|*.*'
    $old = [string]$Settings["${Kind}SoundFile"]
    if ($old -and (Test-Path -LiteralPath (Split-Path -Parent $old))) { $ofd.InitialDirectory = Split-Path -Parent $old }
    else { $ofd.InitialDirectory = [Environment]::GetFolderPath('MyMusic') }
    if ($ofd.ShowDialog($dlgSettings) -ne [System.Windows.Forms.DialogResult]::OK) { return $false }
    $Settings["${Kind}SoundFile"] = $ofd.FileName
    return $true
}
foreach ($kind in @('Down', 'Up')) {
    if ($kind -eq 'Down') { $text = 'Down Sound' } else { $text = 'Back Up Sound' }
    [void](Add-Label $text 14 ($dy + 3) 190 $dlgSettings)
    $cmb = New-Object System.Windows.Forms.ComboBox
    $cmb.DropDownStyle = [System.Windows.Forms.ComboBoxStyle]::DropDownList
    $cmb.Location = New-Object System.Drawing.Point(210, $dy)
    $cmb.Size = New-Object System.Drawing.Size(96, 23)
    [void]$cmb.Items.AddRange($SoundChoices)
    $cur = [string]$Settings["${kind}Sound"]
    if ($cur -eq 'Custom') { $cmb.SelectedIndex = 4 } else { $cmb.SelectedItem = $cur }
    $cmb.Tag = $kind
    $dlgSettings.Controls.Add($cmb)
    $script:SoundCombos[$kind] = $cmb
    $script:SoundPrev[$kind] = $cmb.SelectedIndex
    $btn = New-Object System.Windows.Forms.Button
    $btn.Text = 'Play'
    $btn.Location = New-Object System.Drawing.Point(310, ($dy - 1))
    $btn.Size = New-Object System.Drawing.Size(48, 25)
    $btn.Tag = $kind
    $dlgSettings.Controls.Add($btn)
    $btn.add_Click({ param($src, $evt) Invoke-Chime ([string]$src.Tag) -Force })
    if ($kind -eq 'Down') {
        $toolTip.SetToolTip($cmb, 'The sound when a target goes down (and each time Repeat Alarm repeats it). Custom File... plays a .wav, .mp3 or .wma of your own.')
    } else {
        $toolTip.SetToolTip($cmb, 'The sound when a target answers again (with Chime When a Target Comes Back turned on in the Settings menu). Custom File... plays a .wav, .mp3 or .wma of your own.')
    }
    $toolTip.SetToolTip($btn, 'Play this sound at the chosen volume')
    $dy += 26
    $lblFile = Add-Label '' 210 $dy 148 $dlgSettings
    $lblFile.ForeColor = [System.Drawing.Color]::DimGray
    $lblFile.AutoEllipsis = $true
    $lblFile.Tag = $kind
    $lblFile.add_Click({
        param($src, $evt)
        $k = [string]$src.Tag
        if ([string]$Settings["${k}Sound"] -ne 'Custom') { return }
        if (Select-SoundFile $k) { Update-SoundFileLabel $k; Save-Settings }
    })
    $script:SoundFileLabels[$kind] = $lblFile
    Update-SoundFileLabel $kind
    $dy += 22
    $cmb.add_SelectedIndexChanged({
        param($src, $evt)
        $k = [string]$src.Tag
        if ($src.SelectedIndex -eq $script:SoundPrev[$k] -and $src.SelectedIndex -ne 4) { return }
        if ($src.SelectedIndex -eq 4) {
            # Custom File...: choose a file; cancelling keeps the previous choice
            if (Select-SoundFile $k) { $Settings["${k}Sound"] = 'Custom' }
            elseif ([string]$Settings["${k}Sound"] -ne 'Custom') { $src.SelectedIndex = $script:SoundPrev[$k]; return }
        } else {
            $Settings["${k}Sound"] = [string]$src.SelectedItem
            $script:SoundsWarmAt = [DateTime]::Now.AddSeconds(1)
        }
        $script:SoundPrev[$k] = $src.SelectedIndex
        Update-SoundFileLabel $k
        Save-Settings
    })
}
$dy += 4
[void](Add-Label 'Slow Over (ms, 0 = off)'        14 ($dy + 3) 190 $dlgSettings)
$numSlow      = Add-Number 210 $dy 0 10000 $Settings['SlowMs'] $dlgSettings
$toolTip.SetToolTip($numSlow, 'Warn when this many replies in a row (the "Misses Before Alarm" number) are slower than this')
$dy += 30
[void](Add-Label 'Spike Over (ms, 0 = off)'       14 ($dy + 3) 190 $dlgSettings)
$numSpike     = Add-Number 210 $dy 0 10000 $Settings['SpikeMs'] $dlgSettings
$toolTip.SetToolTip($numSpike, 'Log any single reply slower than this as a spike (the Slow warning needs several in a row)')
$dy += 30
[void](Add-Label 'Busy Line Over (Mb/s, 0 = auto)' 14 ($dy + 3) 190 $dlgSettings)
$numBusy      = Add-Number 210 $dy 0 100000 $Settings['BusyMbps'] $dlgSettings
$toolTip.SetToolTip($numBusy, "Checks made while this PC sends or receives at least this much`r`ncount as 'under load': kept apart from idle loss, and used for the queue check.`r`n0 = automatic: half the highest rate seen on this network adapter.")
$dy += 30
[void](Add-Label 'Keep History (days)'            14 ($dy + 3) 190 $dlgSettings)
$numHistDays  = Add-Number 210 $dy 1 365 $Settings['HistoryDays'] $dlgSettings
$toolTip.SetToolTip($numHistDays, 'Daily check files in the history folder older than this are deleted')
$dy += 30
[void](Add-Label 'Quiet Hours from'               14 ($dy + 3) 190 $dlgSettings)
$dtpQuietFrom = Add-TimePicker 210 $dy (ConvertTo-TimeOfDay ([string]$Settings['QuietFrom']) '22:00') $dlgSettings
[void](Add-Label 'to'                             276 ($dy + 3) 20 $dlgSettings)
$dtpQuietTo   = Add-TimePicker 298 $dy (ConvertTo-TimeOfDay ([string]$Settings['QuietTo']) '07:00') $dlgSettings
$dy += 34
$lblMoreNote  = Add-Label 'Grayed-out settings and Clear History work after you stop watching. Turn quiet hours on or off in the Settings menu.' 14 $dy 344 $dlgSettings
$lblMoreNote.Height = 3 * $lblMoreNote.Font.Height + 2     # room for three lines at any display scaling
$lblMoreNote.ForeColor = [System.Drawing.Color]::DimGray
$btnMoreOk = New-Object System.Windows.Forms.Button
$btnMoreOk.Text = 'OK'
$btnMoreOk.Size = New-Object System.Drawing.Size(90, 28)
$btnMoreOk.Location = New-Object System.Drawing.Point(268, ($dy + $lblMoreNote.Height + 8))
$btnMoreOk.DialogResult = [System.Windows.Forms.DialogResult]::OK
$dlgSettings.Controls.Add($btnMoreOk)
$btnClearHist = New-Object System.Windows.Forms.Button
$btnClearHist.Text = 'Clear History...'
$btnClearHist.Size = New-Object System.Drawing.Size(120, 28)
$btnClearHist.Location = New-Object System.Drawing.Point(14, ($dy + $lblMoreNote.Height + 8))
$dlgSettings.ClientSize = New-Object System.Drawing.Size(372, ($dy + $lblMoreNote.Height + 8 + 28 + 14))
$toolTip.SetToolTip($btnClearHist, 'Delete every saved check, the daily totals and the outage record, and start counting afresh. Settings and the log are kept.')
$dlgSettings.Controls.Add($btnClearHist)
$dlgSettings.AcceptButton = $btnMoreOk
$dlgSettings.CancelButton = $btnMoreOk

# ---- checkbox options live in the Settings menu. Each menu item is paired with a CheckBox
# that isn't shown anywhere: the rest of the script reads and reacts to those as before.
function New-StateBox([bool]$Checked) {
    $cb = New-Object System.Windows.Forms.CheckBox
    $cb.Checked = $Checked
    return $cb
}
$chkStartup   = New-StateBox (Test-StartupShortcut)
$chkRecovery  = New-StateBox ([bool]$Settings['RecoveryChime'])
$chkNotify    = New-StateBox ([bool]$Settings['Notify'])
$chkCloseToTray = New-StateBox ([bool]$Settings['CloseToTray'])
$chkSlowChime = New-StateBox ([bool]$Settings['SlowChime'])
$chkQuiet     = New-StateBox ([bool]$Settings['QuietOn'])
$chkTrace     = New-StateBox ([bool]$Settings['TraceOnDown'])
$chkPathOrder = New-StateBox ([bool]$Settings['PathOrder'])

$mnuSettings = New-Object System.Windows.Forms.ToolStripMenuItem('&Settings')
[void]$menuBar.Items.Add($mnuSettings)

function Add-OptionItem([string]$Text, $Box, [string]$Tip) {
    $mi = New-Object System.Windows.Forms.ToolStripMenuItem($Text)
    $mi.CheckOnClick = $true
    $mi.Checked = $Box.Checked
    $mi.ToolTipText = $Tip
    $mi.Tag = $Box
    $Box.Tag = $mi
    # keep the menu check mark and the hidden CheckBox in step, whichever one changes
    $mi.add_CheckedChanged({ param($src, $evt) if ($src.Tag.Checked -ne $src.Checked) { $src.Tag.Checked = $src.Checked } })
    $Box.add_CheckedChanged({ param($src, $evt) if ($src.Tag.Checked -ne $src.Checked) { $src.Tag.Checked = $src.Checked } })
    [void]$mnuSettings.DropDownItems.Add($mi)
    return $mi
}
function Get-QuietText {
    return ('Quiet Hours: No Chimes {0} to {1}' -f $dtpQuietFrom.Value.ToString('HH:mm'), $dtpQuietTo.Value.ToString('HH:mm'))
}

$miStartup   = Add-OptionItem 'Start with Windows (in tray)' $chkStartup 'Adds PingWatch to your Startup folder so it starts hidden in the tray and begins watching'
if (-not $ScriptPath) { $miStartup.Enabled = $false }
$miRecovery  = Add-OptionItem 'Chime When a Target Comes Back' $chkRecovery 'Plays a rising chime when a target that was down answers again'
$miSlowChime = Add-OptionItem 'Chime When a Target Is Slow' $chkSlowChime 'Plays a soft chime when a target turns SLOW (set the limit in More Settings)'
$miQuiet     = Add-OptionItem (Get-QuietText) $chkQuiet 'No chimes during these hours (change the times in More Settings)'
$miNotify    = Add-OptionItem 'Windows Notifications (down, back up, slow)' $chkNotify 'Shows a Windows notification each time a target goes down, comes back or turns slow. Off: everything is still in Events and the log, and the reminder that PingWatch is in the tray still shows.'
$miTrace     = Add-OptionItem 'Trace Route When a Target Goes Down' $chkTrace 'Runs a traceroute once per outage and logs where the replies stop'
$miPathOrder = Add-OptionItem 'Rows Are in Path Order (find the break)' $chkPathOrder 'Turn on if row 1 is nearest this PC (router, modem, ISP, internet). When several fail or spike together, one line says where along the path it starts.'
$miTailscale = New-Object System.Windows.Forms.ToolStripMenuItem('Add Tailscale Devices...')
$miTailscale.ToolTipText = 'Same as Add Presets... > Tailscale Devices: pick devices from your tailnet to watch'
[void]$mnuSettings.DropDownItems.Add($miTailscale)
$miWellKnown = New-Object System.Windows.Forms.ToolStripMenuItem('Add Well-Known Internet Checks...')
$miWellKnown.ToolTipText = "Same as Add Presets... > Well-Known Internet Checks"
[void]$mnuSettings.DropDownItems.Add($miWellKnown)
$miClearAll = New-Object System.Windows.Forms.ToolStripMenuItem('Clear All Targets...')
$miClearAll.ToolTipText = 'Empty every Name and Target box (asks first). Right-click a row for more clearing options.'
[void]$mnuSettings.DropDownItems.Add($miClearAll)
$miCloseToTray = Add-OptionItem 'X Button Hides PingWatch in the Notification Area' $chkCloseToTray 'Off (normal): the X button closes PingWatch. On: the X button hides it in the notification area and it keeps watching; use Exit to close it.'
[void]$mnuSettings.DropDownItems.Add((New-Object System.Windows.Forms.ToolStripSeparator))
$miMore = New-Object System.Windows.Forms.ToolStripMenuItem('More Settings...')
$miMore.ToolTipText = 'Timeout, repeat alarm, slow and spike limits, history, quiet hours times'
[void]$mnuSettings.DropDownItems.Add($miMore)
$miExportSet = New-Object System.Windows.Forms.ToolStripMenuItem('Export Settings...')
$miExportSet.ToolTipText = 'Saves your targets and settings to a file, to set up another PC the same way (no history is included)'
[void]$mnuSettings.DropDownItems.Add($miExportSet)
$miImportSet = New-Object System.Windows.Forms.ToolStripMenuItem('Import Settings...')
$miImportSet.ToolTipText = "Loads targets and settings from an exported file (asks first; this PC's history is kept)"
[void]$mnuSettings.DropDownItems.Add($miImportSet)
$miReports = New-Object System.Windows.Forms.ToolStripMenuItem('Monthly Reports Folder')
$miReports.ToolTipText = "Opens the folder where each month's connection report is saved on the 1st"
[void]$mnuSettings.DropDownItems.Add($miReports)
[void]$mnuSettings.DropDownItems.Add((New-Object System.Windows.Forms.ToolStripSeparator))
$miExitApp = New-Object System.Windows.Forms.ToolStripMenuItem('Exit PingWatch')
$miExitApp.ToolTipText = 'Stops watching and closes PingWatch completely'
[void]$mnuSettings.DropDownItems.Add($miExitApp)

$mnuHelp = New-Object System.Windows.Forms.ToolStripMenuItem('&Help')
[void]$menuBar.Items.Add($mnuHelp)
$miHelp = New-Object System.Windows.Forms.ToolStripMenuItem('How PingWatch Works')
$miHelp.ShortcutKeys = [System.Windows.Forms.Keys]::F1
[void]$mnuHelp.DropDownItems.Add($miHelp)
$miHelpDns = New-Object System.Windows.Forms.ToolStripMenuItem('About the DNS Lookup Test')
[void]$mnuHelp.DropDownItems.Add($miHelpDns)
[void]$mnuHelp.DropDownItems.Add((New-Object System.Windows.Forms.ToolStripSeparator))
$miAbout = New-Object System.Windows.Forms.ToolStripMenuItem('About PingWatch')
[void]$mnuHelp.DropDownItems.Add($miAbout)

# column headings
$hdrOn     = Add-Label 'On' 10 ($RowTop - 20) 30
$hdrName   = Add-Label 'Name (optional)' 56 ($RowTop - 20) 120
$hdrTarget = Add-Label 'Target (IP, host, host:port, or dns)' 0 ($RowTop - 20) 260
$RowMenuTip = 'Right-click a row to clear it, remove the well-known checks, or clear all targets'
$toolTip.SetToolTip($hdrName, $RowMenuTip)
$toolTip.SetToolTip($hdrTarget, $RowMenuTip)
$hdrCheck  = Add-Label 'Check' 0 ($RowTop - 20) 76
$toolTip.SetToolTip($hdrCheck, "How each row is checked:`r`nPing = a ping`r`nLookup = a DNS lookup sent to a DNS server (not a ping)`r`nWeb 443, Files 445, RDP 3389... = a connection to that port, named for what it's used for.`r`nHover over a row's entry for why that check.")
$hdrStatus = Add-Label 'Status' 0 ($RowTop - 20) 130
$hdrLost   = Add-Label 'Lost'   0 ($RowTop - 20) 130
# labels sized to their text, so no blank label area sits over empty space
foreach ($h in @($hdrOn, $hdrName, $hdrTarget, $hdrCheck, $hdrStatus, $hdrLost)) { Set-LabelFit $h }
$toolTip.SetToolTip($hdrLost, "Checks lost while the line was quiet, out of the quiet-line checks.`r`n'+N load' = more lost while this PC's own traffic was filling the line`r`n(expected: the queue overflowing). Hover over a row's figure for the full split.")

# target rows (all 20 are built; extras are hidden). They sit in their own panel, which
# shows up to 10 and scrolls when there are more; a line under it points to rows out of view.
$RowsVisibleMax = 10        # rows shown at once on a big enough screen
$RowsVisibleMin = 5         # on a small screen the list scrolls after as few as this
$PlotComfortH   = 150       # graph height the row list makes room for before shrinking
$script:RowsShown = $RowsVisibleMax
$pnlRows = New-Object System.Windows.Forms.Panel
$pnlRows.Location = New-Object System.Drawing.Point(0, $RowTopMain)
$pnlRows.Size = New-Object System.Drawing.Size($FormWidth, ($RowsVisibleMax * $RowH))
$pnlRows.AutoScroll = $true
$form.Controls.Add($pnlRows)

$lblRowsHint = New-Object System.Windows.Forms.Label
$lblRowsHint.AutoSize = $false
$lblRowsHint.Size = New-Object System.Drawing.Size(400, 20)
$lblRowsHint.TextAlign = [System.Drawing.ContentAlignment]::MiddleCenter
$lblRowsHint.Font = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Bold)
$lblRowsHint.Cursor = [System.Windows.Forms.Cursors]::Hand
$lblRowsHint.Visible = $false
$form.Controls.Add($lblRowsHint)
$toolTip.SetToolTip($lblRowsHint, "Rows out of view. Red (blinking) = one of them is DOWN and you haven't seen it yet.`r`nClick to scroll to it, or scroll the list with the mouse wheel or its scrollbar.")

$Rows = New-Object 'System.Collections.Generic.List[hashtable]'
for ($i = 0; $i -lt $MaxTargets; $i++) {
    $y = $i * $RowH

    $chk = New-Object System.Windows.Forms.CheckBox
    $chk.Location = New-Object System.Drawing.Point(14, ($y + 2))
    $chk.Size = New-Object System.Drawing.Size(18, 20)
    $chk.Checked = [bool]$Settings['Enabled'][$i]
    $chk.Tag = $i
    $toolTip.SetToolTip($chk, 'Uncheck to pause this target (works while running)')
    $pnlRows.Controls.Add($chk)

    $numLbl = New-Object System.Windows.Forms.Label
    $numLbl.Text = ('{0}.' -f ($i + 1))
    $numLbl.ForeColor = $SeriesColors[$i]
    $numLbl.Font = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Bold)
    $numLbl.Location = New-Object System.Drawing.Point(32, ($y + 4))
    $numLbl.Size = New-Object System.Drawing.Size(24, 20)
    $pnlRows.Controls.Add($numLbl)

    $nameBox = New-Object System.Windows.Forms.TextBox
    $nameBox.Location = New-Object System.Drawing.Point(56, $y)
    $nameBox.Size = New-Object System.Drawing.Size(130, 23)
    $nameBox.Text = [string]$Settings['Names'][$i]
    $nameBox.MaxLength = 40
    $pnlRows.Controls.Add($nameBox)

    $box = New-Object System.Windows.Forms.TextBox
    $box.Location = New-Object System.Drawing.Point(192, $y)
    $box.Size = New-Object System.Drawing.Size(200, 23)
    $box.Text = [string]$Settings['Targets'][$i]
    $pnlRows.Controls.Add($box)
    $toolTip.SetToolTip($box, "IP address or name = ping`r`nhost:port = port check`r`ndns = time this PC's DNS server`r`ndns:1.1.1.1 = time that DNS server`r`n(Help > About the DNS Lookup Test)")

    $box.Tag = $i

    $kind = New-Object System.Windows.Forms.Label
    $kind.Location = New-Object System.Drawing.Point(0, ($y + 4))
    $kind.Size = New-Object System.Drawing.Size(76, 20)
    $kind.ForeColor = [System.Drawing.Color]::DimGray
    $kind.Text = ''
    $kind.Tag = $i
    $kind.Width = 1                                # as wide as its text; 1 px while blank
    $kind.add_TextChanged({ param($src, $evt) Update-RowLabelFit $src ('K' + $src.Tag) })
    $pnlRows.Controls.Add($kind)

    $status = New-Object System.Windows.Forms.Label
    $status.Size = New-Object System.Drawing.Size(130, 23)
    $status.Location = New-Object System.Drawing.Point(0, $y)
    $status.TextAlign = [System.Drawing.ContentAlignment]::MiddleCenter
    $status.Font = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Bold)
    $status.ForeColor = [System.Drawing.Color]::White
    $status.BackColor = $Colors['Off']
    $status.Text = 'Stopped'
    $pnlRows.Controls.Add($status)

    $loss = New-Object System.Windows.Forms.Label
    $loss.Location = New-Object System.Drawing.Point(0, ($y + 4))
    $loss.Size = New-Object System.Drawing.Size(134, 20)
    $loss.Text = ''
    $loss.Tag = $i                                 # as wide as its text; 1 px while blank
    $loss.add_TextChanged({ param($src, $evt) Update-RowLabelFit $src ('L' + $src.Tag) })
    $pnlRows.Controls.Add($loss)

    $Rows.Add(@{
        Index = $i; Check = $chk; Num = $numLbl; NameBox = $nameBox; Box = $box; Kind = $kind; Status = $status; Loss = $loss
        KindFor = $null
        Target = ''; Label = ''; Display = ''; HostName = ''; Port = 0; HasPort = $false; IsDns = $false; DnsServer = ''
        TipStatus = ''; TipLoss = ''; Side = ''; SideFor = $false; OtherNet = $false
        SideHost = $null; SideAddr = $null; SideTs = $null; SideGw = $null
        State = 'Off'; ConsecFail = 0; Silenced = $false; SlowCount = 0; IsSlow = $false
        DnsTask = $null; PingTask = $null; ProbeKind = ''; Pinger = $null; PingAddr = $null
        TcpClient = $null; ProbeWatch = $null
        NextPingAt = [DateTime]::MaxValue; CycleStart = [DateTime]::MinValue
        FirstFailAt = [DateTime]::MinValue; DownSince = [DateTime]::MinValue
        Checks = 0; Lost = 0; Outages = 0; DownTotal = 0.0; LongestDown = 0.0
        ActiveSince = [DateTime]::MinValue; ActiveTotal = 0.0
        RttMin = 0; RttMax = 0; RttSum = 0.0; RttCount = 0
        LastRtt = $null; JitSum = 0.0; JitCount = 0; Trace = $null
        LastOkAt = [DateTime]::MinValue; SlowSince = [DateTime]::MinValue; Spikes = 0
        History = (New-Object 'System.Collections.Generic.List[object]')
        HistTime = (New-Object 'System.Collections.Generic.List[DateTime]')
        # busy line: checks made while this PC's own traffic was filling the line
        ChecksLoad = 0; LostLoad = 0
        LoadTimes = (New-Object 'System.Collections.Generic.HashSet[long]')    # HistTime ticks of those checks
        IdleRtts = (New-Object 'System.Collections.Generic.List[int]')         # recent replies on a quiet line (baseline)
        LoadDown = (New-Object 'System.Collections.Generic.List[int]')         # replies during this busy spell, downloading
        LoadUp   = (New-Object 'System.Collections.Generic.List[int]')         # ... uploading
        LoadLostDown = 0; LoadLostUp = 0
        # a hop that stopped answering pings while rows further along still answer
        PathOkNoReply = $false; PathOkSince = [DateTime]::MinValue
        # a hop that missed a ping while the line is busy and rows further along still answer
        BusyMiss = $false
        DownSeen = $false     # DOWN while out of view: seen once it has been scrolled into view
    })
}

# Start / Stop: on the top row beside Add Presets (the big status bar does the same).
# Green to start, red to stop, gray while busy (detecting the path, for example).
$btnStart   = Add-Button 'Start Watching' 298 $TopY
$btnStart.Size = New-Object System.Drawing.Size(116, 27)
$btnStart.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
$btnStart.FlatAppearance.BorderSize = 0
$btnStart.Font = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Bold)
$btnStart.Cursor = [System.Windows.Forms.Cursors]::Hand
$toolTip.SetToolTip($btnStart, 'Start or stop watching all targets (the same as clicking the big bar)')
function Update-StartButtonLook {
    if (-not $btnStart.Enabled) {
        $btnStart.BackColor = [System.Drawing.Color]::FromArgb(200, 200, 200)
        $btnStart.ForeColor = [System.Drawing.Color]::FromArgb(110, 110, 110)
        return
    }
    $btnStart.ForeColor = [System.Drawing.Color]::White
    if ($script:Running) {
        $btnStart.BackColor = $Colors['Down']
        $btnStart.FlatAppearance.MouseOverBackColor = [System.Drawing.Color]::FromArgb(150, 28, 28)
        $btnStart.FlatAppearance.MouseDownBackColor = [System.Drawing.Color]::FromArgb(125, 22, 22)
    } else {
        $btnStart.BackColor = $Colors['Up']
        $btnStart.FlatAppearance.MouseOverBackColor = [System.Drawing.Color]::FromArgb(28, 115, 28)
        $btnStart.FlatAppearance.MouseDownBackColor = [System.Drawing.Color]::FromArgb(22, 95, 22)
    }
}
$btnStart.add_EnabledChanged({ Update-StartButtonLook })
$btnStart.add_TextChanged({ Update-StartButtonLook })
Update-StartButtonLook
$btnSilence = Add-Button 'Mute'         116 0
$btnTest    = Add-Button 'Test Sound'   220 0
$btnPlot    = Add-Button 'Plotter'      324 0
$btnSummary = Add-Button 'Summary...'   428 0
$btnExport  = Add-Button 'Export CSV...' 532 0
$btnReset   = Add-Button 'Reset Counters' 636 0
$toolTip.SetToolTip($btnReset, "Start the Lost column, Summary's 'This Session' and the`r`n'Down since' line afresh (after a speed test, for example).`r`nSaved history, daily totals, the outage record and the graph are kept.")

$lblOverall = New-Object System.Windows.Forms.Label
$lblOverall.Location = New-Object System.Drawing.Point(12, 0)
$lblOverall.Size = New-Object System.Drawing.Size(($FormWidth - 24), 50)
$lblOverall.Font = New-Object System.Drawing.Font('Segoe UI', 12, [System.Drawing.FontStyle]::Bold)
$lblOverall.TextAlign = [System.Drawing.ContentAlignment]::MiddleCenter
$lblOverall.Padding = New-Object System.Windows.Forms.Padding(4, 0, 4, 14)   # room for the hint line
$lblOverall.AutoEllipsis = $true
$lblOverall.ForeColor = [System.Drawing.Color]::White
$lblOverall.BackColor = $Colors['Idle']
$lblOverall.Text = 'Stopped'
$lblOverall.Cursor = [System.Windows.Forms.Cursors]::Hand
$form.Controls.Add($lblOverall)
# the status bar doubles as a big Start / Stop button: small hint line along its bottom
$lblOverallHint = New-Object System.Windows.Forms.Label
$lblOverallHint.Height = 17
$lblOverallHint.TextAlign = [System.Drawing.ContentAlignment]::TopCenter
$lblOverallHint.Font = New-Object System.Drawing.Font('Segoe UI', 8.25)
$lblOverallHint.ForeColor = [System.Drawing.Color]::White
$lblOverallHint.BackColor = [System.Drawing.Color]::Transparent
$lblOverallHint.Cursor = [System.Windows.Forms.Cursors]::Hand
$lblOverall.Controls.Add($lblOverallHint)
# while watching, the two ends of the bar say whether the local network and the internet are OK
$SideFontB = New-Object System.Drawing.Font('Segoe UI', 9.75, [System.Drawing.FontStyle]::Bold)
$SideFont  = New-Object System.Drawing.Font('Segoe UI', 9)
function New-SideLabel {
    $sl = New-Object System.Windows.Forms.Label
    $sl.TextAlign = [System.Drawing.ContentAlignment]::MiddleCenter
    $sl.Font = $SideFontB
    $sl.ForeColor = [System.Drawing.Color]::White
    $sl.BackColor = [System.Drawing.Color]::Transparent
    $sl.Cursor = [System.Windows.Forms.Cursors]::Hand
    $sl.Visible = $false
    $lblOverall.Controls.Add($sl)
    return $sl
}
$lblLocalSide = New-SideLabel
$lblNetSide   = New-SideLabel
$script:SidesOn = $false
$script:SideW   = 0

# places the side labels and the hint line inside the bar
function Update-OverallLayout {
    $w = $lblOverall.Width; $h = $lblOverall.Height
    if ($script:SidesOn) { $script:SideW = [Math]::Min(150, [int]($w * 0.23)) } else { $script:SideW = 0 }
    $sw = $script:SideW
    $lblOverall.Padding = New-Object System.Windows.Forms.Padding(($sw + 6), 0, ($sw + 6), 14)
    $lblLocalSide.Bounds = New-Object System.Drawing.Rectangle(4, 4, $sw, ($h - 8))
    $lblNetSide.Bounds   = New-Object System.Drawing.Rectangle(($w - $sw - 4), 4, $sw, ($h - 8))
    $lblLocalSide.Visible = $script:SidesOn
    $lblNetSide.Visible   = $script:SidesOn
    $lblOverallHint.Bounds = New-Object System.Drawing.Rectangle(($sw + 6), ($h - 19), [Math]::Max(10, $w - 2 * $sw - 12), 17)
    $lblOverall.Invalidate()
}
$lblOverall.add_Resize({ Update-OverallLayout })

# thin light frame so the bar reads as a button, plus dividers beside the two side labels
$lblOverall.add_Paint({
    param($src, $evt)
    $pen = New-Object System.Drawing.Pen ([System.Drawing.Color]::FromArgb(110, 255, 255, 255)), 1
    $evt.Graphics.DrawRectangle($pen, 2, 2, ($src.Width - 5), ($src.Height - 5))
    if ($script:SidesOn -and $script:SideW -gt 0) {
        $x1 = $script:SideW + 5; $x2 = $src.Width - $script:SideW - 6
        $evt.Graphics.DrawLine($pen, $x1, 9, $x1, ($src.Height - 10))
        $evt.Graphics.DrawLine($pen, $x2, 9, $x2, ($src.Height - 10))
    }
    $pen.Dispose()
})

$lblEvents = Add-Label 'Events (newest first)' 12 0 140
Set-LabelFit $lblEvents
# queue check: where the delay builds while this PC's own traffic fills the line
$lblQueue = Add-Label '' 156 0 300
$lblQueue.AutoEllipsis = $true
$lblQueue.TextAlign = [System.Drawing.ContentAlignment]::TopRight
$lblQueue.ForeColor = [System.Drawing.Color]::DimGray

# the queue check line is only as wide as its text (up to the room it has), right-aligned
$script:QueueRight = 0; $script:QueueMaxW = 0
function Update-QueueBounds {
    if ($script:QueueMaxW -le 0) { return }
    $tw = 0
    if ($lblQueue.Text) { $tw = $lblQueue.GetPreferredSize([System.Drawing.Size]::Empty).Width + 2 }
    $w = [Math]::Max(1, [Math]::Min($script:QueueMaxW, $tw))
    $lblQueue.Visible = $tw -gt 0
    $lblQueue.SetBounds(($script:QueueRight - $w), $lblQueue.Top, $w, $lblQueue.Height)
}


$lstLog = New-Object System.Windows.Forms.ListBox
$lstLog.Location = New-Object System.Drawing.Point(12, 0)
$lstLog.Size = New-Object System.Drawing.Size(($FormWidth - 24), 150)
$lstLog.HorizontalScrollbar = $true
$lstLog.SelectionMode = [System.Windows.Forms.SelectionMode]::MultiExtended   # Shift/Ctrl-click for several lines
$form.Controls.Add($lstLog)

# right-click menu for the events list
$logMenu = New-Object System.Windows.Forms.ContextMenuStrip
$miLogCopy    = $logMenu.Items.Add('Copy  (Ctrl+C)')
$miLogCopyAll = $logMenu.Items.Add('Copy All Events')
$miLogSelAll  = $logMenu.Items.Add('Select All  (Ctrl+A)')
$lstLog.ContextMenuStrip = $logMenu

# plotter strip (below the events list)
$lblShow = Add-Label 'Latency Graph - Show Last' 12 0 150
Set-LabelFit $lblShow
$cmbPoints = New-Object System.Windows.Forms.ComboBox
$cmbPoints.DropDownStyle = [System.Windows.Forms.ComboBoxStyle]::DropDownList
$cmbPoints.Size = New-Object System.Drawing.Size(60, 23)
foreach ($c in $PlotChoices) { [void]$cmbPoints.Items.Add([string]$c) }
$cmbPoints.SelectedItem = [string]$script:PlotPoints
$form.Controls.Add($cmbPoints)
$lblPings = Add-Label 'Checks per Target' 0 0 110
Set-LabelFit $lblPings
$toolTip.SetToolTip($lblPings, 'The bottom axis counts checks ago; "now" is the latest')
# live readout of this PC's own traffic, beside the graph controls
$lblTraffic = Add-Label '' 0 0 250
$lblTraffic.ForeColor = [System.Drawing.Color]::DimGray
$toolTip.SetToolTip($lblTraffic, "This PC's own traffic over the last couple of seconds (other devices on the network are not included)")
# The readout is drawn in pieces so each number can have its own color: download (in) green,
# upload (out) red, and the Wi-Fi signal green, amber or red by strength.
$ColorIn       = [System.Drawing.Color]::FromArgb(0, 128, 0)
$ColorOut      = [System.Drawing.Color]::FromArgb(192, 0, 0)
$ColorWifiGood = [System.Drawing.Color]::FromArgb(0, 128, 0)
$ColorWifiOk   = [System.Drawing.Color]::FromArgb(185, 120, 0)     # amber: readable on the light background
$ColorWifiPoor = [System.Drawing.Color]::FromArgb(192, 0, 0)
$script:TrafficRuns = @()
$lblTraffic.add_Paint({
    param($src, $evt)
    if ($script:TrafficRuns.Count -eq 0) { return }
    $flags = [System.Windows.Forms.TextFormatFlags]'NoPadding, SingleLine, NoPrefix'
    $x = 0
    foreach ($run in $script:TrafficRuns) {
        # each piece starts with its spaces (never ends with them), so measuring includes them
        $sz = [System.Windows.Forms.TextRenderer]::MeasureText($evt.Graphics, $run.T, $src.Font, (New-Object System.Drawing.Size(10000, $src.Height)), $flags)
        [System.Windows.Forms.TextRenderer]::DrawText($evt.Graphics, $run.T, $src.Font, (New-Object System.Drawing.Rectangle($x, 0, ($sz.Width + 1), $src.Height)), $run.C, $flags)
        $x += $sz.Width
        if ($x -ge $src.Width) { break }
    }
})
function Set-TrafficRuns($Runs) {
    $script:TrafficRuns = @($Runs)
    $lblTraffic.Text = ''
    $lblTraffic.Invalidate()
}
$cmbScale = New-Object System.Windows.Forms.ComboBox
$cmbScale.DropDownStyle = [System.Windows.Forms.ComboBoxStyle]::DropDownList
$cmbScale.Size = New-Object System.Drawing.Size(150, 23)
[void]$cmbScale.Items.AddRange(@('Scale: Fit All', 'Scale: Normal Range'))
if ($script:PlotScale -eq 'Normal') { $cmbScale.SelectedIndex = 1 } else { $cmbScale.SelectedIndex = 0 }
$toolTip.SetToolTip($cmbScale, 'Normal range sizes the graph to the usual readings; rare spikes are drawn clipped at the top with their value')
$form.Controls.Add($cmbScale)

$script:PlotBox = New-Object System.Windows.Forms.PictureBox
$script:PlotBox.BackColor = [System.Drawing.Color]::White
$script:PlotBox.BorderStyle = [System.Windows.Forms.BorderStyle]::FixedSingle
$form.Controls.Add($script:PlotBox)

$EventsH     = 150     # events list height (most), graph hidden
$EventsHPlot = 110     # events list height (most), graph shown
$EventsMinH  = 60
$PlotMaxH    = 280
$PlotMinH    = 110

# Positions everything for the current row count and graph on/off,
# and sizes the events list and graph to fit the screen. If it still doesn't fit, the
# window gets a scroll bar instead of running off the bottom of the screen.
# The line under a scrolling list: which rows are out of view and how they are. A DOWN row
# out of view blinks it red until that row has been scrolled into view; after that it
# stays red. Clicking it scrolls to the worst row out of view.
$script:RowsHintKey  = ''
$script:RowsHintGoto = -1
$script:RowsSnapFrom = -1
function Format-HintRows($Items) {
    # "Row 14 DOWN below, Rows 3, 5 MISSED above"
    $groups = [ordered]@{}
    foreach ($it in $Items) {
        $k = '{0}|{1}' -f $it.Word, $it.Where
        if (-not $groups.Contains($k)) { $groups[$k] = New-Object System.Collections.ArrayList }
        [void]$groups[$k].Add($it.I + 1)
    }
    $parts = @()
    foreach ($k in $groups.Keys) {
        $nums = $groups[$k]
        $word, $where = $k -split '\|'
        $noun = 'Row'
        if ($nums.Count -gt 1) { $noun = 'Rows' }
        $parts += ('{0} {1} {2} {3}' -f $noun, ($nums -join ', '), $word, $where)
    }
    return ($parts -join ', ')
}

function Update-RowsHint {
    if (-not $lblRowsHint.Visible) { return }
    $count = [int]$numCount.Value
    $top = 0 - $pnlRows.AutoScrollPosition.Y
    $viewH = $pnlRows.ClientSize.Height
    # line the list up on whole rows once scrolling has stopped for a moment (mouse wheel,
    # dragging the scrollbar or its arrows), so no row is shown cut in half
    $maxTop = [Math]::Max(0, $count * $RowH - $viewH)
    if (($top % $RowH) -ne 0 -and $top -lt $maxTop -and [System.Windows.Forms.Control]::MouseButtons -eq [System.Windows.Forms.MouseButtons]::None) {
        if ($script:RowsSnapFrom -eq $top) {
            $top = [Math]::Min($maxTop, [int]([Math]::Round($top / [double]$RowH)) * $RowH)
            $pnlRows.AutoScrollPosition = New-Object System.Drawing.Point(0, $top)
            $script:RowsSnapFrom = -1
        } else { $script:RowsSnapFrom = $top }      # snap on the next tick if it hasn't moved
    }
    $firstVis = [int][Math]::Ceiling($top / $RowH)                    # first row fully in view
    $lastVis  = [int][Math]::Floor(($top + $viewH - 23) / $RowH)      # last one (a row is 23 px tall)
    $downs = New-Object System.Collections.ArrayList
    $warns = New-Object System.Collections.ArrayList
    $blink = $false
    $allUp = $script:Running
    $aboveN = 0; $belowFirst = -1
    $hiddenUsed = 0                                   # rows out of view that have a target
    for ($i = 0; $i -lt $count; $i++) {
        $r = $Rows[$i]
        $inView = ($i -ge $firstVis -and $i -le $lastVis)
        if ($r.State -ne 'Down') { $r.DownSeen = $false } elseif ($inView) { $r.DownSeen = $true }
        if ($inView) { continue }
        $where = 'below'
        if ($i -lt $firstVis) { $where = 'above'; $aboveN = $i + 1 } elseif ($belowFirst -lt 0) { $belowFirst = $i }
        if ($r.Check.Checked -and ([string]$r.KindFor).Trim()) { $hiddenUsed++ }      # KindFor = the box's text
        if ($r.State -eq 'Down') {
            [void]$downs.Add(@{ I = $i; Where = $where; Word = 'DOWN' })
            if (-not $r.DownSeen) { $blink = $true }
        } elseif ($r.State -ne 'Off' -and $r.IsSlow) {
            [void]$warns.Add(@{ I = $i; Where = $where; Word = 'SLOW' })
        } elseif ($r.State -ne 'Off' -and $r.ConsecFail -gt 0 -and -not $r.PathOkNoReply) {
            [void]$warns.Add(@{ I = $i; Where = $where; Word = 'MISSED' })
        } elseif ($r.State -ne 'Up' -and $r.State -ne 'Off') { $allUp = $false }
    }
    $back = [System.Drawing.SystemColors]::Control
    $fore = [System.Drawing.Color]::DimGray
    if ($downs.Count -gt 0) {
        $text = (Format-HintRows $downs) + ' - click to show'
        $script:RowsHintGoto = $downs[0].I
        $back = $Colors['Down']; $fore = [System.Drawing.Color]::White
        if ($blink -and ([long]([DateTime]::Now.Ticks / 5000000) % 2) -eq 1) {      # half a second on, half off
            $back = [System.Drawing.SystemColors]::Control; $fore = $Colors['Down']
        }
    } elseif ($warns.Count -gt 0) {
        $text = (Format-HintRows $warns) + ' - click to show'
        $script:RowsHintGoto = $warns[0].I
        $fore = $Colors['Warn']
    } else {
        $parts = @()
        if ($aboveN -gt 0) { if ($aboveN -eq 1) { $parts += 'Row 1 above' } else { $parts += "Rows 1-$aboveN above" } }
        if ($belowFirst -ge 0) {
            if ($belowFirst -eq $count - 1) { $parts += "Row $count below" } else { $parts += ('Rows {0}-{1} below' -f ($belowFirst + 1), $count) }
        }
        $text = $parts -join ' and '
        if ($hiddenUsed -eq 0) { $text += ' (empty)' }
        elseif ($allUp -and $text) { $text += ': all up' }
        $text += ' - scroll or click to show'
        if ($belowFirst -ge 0) { $script:RowsHintGoto = $count - 1 } else { $script:RowsHintGoto = 0 }
    }
    $key = '{0}|{1}|{2}' -f $text, $back.ToArgb(), $fore.ToArgb()
    if ($key -eq $script:RowsHintKey) { return }
    $script:RowsHintKey = $key
    $lblRowsHint.Text = $text
    $lblRowsHint.BackColor = $back
    $lblRowsHint.ForeColor = $fore
}

function Show-HintRow {
    $idx = $script:RowsHintGoto
    if ($idx -lt 0) { return }
    # put that row near the middle of the list
    $y = [Math]::Max(0, $idx * $RowH - [int](($pnlRows.ClientSize.Height - $RowH) / 2))
    $pnlRows.AutoScrollPosition = New-Object System.Drawing.Point(0, $y)
    Update-RowsHint
}

function Update-Layout {
    if ($form.AutoScroll) { $form.AutoScrollPosition = New-Object System.Drawing.Point(0, 0) }
    $count = [int]$numCount.Value
    if ($script:ShowPlot) { $W = $PlotFormWidth; $nameW = 150 } else { $W = $FormWidth; $nameW = 130 }
    # how many rows to show before the list scrolls: 10, or fewer (down to 5) on a screen
    # too short for 10 rows plus the buttons, the events list and a readable graph
    $wa = [System.Windows.Forms.Screen]::FromRectangle($form.Bounds).WorkingArea
    $avail = $wa.Height - 40          # title bar and borders take roughly 40 px
    $shown = [Math]::Min($count, $RowsVisibleMax)
    while ($shown -gt $RowsVisibleMin) {
        $hintNeed = 0
        if ($count -gt $shown) { $hintNeed = 22 }
        $need = $RowTopMain + $shown * $RowH + $hintNeed + 8 + 118 + $EventsMinH + 12
        if ($script:ShowPlot) { $need += 8 + 30 + $PlotComfortH }
        if ($need -le $avail) { break }
        $shown--
    }
    $script:RowsShown = $shown
    $scrollRows = $count -gt $shown
    $sbW = 0                                       # room for the list's scrollbar
    if ($scrollRows) { $sbW = [System.Windows.Forms.SystemInformation]::VerticalScrollBarWidth }
    $inner     = $W - 24
    $statusX   = $W - 274 - $sbW
    $lossX     = $W - 138 - $sbW
    $targetX   = 56 + $nameW + 6
    $kindW     = 76
    $kindX     = $statusX - 4 - $kindW
    $targetW   = $kindX - 6 - $targetX

    $rowTop = $RowTopMain
    $pnlRows.AutoScrollPosition = New-Object System.Drawing.Point(0, 0)   # positions below are from the top

    for ($i = 0; $i -lt $MaxTargets; $i++) {
        $r = $Rows[$i]
        $vis = $i -lt $count
        $y = $i * $RowH
        if (-not $vis) { $y = 0 }                  # hidden rows mustn't stretch the scroll range
        foreach ($c in @($r.Check, $r.Num, $r.NameBox, $r.Box, $r.Kind, $r.Status, $r.Loss)) { $c.Visible = $vis }
        $r.Check.Top     = $y + 2
        $r.Num.Top       = $y + 4
        $r.NameBox.Top   = $y
        $r.NameBox.Width = $nameW
        $r.Box.Top       = $y
        $r.Box.Left      = $targetX
        $r.Box.Width     = $targetW
        $r.Kind.Top      = $y + 4
        $r.Kind.Left     = $kindX
        $r.Status.Top    = $y
        $r.Status.Left   = $statusX
        $r.Loss.Top      = $y + 4
        $r.Loss.Left     = $lossX
    }
    foreach ($h in @($hdrOn, $hdrName, $hdrTarget, $hdrCheck, $hdrStatus, $hdrLost)) { $h.Top = $rowTop - 20 }
    $hdrCheck.Left   = $kindX
    $hdrTarget.Left  = $targetX
    # the heading's examples, as many as fit
    if ($targetW -ge 220) { $hdrTarget.Text = 'Target (IP, host, host:port, or dns)' }
    elseif ($targetW -ge 165) { $hdrTarget.Text = 'Target (IP, host:port, dns)' }
    else { $hdrTarget.Text = 'Target' }
    Set-LabelFit $hdrTarget
    $hdrStatus.Left  = $statusX
    $hdrLost.Left    = $lossX

    $pnlRows.Top = $rowTop
    $pnlRows.Width = $W
    $pnlRows.Height = $shown * $RowH
    if ($scrollRows) {
        $pnlRows.AutoScrollMinSize = New-Object System.Drawing.Size(0, ($count * $RowH))
        $pnlRows.VerticalScroll.SmallChange = $RowH          # scrollbar arrows: one row
        $pnlRows.VerticalScroll.LargeChange = [Math]::Max(1, $shown - 1) * $RowH
    }
    else { $pnlRows.AutoScrollMinSize = [System.Drawing.Size]::Empty }
    $hintH = 0
    if ($scrollRows) {
        $lblRowsHint.Location = New-Object System.Drawing.Point(12, ($rowTop + $pnlRows.Height + 1))
        $lblRowsHint.Width = $inner
        $lblRowsHint.Visible = $true
        $script:RowsHintKey = ''                   # redraw it
        $hintH = 22
    } else {
        $lblRowsHint.Visible = $false
    }
    $by = $rowTop + $pnlRows.Height + $hintH + 8
    # button row, centered in the window
    $rowButtons = @($btnSilence, $btnTest, $btnPlot, $btnSummary, $btnExport, $btnReset)
    $gap = 8
    $bx = [int](($W - ($rowButtons.Count * 96 + ($rowButtons.Count - 1) * $gap)) / 2)
    foreach ($b in $rowButtons) { $b.Top = $by; $b.Left = $bx; $bx += 96 + $gap }
    $lblOverall.Top = $by + 40; $lblOverall.Width = $inner
    Update-OverallLayout
    # outage panel fills the space right of the top controls, when there is room for it
    $ow = $W - 12 - 532
    if ($ow -ge 200) {
        $pnlOutage.Visible = $true
        $pnlOutage.Width = $ow
        $lblOutTitle.Width = $ow - 12
        foreach ($ol in $OutLines) { $ol.Width = $ow - 12 }
    } else {
        $pnlOutage.Visible = $false
    }
    $lblEvents.Top  = $by + 98
    $lblQueue.Top   = $by + 98
    $script:QueueRight = $W - 12; $script:QueueMaxW = $W - 12 - 156
    Update-QueueBounds
    $lstLog.Top     = $by + 118; $lstLog.Width = $inner

    if ($script:ShowPlot) {
        $btnPlot.Text = 'Hide Plotter'
        # share the space left between the events list and the graph
        $spare = $avail - ($lstLog.Top + 8 + 30 + 12)
        $evH = [Math]::Max($EventsMinH, [Math]::Min($EventsHPlot, [int]($spare * 0.3)))
        $lstLog.Height = $evH
        $py = $lstLog.Top + $lstLog.Height + 8
        $lblShow.Location   = New-Object System.Drawing.Point(12, ($py + 4))
        $cmbPoints.Location = New-Object System.Drawing.Point(164, $py)
        $lblPings.Location  = New-Object System.Drawing.Point(230, ($py + 4))
        $lblTraffic.Location = New-Object System.Drawing.Point(350, ($py + 4))
        $lblTraffic.Width = [Math]::Max(60, $W - 12 - 150 - 8 - 350)
        $cmbScale.Location  = New-Object System.Drawing.Point(($W - 12 - 150), $py)
        $plotTop = $py + 30
        $ph = [Math]::Max($PlotMinH, [Math]::Min($PlotMaxH, $avail - $plotTop - 12))
        $script:PlotBox.Location = New-Object System.Drawing.Point(12, $plotTop)
        $script:PlotBox.Size = New-Object System.Drawing.Size($inner, $ph)
        foreach ($c in @($lblShow, $cmbPoints, $lblPings, $lblTraffic, $cmbScale, $script:PlotBox)) { $c.Visible = $true }
        $total = $plotTop + $ph + 12
        $script:PlotBox.Invalidate()
    } else {
        $btnPlot.Text = 'Show Plotter'
        $lstLog.Height = [Math]::Max($EventsMinH, [Math]::Min($EventsH, $avail - $lstLog.Top - 12))
        foreach ($c in @($lblShow, $cmbPoints, $lblPings, $lblTraffic, $cmbScale, $script:PlotBox)) { $c.Visible = $false }
        $total = $lstLog.Top + $lstLog.Height + 12
    }

    $script:LayoutOverflow = $total -gt $avail
    if ($script:LayoutOverflow) {
        $form.AutoScroll = $true
        $form.AutoScrollMinSize = New-Object System.Drawing.Size($W, $total)
        $form.ClientSize = New-Object System.Drawing.Size(($W + [System.Windows.Forms.SystemInformation]::VerticalScrollBarWidth), $avail)
    } else {
        $form.AutoScroll = $false
        $form.AutoScrollMinSize = [System.Drawing.Size]::Empty
        $form.ClientSize = New-Object System.Drawing.Size($W, $total)
    }

    # keep the window on screen after it grows
    if ($form.Visible) {
        if ($form.Right -gt $wa.Right)   { $form.Left = [Math]::Max($wa.Left, $wa.Right - $form.Width) }
        if ($form.Bottom -gt $wa.Bottom) { $form.Top  = [Math]::Max($wa.Top,  $wa.Bottom - $form.Height) }
    }
}
Update-Layout

# ------------------------------------------------------------------ tray
$tray = New-Object System.Windows.Forms.NotifyIcon
$tray.Icon = $TrayIcons['Idle']
$tray.Text = 'PingWatch - Stopped'
$tray.Visible = $true

$menu = New-Object System.Windows.Forms.ContextMenuStrip
$miShow    = $menu.Items.Add('Show PingWatch')
$miSilence = $menu.Items.Add('Mute Sound')
[void]$menu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator))
$miExit    = $menu.Items.Add('Exit')
$tray.ContextMenuStrip = $menu

# ------------------------------------------------------------------ state
$script:Running       = $false
$script:NextAlarmAt   = [DateTime]::MaxValue
$script:TrayHintShown = $false
$script:SessionStart  = [DateTime]::MinValue
$script:SyncingStartup = $false

function Write-Log([string]$Message, [switch]$ToFile) {
    $line = '{0:yyyy-MM-dd HH:mm:ss}  {1}' -f (Get-Date), $Message
    $lstLog.Items.Insert(0, $line)
    while ($lstLog.Items.Count -gt 500) { $lstLog.Items.RemoveAt($lstLog.Items.Count - 1) }
    if ($ToFile) {
        try {
            # roll over to PingWatch.old.log (replacing it) once the log passes 1 MB
            $fi = New-Object System.IO.FileInfo $LogPath
            if ($fi.Exists -and $fi.Length -gt $LogMaxBytes) { Move-Item -LiteralPath $LogPath -Destination $LogOldPath -Force }
            Add-Content -LiteralPath $LogPath -Value $line
        } catch { }
    }
}

# copy the selected events (or all of them) to the clipboard, one per line
function Copy-LogLines([switch]$All) {
    if ($All) { $items = @($lstLog.Items) } else { $items = @($lstLog.SelectedItems) }
    if ($items.Count -eq 0) { return }
    try { [System.Windows.Forms.Clipboard]::SetText((@($items | ForEach-Object { [string]$_ }) -join "`r`n")) } catch { }
}

function Select-AllLogLines {
    $lstLog.BeginUpdate()
    for ($i = 0; $i -lt $lstLog.Items.Count; $i++) { $lstLog.SetSelected($i, $true) }
    $lstLog.EndUpdate()
}

# Windows notification from the tray icon. Only when "Windows Notifications" is on, except
# the one-time reminder that PingWatch is still running in the tray (-Always).
# -Action: what clicking this notification does ('' = just show PingWatch, 'Redetect' = run
# Auto-Detect Path). Each new notification replaces the previous one's action.
$script:BalloonAction = ''
function Show-Balloon([string]$Title, [string]$Text, [string]$Icon, [switch]$Always, [string]$Action = '') {
    if (-not $Always -and -not $chkNotify.Checked) { return }
    $script:BalloonAction = $Action
    try { $tray.ShowBalloonTip(6000, "PingWatch: $Title", $Text, [System.Windows.Forms.ToolTipIcon]::$Icon) } catch { }
}

# True during quiet hours (handles ranges that cross midnight, e.g. 22:00 to 07:00).
function Test-QuietNow {
    if (-not $chkQuiet.Checked) { return $false }
    $from = $dtpQuietFrom.Value.TimeOfDay
    $to   = $dtpQuietTo.Value.TimeOfDay
    $now  = [DateTime]::Now.TimeOfDay
    if ($from -eq $to) { return $false }
    if ($from -lt $to) { return ($now -ge $from -and $now -lt $to) }
    return ($now -ge $from -or $now -lt $to)
}

function Set-RowStatus($Row, [string]$Text, [string]$Kind, [string]$Detail) {
    if ($Row.Status.Text -ne $Text) { $Row.Status.Text = $Text }
    if ($Row.Status.BackColor.ToArgb() -ne $Colors[$Kind].ToArgb()) { $Row.Status.BackColor = $Colors[$Kind] }
    if ($Detail -and $Detail -ne $Row.TipStatus) { $toolTip.SetToolTip($Row.Status, $Detail); $Row.TipStatus = $Detail }
    Update-RowLoss $Row
}

# the Lost column and its tooltip
function Update-RowLoss($Row) {
    if ($Row.Checks -gt 0) {
        # the main figure is idle-line loss; checks made while this PC's own traffic was filling
        # the line are counted apart ("+N load"), since losing a few of those is expected
        $idleLost = [Math]::Max(0, $Row.Lost - $Row.LostLoad)
        $idleChecks = [Math]::Max(0, $Row.Checks - $Row.ChecksLoad)
        $pct = 0.0
        if ($idleChecks -gt 0) { $pct = 100.0 * $idleLost / $idleChecks }
        # under 1%, one decimal, so a few lost checks don't read as 0% (and never round down to 0)
        if ($idleLost -gt 0 -and $pct -lt 0.05) { $pctText = '<0.1' }
        elseif ($idleLost -gt 0 -and $pct -lt 1) { $pctText = '{0:0.0}' -f $pct }
        else { $pctText = '{0:N0}' -f $pct }
        if ($idleChecks -lt 10000) { $lossText = '{0}/{1} ({2}%)' -f $idleLost, $idleChecks, $pctText }
        else { $lossText = '{0} ({1}%)' -f $idleLost, $pctText }      # big counts don't fit
        if ($Row.LostLoad -gt 0) { $lossText += ' +{0} load' -f $Row.LostLoad }
        if ($Row.Loss.Text -ne $lossText) { $Row.Loss.Text = $lossText }
        $allPct = 100.0 * $Row.Lost / $Row.Checks
        $lossTip = 'Idle line: {0} of {1} checks lost ({2:0.00}%)' -f $idleLost, $idleChecks, $pct
        if ($Row.ChecksLoad -gt 0) {
            $lossTip += "`r`nUnder load (this PC's own traffic filling the line): {0} of {1} lost ({2:0.0}%)" -f $Row.LostLoad, $Row.ChecksLoad, (100.0 * $Row.LostLoad / $Row.ChecksLoad)
        }
        $lossTip += "`r`nAll checks: {0} of {1} lost ({2:0.00}%)" -f $Row.Lost, $Row.Checks, $allPct
        if ($lossTip -ne $Row.TipLoss) { $toolTip.SetToolTip($Row.Loss, $lossTip); $Row.TipLoss = $lossTip }
    } else {
        $Row.Loss.Text = ''
    }
}

# stop any check in flight and mark the row idle (statistics are kept)
function Clear-RowRuntime($Row) {
    if ($Row.TcpClient) { try { $Row.TcpClient.Close() } catch { } }
    $Row.TcpClient = $null
    $Row.DnsTask = $null
    $Row.PingTask = $null
    $Row.ConsecFail = 0
    $Row.SlowCount = 0
    $Row.IsSlow = $false
    $Row.Silenced = $false
    $Row.PathOkNoReply = $false
    $Row.BusyMiss = $false
    $Row.State = 'Off'
    $Row.NextPingAt = [DateTime]::MaxValue
}

function Reset-RowStats($Row) {
    $Row.Checks = 0; $Row.Lost = 0; $Row.Outages = 0
    $Row.DownTotal = 0.0; $Row.LongestDown = 0.0; $Row.ActiveTotal = 0.0
    $Row.RttMin = 0; $Row.RttMax = 0; $Row.RttSum = 0.0; $Row.RttCount = 0
    $Row.LastRtt = $null; $Row.JitSum = 0.0; $Row.JitCount = 0
    $Row.LastOkAt = [DateTime]::MinValue
    $Row.Spikes = 0
    $Row.History.Clear()
    $Row.HistTime.Clear()
    $Row.ChecksLoad = 0; $Row.LostLoad = 0
    $Row.LoadTimes.Clear()
    $Row.IdleRtts.Clear(); $Row.LoadDown.Clear(); $Row.LoadUp.Clear()
    $Row.LoadLostDown = 0; $Row.LoadLostUp = 0
}

# ---- the Check column: what kind of check a row does, in words, and why
# Ports are named for what they're used for, so it's clear why that port is checked.
$PortInfo = @{
    21   = @('FTP', 'the file transfer (FTP) port')
    22   = @('SSH', 'the SSH remote login port')
    23   = @('Telnet', 'the Telnet port')
    25   = @('Mail', 'the mail server (SMTP) port')
    53   = @('DNS', 'the DNS port (over TCP)')
    80   = @('Web', 'the plain web (HTTP) port')
    110  = @('Mail', 'the mail (POP3) port')
    139  = @('Files', 'the older Windows file sharing (NetBIOS) port')
    143  = @('Mail', 'the mail (IMAP) port')
    443  = @('Web', "the secure web (HTTPS) port - what a browser connects to first.`r`nBig websites answer it reliably even when they throttle or ignore pings")
    445  = @('Files', "the Windows file sharing (SMB) port.`r`nWindows' firewall often blocks pings between PCs but allows file sharing, so this shows the computer and its shared folders are really there")
    465  = @('Mail', 'the secure mail sending port')
    515  = @('Printer', 'the LPD printing port')
    548  = @('Files', 'the Apple file sharing (AFP) port')
    587  = @('Mail', 'the mail sending (submission) port')
    631  = @('Printer', 'the IPP printing port')
    993  = @('Mail', 'the secure mail (IMAP) port')
    995  = @('Mail', 'the secure mail (POP3) port')
    1433 = @('SQL', 'the Microsoft SQL Server port')
    3306 = @('MySQL', 'the MySQL database port')
    3389 = @('RDP', 'the Remote Desktop port')
    5900 = @('VNC', 'the VNC remote control port')
    8080 = @('Web', 'a common alternate web port')
    8443 = @('Web', 'a common alternate secure web port')
    9100 = @('Printer', 'the raw printing (JetDirect) port most network printers use')
}

function Get-CheckKind([string]$Target) {
    $t = $Target.Trim()
    if (-not $t) { return @{ Text = ''; Tip = '' } }
    $p = ConvertFrom-TargetText $t
    if ($p.IsDns) {
        $srv = "this PC's DNS server"
        if ($p.DnsServer) { $srv = "DNS server $($p.DnsServer)" }
        return @{ Text = 'Lookup'; Tip = "Lookup: asks $srv to look up a name on every check and times the answer.`r`nIt doesn't ping, so it shows whether DNS itself is answering." }
    }
    if ($p.HasPort) {
        $port = [int]$p.Port
        if ($PortInfo.ContainsKey($port)) {
            $pi = $PortInfo[$port]
            return @{ Text = ('{0} {1}' -f $pi[0], $port)
                      Tip = ("{0} {1}: opens a connection to {2} and times it (no data is sent).`r`nWhy this port: it's {3}." -f $pi[0], $port, $p.HostName, $pi[1]) }
        }
        return @{ Text = "Port $port"; Tip = "Port ${port}: opens a connection to port $port on $($p.HostName) and times it (no data is sent).`r`nUse a port the device really uses, so the check means it's working." }
    }
    return @{ Text = 'Ping'; Tip = "Ping: sends a ping to $($p.HostName) and times the reply.`r`nSome devices and big websites ignore or throttle pings; a port check suits those better." }
}

function Update-RowKind($Row) {
    $t = $Row.Box.Text
    if ($t -eq $Row.KindFor) { return }
    $Row.KindFor = $t
    $k = Get-CheckKind $t
    $Row.Kind.Text = $k.Text
    $toolTip.SetToolTip($Row.Kind, $k.Tip)
}

# read the row's name and target boxes
function Read-RowTarget($Row) {
    $Row.Target = $Row.Box.Text.Trim()
    $Row.Label  = $Row.NameBox.Text.Trim()
    if ($Row.Label) { $Row.Display = $Row.Label } else { $Row.Display = $Row.Target }
    $parsed = ConvertFrom-TargetText $Row.Target
    if ($parsed.IsDns -and -not $Row.Label) {
        $Row.Display = 'DNS lookup'
        if ($parsed.DnsServer) { $Row.Display = "DNS lookup ($($parsed.DnsServer))" }
    }
    $Row.HostName = $parsed.HostName
    $Row.Port     = $parsed.Port
    $Row.HasPort  = $parsed.HasPort
    $Row.IsDns    = $parsed.IsDns
    $Row.DnsServer = $parsed.DnsServer
}

function Enable-Row($Row, [int]$DelayMs) {
    Clear-RowRuntime $Row
    $Row.State = 'Unknown'
    $Row.ActiveSince = [DateTime]::Now
    $Row.NextPingAt = [DateTime]::Now.AddMilliseconds($DelayMs)
    Set-RowStatus $Row 'Checking...' 'Idle' ''
}

# end the row's watch session (Stop or pause): close any open outage, add up active time
function Close-RowSession($Row, [string]$Why = 'monitoring stopped', $When = $null) {
    $now = [DateTime]::Now
    if ($When) { $now = [DateTime]$When }
    if ($Row.State -eq 'Down') {
        $d = [Math]::Max(0.0, ($now - $Row.DownSince).TotalSeconds)
        $Row.DownTotal += $d
        if ($d -gt $Row.LongestDown) { $Row.LongestDown = $d }
        $day = Get-DayStats $Row $now
        if ($d -gt $day.LongestDown) { $day.LongestDown = $d }
        Write-EventRecord $Row.DownSince 'DOWN' $d ('{0} ({1}), still down when {2}' -f $Row.Display, $Row.Target, $Why)
    }
    if ($Row.State -ne 'Off') { $Row.ActiveTotal += [Math]::Max(0.0, ($now - $Row.ActiveSince).TotalSeconds) }
    Clear-RowRuntime $Row
}

function Test-AlarmActive {
    if ($script:Muted) { return $false }
    foreach ($r in $Rows) { if ($r.State -eq 'Down') { return $true } }
    return $false
}

# true if any visible row has a target typed in
function Test-HasTargets {
    for ($i = 0; $i -lt [int]$numCount.Value; $i++) { if ($Rows[$i].Box.Text.Trim()) { return $true } }
    return $false
}

# ------------------------------------------------------------------ local network / internet
# Which side of the bar a row counts toward: 'local' (private addresses: router, modem,
# devices in the building), 'net' (public addresses: provider, internet) or 'dns'.
function Get-IpSide([System.Net.IPAddress]$Ip) {
    if ([System.Net.IPAddress]::IsLoopback($Ip)) { return 'local' }
    if (Test-TailnetAddress $Ip) { return 'tail' }
    if ($Ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
        if ($Ip.IsIPv4MappedToIPv6) { return Get-IpSide $Ip.MapToIPv4() }
        $b6 = $Ip.GetAddressBytes()
        if ($Ip.IsIPv6LinkLocal -or $Ip.IsIPv6SiteLocal -or (($b6[0] -band 0xFE) -eq 0xFC)) { return 'local' }
        return 'net'
    }
    $kind = Get-AddressKind $Ip.ToString()
    if ($kind -eq 'private' -or $kind -eq 'linklocal') { return 'local' }
    return 'net'      # public, and carrier-grade NAT (100.64.x.x, the provider's side)
}

# 'local', 'net', 'tail', 'dns' or 'device'. A device is on the local network but isn't a step
# on the path to the internet: an address on this PC's own subnet that isn't a router (a
# server, NAS, printer), or a private address listed after the first internet row. Devices
# count toward neither side and are left out of the path-order logic, like Tailscale rows.
# 'vpn' is a VPN Gateway row: a private address, but the VPN's, not this building's. It counts
# toward neither side, but it is a step on the path.
function Get-RowSide($Row) {
    if ($Row.IsDns) { return 'dns' }
    if (-not $Row.SideFor -or $Row.SideHost -ne $Row.HostName -or $Row.SideAddr -ne $Row.PingAddr -or
        $Row.SideTs -ne $script:TailscaleUp -or $Row.SideGw -ne $script:CurGateway) {
        $Row.Side = Find-RowSide $Row
        $Row.SideHost = $Row.HostName; $Row.SideAddr = $Row.PingAddr
        $Row.SideTs = $script:TailscaleUp; $Row.SideGw = $script:CurGateway
        $Row.SideFor = $true
    }
    if ($Row.Side -eq 'local' -and $Row.Index -gt (Get-FirstNetIndex)) { return 'device' }
    if ($Row.Side -eq 'local' -and $Row.Label -match '^VPN Gateway( \d+)?$') { return 'vpn' }
    return $Row.Side
}

# rows that aren't steps on the path: Tailscale devices and local devices
function Test-OffPath($Row) {
    $side = Get-RowSide $Row
    return ($side -eq 'tail' -or $side -eq 'device')
}

# index of the first checked internet row (rechecked twice a second at most)
$script:FirstNetIdx = [int]::MaxValue
$script:FirstNetAt  = [DateTime]::MinValue
function Get-FirstNetIndex {
    $now = [DateTime]::Now
    if (($now - $script:FirstNetAt).TotalMilliseconds -lt 500) { return $script:FirstNetIdx }
    $script:FirstNetAt = $now
    $idx = [int]::MaxValue
    $n = [int]$numCount.Value
    for ($i = 0; $i -lt $n; $i++) {
        $r = $Rows[$i]
        if ($r.IsDns -or -not ($r.Check.Checked -and $r.Target)) { continue }
        if ($r.SideFor -and $r.Side -eq 'net') { $idx = $i; break }    # its address side, already worked out
    }
    $script:FirstNetIdx = $idx
    return $idx
}

# the IPv4 subnets this PC is directly on (VPN, Tailscale and loopback adapters left out)
$script:OnLinkNets = $null
$script:OnLinkGws  = @()          # the routers (default gateways) of those adapters, same pass
$script:OnLinkFor  = $null
function Get-OnLinkNets {
    $key = '{0}|{1}' -f $script:CurGateway, [DateTime]::Now.ToString('yyyyMMddHHmm')
    if ($null -ne $script:OnLinkNets -and $script:OnLinkFor -eq $key) { return ,$script:OnLinkNets }
    $list = New-Object System.Collections.ArrayList
    $gws = New-Object System.Collections.ArrayList
    foreach ($nic in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
        if ($nic.OperationalStatus -ne [System.Net.NetworkInformation.OperationalStatus]::Up) { continue }
        $type = [string]$nic.NetworkInterfaceType
        if ($type -eq 'Loopback' -or $type -eq 'Tunnel' -or $type -eq 'Ppp') { continue }
        if ("$($nic.Name) $($nic.Description)" -match "Tailscale|$VpnAdapterPattern") { continue }
        try {
            $ipp = $nic.GetIPProperties()
            foreach ($g in $ipp.GatewayAddresses) {
                if ($g.Address.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) { [void]$gws.Add($g.Address.ToString()) }
            }
            foreach ($ua in $ipp.UnicastAddresses) {
                if ($ua.Address.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) { continue }
                if (-not $ua.IPv4Mask) { continue }
                $m = $ua.IPv4Mask.GetAddressBytes()
                if ($m[0] -eq 0 -or ($m[0] -eq 255 -and $m[1] -eq 255 -and $m[2] -eq 255 -and $m[3] -eq 255)) { continue }
                [void]$list.Add(@{ Addr = $ua.Address.GetAddressBytes(); Mask = $m })
            }
        } catch { }
    }
    $script:OnLinkNets = $list
    $script:OnLinkGws = @($gws)
    $script:OnLinkFor = $key
    return ,$list
}

# a private IPv4 address on this PC's own subnet that isn't a router (default gateway)
function Test-OnLinkDevice([System.Net.IPAddress]$Ip) {
    if ($Ip.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) { return $false }
    $txt = $Ip.ToString()
    if ($txt -eq $script:CurGateway -or $txt -eq $script:WatchGateway -or $txt -eq $ModemAddress) { return $false }
    $nets = Get-OnLinkNets                              # also refreshes the router list
    if ($script:OnLinkGws -contains $txt) { return $false }
    $b = $Ip.GetAddressBytes()
    foreach ($n in $nets) {
        $same = $true
        for ($i = 0; $i -lt 4; $i++) { if (($b[$i] -band $n.Mask[$i]) -ne ($n.Addr[$i] -band $n.Mask[$i])) { $same = $false; break } }
        if ($same) { return $true }
    }
    return $false
}

function Find-RowSide($Row) {
    $ip = $null
    if ($Row.PingAddr) { $ip = $Row.PingAddr }
    elseif (-not [System.Net.IPAddress]::TryParse($Row.HostName, [ref]$ip)) { $ip = $null }
    if ($ip) {
        $side = Get-IpSide $ip
        if ($side -eq 'local' -and (Test-OnLinkDevice $ip)) { return 'device' }
        return $side
    }
    # a name not looked up yet: a dotted internet name counts as internet, a bare or local name as local
    $hn = ([string]$Row.HostName).ToLowerInvariant()
    if ($hn -match '\.ts\.net\.?$') { return 'tail' }          # a MagicDNS name
    if ($hn -notmatch '\.' -or $hn -match '\.(local|lan|home|internal|localdomain|home\.arpa)$') { return 'local' }
    return 'net'
}

# 'none' (nothing on that side), 'CHECKING', 'OK', 'PARTIAL' (some down) or 'DOWN' (all down).
# Tailnet rows ('tail') and devices ('device') count toward neither side: one going down
# turns the bar orange only.
function Get-SideVerdict($SideRows) {
    $total = 0; $downCount = 0; $known = 0
    foreach ($r in $SideRows) {
        $total++
        if ($r.State -eq 'Down') { $downCount++ }
        if ($r.State -ne 'Unknown') { $known++ }
    }
    if ($total -eq 0) { return 'none' }
    if ($downCount -eq $total) { return 'DOWN' }
    if ($downCount -gt 0) { return 'PARTIAL' }
    if ($known -eq 0) { return 'CHECKING' }
    return 'OK'
}

$script:SideTips = @{}
$script:SideShown = @{}
function Set-SideLabel($Label, [string]$Title, [string]$Verdict, $SideRows) {
    $names = New-Object System.Collections.ArrayList
    foreach ($r in $SideRows) { [void]$names.Add($r.Display) }
    $shownKey = $Verdict + '|' + ($names -join ',')
    if ($script:SideShown[$Title] -eq $shownKey) { return }
    $script:SideShown[$Title] = $shownKey
    if ($Verdict -eq 'OTHER') {
        $Label.Font = $SideFont
        $Label.Text = "$Title`r`nOther Network"
        $tip = "This PC is on a different network now, so the targets of the network it left are paused (not counted as down) until it's back there.`r`nTo watch this network instead: click the bar to stop, then Auto-Detect Path..., then start again."
    } elseif ($Verdict -eq 'none') {
        $Label.Font = $SideFont
        $Label.Text = "$Title`r`nNot Checked"
        $tip = "No $($Title.ToLowerInvariant()) addresses are in the list, so this side isn't being checked.`r`nAuto-detect path... adds your router, modem, provider and internet targets."
    } else {
        $Label.Font = $SideFontB
        $word = $Verdict
        if ($Verdict -eq 'CHECKING') { $word = 'Checking...' }
        $Label.Text = "$Title`r`n$word"
        $tip = "$Title is judged from: " + ($names -join ', ') +
            "`r`nOK = all answering, PARTIAL = some down, DOWN = none answering"
    }
    if ($script:SideTips[$Title] -ne $tip) { $toolTip.SetToolTip($Label, $tip); $script:SideTips[$Title] = $tip }
}

# ------------------------------------------------------------------ outages (bar red)
# An outage is any time the local network or the internet is DOWN. Each one is saved in the
# events file as NETOUT, so the "last outage" panel survives restarts.
$script:NetOutages   = New-Object 'System.Collections.Generic.List[object]'
$script:DownCounts   = @{}                  # target name -> times it went DOWN since PingWatch opened
$script:AppOpened    = [DateTime]::Now
$script:NetOutStart  = $null
$script:NetOutDetail = ''

function Import-NetOutages {
    $script:NetOutages.Clear()
    if (-not (Test-Path -LiteralPath $EventsPath)) { return }
    $cutoff = [DateTime]::Now.AddDays(-400)
    try {
        foreach ($e in (Import-Csv -LiteralPath $EventsPath)) {
            if ($e.Type -ne 'NETOUT') { continue }
            try {
                $t = [DateTime]::ParseExact($e.Time, 'yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
                if ($t -lt $cutoff) { continue }
                $script:NetOutages.Add(@{ Start = $t; Sec = [double]::Parse($e.Value, [Globalization.CultureInfo]::InvariantCulture); Detail = $e.Detail })
            } catch { }      # a damaged line: skip it
        }
    } catch { }
}

# called from Update-Overall with the two verdicts
# ---- network adapters switched off in Windows (Network Connections, Device Manager, a script)
# A disabled adapter drops out of the list PingWatch reads every few seconds, so on its own it
# would just look like "no network". Windows' own adapter list (MSFT_NetAdapter) still has it,
# with State 3 = Disabled. Checked when watching starts, whenever the set of adapters or their
# up/down state changes (looked at every 5 s), and when an outage starts. Hidden, virtual, VPN
# and Bluetooth adapters are left out.
$script:NicSig       = $null
$script:NicCheckAt   = [DateTime]::MinValue
$script:DisabledNics = @{}        # adapter name -> @{ Text; Since; AtStart }
$script:NicOnAt      = [DateTime]::MinValue   # last time an adapter was enabled again

# name -> "Name (description)" of each disabled adapter, or $null if Windows couldn't be asked
function Get-DisabledNicList {
    $out = @{}
    try {
        foreach ($a in @(Get-CimInstance -Namespace 'root/StandardCimv2' -ClassName 'MSFT_NetAdapter' -ErrorAction Stop)) {
            if ([int]$a.State -ne 3) { continue }
            if ($a.Hidden -or $a.Virtual -or -not $a.HardwareInterface) { continue }
            $text = '{0} ({1})' -f $a.Name, $a.InterfaceDescription
            if ($text -match "Bluetooth|$VpnAdapterPattern") { continue }
            $out[[string]$a.Name] = $text
        }
    } catch { return $null }
    return $out
}

function Update-DisabledNics([DateTime]$Now, [switch]$AtStart) {
    $list = Get-DisabledNicList
    if ($null -eq $list) { return }
    foreach ($k in @($script:DisabledNics.Keys)) {
        if ($list.ContainsKey($k)) { continue }
        $was = $script:DisabledNics[$k]
        $script:DisabledNics.Remove($k)
        $script:NicOnAt = $Now
        if ($was.AtStart) { Write-Log ('Network adapter enabled again: {0}' -f $was.Text) -ToFile }
        else { Write-Log ('Network adapter enabled again: {0} (it was off for {1})' -f $was.Text, (Format-Span ($Now - $was.Since).TotalSeconds)) -ToFile }
    }
    foreach ($k in @($list.Keys)) {
        if ($script:DisabledNics.ContainsKey($k)) { continue }
        $script:DisabledNics[$k] = @{ Text = $list[$k]; Since = $Now; AtStart = [bool]$AtStart }
        if ($AtStart) {
            Write-Log ('Network adapter disabled in Windows: {0} (it was already off when watching started)' -f $list[$k]) -ToFile
        } else {
            Write-Log ("Network adapter disabled in Windows: {0} - it carries no traffic until it's enabled again (Network Connections or Device Manager)" -f $list[$k]) -ToFile
            Show-Balloon 'Network adapter disabled' ('{0} was disabled in Windows.' -f $list[$k]) 'Warning'
        }
    }
}

# a cheap fingerprint of the adapters Windows lists and whether each is up
function Get-NicSignature {
    $parts = New-Object System.Collections.Generic.List[string]
    foreach ($nic in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
        if ($nic.NetworkInterfaceType -eq [System.Net.NetworkInformation.NetworkInterfaceType]::Loopback) { continue }
        $parts.Add(('{0}={1}' -f $nic.Id, $nic.OperationalStatus))
    }
    $parts.Sort()
    return ($parts -join ';')
}

function Step-AdapterWatch([DateTime]$Now) {
    if ($Now -lt $script:NicCheckAt) { return }
    $script:NicCheckAt = $Now.AddSeconds(5)
    Sync-DisabledNics $Now
}

# asks Windows (a slower CIM query) only when the cheap adapter fingerprint changed: a
# disabled adapter drops out of the list, and comes back when it's enabled again
function Sync-DisabledNics([DateTime]$Now) {
    $sig = Get-NicSignature
    if ($sig -eq $script:NicSig) { return }
    $script:NicSig = $sig
    Update-DisabledNics $Now
}

# true while an adapter switched off since watching started is still off, or for 90 s after
# one is enabled again. Checks lost then are a real outage (the adapter carried no traffic),
# even if the VPN reconnects or the PC changes connection as the adapter comes back.
function Test-AdapterToggled([DateTime]$Now) {
    Sync-DisabledNics $Now                           # the 5-second watch may not have seen it yet
    foreach ($v in @($script:DisabledNics.Values)) { if (-not $v.AtStart) { return $true } }
    return (($Now - $script:NicOnAt).TotalSeconds -le 90)
}

# for the OUTAGE line: adapters switched off since watching started
function Get-AdapterOutageNote {
    Sync-DisabledNics ([DateTime]::Now)
    $off = @($script:DisabledNics.Values | Where-Object { -not $_.AtStart } | ForEach-Object { $_.Text })
    if ($off.Count -eq 0) { return '' }
    return ' - disabled in Windows: ' + ($off -join ', ')
}

function Update-NetOutage([string]$LocalV, [string]$NetV, $LocalRows, $NetRows) {
    $isOut = ($LocalV -eq 'DOWN' -or $NetV -eq 'DOWN')
    if ($isOut -and -not $script:NetOutStart) {
        if ($LocalV -eq 'DOWN') { $failing = @($LocalRows); $script:NetOutDetail = 'local network down' }
        else { $failing = @($NetRows); $script:NetOutDetail = 'internet down, local network OK' }
        if (($LocalV -eq 'none' -or $LocalV -eq 'OTHER') -and $NetV -eq 'DOWN') { $script:NetOutDetail = 'internet down' }
        $start = [DateTime]::Now
        foreach ($r in $failing) { if ($r.FirstFailAt -gt [DateTime]::MinValue -and $r.FirstFailAt -lt $start) { $start = $r.FirstFailAt } }
        $script:NetOutStart = $start
        Write-Log ("OUTAGE - {0} (since {1:HH:mm:ss}){2}{3}" -f $script:NetOutDetail, $start, (Get-WifiOutageNote), (Get-AdapterOutageNote)) -ToFile
    } elseif ($isOut -and $LocalV -eq 'DOWN' -and $script:NetOutDetail -ne 'local network down') {
        $script:NetOutDetail = 'local network down'      # got worse: now the local network is down too
    } elseif (-not $isOut -and $script:NetOutStart) {
        Close-NetOutage ''
    }
}

function Close-NetOutage([string]$Why, $EndAt = $null) {
    if (-not $script:NetOutStart) { return }
    $end = [DateTime]::Now
    if ($EndAt) { $end = [DateTime]$EndAt }
    $sec = [Math]::Max(0.0, ($end - $script:NetOutStart).TotalSeconds)
    $detail = $script:NetOutDetail
    if ($Why) { $detail += ", $Why" }
    Write-EventRecord $script:NetOutStart 'NETOUT' $sec $detail
    $script:NetOutages.Add(@{ Start = $script:NetOutStart; Sec = $sec; Detail = $detail })
    Write-Log ("OUTAGE OVER - {0}, lasted {1}" -f $script:NetOutDetail, (Format-Span $sec)) -ToFile
    $script:NetOutStart = $null
    $script:NetOutDetail = ''
}

# short, readable length of time: 14 s, 2 m 10 s, 3 h 12 m, 1 d 8 h
function Format-Span([double]$Seconds) {
    $t = [long][Math]::Max(0.0, [Math]::Round($Seconds))
    if ($t -lt 60)    { return ('{0} s' -f $t) }
    if ($t -lt 3600)  { return ('{0} m {1} s' -f [Math]::Floor($t / 60), ($t % 60)) }
    if ($t -lt 86400) { return ('{0} h {1} m' -f [Math]::Floor($t / 3600), [Math]::Floor(($t % 3600) / 60)) }
    return ('{0} d {1} h' -f [Math]::Floor($t / 86400), [Math]::Floor(($t % 86400) / 3600))
}

# "Down since Dec 13, 08:15: ISP 5x, DNS lookup 2x" - busiest targets first
function Get-DownCountsText {
    $since = $script:AppOpened.ToString('MMM d, HH:mm')     # always with the date: PingWatch may run for days
    if ($script:DownCounts.Count -eq 0) { return "No target down since $since" }
    $parts = @($script:DownCounts.GetEnumerator() | Sort-Object -Property @{ Expression = { $_.Value }; Descending = $true }, Name |
        ForEach-Object { '{0} {1}x' -f $_.Name, $_.Value })
    return "Down since ${since}: " + ($parts -join ', ')
}

# fills the three lines under the title; the down counts also go in a tooltip in case they're cut short
function Set-OutLines([string]$One, [string]$Two, [string]$Three) {
    $OutLines[0].Text = $One
    $OutLines[1].Text = $Two
    $OutLines[2].Text = $Three
    if ($script:OutCountsTip -ne $Three) { $toolTip.SetToolTip($OutLines[2], $Three); $script:OutCountsTip = $Three }
}

$script:OutPanelAt  = [DateTime]::MinValue
$script:OutPanelKey = ''
function Update-OutagePanel {
    $now = [DateTime]::Now
    $downTotal = 0
    foreach ($v in $script:DownCounts.Values) { $downTotal += $v }
    $key = '{0}|{1}|{2}' -f $script:NetOutStart, $script:NetOutages.Count, $downTotal
    if ($key -eq $script:OutPanelKey -and ($now - $script:OutPanelAt).TotalSeconds -lt 1) { return }
    $script:OutPanelKey = $key
    $script:OutPanelAt = $now
    $dayStart = $now.Date; $monthStart = $now.AddDays(-30)
    $today = 0; $month = 0
    foreach ($o in $script:NetOutages) {
        if ($o.Start -ge $dayStart) { $today++ }
        if ($o.Start -ge $monthStart) { $month++ }
    }
    if ($script:NetOutStart) { $today++; $month++ }
    $counts = '{0} today, {1} in the last 30 days' -f $today, $month
    if ($script:NetOutStart) {
        $lblOutTitle.Text = 'OUTAGE NOW - ' + $script:NetOutDetail
        $lblOutTitle.ForeColor = $Colors['Down']
        Set-OutLines ('since {0:HH:mm:ss}, {1} so far' -f $script:NetOutStart, (Format-Span ($now - $script:NetOutStart).TotalSeconds)) $counts (Get-DownCountsText)
    } elseif ($script:NetOutages.Count -gt 0) {
        $last = $script:NetOutages[$script:NetOutages.Count - 1]
        $lblOutTitle.Text = 'Last Outage: ' + $last.Start.ToString('MMM d, HH:mm')
        $lblOutTitle.ForeColor = [System.Drawing.Color]::Black
        $ago = ($now - $last.Start.AddSeconds($last.Sec)).TotalSeconds
        Set-OutLines ('lasted {0}, ended {1} ago' -f (Format-Span $last.Sec), (Format-Span $ago)) $counts (Get-DownCountsText)
    } else {
        $lblOutTitle.Text = 'No Outages Recorded'
        $lblOutTitle.ForeColor = [System.Drawing.Color]::Black
        Set-OutLines 'Local network and internet stayed up' '0 today, 0 in the last 30 days' (Get-DownCountsText)
    }
}

# The graph is redrawn at most once a second while watching, not after every single result:
# drawing it is the heaviest thing PingWatch does. When stopped, it redraws straight away.
$script:PlotDirty = $false
$script:PlotDrawnAt = [DateTime]::MinValue
function Request-PlotRedraw {
    if (-not $script:ShowPlot) { return }
    if ($script:Running) { $script:PlotDirty = $true } else { $script:PlotBox.Invalidate() }
}
function Invoke-PlotRedraw([DateTime]$Now) {
    if (-not $script:PlotDirty -or -not $script:ShowPlot) { return }
    if (($Now - $script:PlotDrawnAt).TotalMilliseconds -lt 1000) { return }
    $script:PlotDirty = $false
    $script:PlotDrawnAt = $Now
    $script:PlotBox.Invalidate()
}

# status bar color, a little darker while the mouse is over it
$script:OverallColor = $Colors['Idle']
$script:OverallHover = $false
function Get-OverallBackColor {
    $c = $script:OverallColor
    if (-not $script:OverallHover) { return $c }
    return [System.Drawing.Color]::FromArgb([int]($c.R * 0.8), [int]($c.G * 0.8), [int]($c.B * 0.8))
}
function Set-OverallHover([bool]$On) {
    $script:OverallHover = $On -and $btnStart.Enabled
    $lblOverall.BackColor = Get-OverallBackColor
}

# clicking the status bar: start, stop, or auto-detect when there are no targets
function Invoke-OverallClick {
    if (-not $btnStart.Enabled) { return }          # busy, e.g. detecting the path
    if ($script:Running) {
        Stop-Watch
    } elseif (-not (Test-HasTargets)) {
        Invoke-DetectPath
    } else {
        Start-Watch
    }
}

# Refreshes the big bar, tray icon and outage panel. Runs after every check result, so it
# uses plain loops (much faster than pipelines in Windows PowerShell 5.1) and only touches
# a control when what it shows has actually changed.
$script:OvText = $null; $script:OvKind = $null; $script:OvHint = $null; $script:OvTip = $null
function Update-Overall {
    if (-not $script:Running) {
        $text = 'Stopped'; $kind = 'Idle'
        if (-not (Test-HasTargets)) {
            $text = 'Start here: set up your targets'; $kind = 'Hint'
        }
        if ($script:SidesOn) { $script:SidesOn = $false; Update-OverallLayout }
    } else {
        $active = New-Object System.Collections.ArrayList
        $localRows = New-Object System.Collections.ArrayList
        $netRows = New-Object System.Collections.ArrayList
        $downNames = New-Object System.Collections.ArrayList
        $missNames = New-Object System.Collections.ArrayList
        $slowNames = New-Object System.Collections.ArrayList
        $quietNames = New-Object System.Collections.ArrayList     # hops not answering pings, path OK
        $busyNames = New-Object System.Collections.ArrayList      # hops skipping a ping on a busy line, path OK
        $upCount = 0
        $otherNet = $false
        foreach ($r in $Rows) {
            if ($r.OtherNet) { $otherNet = $true }
            if ($r.State -eq 'Off') { continue }
            [void]$active.Add($r)
            $side = Get-RowSide $r
            if ($side -eq 'local') { [void]$localRows.Add($r) } elseif ($side -eq 'net') { [void]$netRows.Add($r) }
            if ($r.State -eq 'Down') { [void]$downNames.Add($r.Display) }
            elseif ($r.PathOkNoReply) { [void]$quietNames.Add($r.Display) }
            elseif ($r.BusyMiss -and $r.ConsecFail -gt 0) { [void]$busyNames.Add($r.Display) }
            elseif ($r.ConsecFail -gt 0) { [void]$missNames.Add($r.Display) }
            elseif ($r.State -eq 'Up') {
                if ($r.IsSlow) { [void]$slowNames.Add($r.Display) } else { $upCount++ }
            }
        }
        $localV = Get-SideVerdict $localRows
        $netV   = Get-SideVerdict $netRows
        if ($localRows.Count -eq 0 -and $otherNet) { $localV = 'OTHER' }      # its targets are paused: PC on another network
        if (-not $script:SidesOn) { $script:SidesOn = $true; Update-OverallLayout }
        Set-SideLabel $lblLocalSide 'LOCAL NETWORK' $localV $localRows
        Set-SideLabel $lblNetSide 'INTERNET' $netV $netRows
        Update-NetOutage $localV $netV $localRows $netRows
        if ($active.Count -eq 0) {
            $text = 'Nothing to watch (all paused)'; $kind = 'Idle'
        } elseif ($downNames.Count -gt 0) {
            $text = '{0} DOWN: {1}' -f $downNames.Count, ($downNames -join ', ')
            # red only when a whole side is down; one target down out of several is orange
            if ($localV -eq 'DOWN' -or $netV -eq 'DOWN') { $kind = 'Down' } else { $kind = 'Warn' }
        } elseif ($missNames.Count -gt 0 -or $slowNames.Count -gt 0) {
            $parts = @()
            if ($slowNames.Count -gt 0) { $parts += 'SLOW: ' + ($slowNames -join ', ') }
            if ($missNames.Count -gt 0) { $parts += 'MISSED: ' + ($missNames -join ', ') }
            if ($quietNames.Count -gt 0) { $parts += 'NO PING REPLY (path OK): ' + ($quietNames -join ', ') }
            if ($busyNames.Count -gt 0) { $parts += 'busy line, skipping pings: ' + ($busyNames -join ', ') }
            $text = $parts -join '  |  '
            $kind = 'Warn'
        } elseif (($quietNames.Count + $busyNames.Count) -gt 0 -and ($upCount + $quietNames.Count + $busyNames.Count) -eq $active.Count) {
            # a router or modem ignoring pings while everything past it answers: not a fault
            $parts = @('Path OK')
            if ($quietNames.Count -gt 0) { $parts += 'not answering pings: ' + ($quietNames -join ', ') }
            if ($busyNames.Count -gt 0) { $parts += 'busy line, skipping pings: ' + ($busyNames -join ', ') }
            $text = $parts -join '  |  '
            $kind = 'Up'
        } elseif ($upCount -eq $active.Count) {
            if ($active.Count -eq 1) { $text = "UP: $($active[0].Display)" } else { $text = "All $($active.Count) targets up" }
            $kind = 'Up'
        } else {
            $text = 'Checking...'; $kind = 'Idle'
        }
        if ($script:Muted) { $text += '  (sound muted)' }
        elseif (Test-QuietNow) { $text += '  (quiet hours)' }
    }
    if ($text -ne $script:OvText) { $lblOverall.Text = $text; $script:OvText = $text }
    $script:OverallColor = $Colors[$kind]
    $want = Get-OverallBackColor
    if ($lblOverall.BackColor.ToArgb() -ne $want.ToArgb()) { $lblOverall.BackColor = $want }
    if ($script:Running) { $hint = 'Click here to stop watching' }
    elseif (-not (Test-HasTargets)) { $hint = 'Click here to find your router, modem and provider automatically' }
    else { $hint = 'Click here to start watching' }
    if ($hint -ne $script:OvHint) { $lblOverallHint.Text = $hint; $script:OvHint = $hint }
    if ($lblOverall.Cursor -ne [System.Windows.Forms.Cursors]::Hand) {
        $lblOverall.Cursor = [System.Windows.Forms.Cursors]::Hand
        $lblOverallHint.Cursor = [System.Windows.Forms.Cursors]::Hand
    }
    # changing the icons makes Windows redraw the taskbar button and tray, so only on a real change
    if ($kind -ne $script:OvKind) {
        $tray.Icon = $TrayIcons[$kind]
        $form.Icon = $Icons[$kind]
        $script:OvKind = $kind
    }
    $tip = "PingWatch: $text"
    if ($tip.Length -gt 63) { $tip = $tip.Substring(0, 60) + '...' }   # NotifyIcon.Text limit
    if ($tip -ne $script:OvTip) { $tray.Text = $tip; $script:OvTip = $tip }
    Update-SilenceButton
    Update-OutagePanel
    Request-PlotRedraw
}

function Set-InputsEnabled([bool]$On) {
    foreach ($c in @($numCount, $numInterval, $numTimeout, $numThreshold, $numRepeat, $numSlow, $numSpike, $btnDetect, $btnAdd)) { $c.Enabled = $On }
    $miTailscale.Enabled = $On
    $miWellKnown.Enabled = $On
    $miClearAll.Enabled = $On
    if ($script:RedetectHint) { $btnDetect.Enabled = $true }    # stays clickable while it's orange
    foreach ($r in $Rows) { $r.Box.Enabled = $On; $r.NameBox.Enabled = $On }
}

function Save-FormSettings {
    $Settings['Count']         = [int]$numCount.Value
    $Settings['Interval']      = [int]$numInterval.Value
    $Settings['TimeoutMs']     = [int]$numTimeout.Value
    $Settings['Threshold']     = [int]$numThreshold.Value
    $Settings['RepeatSec']     = [int]$numRepeat.Value
    $Settings['SlowMs']        = [int]$numSlow.Value
    $Settings['RecoveryChime'] = $chkRecovery.Checked
    $Settings['Notify']        = $chkNotify.Checked
    $Settings['CloseToTray']   = $chkCloseToTray.Checked
    $Settings['SlowChime']     = $chkSlowChime.Checked
    $Settings['QuietOn']       = $chkQuiet.Checked
    $Settings['QuietFrom']     = $dtpQuietFrom.Value.ToString('HH:mm')
    $Settings['QuietTo']       = $dtpQuietTo.Value.ToString('HH:mm')
    $Settings['TraceOnDown']   = $chkTrace.Checked
    $Settings['HistoryDays']   = [int]$numHistDays.Value
    $Settings['PathOrder']     = $chkPathOrder.Checked
    $Settings['SpikeMs']       = [int]$numSpike.Value
    $Settings['BusyMbps']      = [int]$numBusy.Value
    $Settings['PlotScale']     = $script:PlotScale
    for ($i = 0; $i -lt $MaxTargets; $i++) {
        $Settings['Targets'][$i] = $Rows[$i].Box.Text.Trim()
        $Settings['Names'][$i]   = $Rows[$i].NameBox.Text.Trim()
        $Settings['Enabled'][$i] = $Rows[$i].Check.Checked
    }
    Save-Settings
}

function Start-Watch {
    $count = [int]$numCount.Value
    $want = @()
    for ($i = 0; $i -lt $count; $i++) {
        $r = $Rows[$i]
        Read-RowTarget $r
        if (-not ($r.Check.Checked -and $r.Target)) { continue }
        if ($r.HasPort -and ($r.Port -lt 1 -or $r.Port -gt 65535)) {
            [void][System.Windows.Forms.MessageBox]::Show("Row $($i + 1): the port must be between 1 and 65535.", 'PingWatch')
            return
        }
        $want += $i
    }
    if ($want.Count -eq 0) {
        if (-not (Test-HasTargets)) {
            $ask = [System.Windows.Forms.MessageBox]::Show("There are no targets yet.`r`n`r`nFind your router, modem and internet provider automatically now?",
                'PingWatch', [System.Windows.Forms.MessageBoxButtons]::YesNo, [System.Windows.Forms.MessageBoxIcon]::Question)
            if ($ask -eq [System.Windows.Forms.DialogResult]::Yes) { Invoke-DetectPath }
        } else {
            [void][System.Windows.Forms.MessageBox]::Show('Check the box next to at least one target.', 'PingWatch')
        }
        return
    }

    $script:IntervalSec = [int]$numInterval.Value
    $script:TimeoutMs   = [int]$numTimeout.Value
    $script:Threshold   = [int]$numThreshold.Value
    $script:RepeatSec   = [int]$numRepeat.Value
    $script:SlowMs      = [int]$numSlow.Value
    $script:SpikeMs     = [int]$numSpike.Value
    $script:Incident    = $null
    $script:IncPendingKey = ''
    $script:SpikeGroup  = $null
    $script:NextAlarmAt = [DateTime]::MaxValue
    $script:SessionStart = [DateTime]::Now
    $script:SessionIn = 0.0
    $script:SessionOut = 0.0
    $script:LastTick = [DateTime]::Now
    $script:LoadEp = $null
    Save-FormSettings

    Initialize-TcpHelper
    $script:WatchGateway = Get-GatewayFast
    $script:CurGateway = $script:WatchGateway
    $script:CurGatewaySeenAt = [DateTime]::Now
    $script:GatewayCheckAt = [DateTime]::Now.AddSeconds(2)
    $script:GatewayWarned = @{}
    $script:CurNicKey = ''; $script:CurNicNames = ''
    $script:SwitchRecheck = $null
    # starting can take a few seconds (the first time the helper is built): not a sleep
    $script:ClockUp = [long][Environment]::TickCount
    $script:ClockUtc = [DateTime]::UtcNow
    $script:TailscaleUp = Test-TailscaleAdapter

    $delay = 0
    Invoke-HistoryFlush ([DateTime]::Now) -Now     # so the last few checks are in the file too
    $script:HistTailCache = @{}
    for ($i = 0; $i -lt $MaxTargets; $i++) {
        $r = $Rows[$i]
        Clear-RowRuntime $r
        Reset-RowStats $r
        Stop-Trace $r
        $r.OtherNet = $false
        if ($want -contains $i) {
            Restore-RecentHistory $r
            Enable-Row $r $delay
            $delay += 150          # stagger the first checks a little
        } elseif ($i -lt $count -and $r.Target) {
            Set-RowStatus $r 'Paused' 'Off' ''
        } else {
            Set-RowStatus $r '-' 'Off' ''
        }
    }

    $script:HistTailCache = @{}                    # done with the history file tails
    $script:Running = $true
    Set-InputsEnabled $false
    $btnStart.Text = 'Stop Watching'
    $names = ($want | ForEach-Object { $Rows[$_].Display }) -join ', '
    $slowText = ''
    if ($script:SlowMs -gt 0) { $slowText = ", slow over $($script:SlowMs) ms" }
    Write-Log ("Started: {0} (every {1}s, alarm after {2} misses{3})" -f $names, $script:IntervalSec, $script:Threshold, $slowText) -ToFile
    $script:TrafficSamples.Clear()
    $script:TrafficNicsAt = [DateTime]::MinValue
    Start-HijackCheck
    $script:VpnName = $null                          # the VPN watcher takes a fresh first look
    $script:DisabledNics = @{}                       # adapters already off are noted once, now
    $script:NicOnAt = [DateTime]::MinValue
    $script:StaleHops = @{}
    $script:VpnNoLink = $false
    $script:PathSince = [DateTime]::Now              # restored checks may be from another path
    $script:StaleCheckAt = [DateTime]::MinValue
    Update-DisabledNics ([DateTime]::Now) -AtStart
    $script:NicSig = Get-NicSignature
    $script:NicCheckAt = [DateTime]::Now.AddSeconds(5)
    $script:RecentUps.Clear()
    $script:VpnCheckAt = [DateTime]::Now.AddSeconds(5)
    Update-Overall
}

function Stop-Watch {
    $script:HijackTask = $null
    Reset-Wifi
    if ($script:Incident) { Close-Incident ([DateTime]::Now) 'monitoring stopped' }
    Close-NetOutage 'still down when monitoring stopped'
    Invoke-SpikeFlush ([DateTime]::Now) -Force
    Complete-LoadEpisode
    $script:Running = $false
    Stop-Chime
    foreach ($r in $Rows) {
        if ($r.State -ne 'Off') { Close-RowSession $r }
        $r.OtherNet = $false
        Set-RowStatus $r 'Stopped' 'Off' ''
    }
    foreach ($r in $Rows) { Stop-Trace $r }
    Save-Daily
    Invoke-HistoryFlush ([DateTime]::Now) -Now
    Set-InputsEnabled $true
    $btnStart.Text = 'Start Watching'
    $ranFor = ''
    if ($script:SessionStart -ne [DateTime]::MinValue) { $ranFor = ' after ' + (Format-Duration ([DateTime]::Now - $script:SessionStart)) }
    Write-Log "Stopped$ranFor" -ToFile
    Update-Overall
}

# checkbox changed on a row
function Switch-Row($Row) {
    $Settings['Enabled'][$Row.Index] = $Row.Check.Checked
    Save-Settings
    $Row.OtherNet = $false          # checked or unchecked by hand: the user decides from here
    if (-not $script:Running) { return }
    if ($Row.Check.Checked) {
        Read-RowTarget $Row
        if (-not $Row.Target) { return }
        if ($Row.Port -gt 0 -or $Row.IsDns) { Initialize-TcpHelper }
        Enable-Row $Row 0
        Write-Log "[$($Row.Display)] resumed" -ToFile
    } else {
        if ($Row.State -ne 'Off') {
            Write-Log "[$($Row.Display)] paused" -ToFile
            Close-RowSession $Row
        }
        if ($Row.Target) { Set-RowStatus $Row 'Paused' 'Off' '' } else { Set-RowStatus $Row '-' 'Off' '' }
        if (-not (Test-AlarmActive)) { Stop-Chime }
    }
    Update-Overall
}

# Mute button: always available. Muted = no chimes at all until Unmute (status,
# log and notifications carry on). Unmuting while something is down sounds the alarm.
$script:SilenceShown = $null
function Update-SilenceButton {
    if ($script:SilenceShown -eq $script:Muted) { return }   # already showing the right state
    $script:SilenceShown = $script:Muted
    $btnSilence.Enabled = $true
    $miSilence.Enabled  = $true
    if ($script:Muted) {
        $btnSilence.Text = 'Unmute'
        $btnSilence.BackColor = [System.Drawing.Color]::FromArgb(255, 224, 160)
        $miSilence.Text = 'Unmute Sound'
    } else {
        $btnSilence.Text = 'Mute'
        $btnSilence.BackColor = [System.Drawing.SystemColors]::Control
        $btnSilence.UseVisualStyleBackColor = $true
        $miSilence.Text = 'Mute Sound'
    }
}

function Switch-Mute {
    $now = [DateTime]::Now
    $script:Muted = -not $script:Muted
    if ($script:Muted) {
        Stop-Chime
        Write-Log 'Sound muted (click Unmute to turn it back on)'
    } else {
        Write-Log 'Sound unmuted'
        if (Test-AlarmActive) {
            Invoke-Chime 'Down' -Repeat
            if ($script:RepeatSec -gt 0) { $script:NextAlarmAt = $now.AddSeconds($script:RepeatSec) }
        }
    }
    # relabel rows that are down: DOWN <-> MUTED
    foreach ($r in $Rows) {
        if ($r.State -eq 'Down') {
            $label = 'DOWN'
            if ($script:Muted) { $label = 'MUTED' }
            Set-RowStatus $r ('{0} {1}' -f $label, (Format-Duration ($now - $r.DownSince))) 'Down' ''
        }
    }
    Update-Overall
}

# Reset Counters button: starts the Lost column, Summary's "This Session" and the "Down since"
# line in the outage box afresh, for example after a speed test. Saved history, the daily
# totals, the outage record and the graph are kept; watching carries on.
function Reset-Counters {
    $ans = [System.Windows.Forms.MessageBox]::Show($form,
        "Start the counters afresh?`r`n`r`nThis resets the Lost column, Summary's 'This Session' figures and the 'Down since' line in the outage box.`r`n`r`nSaved history, daily totals, the outage record and the graph are kept, and watching carries on.",
        'PingWatch - Reset Counters', [System.Windows.Forms.MessageBoxButtons]::YesNo, [System.Windows.Forms.MessageBoxIcon]::Question)
    if ($ans -ne [System.Windows.Forms.DialogResult]::Yes) { return }
    $now = [DateTime]::Now
    foreach ($r in $Rows) {
        $r.Checks = 0; $r.Lost = 0; $r.Outages = 0
        $r.DownTotal = 0.0; $r.LongestDown = 0.0; $r.ActiveTotal = 0.0
        $r.RttMin = 0; $r.RttMax = 0; $r.RttSum = 0.0; $r.RttCount = 0
        $r.JitSum = 0.0; $r.JitCount = 0; $r.Spikes = 0
        $r.ChecksLoad = 0; $r.LostLoad = 0
        if ($r.State -ne 'Off') {
            $r.ActiveSince = $now
            # an outage in progress keeps its real start for the record, but only the part
            # after the reset counts toward this session's down time
            if ($r.State -eq 'Down') { $r.DownTotal = 0.0 - ($now - $r.DownSince).TotalSeconds }
        }
        $r.Loss.Text = ''; $r.TipLoss = ''
    }
    $script:DownCounts.Clear()
    $script:AppOpened = $now
    if ($script:Running) { $script:SessionStart = $now } else { $script:SessionStart = [DateTime]::MinValue }
    $script:SessionIn = 0.0
    $script:SessionOut = 0.0
    $script:OutPanelKey = ''
    Update-OutagePanel
    Write-Log 'Counters reset (Lost column, this session, down counts); saved history kept' -ToFile
}

# ------------------------------------------------------------------ this PC's own traffic
# Byte counters of the adapters that carry internet traffic are sampled about once a second
# while watching, so a spike or outage can say whether this PC was busy at the time.
# Only this PC is measured: other devices on the network are not visible from here.
$script:TrafficNics    = @()
$script:TrafficNicKey  = ''
$script:TrafficNicsAt  = [DateTime]::MinValue
$script:TrafficSamples = New-Object 'System.Collections.Generic.List[object]'
$TrafficQuietText = "this PC's own traffic was light"

# ------------------------------------------------------------------ data used
# Bytes this PC received and sent, counted whenever PingWatch is open (watching or not) from
# the same adapter counters as the speed readout (Windows' IPv4 interface statistics). Kept per
# day in history\PingWatch-data.json (about 400 days) for the tooltip, Summary and the reports.
$DataPath = Join-Path $HistoryDir 'PingWatch-data.json'
$script:DataDaily  = @{}
$script:SessionIn  = 0.0
$script:SessionOut = 0.0
$script:DataSaveAt = [DateTime]::Now.AddMinutes(5)
$script:DataTipAt  = [DateTime]::MinValue
$script:WifiTip    = ''

# 1 KB = 1,000 bytes, 1 MB = 1,000 KB, 1 GB = 1,000 MB
function Format-Bytes([double]$Bytes) {
    if ($Bytes -ge 1e12) { return ('{0:0.00} TB' -f ($Bytes / 1e12)) }
    if ($Bytes -ge 1e9)  { return ('{0:0.00} GB' -f ($Bytes / 1e9)) }
    if ($Bytes -ge 1e6)  { return ('{0:0.0} MB' -f ($Bytes / 1e6)) }
    return ('{0:0} KB' -f ($Bytes / 1e3))
}

function Add-DataBytes([DateTime]$Now, [double]$In, [double]$Out) {
    $key = $Now.ToString('yyyy-MM-dd')
    $entry = $script:DataDaily[$key]
    if (-not $entry) { $entry = @{ In = 0.0; Out = 0.0 }; $script:DataDaily[$key] = $entry }
    $entry.In = [double]$entry.In + $In
    $entry.Out = [double]$entry.Out + $Out
    if ($script:Running) { $script:SessionIn += $In; $script:SessionOut += $Out }
}

# totals for the days $FromKey to $ToKey (yyyy-MM-dd, inclusive)
function Get-DataTotals([string]$FromKey, [string]$ToKey) {
    $sumIn = 0.0; $sumOut = 0.0
    foreach ($k in @($script:DataDaily.Keys)) {
        if ($k -lt $FromKey -or $k -gt $ToKey) { continue }
        $sumIn += [double]$script:DataDaily[$k].In
        $sumOut += [double]$script:DataDaily[$k].Out
    }
    return @{ In = $sumIn; Out = $sumOut }
}

function Save-DataDaily {
    $script:DataSaveAt = [DateTime]::Now.AddMinutes(5)
    try {
        if ($script:DataDaily.Count -eq 0) { return }
        if (-not (Test-Path -LiteralPath $HistoryDir)) { [void](New-Item -ItemType Directory -Path $HistoryDir) }
        $cutoff = [DateTime]::Today.AddDays(-400).ToString('yyyy-MM-dd')
        foreach ($k in @($script:DataDaily.Keys)) { if ($k -lt $cutoff) { $script:DataDaily.Remove($k) } }
        Write-TextFileSafely $DataPath ($script:DataDaily | ConvertTo-Json -Depth 3 -Compress)
    } catch { }
}

function Import-DataDaily {
    $script:DataDaily = @{}
    if (-not (Test-Path -LiteralPath $DataPath) -and -not (Test-Path -LiteralPath "$DataPath.bak")) { return }
    try {
        $read = Read-JsonSafely $DataPath
        if ($read.Data) {
            $loaded = ConvertTo-HashtableDeep $read.Data
            if ($loaded -is [hashtable]) { $script:DataDaily = $loaded }
        }
    } catch { }
}

# The readout's tooltip: data used today and this month (plus the Wi-Fi details). Not
# changed while the mouse is over the readout, so an open tooltip doesn't flicker.
function Update-TrafficTip([DateTime]$Now) {
    if (($Now - $script:DataTipAt).TotalSeconds -lt 5) { return }
    try { if ($lblTraffic.ClientRectangle.Contains($lblTraffic.PointToClient([System.Windows.Forms.Cursor]::Position))) { return } } catch { }
    $script:DataTipAt = $Now
    $todayKey = $Now.ToString('yyyy-MM-dd')
    $monthKey = (New-Object DateTime($Now.Year, $Now.Month, 1)).ToString('yyyy-MM-dd')
    $today = Get-DataTotals $todayKey $todayKey
    $month = Get-DataTotals $monthKey $todayKey
    $fmt = "`r`nData used today: {0} in, {1} out`r`nThis month: {2} in, {3} out`r`n(this PC only, counted while PingWatch is open)"
    $tip = $TrafficTip + ($fmt -f (Format-Bytes $today.In), (Format-Bytes $today.Out), (Format-Bytes $month.In), (Format-Bytes $month.Out))
    if ($script:WifiTip) { $tip += "`r`n" + $script:WifiTip }
    $toolTip.SetToolTip($lblTraffic, $tip)
}

function Add-TrafficSample([DateTime]$Now) {
    $n = $script:TrafficSamples.Count
    if ($n -gt 0 -and ($Now - $script:TrafficSamples[$n - 1].T).TotalSeconds -lt 1) { return }
    if (($Now - $script:TrafficNicsAt).TotalSeconds -ge 60) {
        $script:TrafficNicsAt = $Now
        try { $script:TrafficNics = @(Get-GatewayAdapters) } catch { $script:TrafficNics = @() }
        $key = ($script:TrafficNics | ForEach-Object { $_.Id }) -join ','
        if ($key -ne $script:TrafficNicKey) { $script:TrafficSamples.Clear(); $script:TrafficNicKey = $key }
    }
    if ($script:TrafficNics.Count -eq 0) { return }
    $rx = 0.0; $tx = 0.0
    try {
        foreach ($nic in $script:TrafficNics) {
            $st = $nic.GetIPv4Statistics()
            $rx += [double]$st.BytesReceived
            $tx += [double]$st.BytesSent
        }
    } catch { $script:TrafficNicsAt = [DateTime]::MinValue; return }   # adapter gone: look again next time
    $n = $script:TrafficSamples.Count
    if ($n -gt 0) {
        $dIn = $rx - $script:TrafficSamples[$n - 1].Rx
        $dOut = $tx - $script:TrafficSamples[$n - 1].Tx
        if ($dIn -ge 0 -and $dOut -ge 0) {      # negative: the counter was reset
            Add-DataBytes $Now $dIn $dOut
            $dt = ($Now - $script:TrafficSamples[$n - 1].T).TotalSeconds
            if ($dt -ge 0.5 -and $dt -le 5) { Update-LoadPeak $script:TrafficNicKey ($dIn * 8 / $dt / 1e6) ($dOut * 8 / $dt / 1e6) }
        }
    }
    $script:TrafficSamples.Add(@{ T = $Now; Rx = $rx; Tx = $tx })
    while ($script:TrafficSamples.Count -gt 45) { $script:TrafficSamples.RemoveAt(0) }
}

# highest one-second rates (megabits per second) since $From, or $null if there are no samples
function Get-TrafficRates([DateTime]$From) {
    $inMax = -1.0; $outMax = -1.0
    for ($i = 1; $i -lt $script:TrafficSamples.Count; $i++) {
        $a = $script:TrafficSamples[$i - 1]; $b = $script:TrafficSamples[$i]
        if ($b.T -lt $From) { continue }
        $dt = ($b.T - $a.T).TotalSeconds
        if ($dt -le 0 -or $dt -gt 5) { continue }
        $di = $b.Rx - $a.Rx; $do = $b.Tx - $a.Tx
        if ($di -lt 0 -or $do -lt 0) { continue }      # counter reset
        $inMax  = [Math]::Max($inMax,  $di * 8 / $dt / 1e6)
        $outMax = [Math]::Max($outMax, $do * 8 / $dt / 1e6)
    }
    if ($inMax -lt 0) { return $null }
    return @{ In = $inMax; Out = $outMax }
}

function Format-Mbps([double]$Value) {
    if ($Value -lt 10) { return ('{0:0.0}' -f $Value) }
    return ('{0:0}' -f $Value)
}

function Get-TrafficText([DateTime]$From) {
    $t = Get-TrafficRates $From
    if (-not $t) { return '' }
    if ($t.In -lt 0.5 -and $t.Out -lt 0.5) { return $TrafficQuietText }
    return ('this PC was receiving {0} Mb/s and sending {1} Mb/s' -f (Format-Mbps $t.In), (Format-Mbps $t.Out))
}

# the live readout above the graph, refreshed about once a second
$script:TrafficLabelAt = [DateTime]::MinValue
function Update-TrafficLabel([DateTime]$Now) {
    if (($Now - $script:TrafficLabelAt).TotalSeconds -lt 1) { return }
    $script:TrafficLabelAt = $Now
    $rate = Get-TrafficRates ($Now.AddSeconds(-2.5))
    $gray = $lblTraffic.ForeColor
    $runs = New-Object System.Collections.ArrayList
    if ($rate) {
        if ($script:WifiText) {
            # shorter wording so the Wi-Fi signal fits beside it
            [void]$runs.Add(@{ T = 'This PC: in'; C = $gray })
            [void]$runs.Add(@{ T = ' ' + (Format-Mbps $rate.In); C = $ColorIn })
            [void]$runs.Add(@{ T = '  out'; C = $gray })
            [void]$runs.Add(@{ T = ' ' + (Format-Mbps $rate.Out); C = $ColorOut })
            [void]$runs.Add(@{ T = ' Mb/s'; C = $gray })
        } else {
            [void]$runs.Add(@{ T = 'This PC:  in'; C = $gray })
            [void]$runs.Add(@{ T = ' ' + (Format-Mbps $rate.In); C = $ColorIn })
            [void]$runs.Add(@{ T = ' Mb/s   out'; C = $gray })
            [void]$runs.Add(@{ T = ' ' + (Format-Mbps $rate.Out); C = $ColorOut })
            [void]$runs.Add(@{ T = ' Mb/s'; C = $gray })
        }
    } else {
        [void]$runs.Add(@{ T = 'This PC:  measuring...'; C = $gray })
    }
    if ($script:WifiText -and $script:Wifi) {
        # green 60% or more (about -70 dBm or better), amber 40-59%, red under 40% (about -80 dBm)
        $q = $script:Wifi.Quality
        [void]$runs.Add(@{ T = '   Wi-Fi'; C = $gray })
        if ($q -lt 0) { [void]$runs.Add(@{ T = ' ?'; C = $gray }) }
        else {
            $wc = $ColorWifiGood
            if ($q -lt 40) { $wc = $ColorWifiPoor } elseif ($q -lt 60) { $wc = $ColorWifiOk }
            [void]$runs.Add(@{ T = " $q%"; C = $wc })
        }
    }
    Set-TrafficRuns $runs
}

# the same, ready to add to the end of a log line
function Get-TrafficNote([DateTime]$From) {
    $t = Get-TrafficText $From
    if ($t) { return " [$t]" }
    return ''
}

# ------------------------------------------------------------------ busy line (under load)
# A check is "under load" when, while it was out, this PC's own traffic was at least the busy
# level: half the highest rate PingWatch has seen on this network adapter (learned by itself and
# remembered in the settings file), or "Busy Line Over (Mb/s)" in More Settings when that is set.
# A few lost or slow replies while the line is full are expected - that is the queue filling up -
# so they are counted apart from idle-line loss, which is the kind that points to a real fault.
$LoadMinMbps   = 10      # never call the line busy below this
$LoadPeakFloor = 20      # the automatic level needs a peak at least this high first
$QueueMs       = 15      # added delay (ms) that counts as a queue building
$script:LoadPeaks       = @{}      # adapter key -> @{ In; Out } in Mb/s
$script:LoadPeakDirty   = $false
$script:LoadPeakSavedAt = [DateTime]::MinValue
$script:LoadEp          = $null    # the busy spell in progress, if any
$script:LastBusyAt      = [DateTime]::MinValue
$script:QueueLabelAt    = [DateTime]::MinValue
foreach ($entry in @($Settings['LoadPeaks'])) {
    if ([string]$entry -match '^(.+)=([0-9.]+)/([0-9.]+)$') {
        try {
            $script:LoadPeaks[$Matches[1]] = @{
                In  = [double]::Parse($Matches[2], [Globalization.CultureInfo]::InvariantCulture)
                Out = [double]::Parse($Matches[3], [Globalization.CultureInfo]::InvariantCulture) }
        } catch { }
    }
}

function Update-LoadPeak([string]$Key, [double]$In, [double]$Out) {
    if (-not $Key) { return }
    $p = $script:LoadPeaks[$Key]
    if (-not $p) {
        if ($script:LoadPeaks.Count -ge 8) { $script:LoadPeaks.Clear() }     # adapters come and go: don't grow forever
        $p = @{ In = 0.0; Out = 0.0 }
        $script:LoadPeaks[$Key] = $p
    }
    if ($In -gt $p.In)  { if ($In -gt $p.In * 1.05 + 1)  { $script:LoadPeakDirty = $true }; $p.In = $In }
    if ($Out -gt $p.Out) { if ($Out -gt $p.Out * 1.05 + 1) { $script:LoadPeakDirty = $true }; $p.Out = $Out }
    # saved at most once a minute (and always on exit)
    if ($script:LoadPeakDirty -and ([DateTime]::Now - $script:LoadPeakSavedAt).TotalSeconds -ge 60) {
        $script:LoadPeakDirty = $false
        $script:LoadPeakSavedAt = [DateTime]::Now
        Save-Settings
    }
}

# the busy levels in Mb/s for the adapter in use (infinite = not known yet)
function Get-BusyLevels {
    $manual = [double]$numBusy.Value
    if ($manual -gt 0) { return @{ In = $manual; Out = $manual; Auto = $false } }
    $lvIn = [double]::PositiveInfinity; $lvOut = [double]::PositiveInfinity
    $p = $null
    if ($script:TrafficNicKey) { $p = $script:LoadPeaks[$script:TrafficNicKey] }
    if ($p) {
        if ($p.In -ge $LoadPeakFloor)  { $lvIn  = [Math]::Max([double]$LoadMinMbps, $p.In * 0.5) }
        if ($p.Out -ge $LoadPeakFloor) { $lvOut = [Math]::Max([double]$LoadMinMbps, $p.Out * 0.5) }
    }
    return @{ In = $lvIn; Out = $lvOut; Auto = $true }
}

# Was this PC's own traffic filling the line since $From? Dir: 'down' (mostly receiving) or 'up'.
function Get-LoadState([DateTime]$From) {
    $t = Get-TrafficRates $From
    if (-not $t) { return @{ Busy = $false; Dir = ''; In = 0.0; Out = 0.0 } }
    $lv = Get-BusyLevels
    $fIn = $t.In / $lv.In
    $fOut = $t.Out / $lv.Out
    $busy = ($fIn -ge 1 -or $fOut -ge 1)
    $dir = ''
    if ($busy) { if ($fIn -ge $fOut) { $dir = 'down' } else { $dir = 'up' } }
    return @{ Busy = $busy; Dir = $dir; In = $t.In; Out = $t.Out }
}

function Get-MedianOf($Values) {
    $a = @($Values | Sort-Object)
    if ($a.Count -eq 0) { return $null }
    $m = [int][Math]::Floor($a.Count / 2)
    if ($a.Count % 2 -eq 1) { return [double]$a[$m] }
    return ([double]$a[$m - 1] + [double]$a[$m]) / 2
}

function Format-Delta([double]$Ms) {
    $v = [int][Math]::Round($Ms)
    if ($v -ge 0) { return "+$v ms" }
    return "$v ms"
}

# Where does the queue build while the line is busy in direction $Dir ('down' or 'up')?
# Compares each path row's replies during the busy spell with its recent quiet-line replies:
#   first row (router) slower        -> the queue is on this PC's own link (Wi-Fi or local network)
#   only the internet rows slower    -> the queue is past the router (modem / provider link)
#   nothing much slower              -> no meaningful bufferbloat
# The rows between (a modem's own address, for example) are left out: a busy modem is slow
# to answer pings to itself, which says nothing about the traffic passing through it.
function Get-QueueVerdict([string]$Dir) {
    if (-not $chkPathOrder.Checked) { return @{ Ok = $false; Kind = ''; Text = 'turn on Settings > Rows Are in Path Order to see where'; Detail = '' } }
    # every checked path row, including ones paused for a moment (for example while this PC
    # switched between cable and Wi-Fi), so the first row is always the router and never
    # whichever row happens to be running when the busy spell ends
    $rowCount = [int]$numCount.Value
    $pathRows = @($Rows | Where-Object { $_.Index -lt $rowCount -and $_.Check.Checked -and $_.Target -and -not $_.IsDns -and -not (Test-OffPath $_) })
    if ($pathRows.Count -eq 0) { return $null }
    $deltas = @()
    foreach ($r in $pathRows) {
        $lst = $r.LoadDown
        if ($Dir -eq 'up') { $lst = $r.LoadUp }
        if ($lst.Count -lt 3 -or $r.IdleRtts.Count -lt 5) { continue }
        $deltas += @{ Row = $r; Delta = ((Get-MedianOf $lst) - (Get-MedianOf $r.IdleRtts)); Busy = (Get-MedianOf $lst); Idle = (Get-MedianOf $r.IdleRtts) }
    }
    $first = $pathRows[0]
    $firstD = $null
    foreach ($d in $deltas) { if ($d.Row.Index -eq $first.Index) { $firstD = $d } }
    if (-not $firstD) {
        $why = "not enough replies from $($first.Display) yet"
        if ($first.IdleRtts.Count -lt 5) { $why = "needs a few quiet-line replies from $($first.Display) first" }
        return @{ Ok = $false; Kind = ''; Text = $why; Detail = '' }
    }
    $netDs = @($deltas | Where-Object { (Get-RowSide $_.Row) -eq 'net' })
    $netD = $null
    if ($netDs.Count -gt 0) { $netD = Get-MedianOf @($netDs | ForEach-Object { $_.Delta }) }
    $detail = (@($deltas | ForEach-Object { '    {0}: {1:0} -> {2:0} ms' -f $_.Row.Display, $_.Idle, $_.Busy }) -join "`r`n")
    $netText = ''
    if ($null -ne $netD) { $netText = ', internet ' + (Format-Delta $netD) }
    if ($firstD.Delta -ge $QueueMs) {
        $link = "this PC's local link (cable, switch or router)"
        if ($script:WifiText) { $link = "this PC's Wi-Fi link" }
        return @{ Ok = $true; Kind = 'local'; Detail = $detail
                  Text = ('queue on {0}: {1} {2}{3}' -f $link, $first.Display, (Format-Delta $firstD.Delta), $netText) }
    }
    if ($null -ne $netD -and $netD -ge $QueueMs) {
        return @{ Ok = $true; Kind = 'beyond'; Detail = $detail
                  Text = ('queue past {0} (modem or provider link): internet {1}, {0} {2}' -f $first.Display, (Format-Delta $netD), (Format-Delta $firstD.Delta)) }
    }
    return @{ Ok = $true; Kind = 'none'; Detail = $detail
              Text = ('no meaningful bufferbloat: {0} {1}{2}' -f $first.Display, (Format-Delta $firstD.Delta), $netText) }
}

# Tooltips don't wrap by themselves: break long lines at spaces (continuation lines indented)
function Format-TipWrap([string]$Text, [int]$Width = 90) {
    $out = New-Object 'System.Collections.Generic.List[string]'
    foreach ($line in ($Text -split "`r?`n")) {
        $indent = ''
        if ($line -match '^(\s+)') { $indent = $Matches[1] }
        $rest = $line
        while ($rest.Length -gt $Width) {
            $cut = $rest.LastIndexOf(' ', $Width)
            if ($cut -le $indent.Length + 4) { $cut = $Width }      # no space past the indent: cut mid-word
            $out.Add($rest.Substring(0, $cut).TrimEnd())
            $rest = $indent + '    ' + $rest.Substring($cut).TrimStart()
        }
        $out.Add($rest)
    }
    return ($out -join "`r`n")
}

function Set-QueueLabel([string]$Text, [string]$Kind, [string]$Tip) {
    $c = [System.Drawing.Color]::DimGray
    if ($Kind -eq 'none') { $c = $ColorWifiGood }
    elseif ($Kind -eq 'local' -or $Kind -eq 'beyond') { $c = $ColorWifiOk }
    if ($lblQueue.Text -ne $Text) { $lblQueue.Text = $Text; Update-QueueBounds }
    if ($lblQueue.ForeColor.ToArgb() -ne $c.ToArgb()) { $lblQueue.ForeColor = $c }
    if (-not $Tip) { $Tip = $Text }
    $Tip += "`r`n`r`nWhile this PC's own traffic fills the line (a speed test, a big download or" +
            "`r`nupload), each row's replies are compared with its quiet-line replies:" +
            "`r`n  Router slower: the delay is on this PC's own link (often Wi-Fi)" +
            "`r`n  Only the internet rows slower: it is past the router (modem or provider)" +
            "`r`nMore: Help > How PingWatch Works > BUSY LINE AND THE QUEUE CHECK"
    $toolTip.SetToolTip($lblQueue, (Format-TipWrap $Tip))
}

function Get-DirWord([string]$Dir) {
    if ($Dir -eq 'up') { return 'upload' }
    return 'download'
}

# Called every tick: notices a busy spell starting and ending, keeps the queue label up to date,
# and when the spell is over writes one QUEUE CHECK line saying where the delay built up.
function Step-LoadEpisode([DateTime]$Now) {
    $st = Get-LoadState $Now.AddSeconds(-2.5)
    if ($st.Busy) {
        $script:LastBusyAt = $Now
        if (-not $script:LoadEp) {
            $script:LoadEp = @{ Start = $Now; LastAt = $Now; PeakIn = 0.0; PeakOut = 0.0 }
            foreach ($r in $Rows) { $r.LoadDown.Clear(); $r.LoadUp.Clear(); $r.LoadLostDown = 0; $r.LoadLostUp = 0 }
        }
        $ep = $script:LoadEp
        $ep.LastAt = $Now
        if ($st.In -gt $ep.PeakIn) { $ep.PeakIn = $st.In }
        if ($st.Out -gt $ep.PeakOut) { $ep.PeakOut = $st.Out }
        if (($Now - $script:QueueLabelAt).TotalSeconds -ge 1) {
            $script:QueueLabelAt = $Now
            $v = Get-QueueVerdict $st.Dir
            $head = 'Busy line now ({0} {1} Mb/s)' -f (Get-DirWord $st.Dir), (Format-Mbps ([Math]::Max($st.In, $st.Out)))
            if ($v) { Set-QueueLabel ('{0}: {1}' -f $head, $v.Text) $v.Kind ("{0}:`r`n  {1}`r`n  Quiet -> busy (median):`r`n{2}" -f $head, $v.Text, $v.Detail) }
            else { Set-QueueLabel $head '' '' }
        }
    } elseif ($script:LoadEp -and ($Now - $script:LoadEp.LastAt).TotalSeconds -ge 5) {
        Complete-LoadEpisode
    }
}

function Complete-LoadEpisode {
    $ep = $script:LoadEp
    $script:LoadEp = $null
    if (-not $ep) { return }
    $sec = ($ep.LastAt - $ep.Start).TotalSeconds
    if ($sec -lt 6) {                   # too short to say anything: put the last result back
        Set-QueueLabel $script:QueueRest.Text $script:QueueRest.Kind $script:QueueRest.Tip
        return
    }
    $parts = @(); $details = @(); $worst = 'none'
    foreach ($dir in 'down', 'up') {
        $lost = 0
        foreach ($r in $Rows) { if ($dir -eq 'up') { $lost += $r.LoadLostUp } else { $lost += $r.LoadLostDown } }
        $v = Get-QueueVerdict $dir
        if (-not $v -or -not $v.Ok) { continue }
        $lostText = ''
        if ($lost -gt 0) { $lostText = " ($lost check(s) lost)" }
        $parts += ('{0}: {1}{2}' -f (Get-DirWord $dir), $v.Text, $lostText)
        $details += ("  {0}, quiet -> busy (median):`r`n{1}" -f (Get-DirWord $dir), $v.Detail)
        if ($v.Kind -ne 'none') { $worst = $v.Kind }
    }
    $rates = 'peak in {0} / out {1} Mb/s' -f (Format-Mbps $ep.PeakIn), (Format-Mbps $ep.PeakOut)
    if ($parts.Count -eq 0) {
        $script:QueueRest = @{ Text = ('Last busy line {0:HH:mm}: too few replies to judge' -f $ep.Start); Kind = ''
                               Tip = ('Busy for {0}, {1}. Not enough replies from the path rows to compare with the quiet line.' -f (Format-Span $sec), $rates) }
        Set-QueueLabel $script:QueueRest.Text $script:QueueRest.Kind $script:QueueRest.Tip
        return
    }
    $text = $parts -join '; '
    Write-Log ('QUEUE CHECK - busy line for {0} ({1}): {2}' -f (Format-Span $sec), $rates, $text) -ToFile
    Write-EventRecord $ep.Start 'QUEUE' $sec ('{0} ({1})' -f $text, $rates)
    $script:QueueRest = @{ Text = ('Last busy line {0:HH:mm} - {1}' -f $ep.Start, $text); Kind = $worst
                           Tip = (('Busy line at {0:HH:mm:ss} for {1}, {2}' -f $ep.Start, (Format-Span $sec), $rates) + "`r`n  " + ($parts -join "`r`n  ") + "`r`n" + ($details -join "`r`n")) }
    Set-QueueLabel $script:QueueRest.Text $script:QueueRest.Kind $script:QueueRest.Tip
}
$script:QueueRest = @{ Text = 'Queue check: run a speed test while watching to see where any delay builds'; Kind = ''; Tip = '' }
Set-QueueLabel $script:QueueRest.Text '' ''

# ------------------------------------------------------------------ DNS hijack check
# Once per Start: ask this PC's DNS server about a made-up name. An honest server says
# "no such name". One that hands back an address is redirecting failed lookups.
$script:HijackTask   = $null
$script:HijackServer = ''
$script:HijackName   = ''
function Start-HijackCheck {
    $script:HijackTask = $null
    if (-not $script:TcpHelper) { return }
    $srv = Get-SystemDnsServer -Fresh
    $ip = $null
    if (-not $srv -or -not [System.Net.IPAddress]::TryParse($srv, [ref]$ip)) { return }
    $chars = 'abcdefghijklmnopqrstuvwxyz0123456789'
    $rnd = New-Object System.Random
    $label = 'pingwatch-' + (-join (1..16 | ForEach-Object { $chars[$rnd.Next($chars.Length)] }))
    $script:HijackServer = $srv
    $script:HijackName = "$label.com"
    try { $script:HijackTask = $script:DnsType::Query($ip, $script:HijackName, 3000) }
    catch { Write-Log ("DNS hijack check could not run: {0}" -f $_.Exception.GetBaseException().Message) }
}

function Step-HijackCheck {
    $t = $script:HijackTask
    if (-not $t -or -not $t.IsCompleted) { return }
    $script:HijackTask = $null
    $srv = $script:HijackServer
    if ($t.IsFaulted -or $t.IsCanceled) {
        Write-Log ("DNS hijack check skipped - no answer from DNS server {0} ({1})" -f $srv, (Get-ProbeErrorText $t)) -ToFile
        return
    }
    $a = $t.Result
    if ($a.RCode -eq 3 -or ($a.RCode -eq 0 -and $a.Answers -eq 0)) {
        Write-Log ("DNS hijack check passed - DNS server {0} says made-up names don't exist, as it should" -f $srv) -ToFile
    } elseif ($a.RCode -eq 0) {
        $gave = 'an address'
        if ($a.FirstAddress) { $gave = $a.FirstAddress }
        Write-Log ("WARNING: DNS hijacking - DNS server {0} answered a made-up name ({1}) with {2} instead of 'no such name'. Your router or provider is redirecting failed lookups, usually to an ad or search page." -f $srv, $script:HijackName, $gave) -ToFile
        Show-Balloon 'DNS hijacking' ("DNS server {0} answers made-up names. See the Events list." -f $srv) 'Warning'
    } else {
        Write-Log ("DNS hijack check: DNS server {0} gave error code {1} for a made-up name (not hijacking, but unusual)" -f $srv, $a.RCode) -ToFile
    }
}

# ------------------------------------------------------------------ hops that ignore pings
# With "Rows Are in Path Order" turned on, a hop row - the router (default gateway), the cable
# modem's status address, or a row named ISP / Router / Modem / Gateway / Upstream / Hop -
# that stops answering while a row further along still answers is shown as
# "NO REPLY, Path OK" instead of DOWN: traffic is clearly getting through it. Busy routers
# and modems often skip replies to pings sent to themselves. If the rows further along stop
# answering too, it turns DOWN as usual.
function Test-PathHopRow($Row) {
    if ($Row.IsDns -or $Row.Port -gt 0) { return $false }
    $hn = [string]$Row.HostName
    if ($hn -and ($hn -eq $script:WatchGateway -or $hn -eq $script:CurGateway -or $hn -eq $ModemAddress)) { return $true }
    if ($Row.Label -match '^\s*(ISP|Upstream|Router|Modem|Gateway|Hop)\b') { return $true }
    return $false
}

# a row further along the path that has answered since $Row's misses began, and recently
function Get-PathWitness($Row, [DateTime]$Now) {
    if (-not $chkPathOrder.Checked -or -not (Test-PathHopRow $Row)) { return $null }
    $fresh = $Now.AddSeconds(-(2 * $script:IntervalSec + [Math]::Ceiling($script:TimeoutMs / 1000.0) + 1))
    foreach ($r in $Rows) {
        if ($r.Index -le $Row.Index -or $r.State -ne 'Up' -or $r.IsDns -or $r.PathOkNoReply) { continue }
        if (Test-OffPath $r) { continue }
        if ($r.LastOkAt -gt $Row.FirstFailAt -and $r.LastOkAt -ge $fresh) { return $r }
    }
    return $null
}

# the last time any row further along the path answered
function Get-PathLastOk($Row) {
    $last = [DateTime]::MinValue
    foreach ($r in $Rows) {
        if ($r.Index -le $Row.Index -or $r.State -eq 'Off' -or $r.IsDns) { continue }
        if (Test-OffPath $r) { continue }
        if ($r.LastOkAt -gt $last) { $last = $r.LastOkAt }
    }
    return $last
}

$script:OverallDirty = $false
function Register-Result($Row, [bool]$Ok, [string]$Detail, $Rtt) {
    $now = [DateTime]::Now
    # about to go DOWN or come back UP: first check whether this PC has just changed networks,
    # so a switch is never recorded as an outage
    if (($Ok -and $Row.State -eq 'Down') -or (-not $Ok -and $Row.State -ne 'Down' -and ($Row.ConsecFail + 1) -ge $script:Threshold)) {
        Test-NetworkChange $now
        if ($Row.State -eq 'Off') { return }        # its target belongs to the network the PC left
    }
    $name = $Row.Display
    # was this PC's own traffic filling the line while this check was out?
    $load = @{ Busy = $false; Dir = '' }
    if ($Row.CycleStart -gt [DateTime]::MinValue) { $load = Get-LoadState $Row.CycleStart.AddSeconds(-1.5) }
    $busy = [bool]$load.Busy
    $busyTag = ''
    if ($busy) { $busyTag = ' (under load)' }
    if ($Ok) { $Row.History.Add([int]$Rtt) } else { $Row.History.Add($null) }
    $Row.HistTime.Add($now)
    if ($busy) { [void]$Row.LoadTimes.Add($now.Ticks) }
    while ($Row.History.Count -gt $HistoryMax) {
        [void]$Row.LoadTimes.Remove($Row.HistTime[0].Ticks)
        $Row.History.RemoveAt(0); $Row.HistTime.RemoveAt(0)
    }
    Write-HistoryLine $Row $now $Ok $Rtt $busy
    $day = Get-DayStats $Row $now
    $day.Checks++
    if ($busy) { $Row.ChecksLoad++; $day.ChecksLoad = [int]$day.ChecksLoad + 1 }

    if ($Ok) {
        $ms = [int]$Rtt
        if ($Row.RttCount -eq 0 -or $ms -lt $Row.RttMin) { $Row.RttMin = $ms }
        if ($Row.RttCount -eq 0 -or $ms -gt $Row.RttMax) { $Row.RttMax = $ms }
        $Row.RttSum += $ms
        $Row.RttCount++
        if ($day.RttCount -eq 0 -or $ms -lt $day.RttMin) { $day.RttMin = $ms }
        if ($day.RttCount -eq 0 -or $ms -gt $day.RttMax) { $day.RttMax = $ms }
        $day.RttSum += $ms
        $day.RttCount++
        # jitter: average change in latency between back-to-back replies
        if ($null -ne $Row.LastRtt) {
            $jit = [Math]::Abs($ms - $Row.LastRtt)
            $Row.JitSum += $jit; $Row.JitCount++
            $day.JitSum += $jit; $day.JitCount++
        }
        $Row.LastRtt = $ms
        $Row.LastOkAt = $now
        Add-HistBucket $day $ms
        # queue check: quiet-line replies are the baseline that busy-line replies are compared with
        # (none for 5 s after the line was busy, while the queues drain)
        if ($busy) {
            if ($script:LoadEp) { if ($load.Dir -eq 'up') { $Row.LoadUp.Add($ms) } else { $Row.LoadDown.Add($ms) } }
        } elseif (($now - $script:LastBusyAt).TotalSeconds -ge 5) {
            $Row.IdleRtts.Add($ms)
            while ($Row.IdleRtts.Count -gt 60) { $Row.IdleRtts.RemoveAt(0) }
        }
        # spike: a single reply over the limit (the first reply after an outage doesn't count)
        if ($script:SpikeMs -gt 0 -and $ms -gt $script:SpikeMs -and $Row.State -ne 'Down') {
            $Row.Spikes++
            $day.Spikes = [int]$day.Spikes + 1
            Add-SpikeToGroup $Row $ms $now
        }

        if ($Row.State -eq 'Down') {
            $d = ($now - $Row.DownSince).TotalSeconds
            [void]$script:RecentUps.Add(@{ Row = $Row; Start = $Row.DownSince; End = $now; Sec = $d
                                           RowLongest = $Row.LongestDown; DayLongest = $day.LongestDown })
            while ($script:RecentUps.Count -gt 0 -and $script:RecentUps[0].End -lt $now.AddSeconds(-60)) { $script:RecentUps.RemoveAt(0) }
            $Row.DownTotal += $d
            if ($d -gt $Row.LongestDown) { $Row.LongestDown = $d }
            if ($d -gt $day.LongestDown) { $day.LongestDown = $d }
            $dur = Format-Duration ($now - $Row.DownSince)
            Write-Log ("[{0}] BACK UP after {1} ({2} checks lost) - {3}" -f $name, $dur, $Row.ConsecFail, $Detail) -ToFile
            Write-EventRecord $Row.DownSince 'DOWN' $d ('{0} ({1})' -f $name, $Row.Target)
            $Row.State = 'Up'; $Row.Silenced = $false
            if ($chkRecovery.Checked) { Invoke-Chime 'Up' }
            elseif (-not (Test-AlarmActive)) { Stop-Chime }
            Show-Balloon 'Reachable again' ("{0} is answering again (was down {1})." -f $name, $dur) 'Info'
        } elseif ($Row.PathOkNoReply) {
            Write-Log ("[{0}] answering pings again after {1} ({2} checks unanswered; the path through it stayed up) - {3}" -f $name, (Format-Duration ($now - $Row.PathOkSince)), $Row.ConsecFail, $Detail) -ToFile
        } elseif ($Row.State -eq 'Unknown') {
            Write-Log "[$name] reachable - $Detail"
        } elseif ($Row.ConsecFail -gt 0) {
            Write-Log "[$name] answered again after $($Row.ConsecFail) miss(es) - $Detail"
        }
        $Row.PathOkNoReply = $false
        $Row.BusyMiss = $false
        $Row.ConsecFail = 0
        $Row.State = 'Up'
        $Row.Silenced = $false

        # slow-response warning
        if ($script:SlowMs -gt 0 -and $ms -gt $script:SlowMs) { $Row.SlowCount++ } else { $Row.SlowCount = 0 }
        if (-not $Row.IsSlow -and $Row.SlowCount -ge $script:Threshold) {
            $Row.IsSlow = $true
            $Row.SlowSince = $now
            $slowNote = Get-TrafficNote $now.AddSeconds(0 - [Math]::Min(30, $script:Threshold * $script:IntervalSec + 2))
            Write-Log ("[{0}] SLOW - {1} replies in a row over {2} ms (last {3} ms){4}" -f $name, $Row.SlowCount, $script:SlowMs, $ms, $slowNote) -ToFile
            if ($chkSlowChime.Checked) { Invoke-Chime 'Slow' }
            Show-Balloon 'Slow' ("{0} is responding slowly ({1} ms)." -f $name, $ms) 'Warning'
        } elseif ($Row.IsSlow -and $Row.SlowCount -eq 0) {
            $Row.IsSlow = $false
            Write-Log ("[{0}] speed back to normal after {1} of slow replies ({2} ms)" -f $name, (Format-Duration ($now - $Row.SlowSince)), $ms) -ToFile
        }
        if ($Row.IsSlow) { Set-RowStatus $Row ("SLOW {0} ms" -f $ms) 'Warn' $Detail }
        else             { Set-RowStatus $Row ("UP {0} ms" -f $ms) 'Up' $Detail }
        $script:OverallDirty = $true                 # the status bar is redone once per tick
        return
    }

    $Row.Lost++
    $day.Lost++
    if ($busy) {
        $Row.LostLoad++
        $day.LostLoad = [int]$day.LostLoad + 1
        if ($script:LoadEp) { if ($load.Dir -eq 'up') { $Row.LoadLostUp++ } else { $Row.LoadLostDown++ } }
    }
    $Row.LastRtt = $null
    $Row.ConsecFail++
    $Row.SlowCount = 0
    if ($Row.ConsecFail -eq 1) {
        # an outage starts when its first failed check was sent; a target that has
        # not answered once since Start/resume counts as down from that moment
        if ($Row.State -eq 'Unknown') { $Row.FirstFailAt = $Row.ActiveSince }
        else { $Row.FirstFailAt = $Row.CycleStart }
    }

    # a router, modem or provider hop that stops answering while rows further along still
    # answer isn't down: the connection through it works (busy ones often skip pings to themselves)
    $witness = $null
    if ($Row.State -ne 'Down' -and $Row.ConsecFail -ge $script:Threshold) { $witness = Get-PathWitness $Row $now }

    if ($Row.State -eq 'Down') {
        $label = 'DOWN'
        if ($script:Muted) { $label = 'MUTED' }
        Set-RowStatus $Row ('{0} {1}' -f $label, (Format-Duration ($now - $Row.DownSince))) 'Down' $Detail
    } elseif ($witness) {
        $Row.BusyMiss = $false
        if (-not $Row.PathOkNoReply) {
            $Row.PathOkNoReply = $true
            $Row.PathOkSince = $Row.FirstFailAt
            Write-Log ("[{0}] NOT ANSWERING PINGS - {1} misses in a row, but {2} further along the path still answers, so the connection through it is fine (not counted as down, no alarm){3} - {4}" -f $name, $Row.ConsecFail, $witness.Display, $busyTag, $Detail) -ToFile
        }
        Set-RowStatus $Row 'NO REPLY, Path OK' 'Idle' ("Not answering pings for {0}, but {1} further along still answers.`r`nBusy routers and modems often skip pings sent to themselves`r`nwhile still passing traffic on." -f (Format-Duration ($now - $Row.PathOkSince)), $witness.Display)
    } elseif ($Row.ConsecFail -ge $script:Threshold) {
        $Row.State = 'Down'
        $Row.BusyMiss = $false
        $Row.DownSince = $Row.FirstFailAt
        if ($Row.PathOkNoReply) {
            # it had stopped answering earlier while the path past it was fine: the outage starts
            # when the rows further along stopped answering too
            $pathLastOk = Get-PathLastOk $Row
            if ($pathLastOk -gt $Row.DownSince) { $Row.DownSince = $pathLastOk }
            $Row.PathOkNoReply = $false
        }
        $script:DownCounts[$Row.Display] = 1 + [int]$script:DownCounts[$Row.Display]   # for the outage panel
        $Row.Silenced = $false
        $Row.IsSlow = $false
        $Row.Outages++
        $day.Outages++
        $day.DownSec += ($now - $Row.DownSince).TotalSeconds   # the misses before the alarm count as down too
        $lastSeen = 'no reply since Start'
        if ($Row.LastOkAt -ne [DateTime]::MinValue) { $lastSeen = 'last reply at {0:HH:mm:ss}' -f $Row.LastOkAt }
        Write-Log ("[{0}] DOWN - {1} misses in a row ({2}){3} - {4}{5}" -f $name, $Row.ConsecFail, $lastSeen, $busyTag, $Detail, (Get-TrafficNote $Row.FirstFailAt.AddSeconds(-2))) -ToFile
        Start-Trace $Row
        Invoke-Chime 'Down'
        if ($script:RepeatSec -gt 0) { $script:NextAlarmAt = $now.AddSeconds($script:RepeatSec) }
        else { $script:NextAlarmAt = [DateTime]::MaxValue }
        Show-Balloon 'Unreachable' ("{0} stopped answering ({1})." -f $name, $Detail) 'Warning'
        $label = 'DOWN'
        if ($script:Muted) { $label = 'MUTED' }
        Set-RowStatus $Row ('{0} {1}' -f $label, (Format-Duration ($now - $Row.DownSince))) 'Down' $Detail
    } else {
        Write-Log ("[{0}] missed {1} of {2}{3} - {4}" -f $name, $Row.ConsecFail, $script:Threshold, $busyTag, $Detail)
        # a router or modem skipping a ping while this PC fills the line, with rows further along
        # still answering, is expected: gray on its row, and it doesn't turn the big bar orange
        $busyWitness = $null
        if ($busy) { $busyWitness = Get-PathWitness $Row $now }
        if ($busyWitness) {
            $Row.BusyMiss = $true
            Set-RowStatus $Row ('MISSED {0}/{1} (busy)' -f $Row.ConsecFail, $script:Threshold) 'Idle' ("Missed while this PC's own traffic fills the line, but {0} further along still answers.`r`nBusy routers and modems often skip pings sent to themselves.`r`n{1}" -f $busyWitness.Display, $Detail)
        } else {
            $Row.BusyMiss = $false
            Set-RowStatus $Row ('MISSED {0}/{1}' -f $Row.ConsecFail, $script:Threshold) 'Warn' $Detail
        }
    }
    $script:OverallDirty = $true                     # the status bar is redone once per tick
}

# Windows ICMP status codes (IP_* values from ipexport.h). Some, like 11050
# IP_GENERAL_FAILURE, have no name in .NET's IPStatus enum and print as a bare number.
function Get-StatusText($Status) {
    $code = [int]$Status
    switch ($code) {
        11002   { return 'destination unreachable' }   # network unreachable
        11003   { return 'destination unreachable' }   # host unreachable
        11004   { return 'destination unreachable' }   # protocol unreachable
        11005   { return 'destination unreachable' }   # port unreachable
        11050   { return 'destination unreachable' }   # IP_GENERAL_FAILURE
        11010   { return 'timed out' }
        11012   { return 'no route' }
        11013   { return 'TTL expired in transit' }
    }
    if ([Enum]::IsDefined([System.Net.NetworkInformation.IPStatus], $code)) { return [string]$Status }
    return "unknown error (code $code)"
}

function Get-TaskError($Task) {
    if ($Task.Exception) { return $Task.Exception.GetBaseException().Message }
    return 'canceled'
}

# short text for a failed TCP connect
function Get-ProbeErrorText($Task) {
    if (-not $Task.Exception) { return 'canceled' }
    $ex = $Task.Exception.GetBaseException()
    if ($ex -is [System.TimeoutException]) { return 'timed out' }
    if ($ex -is [System.Net.Sockets.SocketException]) {
        switch ([string]$ex.SocketErrorCode) {
            'ConnectionRefused'  { return 'port closed (connection refused)' }
            'TimedOut'           { return 'timed out' }
            'HostUnreachable'    { return 'destination unreachable' }
            'NetworkUnreachable' { return 'destination unreachable' }
            'AccessDenied'       { return 'blocked on this PC (access denied)' }
            'ConnectionReset'    { return 'nothing answering on that port (connection reset)' }
        }
    }
    return $ex.Message
}

function Start-PingTo($Row, [System.Net.IPAddress]$Address) {
    $Row.PingAddr = $Address
    $Row.ProbeKind = 'ping'
    if ($Row.Pinger) { try { $Row.Pinger.Dispose() } catch { } }
    try {
        $Row.Pinger = New-Object System.Net.NetworkInformation.Ping
        $Row.PingTask = $Row.Pinger.SendPingAsync($Address, $script:TimeoutMs)
    } catch {
        $Row.PingTask = $null
        Register-Result $Row $false ("error: " + $_.Exception.GetBaseException().Message) $null
    }
}

function Start-TcpTo($Row, [System.Net.IPAddress]$Address) {
    $Row.PingAddr = $Address
    try {
        if ($script:TcpHelper) {
            $Row.ProbeKind = 'tcp'
            $Row.PingTask = $script:TcpType::Probe($Address, $Row.Port, $script:TimeoutMs)
        } else {
            # approximate timing: completion is only noticed on the 200 ms tick
            $Row.ProbeKind = 'tcpslow'
            $Row.TcpClient = New-Object System.Net.Sockets.TcpClient($Address.AddressFamily)
            $Row.ProbeWatch = [System.Diagnostics.Stopwatch]::StartNew()
            $Row.PingTask = $Row.TcpClient.ConnectAsync($Address, $Row.Port)
        }
    } catch {
        $Row.PingTask = $null
        if ($Row.TcpClient) { try { $Row.TcpClient.Close() } catch { } ; $Row.TcpClient = $null }
        Register-Result $Row $false ("error: " + $_.Exception.GetBaseException().Message) $null
    }
}

function Start-DnsTo($Row, [System.Net.IPAddress]$Address) {
    $Row.PingAddr = $Address
    $Row.ProbeKind = 'dns'
    try {
        $Row.PingTask = $script:DnsType::Query($Address, $DnsTestName, $script:TimeoutMs)
    } catch {
        $Row.PingTask = $null
        Register-Result $Row $false ("error: " + $_.Exception.GetBaseException().Message) $null
    }
}

function Start-Probe($Row, [System.Net.IPAddress]$Address) {
    if ($Row.IsDns) { Start-DnsTo $Row $Address }
    elseif ($Row.Port -gt 0) { Start-TcpTo $Row $Address }
    else { Start-PingTo $Row $Address }
}

# This PC's DNS server: the first one set on a connected network adapter that has a
# default gateway. Looked up again at most once a minute.
$script:SysDns   = ''
$script:SysDnsAt = [DateTime]::MinValue
# The network adapter Windows sends internet traffic through right now (Windows' "best
# interface" for 1.1.1.1): normally the Ethernet or Wi-Fi adapter, but a VPN's own adapter
# while one is connected. $null if Windows can't say.
# Windows' interface index for reaching 1.1.1.1 (one quick system call), or -1
$BestIfDest = [BitConverter]::ToUInt32(([System.Net.IPAddress]::Parse('1.1.1.1')).GetAddressBytes(), 0)   # IPv4 address as stored (network byte order)
$script:BestIfMethod = $null
function Get-BestIfIndex {
    if (-not $script:NativeType) { return -1 }
    try {
        if (-not $script:BestIfMethod) { $script:BestIfMethod = $script:NativeType.GetMethod('GetBestInterface') }
        $callArgs = [object[]]@([uint32]$BestIfDest, [uint32]0)
        $rc = $script:BestIfMethod.Invoke($null, $callArgs)
        if ([uint32]$rc -ne 0) { return -1 }
        return [int][uint32]$callArgs[1]
    } catch { return -1 }
}

function Get-InternetAdapter {
    $index = Get-BestIfIndex
    if ($index -lt 0) { return $null }
    try {
        foreach ($nic in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
            try {
                $p4 = $nic.GetIPProperties().GetIPv4Properties()
                if ($p4 -and $p4.Index -eq $index) { return $nic }
            } catch { }                  # an adapter without IPv4
        }
    } catch { }
    return $null
}

$VpnAdapterPattern = 'VPN|WinTUN|Wintun|WireGuard|TAP-|OpenVPN|AnyConnect|GlobalProtect|PANGP|Forti|Mullvad|NordLynx|Proton|ExpressVPN|Surfshark|Windscribe|Cloudflare ?WARP|IPVanish|CyberGhost|TunnelBear|PureVPN|Private Internet Access|Tunnel'

# a VPN's adapter: by its name, or by its kind - dial-up style (PPP: PPTP, L2TP, SSTP, IKEv2),
# a tunnel, or a "virtual" adapter (interface type 53) such as WireGuard and Wintun make.
# Hyper-V's virtual switch reports itself as Ethernet, so it isn't caught.
function Test-VpnLike($Nic) {
    if ("$($Nic.Name) $($Nic.Description)" -match $VpnAdapterPattern) { return $true }
    $t = [int]$Nic.NetworkInterfaceType
    return ($t -eq 23 -or $t -eq 131 -or $t -eq 53)
}

# A VPN carrying this PC's internet traffic: the adapter Windows uses for the internet, when
# it isn't one of the ordinary connections with a router (and isn't Tailscale, which has its
# own exit-node note). $null when there's no VPN in the way.
function Get-VpnAdapter {
    $best = Get-InternetAdapter
    if (-not $best) { return $null }
    if ($best.Description -match 'Tailscale' -or $best.Name -match 'Tailscale') { return $null }
    # some VPN adapters list a router of their own: their names or kind give them away
    if (Test-VpnLike $best) { return $best }
    $gwNics = Get-GatewayNics
    # an ordinary adapter that is just losing its connection (cable pulled out) has no router
    # for a moment either: one seen with a router before, or no router anywhere, isn't a VPN
    if ($gwNics.Count -eq 0 -or $script:SeenGatewayNics.ContainsKey([string]$best.Id)) { return $null }
    return $best
}

# ---- a VPN connecting or disconnecting while watching
# Checked every 5 s. On a change: an Events line and a notification, "dns" rows and the hijack
# check move to the new DNS server straight away, and checks lost while the traffic moved
# aren't counted. If the targets were set up for the other path, it suggests Auto-Detect Path
# (clicking the notification runs it).
$script:VpnName    = $null                       # adapter name of the VPN in use, '' = none, $null = not looked yet
$script:VpnCheckAt = [DateTime]::MinValue
$script:VpnSeenAt  = [DateTime]::MinValue
$script:VpnNoLink  = $false                      # the VPN vanished because the PC lost its connection
$script:PathSince  = [DateTime]::MinValue        # when the PC last moved to another path
$script:VpnIfIndex = -1                          # the internet adapter last time: the full look only runs when it changes

# true if the targets look set up for the other path: VPN rows with the VPN off, provider
# rows with it on, or a DNS row fixed to a server that's no longer the one in use
function Test-TargetsNeedRedetect([bool]$VpnOn, [string]$Dns) {
    foreach ($r in $Rows) {
        if (-not ($r.Check.Checked -and $r.Target)) { continue }
        $name = [string]$r.NameBox.Text.Trim()
        if (-not $VpnOn -and $name -match '^VPN (Hop|Gateway)$') { return $true }
        if ($VpnOn -and $name -match '^(ISP|Upstream router)') { return $true }
        # a DNS row fixed to this PC's old DNS server (not a well-known one, which is meant to stay)
        if ($r.IsDns -and $r.DnsServer -and $Dns -and $r.DnsServer -ne $Dns -and
            -not (@($WellKnownTargets | Where-Object { $_.Target -eq ('dns:' + $r.DnsServer) }).Count) -and
            $WellKnownRetired -notcontains ('dns:' + $r.DnsServer)) { return $true }
    }
    return $false
}

# A hop row (VPN Gateway, VPN Hop, ISP, Upstream router) can drop off the path without going
# down: a VPN often picks another server when it reconnects, and a provider can change its
# routing. The old hop still answers, just from somewhere else, so it's slower than the
# targets after it. Compared once every 15 s on the fastest reply of the last minute (a router
# can answer pings to itself slowly, but rarely every time), against the slowest target after
# it, with a wide margin.
$script:StaleHops    = @{}        # "row number|target" -> $true once noted, this session
$script:StaleCheckAt = [DateTime]::MinValue
$HopNamePattern = '^(VPN Hop|VPN Gateway( \d+)?|ISP( \(shared address\))?|Upstream router)$'

# fastest reply (ms) of the last $Sec seconds, or -1 with fewer than $Need replies
function Get-RecentMin($Row, [DateTime]$Now, [int]$Sec, [int]$Need) {
    $from = $Now.AddSeconds(0 - $Sec)
    if ($script:PathSince -gt $from) { $from = $script:PathSince }     # not a mix of two paths
    $min = [double]::MaxValue; $n = 0
    for ($i = $Row.History.Count - 1; $i -ge 0; $i--) {
        if ($Row.HistTime[$i] -lt $from) { break }
        $v = $Row.History[$i]
        if ($null -eq $v) { continue }
        $d = [double]$v
        if ([double]::IsNaN($d)) { continue }
        $n++
        if ($d -lt $min) { $min = $d }
    }
    if ($n -lt $Need) { return -1.0 }
    return $min
}

function Step-StaleHopCheck([DateTime]$Now) {
    if ($Now -lt $script:StaleCheckAt) { return }
    $script:StaleCheckAt = $Now.AddSeconds(15)
    $n = [int]$numCount.Value
    $need = [Math]::Max(5, [int](40 / [Math]::Max(1, $script:IntervalSec)))   # most of a minute's checks
    $mins = @{}                                      # row number -> fastest reply, worked out once
    for ($i = 0; $i -lt $n; $i++) {
        $hop = $Rows[$i]
        if ($hop.State -eq 'Off' -or $hop.State -eq 'Down' -or $hop.IsDns -or $hop.Port -gt 0) { continue }
        if ($hop.NameBox.Text.Trim() -notmatch $HopNamePattern) { continue }
        $key = '{0}|{1}' -f $i, $hop.Target
        if ($script:StaleHops.ContainsKey($key) -or (Test-OffPath $hop)) { continue }
        $hopMin = Get-RecentMin $hop $Now 60 $need
        $mins[$i] = $hopMin
        if ($hopMin -lt 0) { continue }
        # the slowest internet target after it: the hop must be clearly slower than all of them
        $best = $null; $bestMin = -1.0
        for ($j = $i + 1; $j -lt $n; $j++) {
            $r = $Rows[$j]
            if ($r.State -eq 'Off' -or $r.State -eq 'Down' -or $r.IsDns -or $r.Port -gt 0) { continue }
            if ((Get-RowSide $r) -ne 'net') { continue }
            if (-not $mins.ContainsKey($j)) { $mins[$j] = Get-RecentMin $r $Now 60 $need }
            $m = $mins[$j]
            if ($m -ge 0 -and $m -gt $bestMin) { $bestMin = $m; $best = $r }
        }
        if (-not $best) { continue }
        if ($hopMin -le $bestMin + [Math]::Max(25.0, $bestMin * 0.5)) { continue }
        $script:StaleHops[$key] = $true
        $why = 'The route to the internet changed (a VPN often picks another server when it reconnects).'
        Write-Log ("PATH CHANGED - [{0}] {1} seems to be off this PC's path now: its fastest reply in the last minute was {2} ms, but every internet target after it answered faster ({3}: {4} ms, the slowest of them). {5} Run Auto-Detect Path to update the targets (the button is orange)." -f $hop.Display, $hop.Target, [int]$hopMin, $best.Display, [int]$bestMin, $why) -ToFile
        Show-Balloon 'Path changed' ('{0} is no longer on the path. Click here to run Auto-Detect Path.' -f $hop.Display) 'Warning' -Action 'Redetect'
        Set-RedetectHint $true '' ("{0} ({1}) seems to be off this PC's path now: it answers slower than every internet target after it, such as {2}." -f $hop.Display, $hop.Target, $best.Display)
    }
}

# A VPN takes a few seconds to connect or disconnect, and the internet can drop meanwhile.
# PingWatch only sees the VPN once Windows sends traffic through it, which is often just after
# that short outage ended. Outages that ended in the last 15 s (and began in the last 60 s) are
# taken back out: the counts, the daily totals and their lines in the events file.
$script:RecentUps = New-Object System.Collections.ArrayList   # targets back up lately: @{ Row; Start; End; Sec; ... }

function Remove-EventRecords($Keys) {
    if ($Keys.Count -eq 0 -or -not (Test-Path -LiteralPath $EventsPath)) { return }
    $want = New-Object System.Collections.Generic.List[string]
    foreach ($k in $Keys) { $want.Add($k) }
    $lines = [System.IO.File]::ReadAllLines($EventsPath)
    $keep = New-Object System.Collections.Generic.List[string]
    $dropping = $false
    $removed = 0
    for ($i = 0; $i -lt $lines.Count; $i++) {
        $ln = $lines[$i]
        if ($ln -match '^\d{4}-\d{2}-\d{2} ') {           # a record starts with its date
            $dropping = $false
            for ($j = 0; $j -lt $want.Count; $j++) {
                if ($ln.StartsWith($want[$j])) { $want.RemoveAt($j); $dropping = $true; $removed++; break }
            }
        }
        if (-not $dropping) { $keep.Add($ln) }
    }
    if ($removed -gt 0) { Write-TextFileSafely $EventsPath (($keep -join "`r`n") + "`r`n") }
}

function Clear-SwitchBlip([DateTime]$Now) {
    $endedAfter = $Now.AddSeconds(-15)
    $startedAfter = $Now.AddSeconds(-60)
    $res = @{ Names = (New-Object System.Collections.ArrayList); NetSec = -1.0; NetDetail = ''; Earliest = [DateTime]::MaxValue }
    $keys = New-Object System.Collections.ArrayList
    foreach ($u in @($script:RecentUps)) {
        [void]$script:RecentUps.Remove($u)
        if ($u.End -lt $endedAfter -or $u.Start -lt $startedAfter) { continue }
        $r = $u.Row
        $day = Get-DayStats $r $Now
        $r.Outages = [Math]::Max(0, $r.Outages - 1)
        $day.Outages = [Math]::Max(0, [int]$day.Outages - 1)
        $day.DownSec = [Math]::Max(0.0, [double]$day.DownSec - $u.Sec)
        $r.DownTotal = [Math]::Max(0.0, [double]$r.DownTotal - $u.Sec)
        if ($r.LongestDown -eq $u.Sec) { $r.LongestDown = $u.RowLongest }
        if ($day.LongestDown -eq $u.Sec) { $day.LongestDown = $u.DayLongest }
        $c = [int]$script:DownCounts[$r.Display] - 1
        if ($c -gt 0) { $script:DownCounts[$r.Display] = $c } else { $script:DownCounts.Remove($r.Display) }
        [void]$keys.Add($u.Start.ToString('yyyy-MM-dd HH:mm:ss') + ',DOWN,')
        if (-not $res.Names.Contains($r.Display)) { [void]$res.Names.Add($r.Display) }
        if ($u.Start -lt $res.Earliest) { $res.Earliest = $u.Start }
    }
    for ($i = $script:NetOutages.Count - 1; $i -ge 0; $i--) {
        $o = $script:NetOutages[$i]
        if ($o.Start -lt $startedAfter) { break }
        if ($o.Start.AddSeconds($o.Sec) -lt $endedAfter) { continue }
        $res.NetSec = [double]$o.Sec; $res.NetDetail = [string]$o.Detail
        [void]$keys.Add($o.Start.ToString('yyyy-MM-dd HH:mm:ss') + ',NETOUT,')
        if ($o.Start -lt $res.Earliest) { $res.Earliest = $o.Start }
        $script:NetOutages.RemoveAt($i)
    }
    $inc = $script:LastIncident
    if ($inc -and $inc.Start -ge $startedAfter -and $inc.End -ge $endedAfter) {
        [void]$keys.Add($inc.Start.ToString('yyyy-MM-dd HH:mm:ss') + ',OUTAGE,')
        if ($inc.Start -lt $res.Earliest) { $res.Earliest = $inc.Start }
        $script:LastIncident = $null
    }
    try { Remove-EventRecords $keys } catch { Write-CrashLog $_ 'events cleanup' }
    return $res
}

function Step-VpnWatch([DateTime]$Now) {
    if ($Now -lt $script:VpnCheckAt) { return }
    $script:VpnCheckAt = $Now.AddSeconds(5)
    $idx = Get-BestIfIndex
    if ($null -ne $script:VpnName -and $idx -ge 0 -and $idx -eq $script:VpnIfIndex) { $script:VpnSeenAt = $Now; $script:VpnNoLink = $false; return }
    $script:VpnIfIndex = $idx
    $vpn = Get-VpnAdapter
    $name = ''
    if ($vpn) { $name = [string]$vpn.Name }
    if ($null -eq $script:VpnName) {                 # first look since Start
        $script:VpnName = $name; $script:VpnSeenAt = $Now
        # an orange button left from before Start; one set by a PATH CHANGED since then stays
        if ($script:RedetectHint -and $script:StaleHops.Count -eq 0 -and -not (Test-TargetsNeedRedetect ([bool]$name) (Get-SystemDnsServer))) { Set-RedetectHint $false }
        return
    }
    if ($name -eq $script:VpnName) { $script:VpnSeenAt = $Now; $script:VpnNoLink = $false; return }
    if (-not $name -and (Get-GatewayNics).Count -eq 0) {
        # the VPN is gone because this PC has no connection at all (cable out, Wi-Fi lost):
        # that's a real outage, so wait and see how the PC comes back
        $script:VpnNoLink = $true
        $script:VpnIfIndex = -1
        return
    }
    $hadNoLink = $script:VpnNoLink
    $script:VpnNoLink = $false
    $script:PathSince = $Now                         # replies from before this took the old path
    $leftAt = $script:VpnSeenAt
    $old = $script:VpnName
    $script:VpnName = $name
    $script:StaleHops = @{}                          # hops may go stale again on the new path
    $script:VpnSeenAt = $Now
    $dns = Get-SystemDnsServer -Fresh                # "dns" rows follow straight away
    $nicNote = ''
    if (Test-AdapterToggled $Now) {
        # a disabled adapter took the VPN down with it: that outage is real, so nothing is forgiven
        $blip = @{ Names = @(); NetSec = -1.0 }
        $forgiven = @()
        $script:SwitchRecheck = $null
        $nicNote = ' Checks lost around this still count: a network adapter was disabled in Windows.'
    } elseif ($hadNoLink) {
        # the PC was offline in between: a real outage too
        $blip = @{ Names = @(); NetSec = -1.0 }
        $forgiven = @()
        $script:SwitchRecheck = $null
        $nicNote = ' Checks lost around this still count: this PC had no network connection for a while.'
    } else {
        $blip = Clear-SwitchBlip $Now                # a short outage while the VPN switched over
        if ($blip.Earliest -lt $leftAt) { $leftAt = $blip.Earliest }
        $forgiven = Clear-SwitchDowns $leftAt $Now  # the traffic moving over isn't an outage
        $script:SwitchRecheck = @{ At = $Now.AddSeconds(10); LeftAt = $leftAt; Why = 'the VPN switched over' }
    }
    $dnsNote = ''
    if ($dns) { $dnsNote = " DNS server now $dns." }
    if ($name) {
        $title = 'VPN connected'
        $msg = "VPN connected ($name) - internet traffic now goes through the VPN.$dnsNote"
        $tip = 'Internet traffic now goes through the VPN.'    # short: Windows cuts long notifications
    } else {
        $title = 'VPN disconnected'
        $msg = "VPN disconnected ($old) - internet traffic goes through this building's own connection again.$dnsNote"
        $tip = "Internet traffic uses this building's own connection again."
    }
    $action = ''
    if (Test-TargetsNeedRedetect ([bool]$name) $dns) {
        $msg += ' The targets were set up for the other path: run Auto-Detect Path again (or click the notification).'
        $tip += ' Targets are set for the other path - click here to run Auto-Detect Path.'
        $action = 'Redetect'
    }
    $blipNote = ''
    if ($blip.NetSec -ge 0) {
        $blipNote = " The {0} outage just before ({1}) happened while the VPN switched over, so it isn't counted." -f (Format-Span $blip.NetSec), $blip.NetDetail
    }
    if ($blip.Names.Count -gt 0) {
        $blipNote += " Not counted as down either: {0} (dropped while the VPN switched over)." -f ($blip.Names -join ', ')
    }
    Write-Log ($msg + $blipNote + (Get-ForgivenNote $forgiven 'the VPN switched over') + $nicNote) -ToFile
    Show-Balloon $title $tip 'Info' -Always -Action $action
    if ($action) { Set-RedetectHint $true ($title.Substring(4)) } elseif ($script:RedetectHint) { Set-RedetectHint $false }
    Start-HijackCheck                                # check the new DNS server too
    Update-Overall
}

# the Auto-Detect Path button, or a notification offering it: if watching (only possible while
# the button is orange), stop, detect (it asks before replacing the targets) and start again
function Invoke-Redetect([switch]$FromNotice) {
    if ($FromNotice) { Show-Main }
    $wasRunning = $script:Running
    if ($wasRunning) { Stop-Watch }
    try { Invoke-DetectPath }
    catch {
        $form.Cursor = [System.Windows.Forms.Cursors]::Default
        $btnDetect.Enabled = $true; $btnStart.Enabled = $true
        Write-Log "Auto-Detect failed: $($_.Exception.Message)"
    }
    if ($wasRunning -and -not $script:Running -and (Test-HasTargets)) { Start-Watch }
}

# turns the Auto-Detect Path button orange (and clickable while watching), or back to normal
function Set-RedetectHint([bool]$On, [string]$Why = '', [string]$Reason = '') {
    $script:RedetectHint = $On
    if ($On) {
        if (-not $Reason) { $Reason = "The VPN $Why and the targets were set up for the other path." }
        $toolTip.SetToolTip($btnDetect, ("{0}`r`nClick to run Auto-Detect Path again (it asks before replacing your targets).`r`nIf PingWatch is watching, it stops, detects, then starts watching again." -f $Reason))
        $btnDetect.FlatAppearance.MouseOverBackColor = [System.Drawing.Color]::FromArgb(186, 104, 0)
        $btnDetect.FlatAppearance.MouseDownBackColor = [System.Drawing.Color]::FromArgb(160, 90, 0)
        $btnDetect.Enabled = $true
        $btnDetect.BackColor = $Colors['Warn']
    } else {
        $toolTip.SetToolTip($btnDetect, $DetectTip)
        $btnDetect.FlatAppearance.MouseOverBackColor = [System.Drawing.Color]::FromArgb(0, 84, 158)
        $btnDetect.FlatAppearance.MouseDownBackColor = [System.Drawing.Color]::FromArgb(0, 66, 124)
        if ($script:Running) { $btnDetect.Enabled = $false }
        elseif ($btnDetect.Enabled) { $btnDetect.BackColor = $Colors['Hint'] }
    }
}

# the first DNS server of an adapter (IPv4 first), or ''
function Get-AdapterDns($Nic) {
    try {
        $all = @($Nic.GetIPProperties().DnsAddresses)
        foreach ($a in $all) { if ($a.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) { return $a.ToString() } }
        foreach ($a in $all) { if (-not $a.IsIPv6LinkLocal) { return $a.ToString() } }
    } catch { }
    return ''
}

# The DNS server this PC really uses: the one on the adapter Windows sends internet traffic
# through (so with a VPN connected, the VPN's DNS server). Rechecked every minute, so "dns"
# rows follow a VPN connecting and disconnecting.
function Get-SystemDnsServer([switch]$Fresh) {
    if (-not $Fresh -and $script:SysDns -and ([DateTime]::Now - $script:SysDnsAt).TotalSeconds -lt 60) { return $script:SysDns }
    $found = ''
    $best = Get-InternetAdapter
    if ($best) { $found = Get-AdapterDns $best }
    if (-not $found) { try {
        foreach ($nic in (Get-GatewayAdapters)) {
            $all = @($nic.GetIPProperties().DnsAddresses)
            $v4 = @($all | Where-Object { $_.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork })
            if ($v4.Count -gt 0) { $found = $v4[0].ToString(); break }
            $v6 = @($all | Where-Object { -not $_.IsIPv6LinkLocal })
            if ($v6.Count -gt 0) { $found = $v6[0].ToString(); break }
        }
    } catch { } }
    $script:SysDns = $found
    $script:SysDnsAt = [DateTime]::Now
    return $found
}

# connected adapters with an IPv4 default gateway (the ones that carry internet traffic)
# Up adapters (not loopback or tunnels) that have an IPv4 default gateway, in a single pass:
# each entry is @{ Nic = the adapter; Gateways = its gateway addresses }. The network-change
# check calls this every 2 s, so it's a plain loop with no PowerShell pipeline.
$script:SeenGatewayNics = @{}        # ids of ordinary adapters that have had a router
function Get-GatewayNics {
    $out = New-Object System.Collections.ArrayList
    foreach ($nic in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
        if ($nic.OperationalStatus -ne [System.Net.NetworkInformation.OperationalStatus]::Up) { continue }
        $type = [string]$nic.NetworkInterfaceType
        if ($type -eq 'Loopback' -or $type -eq 'Tunnel') { continue }
        if ($nic.Description -match 'Tailscale' -or $nic.Name -match 'Tailscale') { continue }   # not the physical connection
        if (Test-VpnLike $nic) { continue }              # a VPN's own gateway isn't this building's router
        $gws = $null
        foreach ($g in $nic.GetIPProperties().GatewayAddresses) {
            if ($g.Address.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) { continue }
            $txt = $g.Address.ToString()
            if ($txt -eq '0.0.0.0') { continue }
            if ($null -eq $gws) { $gws = New-Object System.Collections.ArrayList }
            [void]$gws.Add($txt)
        }
        if ($null -ne $gws) {
            [void]$out.Add(@{ Nic = $nic; Gateways = $gws })
            $script:SeenGatewayNics[[string]$nic.Id] = $true
        }
    }
    return ,$out
}

function Get-GatewayAdapters {
    $list = @()
    foreach ($e in (Get-GatewayNics)) { $list += $e.Nic }
    return $list
}

# One target's state machine: start check -> (DNS) -> ping or TCP connect -> result.
# Network work is asynchronous and only polled here, so the window never freezes.
function Step-Row($Row, [DateTime]$Now) {
    if ($Row.DnsTask) {
        if ($Row.DnsTask.IsCompleted) {
            $task = $Row.DnsTask
            $Row.DnsTask = $null
            if ($task.IsFaulted -or $task.IsCanceled) {
                Register-Result $Row $false ("DNS lookup failed: " + (Get-TaskError $task)) $null
            } elseif (-not $task.Result -or $task.Result.Count -eq 0) {
                Register-Result $Row $false 'DNS lookup returned no addresses' $null
            } else {
                $addrs = @($task.Result)
                $addr = $null
                foreach ($x in $addrs) { if ($x.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) { $addr = $x; break } }
                if (-not $addr) { $addr = $addrs[0] }
                Start-Probe $Row $addr
            }
        } elseif (($Now - $Row.CycleStart).TotalSeconds -gt 15) {
            $Row.DnsTask = $null
            Register-Result $Row $false 'DNS lookup timed out' $null
        }
        return
    }

    if ($Row.PingTask) {
        $task = $Row.PingTask
        if ($Row.ProbeKind -eq 'ping') {
            if (-not $task.IsCompleted) { return }
            $Row.PingTask = $null
            if ($task.IsFaulted -or $task.IsCanceled) {
                Register-Result $Row $false ("error: " + (Get-TaskError $task)) $null
            } else {
                $reply = $task.Result
                if ($reply.Status -eq [System.Net.NetworkInformation.IPStatus]::Success) {
                    Register-Result $Row $true ("reply from {0} in {1} ms" -f $Row.PingAddr, $reply.RoundtripTime) $reply.RoundtripTime
                } else {
                    Register-Result $Row $false ("{0} ({1})" -f (Get-StatusText $reply.Status), $Row.PingAddr) $null
                }
            }
        } elseif ($Row.ProbeKind -eq 'dns') {
            if (-not $task.IsCompleted) { return }
            $Row.PingTask = $null
            $srv = $Row.PingAddr
            if ($task.IsFaulted -or $task.IsCanceled) {
                Register-Result $Row $false ("{0} (DNS server {1})" -f (Get-ProbeErrorText $task), $srv) $null
            } else {
                $ans = $task.Result
                $ms = [int]$ans.Ms
                if ($ans.RCode -eq 0 -and $ans.Answers -gt 0) {
                    Register-Result $Row $true ("DNS server {0} looked up {1} in {2} ms" -f $srv, $DnsTestName, $ms) $ms
                } elseif ($ans.RCode -eq 0) {
                    Register-Result $Row $false ("DNS server {0} returned no address for {1}" -f $srv, $DnsTestName) $null
                } elseif ($ans.RCode -eq 2) {
                    Register-Result $Row $false ("DNS server {0} failed the lookup (SERVFAIL)" -f $srv) $null
                } elseif ($ans.RCode -eq 3) {
                    Register-Result $Row $false ("DNS server {0} says {1} does not exist" -f $srv, $DnsTestName) $null
                } elseif ($ans.RCode -eq 5) {
                    Register-Result $Row $false ("DNS server {0} refused the lookup" -f $srv) $null
                } else {
                    Register-Result $Row $false ("DNS server {0} answered with error code {1}" -f $srv, $ans.RCode) $null
                }
            }
        } elseif ($Row.ProbeKind -eq 'tcp') {
            if (-not $task.IsCompleted) { return }
            $Row.PingTask = $null
            if ($task.IsFaulted -or $task.IsCanceled) {
                Register-Result $Row $false ("{0} ({1}:{2})" -f (Get-ProbeErrorText $task), $Row.PingAddr, $Row.Port) $null
            } else {
                $ms = $task.Result
                Register-Result $Row $true ("port {0} open on {1} in {2} ms" -f $Row.Port, $Row.PingAddr, $ms) $ms
            }
        } else {
            # 'tcpslow' fallback: we enforce the timeout ourselves
            $elapsed = $Row.ProbeWatch.ElapsedMilliseconds
            if (-not $task.IsCompleted) {
                if ($elapsed -lt $script:TimeoutMs) { return }
                $Row.PingTask = $null
                try { $Row.TcpClient.Close() } catch { }
                $Row.TcpClient = $null
                Register-Result $Row $false ("timed out ({0}:{1})" -f $Row.PingAddr, $Row.Port) $null
                return
            }
            $Row.PingTask = $null
            try { $Row.TcpClient.Close() } catch { }
            $Row.TcpClient = $null
            if ($task.IsFaulted -or $task.IsCanceled) {
                Register-Result $Row $false ("{0} ({1}:{2})" -f (Get-ProbeErrorText $task), $Row.PingAddr, $Row.Port) $null
            } else {
                Register-Result $Row $true ("port {0} open on {1} in about {2} ms" -f $Row.Port, $Row.PingAddr, $elapsed) $elapsed
            }
        }
        return
    }

    if ($Now -ge $Row.NextPingAt) {
        $Row.NextPingAt = $Now.AddSeconds($script:IntervalSec)
        $Row.CycleStart = $Now
        $Row.Checks++
        if ($Row.IsDns) {
            if (-not $script:TcpHelper) {
                Register-Result $Row $false 'DNS check not available on this PC (helper could not be built)' $null
                return
            }
            if (-not $Row.DnsServer) {
                $Row.HostName = Get-SystemDnsServer
                if (-not $Row.HostName) {
                    Register-Result $Row $false 'no DNS server is set on this PC' $null
                    return
                }
            }
        }
        $ip = $null
        if ([System.Net.IPAddress]::TryParse($Row.HostName, [ref]$ip)) {
            Start-Probe $Row $ip
        } else {
            try {
                $Row.DnsTask = [System.Net.Dns]::GetHostAddressesAsync($Row.HostName)
            } catch {
                $Row.DnsTask = $null
                Register-Result $Row $false ("DNS lookup failed: " + $_.Exception.GetBaseException().Message) $null
            }
        }
    }
}

# ------------------------------------------------------------------ sleep, wake and clock changes
# Checked first thing on every timer tick. Windows' uptime counter keeps counting while the PC
# sleeps and is never adjusted by clock changes, so comparing it with the clock tells apart:
#   - sleep, or PingWatch not running for a while: both jumped -> close what was open at the
#     moment it went quiet, and resume checks after a grace period (the network needs a few
#     seconds after waking), so waking up is not reported as an outage;
#   - the Windows clock being corrected: only the clock jumped -> shift the times PingWatch is
#     holding by the same amount, so durations stay right;
#   - daylight saving time or a new time zone: the local offset changed -> the same shift.
$WakeGraceSec = 15
$script:ClockUp     = [long][Environment]::TickCount
$script:ClockUtc    = [DateTime]::UtcNow
$script:ClockOffset = [TimeZoneInfo]::Local.GetUtcOffset([DateTime]::UtcNow)
$script:ZoneCheckAt = [DateTime]::UtcNow

function Test-ClockAndSleep {
    $upNow = [long][Environment]::TickCount
    $upMs = $upNow - $script:ClockUp
    if ($upMs -lt 0) { $upMs += 4294967296 }      # the counter wraps every 49.7 days
    $script:ClockUp = $upNow
    $utcNow = [DateTime]::UtcNow
    $wallMs = ($utcNow - $script:ClockUtc).TotalMilliseconds
    $script:ClockUtc = $utcNow

    # daylight saving time or a time-zone change (time zone rules re-read once a minute)
    if (($utcNow - $script:ZoneCheckAt).TotalSeconds -ge 60) { [TimeZoneInfo]::ClearCachedData(); $script:ZoneCheckAt = $utcNow }
    $offset = [TimeZoneInfo]::Local.GetUtcOffset($utcNow)
    if ($offset -ne $script:ClockOffset) {
        $shift = $offset - $script:ClockOffset
        $script:ClockOffset = $offset
        Move-StoredTimes $shift
        Write-Log ("Clock changed for daylight saving time or a new time zone ({0}{1:hh\:mm}); times in progress were adjusted" -f $(if ($shift.Ticks -lt 0) { '-' } else { '+' }), $shift.Duration()) -ToFile
    }

    # the Windows clock was corrected (by the user or the time service)
    $skewMs = $wallMs - $upMs
    if ([Math]::Abs($skewMs) -gt 5000) {
        $shift = [TimeSpan]::FromMilliseconds($skewMs)
        Move-StoredTimes $shift
        Write-Log ("Windows clock was corrected by {0}{1}; times in progress were adjusted" -f $(if ($skewMs -lt 0) { '-' } else { '+' }), (Format-Span ([Math]::Abs($skewMs) / 1000))) -ToFile
    }

    # no tick for a long time: the PC was asleep or hibernating (or PingWatch was not responding)
    if ($upMs -gt 20000 -and $script:Running) { Invoke-WakeUp $upMs }
}

# re-expresses every time PingWatch is holding after the clock moved by $Shift
function Move-StoredTimes([TimeSpan]$Shift) {
    function Move-One([DateTime]$T) {
        if ($T -eq [DateTime]::MinValue -or $T -eq [DateTime]::MaxValue) { return $T }
        try { return $T.Add($Shift) } catch { return $T }
    }
    foreach ($r in $Rows) {
        foreach ($f in @('NextPingAt', 'CycleStart', 'FirstFailAt', 'DownSince', 'ActiveSince', 'LastOkAt', 'SlowSince')) {
            $r[$f] = Move-One $r[$f]
        }
    }
    foreach ($v in @('SessionStart', 'NextAlarmAt', 'NextDailySave', 'LastTick', 'IncPendingAt', 'AppOpened', 'ChimeStarted', 'ChimeUntil', 'GatewayCheckAt', 'CurGatewaySeenAt', 'HealthAt', 'ReportCheckAt', 'WifiAt', 'EventsTrimAt', 'DataSaveAt', 'MediaStopAt', 'SoundsWarmAt', 'VpnCheckAt', 'VpnSeenAt', 'PathSince', 'NicCheckAt', 'NicOnAt', 'StaleCheckAt')) {
        $cur = Get-Variable -Name $v -Scope Script -ValueOnly -ErrorAction SilentlyContinue
        if ($cur -is [DateTime]) { Set-Variable -Name $v -Scope Script -Value (Move-One $cur) }
    }
    if ($script:NetOutStart) { $script:NetOutStart = Move-One $script:NetOutStart }
    if ($script:Incident) {
        $script:Incident.Start = Move-One $script:Incident.Start
        if ($script:Incident.NarrowAt) { $script:Incident.NarrowAt = Move-One $script:Incident.NarrowAt }
    }
    if ($script:SpikeGroup) { $script:SpikeGroup.Start = Move-One $script:SpikeGroup.Start }
    $script:TrafficSamples.Clear()
    $script:HistFlushAt = [DateTime]::MinValue; $script:PlotDrawnAt = [DateTime]::MinValue
    $script:OutPanelAt = [DateTime]::MinValue; $script:TrafficLabelAt = [DateTime]::MinValue
}

# After sleep: whatever was open is closed at the moment PingWatch went quiet (the sleep is
# not counted as down time), and every watched row starts again after a grace period.
function Invoke-WakeUp([double]$GapMs) {
    $sleptAt = $script:LastTick
    if ($sleptAt -eq [DateTime]::MinValue -or $sleptAt -gt [DateTime]::Now) { $sleptAt = [DateTime]::Now.AddMilliseconds(-$GapMs) }
    $why = 'the PC went to sleep (or PingWatch stopped responding)'
    if ($script:Incident) { Close-Incident $sleptAt $why }
    Close-NetOutage $why $sleptAt
    Invoke-SpikeFlush $sleptAt -Force
    Stop-Chime
    $script:NextAlarmAt = [DateTime]::MaxValue
    $delay = $WakeGraceSec * 1000
    foreach ($r in $Rows) {
        if ($r.State -eq 'Off') { continue }
        Close-RowSession $r $why $sleptAt
        Stop-Trace $r
        if ($r.History.Count -gt 0) { $r.History.Add([double]::NaN); $r.HistTime.Add([DateTime]::Now) }   # break the graph line
        Enable-Row $r $delay
        Set-RowStatus $r 'Waking Up...' 'Idle' ''
        $delay += 150
    }
    $script:LastTick = [DateTime]::Now
    Write-Log ("Back after {0} (PC asleep or PingWatch not responding since {1:HH:mm:ss}) - checks resume in {2} s" -f
        (Format-Span ($GapMs / 1000)), $sleptAt, $WakeGraceSec) -ToFile
    Update-Overall
}

# ------------------------------------------------------------------ moved to a different network
# Every 2 s while watching (and just before any target goes DOWN or comes back): has this PC's
# default gateway (its router) changed? Then it is on a different network - another site, a
# phone hotspot, Wi-Fi instead of cable:
#   - targets of the network it left (private addresses: router, modem, local devices) are
#     paused as "Other Network", and resume by themselves when the PC is back there;
#   - anything that stopped answering while the PC was switching is not counted as an outage.
# A cable or Wi-Fi drop with no other network joined is still an outage, as before.
$script:WatchGateway     = ''        # the network PingWatch was started on
$script:CurGateway       = ''        # the network the PC is on now
$script:CurGatewaySeenAt = [DateTime]::MinValue
$script:GatewayCheckAt   = [DateTime]::MaxValue
$script:GatewayWarned    = @{}
$script:CurNicKey        = ''        # the adapters that carry traffic now (ids), to notice cable <-> Wi-Fi
$script:CurNicNames      = ''
$script:SwitchRecheck    = $null     # @{ At; LeftAt }: clear a switch's lost checks once more after it settles

# this PC's default gateway, quickly (no route-table query), or '' when not connected
function Get-GatewayFast {
    try {
        foreach ($nic in (Get-GatewayAdapters)) {
            foreach ($gw in $nic.GetIPProperties().GatewayAddresses) {
                if ($gw.Address.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork -and $gw.Address.ToString() -ne '0.0.0.0') {
                    return $gw.Address.ToString()
                }
            }
        }
    } catch { }
    return ''
}

# which adapters reach router $Gw: @{ Key = their ids, sorted; Text = their names, e.g. "Ethernet + Wi-Fi" }
function Get-GatewayVia($Entries, [string]$Gw) {
    $ids = New-Object System.Collections.ArrayList
    $names = New-Object System.Collections.ArrayList
    foreach ($e in $Entries) {
        if (-not $e.Gateways.Contains($Gw)) { continue }
        [void]$ids.Add([string]$e.Nic.Id)
        [void]$names.Add([string]$e.Nic.Name)
    }
    return @{ Key = (@($ids | Sort-Object) -join ','); Text = ($names -join ' + ') }
}

function Test-NetworkChange([DateTime]$Now) {
    $script:GatewayCheckAt = $Now.AddSeconds(2)
    # a switch noticed a few seconds ago: checks that were already out then can fail after it was
    # handled, so its lost checks are cleared once more when it has settled
    if ($script:SwitchRecheck -and $Now -ge $script:SwitchRecheck.At) {
        $late = Clear-SwitchDowns $script:SwitchRecheck.LeftAt $Now -Late
        $why = 'the PC was switching networks'
        if ($script:SwitchRecheck.Why) { $why = $script:SwitchRecheck.Why }
        $script:SwitchRecheck = $null
        if ($late.Count -gt 0) { Write-Log ("Also not counted as outages: {0} (stopped answering while {1})" -f ($late -join ', '), $why) -ToFile }
        Update-Overall
    }
    # gateways and the adapters that carry them, in one pass
    $list = New-Object System.Collections.ArrayList
    $entries = @()
    try {
        $entries = Get-GatewayNics          # an ArrayList (kept whole by the function), not @() - that would wrap it
        foreach ($e in $entries) {
            foreach ($txt in $e.Gateways) { if (-not $list.Contains($txt)) { [void]$list.Add($txt) } }
        }
    } catch { }
    if ($list.Count -eq 0) { return }                # not connected right now: wait
    if (-not $script:WatchGateway) { $script:WatchGateway = $list[0] }
    $homeHere = $list.Contains($script:WatchGateway)
    if (-not $script:CurGateway) {
        if ($homeHere) { $script:CurGateway = $script:WatchGateway } else { $script:CurGateway = $list[0] }
        $script:CurGatewaySeenAt = $Now
        $via = Get-GatewayVia $entries $script:CurGateway
        $script:CurNicKey = $via.Key; $script:CurNicNames = $via.Text
        return
    }
    # the adapters that reach the current router (cable, Wi-Fi or both)
    $via = Get-GatewayVia $entries $script:CurGateway
    $nicKey = $via.Key
    $nicText = $via.Text
    # still on the same network (as long as its router is reachable through any connection,
    # and the original network isn't back alongside it)
    if ($list.Contains($script:CurGateway) -and ($script:CurGateway -eq $script:WatchGateway -or -not $homeHere)) {
        # ... but reached through a different connection (cable <-> Wi-Fi, or one of two dropped):
        # the checks lost while Windows moved its traffic over are the switch, not the line
        if ($script:CurNicKey -and $nicKey -ne $script:CurNicKey) {
            $leftAt = $script:CurGatewaySeenAt
            if (Test-AdapterToggled $Now) {
                Write-Log ("Connection changed - this PC now reaches router {0} through {1} (was {2}). A network adapter was disabled in Windows, so checks lost around this still count." -f $script:CurGateway, $nicText, $script:CurNicNames) -ToFile
            } else {
                $forgiven = Clear-SwitchDowns $leftAt $Now
                $script:SwitchRecheck = @{ At = $Now.AddSeconds(10); LeftAt = $leftAt }
                Write-Log ("Connection changed - this PC now reaches router {0} through {1} (was {2}). Checks lost while it switched aren't counted.{3}" -f $script:CurGateway, $nicText, $script:CurNicNames, (Get-ForgivenNote $forgiven)) -ToFile
            }
            $script:CurNicKey = $nicKey; $script:CurNicNames = $nicText
            Update-Overall
        }
        $script:CurNicKey = $nicKey; $script:CurNicNames = $nicText
        $script:CurGatewaySeenAt = $Now
        return
    }
    if ($homeHere) { $gw = $script:WatchGateway } else { $gw = $list[0] }
    $leftAt = $script:CurGatewaySeenAt               # last moment the PC was seen on the old network
    $old = $script:CurGateway
    $script:CurGateway = $gw
    $script:CurGatewaySeenAt = $Now
    $via = Get-GatewayVia $entries $gw
    $script:CurNicKey = $via.Key; $script:CurNicNames = $via.Text
    $forgiven = Clear-SwitchDowns $leftAt $Now
    $script:SwitchRecheck = @{ At = $Now.AddSeconds(10); LeftAt = $leftAt }
    if ($gw -eq $script:WatchGateway) { Resume-HomeRows $gw $forgiven $Now }
    else { Suspend-OtherNetworkRows $gw $old $leftAt $forgiven }
    Update-Overall
}

# true if the row's target belongs to the network the PC is on (a private address or local
# name, or a DNS row asking a private DNS server)
function Test-LocalNetworkRow($Row) {
    if ($Row.HostName -match '^(localhost|127\.|::1$)') { return $false }
    if ($Row.IsDns) {
        $ip = $null
        if ($Row.DnsServer -and [System.Net.IPAddress]::TryParse($Row.DnsServer, [ref]$ip)) { return ((Get-IpSide $ip) -eq 'local') }
        return $false
    }
    $side = Get-RowSide $Row
    return ($side -eq 'local' -or $side -eq 'device')
}

# Anything that stopped answering after the PC left the old network was the switch, not an
# outage: undo its DOWN, its lost checks and the bar's outage. Returns the names it cleared.
# -Late: the second look, 10 s after a switch. A target still not answering by then isn't down
# because of the switch, so it's left alone: no second alarm, and a real outage keeps its start.
function Clear-SwitchDowns([DateTime]$LeftAt, [DateTime]$Now, [switch]$Late) {
    $stillFailing = $false
    # a check sent just before the PC left can fail because of the switch too
    $from = $LeftAt.AddSeconds(0 - ($script:IntervalSec + $script:TimeoutMs / 1000.0 + 2))
    $names = New-Object System.Collections.ArrayList
    foreach ($r in $Rows) {
        if ($r.State -eq 'Off') { continue }
        if ($Late -and ($r.State -eq 'Down' -or $r.ConsecFail -gt 0)) { $stillFailing = $true; continue }
        $lostNow = 0; $lostBusy = 0
        for ($i = $r.History.Count - 1; $i -ge 0; $i--) {
            if ($r.HistTime[$i] -lt $from) { break }
            if ($null -eq $r.History[$i]) {
                $r.History[$i] = [double]::NaN; $lostNow++      # a gap, not a loss
                if ($r.LoadTimes.Remove($r.HistTime[$i].Ticks)) { $lostBusy++ }
                Write-HistoryGap $r $r.HistTime[$i]             # and in the saved checks too
            }
        }
        if ($lostNow -gt 0) {
            $day = Get-DayStats $r $Now
            $r.Lost = [Math]::Max(0, $r.Lost - $lostNow); $r.Checks = [Math]::Max(0, $r.Checks - $lostNow)
            $day.Lost = [Math]::Max(0, [int]$day.Lost - $lostNow); $day.Checks = [Math]::Max(0, [int]$day.Checks - $lostNow)
            if ($lostBusy -gt 0) {
                $r.LostLoad = [Math]::Max(0, $r.LostLoad - $lostBusy); $r.ChecksLoad = [Math]::Max(0, $r.ChecksLoad - $lostBusy)
                $day.LostLoad = [Math]::Max(0, [int]$day.LostLoad - $lostBusy); $day.ChecksLoad = [Math]::Max(0, [int]$day.ChecksLoad - $lostBusy)
            }
            Update-RowLoss $r      # refresh the Lost column
        }
        if ($r.State -eq 'Down' -and $r.DownSince -ge $from) {
            $day = Get-DayStats $r $Now
            $r.Outages = [Math]::Max(0, $r.Outages - 1)
            $day.Outages = [Math]::Max(0, [int]$day.Outages - 1)
            $day.DownSec = [Math]::Max(0.0, [double]$day.DownSec - ($Now - $r.DownSince).TotalSeconds)
            $c = [int]$script:DownCounts[$r.Display] - 1
            if ($c -gt 0) { $script:DownCounts[$r.Display] = $c } else { $script:DownCounts.Remove($r.Display) }
            Stop-Trace $r
            $r.State = 'Up'; $r.ConsecFail = 0; $r.IsSlow = $false; $r.SlowCount = 0
            Set-RowStatus $r 'Checking...' 'Idle' ''
            [void]$names.Add($r.Display)
        } elseif ($r.State -ne 'Down' -and $r.ConsecFail -gt 0 -and $r.FirstFailAt -ge $from) {
            $r.ConsecFail = 0
            $r.PathOkNoReply = $false
            $r.BusyMiss = $false
            Set-RowStatus $r 'Checking...' 'Idle' ''
        }
    }
    if ($stillFailing) { return ,$names }
    if ($script:NetOutStart -and $script:NetOutStart -ge $from) { $script:NetOutStart = $null }
    if ($script:Incident -and $script:Incident.Start -ge $from) { $script:Incident = $null; $script:IncPendingKey = '' }
    if (-not (Test-AlarmActive)) { Stop-Chime; $script:NextAlarmAt = [DateTime]::MaxValue }
    return ,$names
}

# $Why: 'the PC was switching networks' (default) or 'the VPN switched over'
function Get-ForgivenNote($Forgiven, [string]$Why = 'the PC was switching networks') {
    if (-not $Forgiven -or $Forgiven.Count -eq 0) { return '' }
    return " Not counted as outages: $($Forgiven -join ', ') (stopped answering while $Why)."
}

# the PC is on a network other than the one PingWatch was started on
function Suspend-OtherNetworkRows([string]$Gw, [string]$Old, [DateTime]$LeftAt, $Forgiven) {
    $parked = New-Object System.Collections.ArrayList
    foreach ($r in $Rows) {
        if ($r.State -eq 'Off' -or -not (Test-LocalNetworkRow $r)) { continue }
        Close-RowSession $r 'this PC moved to a different network' $LeftAt
        Stop-Trace $r
        $r.OtherNet = $true
        Set-RowStatus $r 'Other Network' 'Off' ("This PC is on a different network now (router $Gw). $($r.Target) belongs to the network PingWatch was started on (router $($script:WatchGateway)), so it isn't checked - or counted as down - until the PC is back there.")
        [void]$parked.Add($r.Display)
    }
    $parkNote = ''
    if ($parked.Count -gt 0) { $parkNote = " Paused until it's back: $($parked -join ', ') (shown as 'other network')." }
    Write-Log ("NETWORK CHANGED - this PC's router is now {0} (it was {1}), so it is on a different network.{2}{3} To watch this network instead: stop, Auto-Detect Path, start." -f $Gw, $Old, $parkNote, (Get-ForgivenNote $Forgiven)) -ToFile
    if (-not $script:GatewayWarned.ContainsKey($Gw)) {
        $script:GatewayWarned[$Gw] = $true
        Show-Balloon 'Different network' ("This PC's router is now $Gw (was $Old). Targets of the old network are paused until it's back.") 'Warning' -Always
    }
}

# back on the network PingWatch was started on: its paused targets carry on
function Resume-HomeRows([string]$Gw, $Forgiven, [DateTime]$Now) {
    $back = New-Object System.Collections.ArrayList
    $delay = 3000                    # give the connection a moment to settle
    foreach ($r in $Rows) {
        if (-not $r.OtherNet) { continue }
        $r.OtherNet = $false
        if (-not ($r.Check.Checked -and $r.Target)) { continue }
        if ($r.History.Count -gt 0) { $r.History.Add([double]::NaN); $r.HistTime.Add($Now) }     # break the graph line
        Enable-Row $r $delay
        $delay += 150
        [void]$back.Add($r.Display)
    }
    $wasWarned = ($script:GatewayWarned.Count -gt 0)
    $script:GatewayWarned = @{}
    $backNote = ''
    if ($back.Count -gt 0) { $backNote = " Checks resume for: $($back -join ', ')." }
    Write-Log ("Back on the original network (router {0}).{1}{2}" -f $Gw, $backNote, (Get-ForgivenNote $Forgiven)) -ToFile
    # pairs with the "Different network" notification, so only after one was shown
    if ($wasWarned) {
        $balloonText = "This PC's router is $Gw again."
        if ($back.Count -gt 0) { $balloonText += " Checking $($back -join ', ') again." }
        Show-Balloon 'Back on the original network' $balloonText 'Info' -Always
    }
}


# ------------------------------------------------------------------ daily health line
# 10 minutes after PingWatch opens, then once a day: how much memory and how many Windows
# handles PingWatch itself is using, in Events and PingWatch.log. Numbers that keep climbing
# day after day on a PC left running for weeks point to a leak worth reporting.
$script:RunClock   = [System.Diagnostics.Stopwatch]::StartNew()
$script:HealthAt   = [DateTime]::Now.AddMinutes(10)
$script:HealthBase = $null

function Get-GuiCount([uint32]$Kind) {
    if (-not $script:NativeType) { return -1 }
    try {
        $self = [System.Diagnostics.Process]::GetCurrentProcess()
        try { return [int]$script:NativeType.GetMethod('GetGuiResources').Invoke($null, @($self.Handle, $Kind)) }
        finally { $self.Dispose() }
    } catch { return -1 }
}

function Step-Health([DateTime]$Now) {
    if ($Now -lt $script:HealthAt) { return }
    $script:HealthAt = $Now.AddHours(24)
    $self = [System.Diagnostics.Process]::GetCurrentProcess()
    try {
        $cur = @{
            Mem     = [int][Math]::Round($self.PrivateMemorySize64 / 1MB)
            Handles = [int]$self.HandleCount
            Gdi     = Get-GuiCount 0       # GR_GDIOBJECTS
            User    = Get-GuiCount 1       # GR_USEROBJECTS
        }
    } finally { $self.Dispose() }
    $text = 'memory {0} MB, handles {1}' -f $cur.Mem, $cur.Handles
    if ($cur.Gdi -ge 0) { $text += ', GDI objects {0}, USER objects {1}' -f $cur.Gdi, $cur.User }
    $growth = ''
    if ($script:HealthBase) {
        $b = $script:HealthBase
        $growth = ' (since the first check: memory {0:+0;-0;0} MB, handles {1:+0;-0;0}' -f ($cur.Mem - $b.Mem), ($cur.Handles - $b.Handles)
        if ($cur.Gdi -ge 0 -and $b.Gdi -ge 0) { $growth += ', GDI {0:+0;-0;0}, USER {1:+0;-0;0}' -f ($cur.Gdi - $b.Gdi), ($cur.User - $b.User) }
        $growth += ')'
    } else {
        $script:HealthBase = $cur
    }
    # Windows' default limit is 10,000 GDI and 10,000 USER objects per process
    $warn = ''
    if ($cur.Mem -gt 1024 -or $cur.Handles -gt 10000 -or $cur.Gdi -gt 5000 -or $cur.User -gt 5000) {
        $warn = 'WARNING - much higher than normal. Restarting PingWatch frees it; please keep PingWatch.log. '
    }
    Write-Log ("{0}Health check: PingWatch open {1}; {2}{3}" -f $warn, (Format-Span $script:RunClock.Elapsed.TotalSeconds), $text, $growth) -ToFile
}

# ------------------------------------------------------------------ Wi-Fi signal
# While watching on Wi-Fi: every 10 s the signal strength (and, when Windows allows it, the
# network name, access point and channel) goes to history\PingWatch-wifi-yyyy-MM-dd.csv, shows
# beside the traffic readout, and is noted when an outage starts. Changes of network, access
# point or channel go to Events. PCs without Wi-Fi skip all of this.
$script:WifiType        = $null
$script:WifiAt          = [DateTime]::MinValue
$script:Wifi            = $null        # latest reading while connected, else $null
$script:WifiLast        = $null        # last reading while connected, kept after a drop
$script:WifiLastAt      = [DateTime]::MinValue
$script:WifiRecent      = New-Object System.Collections.ArrayList     # about a minute of readings
$script:WifiOff         = $false       # this PC has no Wi-Fi (or its helper isn't available)
$script:WifiHiddenNoted = $false
$script:WifiText        = ''
$TrafficTip = "This PC's own traffic over the last couple of seconds (other devices on the network are not included)"
$WifiHelperSource = @'
using System;
using System.Runtime.InteropServices;

// ------------------------------------------------------------------ Wi-Fi signal
// Reads the connected Wi-Fi interface through the Native Wifi API (wlanapi.dll).
// Since Windows 11 24H2, wlan_intf_opcode_current_connection (network name, access point,
// signal quality) returns ERROR_ACCESS_DENIED unless Location is allowed; the signal in dBm
// (wlan_intf_opcode_rssi) and the channel are read separately.
public sealed class PingWatchWifiInfo
{
    public bool Connected;
    public bool NameHidden;      // Windows withheld the network name and access point
    public string Ssid = "";
    public string Bssid = "";
    public int Quality = -1;     // 0-100, -1 = unknown
    public int Rssi = 0;         // dBm (negative), 0 = unknown
    public int Channel = 0;      // 0 = unknown
    public string Adapter = "";
}

public static class PingWatchWifi
{
    [DllImport("wlanapi.dll")] private static extern int WlanOpenHandle(uint clientVersion, IntPtr reserved, out uint negotiatedVersion, out IntPtr clientHandle);
    [DllImport("wlanapi.dll")] private static extern int WlanEnumInterfaces(IntPtr clientHandle, IntPtr reserved, out IntPtr interfaceList);
    [DllImport("wlanapi.dll")] private static extern int WlanQueryInterface(IntPtr clientHandle, ref Guid interfaceGuid, int opCode, IntPtr reserved, out int dataSize, out IntPtr data, IntPtr opcodeValueType);
    [DllImport("wlanapi.dll")] private static extern void WlanFreeMemory(IntPtr memory);

    private const int OpCurrentConnection = 7;          // wlan_intf_opcode_current_connection
    private const int OpChannelNumber     = 8;          // wlan_intf_opcode_channel_number
    private const int OpRssi              = 0x10000102; // wlan_intf_opcode_rssi (msm_start + 2)
    private const int ErrorAccessDenied   = 5;
    private const int InterfaceInfoSize   = 532;        // GUID + WCHAR[256] + state
    private static IntPtr handle = IntPtr.Zero;
    private static bool unavailable;

    // null = this PC has no Wi-Fi (or the WLAN service isn't running);
    // Connected = false = Wi-Fi present but not connected
    public static PingWatchWifiInfo Read()
    {
        if (unavailable) return null;
        try
        {
            if (handle == IntPtr.Zero)
            {
                uint negotiated;
                IntPtr h;
                if (WlanOpenHandle(2, IntPtr.Zero, out negotiated, out h) != 0) { unavailable = true; return null; }
                handle = h;
            }
        }
        catch (DllNotFoundException) { unavailable = true; return null; }
        catch (EntryPointNotFoundException) { unavailable = true; return null; }

        IntPtr list;
        if (WlanEnumInterfaces(handle, IntPtr.Zero, out list) != 0 || list == IntPtr.Zero) return new PingWatchWifiInfo();
        try
        {
            int count = Marshal.ReadInt32(list, 0);
            for (int i = 0; i < count; i++)
            {
                IntPtr item = new IntPtr(list.ToInt64() + 8 + (long)i * InterfaceInfoSize);
                if (Marshal.ReadInt32(item, 16 + 512) != 1) continue;     // wlan_interface_state_connected
                byte[] g = new byte[16];
                Marshal.Copy(item, g, 0, 16);
                Guid guid = new Guid(g);
                PingWatchWifiInfo info = new PingWatchWifiInfo();
                info.Connected = true;
                info.Adapter = Marshal.PtrToStringUni(new IntPtr(item.ToInt64() + 16)) ?? "";
                int size;
                IntPtr data;
                int rc = WlanQueryInterface(handle, ref guid, OpCurrentConnection, IntPtr.Zero, out size, out data, IntPtr.Zero);
                if (rc == 0 && data != IntPtr.Zero)
                {
                    try
                    {
                        // WLAN_CONNECTION_ATTRIBUTES: state, mode, WCHAR[256] profile, then
                        // WLAN_ASSOCIATION_ATTRIBUTES at 520: SSID length + 32 bytes, BSS type,
                        // BSSID (6 bytes, padded), PHY type, PHY index, signal quality at 576
                        int ssidLen = Math.Max(0, Math.Min(32, Marshal.ReadInt32(data, 520)));
                        byte[] ssid = new byte[ssidLen];
                        Marshal.Copy(new IntPtr(data.ToInt64() + 524), ssid, 0, ssidLen);
                        info.Ssid = System.Text.Encoding.UTF8.GetString(ssid);
                        byte[] mac = new byte[6];
                        Marshal.Copy(new IntPtr(data.ToInt64() + 560), mac, 0, 6);
                        info.Bssid = BitConverter.ToString(mac).Replace('-', ':').ToLowerInvariant();
                        info.Quality = Marshal.ReadInt32(data, 576);
                    }
                    finally { WlanFreeMemory(data); }
                }
                else if (rc == ErrorAccessDenied) { info.NameHidden = true; }

                rc = WlanQueryInterface(handle, ref guid, OpRssi, IntPtr.Zero, out size, out data, IntPtr.Zero);
                if (rc == 0 && data != IntPtr.Zero) { try { if (size >= 4) info.Rssi = Marshal.ReadInt32(data, 0); } finally { WlanFreeMemory(data); } }
                rc = WlanQueryInterface(handle, ref guid, OpChannelNumber, IntPtr.Zero, out size, out data, IntPtr.Zero);
                if (rc == 0 && data != IntPtr.Zero) { try { if (size >= 4) info.Channel = Marshal.ReadInt32(data, 0); } finally { WlanFreeMemory(data); } }

                if (info.Rssi > 0 || info.Rssi < -120) info.Rssi = 0;
                if (info.Quality > 100) info.Quality = -1;
                // signal quality 0 = -100 dBm and 100 = -50 dBm, linear in between
                if (info.Quality < 0 && info.Rssi < 0) info.Quality = Math.Max(0, Math.Min(100, 2 * (info.Rssi + 100)));
                return info;
            }
        }
        finally { WlanFreeMemory(list); }
        return new PingWatchWifiInfo();
    }
}

'@

# "network Home, signal 82% (-59 dBm), channel 36, access point aa:bb:cc:dd:ee:ff"
function Get-WifiDescription($W) {
    $parts = New-Object System.Collections.Generic.List[string]
    if ($W.Ssid) { $parts.Add("network $($W.Ssid)") }
    elseif ($W.NameHidden) { $parts.Add('network name hidden by Windows (Location is off)') }
    $sig = ''
    if ($W.Quality -ge 0) { $sig = "signal $($W.Quality)%" }
    if ($W.Rssi -lt 0) { if ($sig) { $sig += " ($($W.Rssi) dBm)" } else { $sig = "signal $($W.Rssi) dBm" } }
    if ($sig) { $parts.Add($sig) }
    if ($W.Channel -gt 0) { $parts.Add("channel $($W.Channel)") }
    if ($W.Bssid) { $parts.Add("access point $($W.Bssid)") }
    return ($parts -join ', ')
}

function Write-WifiLine([DateTime]$Now, $W) {
    try {
        if (-not (Test-Path -LiteralPath $HistoryDir)) { [void](New-Item -ItemType Directory -Path $HistoryDir) }
        $path = Join-Path $HistoryDir ('PingWatch-wifi-{0:yyyy-MM-dd}.csv' -f $Now)
        $text = ''
        if (-not (Test-Path -LiteralPath $path)) { $text = "Time,Network,SignalPercent,SignalDbm,Channel,AccessPoint`r`n" }
        elseif (-not (Test-EndsWithNewline $path)) { $text = "`r`n" }
        $q = ''; if ($W.Quality -ge 0) { $q = [string]$W.Quality }
        $r = ''; if ($W.Rssi -lt 0) { $r = [string]$W.Rssi }
        $c = ''; if ($W.Channel -gt 0) { $c = [string]$W.Channel }
        $text += ('{0:yyyy-MM-dd HH:mm:ss},{1},{2},{3},{4},{5}' -f $Now, (ConvertTo-CsvField $W.Ssid), $q, $r, $c, $W.Bssid) + "`r`n"
        [System.IO.File]::AppendAllText($path, $text, (New-Object System.Text.UTF8Encoding($false)))
    } catch { }
}

function Step-Wifi([DateTime]$Now) {
    if ($script:WifiOff -or ($Now - $script:WifiAt).TotalSeconds -lt 10) { return }
    $script:WifiAt = $Now
    if (-not $script:WifiType) {
        # PCs without a Wi-Fi adapter (the registers) never load the Wi-Fi reader
        $hasWifi = $false
        try {
            foreach ($nic in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
                if ($nic.NetworkInterfaceType -eq [System.Net.NetworkInformation.NetworkInterfaceType]::Wireless80211) { $hasWifi = $true; break }
            }
        } catch { }
        if (-not $hasWifi) { $script:WifiOff = $true; return }
        try {
            if (-not ('PingWatchWifi' -as [type])) { Add-Type -TypeDefinition $WifiHelperSource -Language CSharp -IgnoreWarnings -ErrorAction Stop }
            $script:WifiType = 'PingWatchWifi' -as [type]
        } catch {
            Write-Log "Wi-Fi signal recording is off (its helper couldn't load: $($_.Exception.Message))" -ToFile
        }
        if (-not $script:WifiType) { $script:WifiOff = $true; return }
    }
    $w = $null
    try { $w = $script:WifiType::Read() } catch { $w = $null }
    if ($null -eq $w) { $script:WifiOff = $true; $script:Wifi = $null; $script:WifiText = ''; return }
    if (-not $w.Connected) {
        if ($script:Wifi) { Write-Log 'Wi-Fi disconnected' -ToFile }
        $script:Wifi = $null
        $script:WifiText = ''
        $script:WifiTip = ''
        $script:DataTipAt = [DateTime]::MinValue
        return
    }
    $old = $script:Wifi
    $script:Wifi = $w
    $script:WifiLast = $w
    $script:WifiLastAt = $Now
    [void]$script:WifiRecent.Add(@{ T = $Now; Q = $w.Quality })
    while ($script:WifiRecent.Count -gt 0 -and ($Now - $script:WifiRecent[0].T).TotalSeconds -gt 65) { $script:WifiRecent.RemoveAt(0) }

    if (-not $old) { Write-Log ("Wi-Fi: {0}" -f (Get-WifiDescription $w)) -ToFile }
    elseif ($w.Ssid -ne $old.Ssid) { Write-Log ("Wi-Fi network changed: {0}" -f (Get-WifiDescription $w)) -ToFile }
    elseif ($w.Bssid -and $old.Bssid -and $w.Bssid -ne $old.Bssid) { Write-Log ("Wi-Fi moved to another access point: {0}" -f (Get-WifiDescription $w)) -ToFile }
    elseif ($w.Channel -gt 0 -and $old.Channel -gt 0 -and $w.Channel -ne $old.Channel) { Write-Log ("Wi-Fi channel changed from {0} to {1}: {2}" -f $old.Channel, $w.Channel, (Get-WifiDescription $w)) -ToFile }
    if ($w.NameHidden -and -not $script:WifiHiddenNoted) {
        $script:WifiHiddenNoted = $true
        Write-Log 'Wi-Fi: the signal is recorded, but Windows hides the network name and access point from apps while Location is off (Settings > Privacy & security > Location, including "Let desktop apps access your location").' -ToFile
    }
    Write-WifiLine $Now $w
    if ($w.Quality -ge 0) { $script:WifiText = "Wi-Fi $($w.Quality)%" } else { $script:WifiText = 'Wi-Fi' }
    $script:WifiTip = "Wi-Fi: " + (Get-WifiDescription $w) + "`r`nWi-Fi color: green 60% or more, amber 40-59%, red under 40% (signal barely reaching)"
    $script:DataTipAt = [DateTime]::MinValue
}

# added to the OUTAGE line: what the Wi-Fi signal was doing when it started
function Get-WifiOutageNote {
    if ($script:Wifi) {
        $note = " [Wi-Fi signal $($script:Wifi.Quality)%"
        $min = 101
        foreach ($s in $script:WifiRecent) { if ($s.Q -ge 0 -and $s.Q -lt $min) { $min = $s.Q } }
        if ($min -le 100 -and $min -lt $script:Wifi.Quality) { $note += ", weakest in the last minute $min%" }
        if ($script:Wifi.Quality -ge 0 -and $script:Wifi.Quality -lt 40) { $note += ' - weak' }
        return $note + ']'
    }
    if ($script:WifiLast -and ([DateTime]::Now - $script:WifiLastAt).TotalSeconds -lt 60) {
        return " [Wi-Fi had disconnected; signal before that $($script:WifiLast.Quality)%]"
    }
    return ''
}

function Reset-Wifi {
    $script:Wifi = $null
    $script:WifiLast = $null
    $script:WifiText = ''
    $script:WifiAt = [DateTime]::MinValue
    $script:WifiRecent.Clear()
    $script:WifiTip = ''
    $script:DataTipAt = [DateTime]::MinValue
}

# ------------------------------------------------------------------ events file trim
# The events file (outages, downs, spikes) is read in full at every start and for every ISP
# report, so once a day anything older than about 13 months is removed. That still covers the
# outage box, the 30-day and 365-day periods and the monthly reports.
$EventsKeepDays = 400
$script:EventsTrimAt = [DateTime]::Now.AddMinutes(2)
function Step-EventsTrim([DateTime]$Now) {
    if ($Now -lt $script:EventsTrimAt) { return }
    $script:EventsTrimAt = $Now.AddHours(24)
    if (-not (Test-Path -LiteralPath $EventsPath)) { return }
    $cutoff = $Now.Date.AddDays(0 - $EventsKeepDays).ToString('yyyy-MM-dd')
    $lines = [System.IO.File]::ReadAllLines($EventsPath)
    if ($lines.Count -lt 2) { return }
    $keep = New-Object System.Collections.Generic.List[string]
    $first = 0
    if ($lines[0] -like 'Time,*') { $keep.Add($lines[0]); $first = 1 }      # the header stays
    $dropping = $false
    $removed = 0
    for ($i = $first; $i -lt $lines.Count; $i++) {
        $ln = $lines[$i]
        # a record starts with its date; a line that doesn't continues the record above it
        if ($ln -match '^(\d{4}-\d{2}-\d{2}) ') { $dropping = ($Matches[1] -lt $cutoff) }
        if ($dropping) { $removed++ } else { $keep.Add($ln) }
    }
    if ($removed -eq 0) { return }
    Write-TextFileSafely $EventsPath (($keep -join "`r`n") + "`r`n")
    Write-Log ("Events file trimmed: {0} line(s) older than {1} days removed" -f $removed, $EventsKeepDays) -ToFile
}

# ------------------------------------------------------------------ monthly report
# Early on the 1st of each month (or the next time PingWatch runs), last month's report is
# saved to the reports folder: outages, where the breaks were, and a summary by target.
$ReportDir = Join-Path $AppDir 'reports'
$script:ReportCheckAt   = [DateTime]::Now.AddSeconds(30)
$script:ReportDoneMonth = ''

function Step-MonthlyReport([DateTime]$Now) {
    if ($Now -lt $script:ReportCheckAt) { return }
    $script:ReportCheckAt = $Now.AddHours(1)
    $thisMonth = New-Object DateTime($Now.Year, $Now.Month, 1)
    $prev = $thisMonth.AddMonths(-1)
    $tag = $prev.ToString('yyyy-MM')
    if ($script:ReportDoneMonth -eq $tag) { return }
    $script:ReportDoneMonth = $tag
    $path = Join-Path $ReportDir "PingWatch-report-$tag.txt"
    if (Test-Path -LiteralPath $path) { return }
    $fromKey = $prev.ToString('yyyy-MM-dd')
    $toKey = $thisMonth.AddDays(-1).ToString('yyyy-MM-dd')
    $has = $false
    foreach ($k in @($script:Daily.Keys)) { if ($k -ge $fromKey -and $k -le $toKey) { $has = $true; break } }
    if (-not $has) { return }                      # PingWatch didn't run last month
    try {
        if (-not (Test-Path -LiteralPath $ReportDir)) { [void](New-Item -ItemType Directory -Path $ReportDir) }
        Save-Daily
        New-IspReport -Days 0 -PeriodFrom $prev -PeriodTo $thisMonth -FromKey $fromKey -ToKey $toKey -SaveTo $path
        Write-Log ("Monthly report for {0} saved: {1}" -f $prev.ToString('MMMM yyyy', [Globalization.CultureInfo]::InvariantCulture), $path) -ToFile
    } catch { Write-CrashLog $_ 'monthly report' }
}

function Open-ReportsFolder {
    try {
        if (-not (Test-Path -LiteralPath $ReportDir)) { [void](New-Item -ItemType Directory -Path $ReportDir) }
        Invoke-Item -LiteralPath $ReportDir
    } catch { Write-Log "Couldn't open the reports folder: $($_.Exception.Message)" }
}

# ------------------------------------------------------------------ export / import settings
# Export writes the targets and settings to a file; Import on another PC loads them (after
# a confirmation) and restarts PingWatch. History, the log and Start with Windows stay as
# they are on each PC.
$script:RestartAfterExit = $false

function Export-SettingsFile {
    Save-FormSettings
    $sfd = New-Object System.Windows.Forms.SaveFileDialog
    $sfd.Filter = 'PingWatch settings (*.json)|*.json|All files (*.*)|*.*'
    $sfd.FileName = 'PingWatch-settings.json'
    $sfd.InitialDirectory = $AppDir
    if ($sfd.ShowDialog($form) -ne [System.Windows.Forms.DialogResult]::OK) { return }
    try {
        $out = [ordered]@{ PingWatchSettings = 1; ExportedBy = "PingWatch $AppVersion"; ExportedAt = (Get-Date).ToString('yyyy-MM-dd HH:mm') }
        foreach ($k in $Settings.Keys) { $out[$k] = $Settings[$k] }
        $out['Targets'] = [string[]]@($Settings['Targets'] | ForEach-Object { [string]$_ })
        $out['Names']   = [string[]]@($Settings['Names'] | ForEach-Object { [string]$_ })
        $out['Enabled'] = [bool[]]@($Settings['Enabled'] | ForEach-Object { [bool]$_ })
        [System.IO.File]::WriteAllText($sfd.FileName, ($out | ConvertTo-Json), (New-Object System.Text.UTF8Encoding($false)))
        Write-Log "Settings exported to $($sfd.FileName)" -ToFile
    } catch {
        [void][System.Windows.Forms.MessageBox]::Show($form, "Couldn't save the settings file: $($_.Exception.Message)", 'PingWatch')
    }
}

function Import-SettingsFile {
    if ($script:Running) {
        [void][System.Windows.Forms.MessageBox]::Show($form, 'Stop watching first (click the bar), then import the settings.', 'PingWatch - Import Settings')
        return
    }
    $ofd = New-Object System.Windows.Forms.OpenFileDialog
    $ofd.Filter = 'PingWatch settings (*.json)|*.json|All files (*.*)|*.*'
    $ofd.InitialDirectory = $AppDir
    if ($ofd.ShowDialog($form) -ne [System.Windows.Forms.DialogResult]::OK) { return }
    $data = $null
    try { $data = Get-Content -LiteralPath $ofd.FileName -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop } catch { }
    $names = @()
    if ($data) { $names = @($data.PSObject.Properties.Name) }
    if ($names -notcontains 'Targets') {
        [void][System.Windows.Forms.MessageBox]::Show($form, "That file doesn't look like PingWatch settings, so nothing was changed.", 'PingWatch - Import Settings',
            [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Warning)
        return
    }
    $tList = New-Object System.Collections.Generic.List[string]
    $tg = @($data.Targets); $nm = @($data.Names)
    $cnt = $MaxTargets
    if ($names -contains 'Count') { try { $cnt = [Math]::Min($MaxTargets, [int]$data.Count) } catch { } }
    for ($i = 0; $i -lt [Math]::Min($tg.Count, $cnt); $i++) {
        if (-not [string]$tg[$i]) { continue }
        if ($i -lt $nm.Count -and [string]$nm[$i]) { $tList.Add(('  {0}. {1} - {2}' -f ($i + 1), $nm[$i], $tg[$i])) }
        else { $tList.Add(('  {0}. {1}' -f ($i + 1), $tg[$i])) }
    }
    if ($tList.Count -eq 0) { $tList.Add('  (none)') }
    $msg = "Replace this PC's targets and settings with the ones in this file?`r`n`r`n$($ofd.FileName)`r`n`r`nTargets in the file:`r`n" + ($tList -join "`r`n") +
        "`r`n`r`nHistory, the log and Start with Windows are not changed. The current settings are kept as PingWatch.settings.before-import.json.`r`n`r`nPingWatch restarts to load them."
    $ans = [System.Windows.Forms.MessageBox]::Show($form, $msg, 'PingWatch - Import Settings',
        [System.Windows.Forms.MessageBoxButtons]::YesNo, [System.Windows.Forms.MessageBoxIcon]::Question, [System.Windows.Forms.MessageBoxDefaultButton]::Button2)
    if ($ans -ne [System.Windows.Forms.DialogResult]::Yes) { return }

    Save-FormSettings
    $out = [ordered]@{}
    foreach ($k in $Settings.Keys) { if ($names -contains $k) { $out[$k] = $data.$k } else { $out[$k] = $Settings[$k] } }
    try {
        if (Test-Path -LiteralPath $SettingsPath) { Copy-Item -LiteralPath $SettingsPath -Destination (Join-Path $AppDir 'PingWatch.settings.before-import.json') -Force }
        Write-TextFileSafely $SettingsPath ($out | ConvertTo-Json)
    } catch {
        [void][System.Windows.Forms.MessageBox]::Show($form, "Couldn't write the settings: $($_.Exception.Message)", 'PingWatch - Import Settings')
        return
    }
    $script:SaveSettings = $false          # nothing else in this run may overwrite them
    Write-Log "Settings imported from $($ofd.FileName); restarting PingWatch to load them" -ToFile
    if ($ScriptPath) { $script:RestartAfterExit = $true }
    else { [void][System.Windows.Forms.MessageBox]::Show($form, 'Start PingWatch again to load the imported settings.', 'PingWatch - Import Settings') }
    $script:ReallyExit = $true
    $form.Close()
}

# Runs on the UI thread every 200 ms.
function Invoke-Tick {
    if (-not $script:Running) { return }
    $now = [DateTime]::Now
    Invoke-PendingChime

    # time accounting for the daily totals (a long gap, e.g. sleep, is not counted)
    $delta = ($now - $script:LastTick).TotalSeconds
    $script:LastTick = $now
    if ($delta -gt 0 -and $delta -lt 10) {
        foreach ($r in $Rows) {
            if ($r.State -eq 'Off') { continue }
            $day = Get-DayStats $r $now
            $day.ActiveSec += $delta
            if ($r.State -eq 'Down') { $day.DownSec += $delta }
        }
    }
    if ($now -ge $script:NextDailySave) { Save-Daily }
    if ($now -ge $script:GatewayCheckAt) { Test-NetworkChange $now }
    Step-VpnWatch $now
    Step-AdapterWatch $now
    Step-StaleHopCheck $now
    Invoke-HistoryFlush $now
    Step-Wifi $now
    Step-HijackCheck
    foreach ($r in $Rows) { if ($r.Trace) { Step-Trace $r } }
    Update-Incident $now
    Invoke-SpikeFlush $now
    Step-LoadEpisode $now

    # repeat the alarm while any target is down and sound isn't muted
    if ($script:RepeatSec -gt 0 -and $now -ge $script:NextAlarmAt) {
        if (Test-AlarmActive) {
            Invoke-Chime 'Down' -Repeat
            $script:NextAlarmAt = $now.AddSeconds($script:RepeatSec)
        } else {
            $script:NextAlarmAt = [DateTime]::MaxValue
        }
    }

    foreach ($r in $Rows) {
        if ($r.State -ne 'Off') { Step-Row $r $now }
    }
    # results that came in this tick: redo the status bar once for all of them
    if ($script:OverallDirty) { $script:OverallDirty = $false; Update-Overall }
    Invoke-PlotRedraw $now
}

# ------------------------------------------------------------------ saved history
# Every finished check is appended to history\PingWatch-yyyy-MM-dd.csv (one file per day,
# deleted after "Keep History (days)"). Per-day totals for each target are kept in
# history\PingWatch-daily.json (about a year of them) for the longer summary periods.
$script:HistWriter    = $null
$script:HistDay       = ''
$script:Daily         = @{}
$script:NextDailySave = [DateTime]::MinValue
$script:LastTick      = [DateTime]::Now

function ConvertTo-CsvField([string]$Value) {
    if ($Value -match '[",\r\n]') { return '"' + $Value.Replace('"', '""') + '"' }
    return $Value
}

function Remove-OldHistory {
    try {
        $keep = [int]$numHistDays.Value
        $cutoff = [DateTime]::Today.AddDays(-($keep - 1))
        foreach ($f in @(Get-ChildItem -LiteralPath $HistoryDir -Filter 'PingWatch-*.csv' -File -ErrorAction SilentlyContinue)) {
            if ($f.Name -match '^PingWatch-(?:wifi-)?(\d{4}-\d{2}-\d{2})\.csv$') {
                $d = [DateTime]::ParseExact($Matches[1], 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
                if ($d -lt $cutoff) { Remove-Item -LiteralPath $f.FullName -Force -ErrorAction SilentlyContinue }
            }
        }
    } catch { }
}

# false if the file's last byte isn't a line break (its last line was cut short)
function Test-EndsWithNewline([string]$Path) {
    try {
        $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        try {
            if ($fs.Length -eq 0) { return $true }
            [void]$fs.Seek(-1, [System.IO.SeekOrigin]::End)
            return ($fs.ReadByte() -eq 10)
        } finally { $fs.Dispose() }
    } catch { return $true }
}

function Open-HistoryWriter([string]$Day) {
    if ($script:HistWriter) { try { $script:HistWriter.Dispose() } catch { } ; $script:HistWriter = $null }
    if (-not (Test-Path -LiteralPath $HistoryDir)) { New-Item -ItemType Directory -Path $HistoryDir | Out-Null }
    $path = Join-Path $HistoryDir ("PingWatch-$Day.csv")
    $isNew = -not (Test-Path -LiteralPath $path)
    $cutShort = (-not $isNew) -and -not (Test-EndsWithNewline $path)
    $script:HistWriter = New-Object System.IO.StreamWriter($path, $true, (New-Object System.Text.UTF8Encoding($false)))
    $script:HistWriter.AutoFlush = $false      # flushed every 10 s by Invoke-HistoryFlush, not after every line
    if ($isNew) { $script:HistWriter.WriteLine('Time,Name,Target,Check,Result,LatencyMs,Load') }
    elseif ($cutShort) { $script:HistWriter.WriteLine() }      # last line was cut short (power outage): start a fresh one
    $script:HistDay = $Day
    Remove-OldHistory
}

# Load column: "busy" when this PC's own traffic was filling the line during the check
function Write-HistoryLine($Row, [DateTime]$When, [bool]$Ok, $Rtt, [bool]$Busy = $false) {
    try {
        $dayText = $When.ToString('yyyy-MM-dd')
        if (-not $script:HistWriter -or $dayText -ne $script:HistDay) { Open-HistoryWriter $dayText }
        $kindText = 'ping'
        if ($Row.Port -gt 0) { $kindText = 'tcp' }
        if ($Row.IsDns) { $kindText = 'dns' }
        $result = 'lost'; $lat = ''
        if ($Ok) { $result = 'ok'; $lat = [int]$Rtt }
        $loadText = ''
        if ($Busy) { $loadText = 'busy' }
        $script:HistWriter.WriteLine(('{0},{1},{2},{3},{4},{5},{6}' -f $When.ToString('yyyy-MM-dd HH:mm:ss.fff'),
            (ConvertTo-CsvField $Row.Label), (ConvertTo-CsvField $Row.Target), $kindText, $result, $lat, $loadText))
    } catch { }
}

# A lost check that turned out to be a network or VPN switch: a "gap" line with the same
# time is added, so the graph shows a gap there instead of a loss after a restart.
function Write-HistoryGap($Row, [DateTime]$When) {
    try {
        $dayText = $When.ToString('yyyy-MM-dd')
        if (-not $script:HistWriter -or $dayText -ne $script:HistDay) { Open-HistoryWriter $dayText }
        $script:HistWriter.WriteLine(('{0},{1},{2},,gap,,' -f $When.ToString('yyyy-MM-dd HH:mm:ss.fff'),
            (ConvertTo-CsvField $Row.Label), (ConvertTo-CsvField $Row.Target)))
    } catch { }
}

# writes buffered check lines to disk; at most every 10 s unless -Now
$script:HistFlushAt = [DateTime]::MinValue
function Invoke-HistoryFlush([DateTime]$When, [switch]$Now) {
    if (-not $script:HistWriter) { return }
    if (-not $Now -and ($When - $script:HistFlushAt).TotalSeconds -lt 10) { return }
    $script:HistFlushAt = $When
    try { $script:HistWriter.Flush() } catch { }
}

function Close-HistoryWriter {
    if ($script:HistWriter) { try { $script:HistWriter.Dispose() } catch { } }
    $script:HistWriter = $null
    $script:HistDay = ''
}

# last part of a file, even while it is open for writing; drops the first (partial) line
function Read-FileTail([string]$Path, [int]$Bytes) {
    $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
    try {
        $start = [Math]::Max([long]0, $fs.Length - $Bytes)
        [void]$fs.Seek($start, [System.IO.SeekOrigin]::Begin)
        $sr = New-Object System.IO.StreamReader($fs)
        $text = $sr.ReadToEnd()
    } finally { $fs.Dispose() }
    $lines = @($text -split "`r?`n")
    if ($start -gt 0 -and $lines.Count -gt 0) { $lines = @($lines | Select-Object -Skip 1) }
    return ,@($lines | Where-Object { $_ -and $_ -notlike 'Time,*' })
}

# On Start, put this target's most recent saved checks back into the graph, followed by
# a gap marker (NaN) so the line doesn't join across the restart.
$script:HistTailCache = @{}       # history file tails read once per Start, shared by all rows
function Restore-RecentHistory($Row) {
    if (-not $Row.Target) { return }
    try {
        $wantCount = 100
        $found = New-Object 'System.Collections.Generic.List[object]'
        foreach ($offset in 0, 1) {
            $path = Join-Path $HistoryDir ('PingWatch-{0:yyyy-MM-dd}.csv' -f [DateTime]::Today.AddDays(-$offset))
            if (-not (Test-Path -LiteralPath $path)) { continue }
            if (-not $script:HistTailCache.ContainsKey($path)) { $script:HistTailCache[$path] = Read-FileTail $path 400000 }
            $lines = $script:HistTailCache[$path]
            if ($lines.Count -eq 0) { continue }
            # only this target's lines go through the (slow) CSV reader
            $needle = ',' + (ConvertTo-CsvField $Row.Target) + ','
            $mine = New-Object 'System.Collections.Generic.List[string]'
            $mine.Add('Time,Name,Target,Check,Result,LatencyMs,Load')
            foreach ($ln in $lines) { if ($ln.IndexOf($needle, [System.StringComparison]::Ordinal) -ge 0) { $mine.Add($ln) } }
            if ($mine.Count -eq 1) { continue }
            $recs = @($mine | ConvertFrom-Csv | Where-Object { $_.Target -eq $Row.Target })
            $found.InsertRange(0, [object[]]$recs)
            if ($found.Count -ge $wantCount) { break }
        }
        # "gap" lines turn the lost check with the same time into a gap
        $gaps = @{}
        foreach ($rec in $found) { if ($rec.Result -eq 'gap') { $gaps[$rec.Time] = $true } }
        if ($gaps.Count -gt 0) {
            $kept = New-Object 'System.Collections.Generic.List[object]'
            foreach ($rec in $found) { if ($rec.Result -ne 'gap') { $kept.Add($rec) } }
            $found = $kept
        }
        if ($found.Count -eq 0) { return }
        $startAt = [Math]::Max(0, $found.Count - $wantCount)
        for ($j = $startAt; $j -lt $found.Count; $j++) {
            $rec = $found[$j]
            try {
                $when = [DateTime]::ParseExact($rec.Time, 'yyyy-MM-dd HH:mm:ss.fff', [Globalization.CultureInfo]::InvariantCulture)
                if ($rec.Result -eq 'ok') { $val = [int]$rec.LatencyMs }
                elseif ($gaps.ContainsKey($rec.Time)) { $val = [double]::NaN }
                else { $val = $null }
            } catch { continue }      # a damaged line: skip it
            $Row.History.Add($val)
            $Row.HistTime.Add($when)
            if ($rec.Load -eq 'busy') { [void]$Row.LoadTimes.Add($when.Ticks) }
        }
        $Row.History.Add([double]::NaN)
        $Row.HistTime.Add([DateTime]::Now)
    } catch { }
}

function ConvertTo-HashtableDeep($Obj) {
    if ($Obj -is [System.Management.Automation.PSCustomObject]) {
        $h = @{}
        foreach ($p in $Obj.PSObject.Properties) { $h[$p.Name] = ConvertTo-HashtableDeep $p.Value }
        return $h
    }
    return $Obj
}

function Import-Daily {
    $script:Daily = @{}
    if (-not (Test-Path -LiteralPath $DailyPath) -and -not (Test-Path -LiteralPath "$DailyPath.bak")) { return }
    try {
        $read = Read-JsonSafely $DailyPath
        if ($read.Data) {
            $loaded = ConvertTo-HashtableDeep $read.Data
            if ($loaded -is [hashtable]) { $script:Daily = $loaded }
        }
        if ($read.Damaged) {
            if ($read.FromBackup) { $script:DailyNote = 'The daily totals file was damaged, so its backup copy was loaded (up to 5 minutes may be missing).' }
            else { $script:DailyNote = 'The daily totals file was damaged and had no usable backup; Summary starts again from today. Every check is still in the daily CSV files.' }
        }
    } catch { }
}

# Saved every 5 minutes while watching, and on Stop and exit. A crash loses at most 5 minutes
# of these totals; every single check is in the day's CSV regardless.
function Save-Daily {
    $script:NextDailySave = [DateTime]::Now.AddSeconds(300)
    try {
        if (-not (Test-Path -LiteralPath $HistoryDir)) { New-Item -ItemType Directory -Path $HistoryDir | Out-Null }
        $cutoff = [DateTime]::Today.AddDays(-400).ToString('yyyy-MM-dd')
        foreach ($k in @($script:Daily.Keys)) { if ($k -lt $cutoff) { $script:Daily.Remove($k) } }
        Write-TextFileSafely $DailyPath ($script:Daily | ConvertTo-Json -Depth 6 -Compress)
    } catch { }
    Save-DataDaily
}

# this target's totals for the day $When falls on (created on first use)
$script:DayKeyDate = [DateTime]::MinValue
$script:DayKeyText = ''
function Get-DayStats($Row, [DateTime]$When) {
    if ($When.Date -ne $script:DayKeyDate) { $script:DayKeyDate = $When.Date; $script:DayKeyText = $When.ToString('yyyy-MM-dd') }
    $dayKey = $script:DayKeyText
    if (-not $script:Daily.ContainsKey($dayKey)) { $script:Daily[$dayKey] = @{} }
    $byTarget = $script:Daily[$dayKey]
    $key = $Row.Target
    if (-not $byTarget.ContainsKey($key)) {
        $byTarget[$key] = @{ Name = ''; Checks = 0; Lost = 0; RttSum = 0.0; RttCount = 0; RttMin = 0; RttMax = 0
                             JitSum = 0.0; JitCount = 0; Outages = 0; DownSec = 0.0; ActiveSec = 0.0; LongestDown = 0.0 }
    }
    $stats = $byTarget[$key]
    $stats.Name = $Row.Label
    if (-not $stats.ContainsKey('Hist') -or $null -eq $stats.Hist -or $stats.Hist.Count -ne $HistBuckets) { $stats.Hist = [int[]]::new($HistBuckets) }
    if (-not $stats.ContainsKey('Spikes')) { $stats.Spikes = 0 }
    return $stats
}

# ------------------------------------------------------------------ percentiles
# Each day's latencies are also counted into ranges (buckets) so the median and 95th
# percentile can be estimated for long periods without keeping every reply.
$HistBounds  = @(1, 2, 3, 4, 5, 6, 8, 10, 12, 15, 20, 25, 30, 40, 50, 60, 80, 100, 120, 150,
                 200, 250, 300, 400, 500, 600, 800, 1000, 1500, 2000, 3000, 5000)
$HistBuckets = $HistBounds.Count + 1

function Get-BucketIndex([int]$Ms) {
    for ($i = 0; $i -lt $HistBounds.Count; $i++) { if ($Ms -lt $HistBounds[$i]) { return $i } }
    return $HistBounds.Count
}

function Add-HistBucket($Day, [int]$Ms) {
    $hb = $Day.Hist
    $b = Get-BucketIndex $Ms
    $hb[$b] = [int]$hb[$b] + 1
}

# estimate a percentile (0..1) from bucket counts, interpolating inside the bucket
function Get-HistPercentile($Hist, [double]$P) {
    $total = 0
    foreach ($c in $Hist) { $total += [int]$c }
    if ($total -eq 0) { return $null }
    $want = $P * $total
    $cum = 0.0
    for ($i = 0; $i -lt @($Hist).Count; $i++) {
        $c = [int]$Hist[$i]
        if ($c -gt 0 -and ($cum + $c) -ge $want) {
            $lo = 0
            if ($i -gt 0) { $lo = $HistBounds[$i - 1] }
            if ($i -lt $HistBounds.Count) { $hi = $HistBounds[$i] } else { $hi = $lo * 2 }
            return $lo + ($want - $cum) / $c * ($hi - $lo)
        }
        $cum += $c
    }
    return $HistBounds[$HistBounds.Count - 1]
}

# nearest-rank percentile from a sorted list
function Get-ExactPercentile($Sorted, [double]$P) {
    if ($Sorted.Count -eq 0) { return $null }
    $idx = [int][Math]::Ceiling($P * $Sorted.Count) - 1
    $idx = [Math]::Max(0, [Math]::Min($Sorted.Count - 1, $idx))
    return $Sorted[$idx]
}

# this session's replies for a row (restored history from before Start is left out)
function Get-RowPercentiles($Row) {
    $vals = New-Object 'System.Collections.Generic.List[double]'
    for ($j = 0; $j -lt $Row.History.Count; $j++) {
        $v = $Row.History[$j]
        if ($null -eq $v -or ($v -is [double] -and [double]::IsNaN($v))) { continue }
        if ($Row.HistTime[$j] -lt $script:SessionStart) { continue }
        $vals.Add([double]$v)
    }
    if ($vals.Count -eq 0) { return $null }
    $vals.Sort()
    return @{ Med = (Get-ExactPercentile $vals 0.5); P95 = (Get-ExactPercentile $vals 0.95) }
}

# ------------------------------------------------------------------ incidents and spikes
# Events for the ISP report go to history\PingWatch-events.csv:
#   OUTAGE (Value = seconds; several targets, with where the break was)
#   DOWN   (Value = seconds; one target)
#   SPIKE  (Value = highest ms in the group)
$EventsPath = Join-Path $HistoryDir 'PingWatch-events.csv'
$script:Incident      = $null
$script:IncPendingKey = ''
$script:IncPendingAt  = [DateTime]::MinValue
$script:LastIncident  = $null     # @{ Start; End } of the last one closed, in case a VPN switch caused it
$script:SpikeGroup    = $null

function Write-EventRecord([DateTime]$When, [string]$Type, [double]$Value, [string]$Detail) {
    try {
        if (-not (Test-Path -LiteralPath $HistoryDir)) { New-Item -ItemType Directory -Path $HistoryDir | Out-Null }
        $text = ''
        if (-not (Test-Path -LiteralPath $EventsPath)) { $text = "Time,Type,Value,Detail`r`n" }
        elseif (-not (Test-EndsWithNewline $EventsPath)) { $text = "`r`n" }     # last line was cut short
        $text += ('{0},{1},{2},{3}' -f $When.ToString('yyyy-MM-dd HH:mm:ss'), $Type,
            ([Math]::Round($Value, 1)).ToString([Globalization.CultureInfo]::InvariantCulture),
            (ConvertTo-CsvField $Detail)) + "`r`n"
        [System.IO.File]::AppendAllText($EventsPath, $text, (New-Object System.Text.UTF8Encoding($false)))
    } catch { }
}

# Where does a problem start, given which active rows (in path order) are affected?
#   $AffIdx / $HealthyIdx: hashtables keyed by row Index.  $Mode: 'down' or 'spike'.
function Get-BreakText($Active, $AffIdx, $HealthyIdx, [string]$Mode) {
    $kPos = -1
    for ($i = 0; $i -lt $Active.Count; $i++) { if ($AffIdx.ContainsKey($Active[$i].Index)) { $kPos = $i; break } }
    if ($kPos -lt 0) { return $null }
    $k = $Active[$kPos]
    $affNames = @($Active | Where-Object { $AffIdx.ContainsKey($_.Index) } | ForEach-Object { $_.Display })
    $fineAfter = @()
    for ($i = $kPos + 1; $i -lt $Active.Count; $i++) { if ($HealthyIdx.ContainsKey($Active[$i].Index)) { $fineAfter += $Active[$i].Display } }
    $prev = $null
    for ($i = $kPos - 1; $i -ge 0; $i--) { if ($HealthyIdx.ContainsKey($Active[$i].Index)) { $prev = $Active[$i]; break } }
    if ($Mode -eq 'spike') { $noun = 'delay starts'; $stateWord = 'slow'; $okWord = 'is normal' }
    else { $noun = 'break'; $stateWord = 'down'; $okWord = 'still answers' }

    if ($fineAfter.Count -gt 0) {
        $which = 'that target'
        if ($affNames.Count -gt 1) { $which = 'those targets' }
        return @{ Key = "iso:$($k.Index)"
                  Text = ('only {0} {1} while {2} further along {3}, so it is {4}, not the connection' -f ($affNames -join ', '), $stateWord, $fineAfter[0], $okWord, $which) }
    }
    if ($prev)        { return @{ Key = "brk:$($k.Index)"; Text = ('{0} between {1} and {2}' -f $noun, $prev.Display, $k.Display) } }
    if ($kPos -eq 0)  { return @{ Key = "brk:$($k.Index)"; Text = ('{0} at the first step: this PC, its network connection, or {1}' -f $noun, $k.Display) } }
    return @{ Key = "brk:$($k.Index)"; Text = ('{0} at or before {1}' -f $noun, $k.Display) }
}

# how close to this PC a break is: a break at row 1 is worse than one further out, and a single
# target down on its own ("only X down") is the mildest
function Get-IncidentRank([string]$Key) {
    $n = 0
    [void][int]::TryParse(($Key -replace '^\w+:', ''), [ref]$n)
    if ($Key -like 'brk:*') { return $n }
    return 1000 + $n
}

# keeps the worst break of the incident and every target that was down during it, so the
# closing line (and the ISP report) don't describe only how it ended
function Update-IncidentWorst($Inc, $Cand, [string]$DownNames) {
    if (-not $Inc.WorstKey -or (Get-IncidentRank $Cand.Key) -lt (Get-IncidentRank $Inc.WorstKey)) {
        $Inc.WorstKey = $Cand.Key; $Inc.WorstText = $Cand.Text
    }
    if (-not $Inc.AllDown) { $Inc.AllDown = New-Object System.Collections.ArrayList }
    foreach ($nm in ($DownNames -split ', ')) { if ($nm -and -not $Inc.AllDown.Contains($nm)) { [void]$Inc.AllDown.Add($nm) } }
}

function Close-Incident([DateTime]$End, [string]$Why) {
    $inc = $script:Incident
    if (-not $inc) { return }
    # NarrowAt: when the worst break ended and only a smaller one was left. The worst break
    # is only given the time it really lasted
    $breakEnd = $End
    if ($inc.NarrowAt -and $inc.NarrowAt -lt $End) { $breakEnd = $inc.NarrowAt }
    $dur = $breakEnd - $inc.Start
    if ($dur.TotalSeconds -lt 0) { $dur = [TimeSpan]::Zero }
    $extra = ''
    if ($Why) { $extra = " ($Why)" }
    $text = $inc.Text
    $down = $inc.Down
    if ($inc.WorstText) { $text = $inc.WorstText }
    if ($inc.AllDown -and $inc.AllDown.Count -gt 0) {
        $down = (@($Rows | Where-Object { $inc.AllDown.Contains($_.Display) } | ForEach-Object { $_.Display })) -join ', '   # in list order
        if (-not $down) { $down = $inc.AllDown -join ', ' }
    }
    $endNote = ''
    if ($breakEnd -lt $End) { $endNote = '; then for {0}: {1}' -f (Format-Duration ($End - $breakEnd)), $inc.Text }
    Write-Log ("INCIDENT over after {0}{1} - {2} (down: {3}){4}" -f (Format-Duration $dur), $extra, $text, $down, $endNote) -ToFile
    Write-EventRecord $inc.Start 'OUTAGE' $dur.TotalSeconds ('{0} (down: {1})' -f $text, $down)
    $script:LastIncident = @{ Start = $inc.Start; End = $End }
    $script:Incident = $null
    $script:IncPendingKey = ''
}

# Called every tick. Works out where the break is from which rows are DOWN, but only acts
# once the picture has held for a full check round, so a row that is one check behind
# (still "missed 2 of 3") doesn't get the break put in the wrong place.
# opens an incident and notes it in Events
function Open-Incident([DateTime]$Start, $Cand, [string]$DownNames) {
    $script:Incident = @{ Start = $Start; Key = $Cand.Key; Text = $Cand.Text; Down = $DownNames; WorstKey = ''; WorstText = ''; AllDown = $null; NarrowAt = $null }
    $script:IncPendingKey = $Cand.Key
    Update-IncidentWorst $script:Incident $Cand $DownNames
    Write-Log ("INCIDENT - {0} (down: {1}, since {2:HH:mm:ss}){3}" -f $Cand.Text, $DownNames, $Start, (Get-TrafficNote $Start.AddSeconds(-2))) -ToFile
}

# A big break that shrinks to a smaller one (or a small one that grows) for more than
# $IncSplitSec seconds becomes two incidents, so neither gets the other's time. Shorter
# changes, such as rows going down or coming back one after another, stay one incident.
$IncSplitSec = 30
function Update-Incident([DateTime]$Now) {
    if (-not $chkPathOrder.Checked) {
        if ($script:Incident) { Close-Incident $Now 'path order turned off' }
        return
    }
    # quick exit for the usual case: nothing down, nothing open, nothing pending
    if (-not $script:Incident -and $script:IncPendingKey -eq '') {
        $anyDown = $false
        foreach ($r in $Rows) { if ($r.State -eq 'Down') { $anyDown = $true; break } }
        if (-not $anyDown) { return }
    }
    $active = @($Rows | Where-Object { $_.State -ne 'Off' -and -not $_.IsDns -and -not (Test-OffPath $_) })
    $downIdx = @{}; $healthyIdx = @{}
    foreach ($r in $active) {
        if ($r.State -eq 'Down') { $downIdx[$r.Index] = $true }
        elseif ($r.State -eq 'Up' -and $r.ConsecFail -eq 0) { $healthyIdx[$r.Index] = $true }
    }
    $cand = $null
    if ($downIdx.Count -gt 0) { $cand = Get-BreakText $active $downIdx $healthyIdx 'down' }
    $candKey = ''
    if ($cand) { $candKey = $cand.Key }
    $downNames = (@($active | Where-Object { $downIdx.ContainsKey($_.Index) } | ForEach-Object { $_.Display })) -join ', '
    $curKey = ''
    if ($script:Incident) { $curKey = $script:Incident.Key }

    if ($candKey -eq $curKey) {
        $script:IncPendingKey = $candKey
        if ($script:Incident -and $downNames) {
            $script:Incident.Down = $downNames                                   # more rows may have joined
            Update-IncidentWorst $script:Incident $cand $downNames
            $narrowAt = $script:Incident.NarrowAt
            if ($narrowAt -and ($Now - $narrowAt).TotalSeconds -ge $IncSplitSec) {
                Close-Incident $narrowAt ''
                Open-Incident $narrowAt $cand $downNames
            }
        }
        return
    }
    if ($candKey -ne $script:IncPendingKey) { $script:IncPendingKey = $candKey; $script:IncPendingAt = $Now; return }
    $settle = [Math]::Min(10, $script:IntervalSec + 1)
    if (($Now - $script:IncPendingAt).TotalSeconds -lt $settle) { return }

    if (-not $cand) { Close-Incident $script:IncPendingAt ''; return }
    if ($script:Incident) {
        $inc = $script:Incident
        $rank = Get-IncidentRank $cand.Key
        $worst = Get-IncidentRank $inc.WorstKey
        if ($rank -lt $worst -and ($script:IncPendingAt - $inc.Start).TotalSeconds -ge $IncSplitSec) {
            # a small break has been going on for a while and now a bigger one starts
            $was = @($inc.Down -split ', ')
            $start = $script:IncPendingAt
            foreach ($r in $active) { if ($r.State -eq 'Down' -and $was -notcontains $r.Display -and $r.DownSince -lt $start) { $start = $r.DownSince } }
            if ($start -lt $inc.Start) { $start = $inc.Start }
            Close-Incident $start ''
            Open-Incident $start $cand $downNames
            return
        }
        if ($rank -gt $worst) { if (-not $inc.NarrowAt) { $inc.NarrowAt = $script:IncPendingAt } }
        else { $inc.NarrowAt = $null }
        $inc.Key = $cand.Key
        $inc.Text = $cand.Text
        $inc.Down = $downNames
        Update-IncidentWorst $inc $cand $downNames
        Write-Log ("INCIDENT update - {0} (down: {1})" -f $cand.Text, $downNames) -ToFile
    } else {
        $start = $Now
        foreach ($r in $active) { if ($r.State -eq 'Down' -and $r.DownSince -lt $start) { $start = $r.DownSince } }
        Open-Incident $start $cand $downNames
    }
}

function Add-SpikeToGroup($Row, [int]$Ms, [DateTime]$Now) {
    if (-not $script:SpikeGroup) { $script:SpikeGroup = @{ Start = $Now; Rows = @{}; Max = 0 } }
    $script:SpikeGroup.Rows[$Row.Index] = $Ms
    if ($Ms -gt $script:SpikeGroup.Max) { $script:SpikeGroup.Max = $Ms }
}

# Spikes from one round of checks are logged together, once the round is over.
function Invoke-SpikeFlush([DateTime]$Now, [switch]$Force) {
    $grp = $script:SpikeGroup
    if (-not $grp) { return }
    if (-not $Force -and ($Now - $grp.Start).TotalSeconds -lt ([Math]::Min(10, $script:IntervalSec) + 0.5)) { return }
    $script:SpikeGroup = $null
    $active = @($Rows | Where-Object { $_.State -ne 'Off' })
    $parts = @()
    $healthyIdx = @{}
    foreach ($r in $active) {
        if ($grp.Rows.ContainsKey($r.Index)) { $parts += ('{0} {1} ms' -f $r.Display, $grp.Rows[$r.Index]) }
        elseif ($r.State -eq 'Up' -and $null -ne $r.LastRtt -and $r.LastRtt -le $script:SpikeMs) { $healthyIdx[$r.Index] = $true }
    }
    if ($parts.Count -eq 0) { return }
    $normal = @($active | Where-Object { $healthyIdx.ContainsKey($_.Index) } | ForEach-Object { $_.Display })
    $text = 'SPIKE up to {0} ms - {1}' -f $grp.Max, ($parts -join ', ')
    if ($normal.Count -gt 0) { $text += ' (normal: ' + ($normal -join ', ') + ')' }
    $traffic = Get-TrafficText $grp.Start.AddSeconds(-3)
    $where = ''
    if ($chkPathOrder.Checked) {
        $pathRows = @($active | Where-Object { -not $_.IsDns -and -not (Test-OffPath $_) })
        $br = Get-BreakText $pathRows $grp.Rows $healthyIdx 'spike'
        if ($br) { $where = $br.Text; $text += ' -> ' + $where }
    }
    if ($traffic) { $text += " [$traffic]" }
    Write-Log $text -ToFile
    $detail = $parts -join ', '
    if ($traffic -and $traffic -ne $TrafficQuietText) { $detail += " ($traffic)" }   # busy line goes in the event file too
    if ($where) { $detail += ' - ' + $where }
    Write-EventRecord $grp.Start 'SPIKE' $grp.Max $detail
}

# ------------------------------------------------------------------ route trace
# When a target goes down (and the box is checked), send pings with TTL 1, 2, 3 ... one at a
# time, asynchronously, and log which routers answered. Stops at the target, after 4 silent
# hops in a row, or at hop 30.
function Start-Trace($Row) {
    if (-not $chkTrace.Checked -or $Row.Trace) { return }
    if (-not $Row.PingAddr) {
        Write-Log "[$($Row.Display)] route trace skipped (no address to trace)"
        return
    }
    $Row.Trace = @{
        Addr = $Row.PingAddr; Ttl = 0; Task = $null; Misses = 0
        Pinger = (New-Object System.Net.NetworkInformation.Ping)
        Hops = (New-Object 'System.Collections.Generic.List[string]')
        LastHop = 0; LastAddr = ''
    }
    Write-Log "[$($Row.Display)] tracing route to $($Row.PingAddr) ..."
    Step-Trace $Row
}

function Stop-Trace($Row) {
    if ($Row.Trace) { try { $Row.Trace.Pinger.Dispose() } catch { } }
    $Row.Trace = $null
}

function Complete-Trace($Row, [string]$Outcome) {
    $t = $Row.Trace
    # drop trailing silent hops from the list (the outcome already says where it stopped)
    $hops = @($t.Hops)
    $lastIdx = -1
    for ($j = 0; $j -lt $hops.Count; $j++) { if ($hops[$j] -notmatch ': \*$') { $lastIdx = $j } }
    if ($lastIdx -ge 0) { $hops = @($hops[0..$lastIdx]) }
    $hopText = '(none)'
    if ($hops.Count -gt 0) { $hopText = $hops -join ', ' }
    Write-Log ("[{0}] route: {1} | hops: {2}" -f $Row.Display, $Outcome, $hopText) -ToFile
    Stop-Trace $Row
}

function Step-Trace($Row) {
    $t = $Row.Trace
    if ($t.Task) {
        if (-not $t.Task.IsCompleted) { return }
        $task = $t.Task
        $t.Task = $null
        $answered = $false
        if (-not ($task.IsFaulted -or $task.IsCanceled)) {
            $reply = $task.Result
            $code = [int]$reply.Status
            # 0 = reply from the target, 11013 TtlExpired / 11041 TimeExceeded = a router on the way
            if ($code -eq 0 -or $code -eq 11013 -or $code -eq 11041) {
                $answered = $true
                $msText = ''
                if ($reply.RoundtripTime -gt 0) { $msText = " $($reply.RoundtripTime) ms" }
                $t.Hops.Add(('{0}: {1}{2}' -f $t.Ttl, $reply.Address, $msText))
                $t.Misses = 0
                $t.LastHop = $t.Ttl
                $t.LastAddr = [string]$reply.Address
                if ($code -eq 0) {
                    if ($Row.Port -gt 0) {
                        Complete-Trace $Row ("host reachable at hop {0}, so the network path is fine and the problem is the port or service" -f $t.Ttl)
                    } else {
                        Complete-Trace $Row ("the target answered the trace at hop {0}, so the path works now (it may be dropping some pings, or just came back)" -f $t.Ttl)
                    }
                    return
                }
            }
        }
        if (-not $answered) { $t.Hops.Add(('{0}: *' -f $t.Ttl)); $t.Misses++ }
        if ($t.Misses -ge 4 -or $t.Ttl -ge 30) {
            if ($t.LastHop -eq 1) {
                Complete-Trace $Row ("only hop 1 ({0}, usually your router) answered, so the break is just past it: the router's internet link or your provider" -f $t.LastAddr)
            } elseif ($t.LastHop -gt 1) {
                Complete-Trace $Row ("replies stop after hop {0} ({1}), so the break is at or just beyond that router" -f $t.LastHop, $t.LastAddr)
            } else {
                Complete-Trace $Row 'no router answered, not even hop 1: check this PC''s network connection and your router'
            }
            return
        }
    }
    # send the next hop
    $t.Ttl++
    try {
        $opts = New-Object System.Net.NetworkInformation.PingOptions($t.Ttl, $true)
        $t.Task = $t.Pinger.SendPingAsync($t.Addr, 1000, $TraceBuffer, $opts)
    } catch {
        Complete-Trace $Row ("trace failed: " + $_.Exception.GetBaseException().Message)
    }
}

# ------------------------------------------------------------------ summary and CSV
function Get-RowDownSeconds($Row) {
    $s = $Row.DownTotal
    if ($Row.State -eq 'Down') { $s += ([DateTime]::Now - $Row.DownSince).TotalSeconds }
    return $s
}
function Get-RowLongestSeconds($Row) {
    $s = $Row.LongestDown
    if ($Row.State -eq 'Down') { $s = [Math]::Max($s, ([DateTime]::Now - $Row.DownSince).TotalSeconds) }
    return $s
}
function Get-RowActiveSeconds($Row) {
    $s = $Row.ActiveTotal
    if ($Row.State -ne 'Off') { $s += ([DateTime]::Now - $Row.ActiveSince).TotalSeconds }
    return $s
}

$SummaryFmt = '{0,-26} {1,7} {2,8} {3,8} {4,8} {5,11} {6,11} {7,17} {8,7} {9,11} {10,7} {11,9} {12,11}'

function Format-SummaryRow([string]$Nm, $Checks, $RttCount, $Lost, $ActiveSec, $DownSec, $Outages, $LongestSec, $RttMin, $RttSum, $RttMax, $JitSum, $JitCount, $Med, $P95, $Spikes, $ChecksLoad = 0, $LostLoad = 0) {
    if ($Nm.Length -gt 26) { $Nm = $Nm.Substring(0, 25) + '~' }
    $done = $RttCount + $Lost
    $replies = '-'
    if ($done -gt 0) { $replies = '{0:0.0}%' -f (100.0 * $RttCount / $done) }
    $uptime = '-'
    if ($ActiveSec -gt 0) { $uptime = '{0:0.00}%' -f [Math]::Max(0.0, 100.0 * (1 - [Math]::Min([double]$DownSec, [double]$ActiveSec) / $ActiveSec)) }
    $lat = '-'
    if ($RttCount -gt 0) { $lat = '{0}/{1:0.#}/{2}' -f $RttMin, ($RttSum / $RttCount), $RttMax }
    $jit = '-'
    if ($JitCount -gt 0) { $jit = '{0:0.0}' -f ($JitSum / $JitCount) }
    $pct = '-'
    if ($null -ne $Med -and $null -ne $P95) { $pct = '{0:0}/{1:0}' -f $Med, $P95 }
    # loss on a quiet line, and loss while this PC's own traffic was filling the line
    $idleDone = $done - [int]$ChecksLoad
    $idleLoss = '-'
    if ($idleDone -gt 0) { $idleLoss = '{0:0.00}%' -f (100.0 * [Math]::Max(0, $Lost - [int]$LostLoad) / $idleDone) }
    $loadLoss = '-'
    if ([int]$ChecksLoad -gt 0) { $loadLoss = '{0}/{1}' -f [int]$LostLoad, [int]$ChecksLoad }
    return ($SummaryFmt -f $Nm, $Checks, $replies, $uptime, $Outages,
        (Format-Duration ([TimeSpan]::FromSeconds($LongestSec))),
        (Format-Duration ([TimeSpan]::FromSeconds($DownSec))), $lat, $jit, $pct, $Spikes, $idleLoss, $loadLoss)
}

# $Days: 0 = this session, otherwise the last N calendar days (1 = today) from saved totals
function Get-SummaryText([int]$Days = 0, [string]$FromKey = '', [string]$ToKey = '') {
    $lines = New-Object 'System.Collections.Generic.List[string]'
    $lines.Add(('PingWatch summary  -  {0:yyyy-MM-dd HH:mm:ss}' -f (Get-Date)))
    if ($FromKey) { $lines.Add(('{0} to {1} (saved totals)' -f $FromKey, $ToKey)) }
    elseif ($Days -eq 0) {
        if ($script:SessionStart -ne [DateTime]::MinValue) {
            $lines.Add(('This session, since Start at {0:yyyy-MM-dd HH:mm:ss}' -f $script:SessionStart))
        } else { $lines.Add('This Session') }
    } elseif ($Days -eq 1) { $lines.Add('Today (saved totals, including earlier sessions)') }
    else { $lines.Add(('Last {0} days (saved totals, including earlier sessions)' -f $Days)) }
    $lines.Add('Uptime counts each outage from its first missed check. Jitter = average change between back-to-back replies.')
    $lines.Add('Med/p95: half of replies were faster than the median, 95% faster than p95 (longer periods: estimated from saved ranges).')
    $lines.Add(('Spikes: single replies over {0} ms.' -f [int]$numSpike.Value))
    $lines.Add("Idle Loss: lost checks while this PC's own traffic was light. Load Lost: lost/checks while it was filling the line (a speed test, say).")
    $lines.Add('')
    $lines.Add(($SummaryFmt -f 'Target', 'Checks', 'Replies', 'Uptime', 'Outages', 'Longest', 'Total Down', 'Min/Avg/Max ms', 'Jitter', 'Med/p95 ms', 'Spikes', 'Idle Loss', 'Load Lost'))
    $lines.Add(($SummaryFmt -f ('-' * 26), ('-' * 7), ('-' * 8), ('-' * 8), ('-' * 8), ('-' * 11), ('-' * 11), ('-' * 17), ('-' * 7), ('-' * 11), ('-' * 7), ('-' * 9), ('-' * 11)))
    $anyRow = $false

    if ($Days -eq 0 -and -not $FromKey) {
        foreach ($r in $Rows) {
            if ($r.Checks -eq 0) { continue }
            $anyRow = $true
            $nm = $r.Display
            if ($r.Label) { $nm = '{0} ({1})' -f $r.Label, $r.Target }
            $pr = Get-RowPercentiles $r
            $med = $null; $p95 = $null
            if ($pr) { $med = $pr.Med; $p95 = $pr.P95 }
            $lines.Add((Format-SummaryRow $nm $r.Checks $r.RttCount $r.Lost (Get-RowActiveSeconds $r) (Get-RowDownSeconds $r) $r.Outages (Get-RowLongestSeconds $r) $r.RttMin $r.RttSum $r.RttMax $r.JitSum $r.JitCount $med $p95 $r.Spikes $r.ChecksLoad $r.LostLoad))
        }
    } else {
        $first = $FromKey
        if (-not $first) { $first = [DateTime]::Today.AddDays(-($Days - 1)).ToString('yyyy-MM-dd') }
        $acc = [ordered]@{}
        foreach ($dayKey in @($script:Daily.Keys | Sort-Object)) {
            if ($dayKey -lt $first) { continue }
            if ($ToKey -and $dayKey -gt $ToKey) { continue }
            $byTarget = $script:Daily[$dayKey]
            foreach ($tk in @($byTarget.Keys)) {
                $d = $byTarget[$tk]
                if (-not $acc.Contains($tk)) {
                    $acc[$tk] = @{ Name = ''; Checks = 0; Lost = 0; RttSum = 0.0; RttCount = 0; RttMin = 0; RttMax = 0
                                   JitSum = 0.0; JitCount = 0; Outages = 0; DownSec = 0.0; ActiveSec = 0.0; LongestDown = 0.0
                                   Spikes = 0; Hist = [int[]]::new($HistBuckets); ChecksLoad = 0; LostLoad = 0 }
                }
                $a = $acc[$tk]
                if ($d.Name) { $a.Name = $d.Name }
                if ([int]$d.RttCount -gt 0) {
                    if ($a.RttCount -eq 0 -or [int]$d.RttMin -lt $a.RttMin) { $a.RttMin = [int]$d.RttMin }
                    if ($a.RttCount -eq 0 -or [int]$d.RttMax -gt $a.RttMax) { $a.RttMax = [int]$d.RttMax }
                }
                $a.Checks += [int]$d.Checks; $a.Lost += [int]$d.Lost
                $a.RttSum += [double]$d.RttSum; $a.RttCount += [int]$d.RttCount
                $a.JitSum += [double]$d.JitSum; $a.JitCount += [int]$d.JitCount
                $a.Outages += [int]$d.Outages
                $a.DownSec += [double]$d.DownSec; $a.ActiveSec += [double]$d.ActiveSec
                if ([double]$d.LongestDown -gt $a.LongestDown) { $a.LongestDown = [double]$d.LongestDown }
                $a.Spikes += [int]$d.Spikes
                $a.ChecksLoad += [int]$d.ChecksLoad; $a.LostLoad += [int]$d.LostLoad
                if ($d.Hist -and @($d.Hist).Count -eq $HistBuckets) {
                    for ($hb = 0; $hb -lt $HistBuckets; $hb++) { $a.Hist[$hb] += [int]$d.Hist[$hb] }
                }
            }
        }
        foreach ($tk in $acc.Keys) {
            $a = $acc[$tk]
            if ($a.Checks -eq 0) { continue }
            $anyRow = $true
            $nm = $tk
            if ($a.Name) { $nm = '{0} ({1})' -f $a.Name, $tk }
            $lines.Add((Format-SummaryRow $nm $a.Checks $a.RttCount $a.Lost $a.ActiveSec $a.DownSec $a.Outages $a.LongestDown $a.RttMin $a.RttSum $a.RttMax $a.JitSum $a.JitCount (Get-HistPercentile $a.Hist 0.5) (Get-HistPercentile $a.Hist 0.95) $a.Spikes $a.ChecksLoad $a.LostLoad))
        }
    }
    if (-not $anyRow) { $lines.Add('No checks in this period yet.') }
    # data this PC used in the period
    if ($FromKey) { $used = Get-DataTotals $FromKey $ToKey }
    elseif ($Days -ge 1) { $used = Get-DataTotals ([DateTime]::Today.AddDays(-($Days - 1)).ToString('yyyy-MM-dd')) ([DateTime]::Today.ToString('yyyy-MM-dd')) }
    else { $used = @{ In = $script:SessionIn; Out = $script:SessionOut } }
    $lines.Add('')
    if ($used.In -gt 0 -or $used.Out -gt 0) {
        $lines.Add(('Data used by this PC: {0} in (downloaded), {1} out (uploaded), counted while PingWatch was open.' -f (Format-Bytes $used.In), (Format-Bytes $used.Out)))
    } else { $lines.Add('Data used by this PC: none counted in this period yet.') }
    return ($lines -join "`r`n")
}

function Get-SummaryDays {
    switch ($script:SummaryPeriod.SelectedIndex) { 1 { return 1 } 2 { return 7 } 3 { return 30 } 4 { return 365 } }
    return 0
}

function Show-Summary {
    Invoke-HistoryFlush ([DateTime]::Now) -Now      # so the history folder is up to date if opened from here
    Save-Daily
    $dlg = New-Object System.Windows.Forms.Form
    $dlg.Text = 'PingWatch - Summary'
    $dlg.ClientSize = New-Object System.Drawing.Size(1180, 360)
    $dlg.StartPosition = [System.Windows.Forms.FormStartPosition]::CenterParent
    $dlg.MinimizeBox = $false
    $dlg.ShowInTaskbar = $false
    $dlg.Icon = $form.Icon

    $tb = New-Object System.Windows.Forms.TextBox
    $tb.Multiline = $true
    $tb.ReadOnly = $true
    $tb.WordWrap = $false
    $tb.ScrollBars = [System.Windows.Forms.ScrollBars]::Both
    $tb.Font = New-Object System.Drawing.Font('Consolas', 9)
    $tb.Dock = [System.Windows.Forms.DockStyle]::Fill
    $tb.Text = Get-SummaryText 1
    $script:SummaryBox = $tb

    $bar = New-Object System.Windows.Forms.Panel
    $bar.Dock = [System.Windows.Forms.DockStyle]::Bottom
    $bar.Height = 44
    $bCopy = New-Object System.Windows.Forms.Button
    $bCopy.Text = 'Copy'; $bCopy.Size = New-Object System.Drawing.Size(96, 28); $bCopy.Location = New-Object System.Drawing.Point(10, 8)
    $bRefresh = New-Object System.Windows.Forms.Button
    $bRefresh.Text = 'Refresh'; $bRefresh.Size = New-Object System.Drawing.Size(96, 28); $bRefresh.Location = New-Object System.Drawing.Point(114, 8)
    $bCsv = New-Object System.Windows.Forms.Button
    $bCsv.Text = 'Export CSV...'; $bCsv.Size = New-Object System.Drawing.Size(110, 28); $bCsv.Location = New-Object System.Drawing.Point(218, 8)
    $bFolder = New-Object System.Windows.Forms.Button
    $bFolder.Text = 'History Folder'; $bFolder.Size = New-Object System.Drawing.Size(110, 28); $bFolder.Location = New-Object System.Drawing.Point(336, 8)
    $bReport = New-Object System.Windows.Forms.Button
    $bReport.Text = 'ISP Report...'; $bReport.Size = New-Object System.Drawing.Size(110, 28); $bReport.Location = New-Object System.Drawing.Point(454, 8)
    $bClose = New-Object System.Windows.Forms.Button
    $bClose.Text = 'Close'; $bClose.Size = New-Object System.Drawing.Size(96, 28); $bClose.Location = New-Object System.Drawing.Point(572, 8)
    $bClose.DialogResult = [System.Windows.Forms.DialogResult]::OK
    $lblPeriod = New-Object System.Windows.Forms.Label
    $lblPeriod.Text = 'Period:'; $lblPeriod.Size = New-Object System.Drawing.Size(50, 20); $lblPeriod.Location = New-Object System.Drawing.Point(690, 13)
    $cmbPeriod = New-Object System.Windows.Forms.ComboBox
    $cmbPeriod.DropDownStyle = [System.Windows.Forms.ComboBoxStyle]::DropDownList
    $cmbPeriod.Size = New-Object System.Drawing.Size(130, 23); $cmbPeriod.Location = New-Object System.Drawing.Point(742, 10)
    [void]$cmbPeriod.Items.AddRange(@('This Session', 'Today', 'Last 7 Days', 'Last 30 Days', 'Last 365 Days'))
    $cmbPeriod.SelectedIndex = 1          # open on Today
    $script:SummaryPeriod = $cmbPeriod
    $bar.Controls.AddRange(@($bCopy, $bRefresh, $bCsv, $bFolder, $bReport, $bClose, $lblPeriod, $cmbPeriod))

    $dlg.Controls.Add($tb)
    $dlg.Controls.Add($bar)
    $tb.BringToFront()
    $dlg.AcceptButton = $bClose
    $dlg.CancelButton = $bClose

    $bCopy.add_Click({ try { [System.Windows.Forms.Clipboard]::SetText($script:SummaryBox.Text) } catch { } })
    $bRefresh.add_Click({ $script:SummaryBox.Text = Get-SummaryText (Get-SummaryDays) })
    $cmbPeriod.add_SelectedIndexChanged({ $script:SummaryBox.Text = Get-SummaryText (Get-SummaryDays) })
    $bCsv.add_Click({ Export-History })
    $bReport.add_Click({ New-IspReport (Get-SummaryDays) })
    $bFolder.add_Click({
        if (-not (Test-Path -LiteralPath $HistoryDir)) { New-Item -ItemType Directory -Path $HistoryDir | Out-Null }
        Invoke-Item -LiteralPath $HistoryDir
    })

    # start with the Close button focused so the text isn't all highlighted
    $dlg.ActiveControl = $bClose
    $dlg.add_Shown({ $script:SummaryBox.Select(0, 0) })
    [void]$dlg.ShowDialog($form)
    $dlg.Dispose()
}

# Plain-text report for a period, written to be attached to a support ticket.
function New-IspReport([int]$Days, [DateTime]$PeriodFrom = [DateTime]::MinValue, [DateTime]$PeriodTo = [DateTime]::MaxValue,
                       [string]$FromKey = '', [string]$ToKey = '', [string]$SaveTo = '') {
    $now = Get-Date
    if ($SaveTo) {
        $from = $PeriodFrom              # monthly report: a fixed period, saved without asking
        $now = $PeriodTo
    } elseif ($Days -eq 0) {
        if ($script:SessionStart -eq [DateTime]::MinValue) {
            [void][System.Windows.Forms.MessageBox]::Show('Nothing to report yet: press Start first, or pick a longer period.', 'PingWatch')
            return
        }
        $from = $script:SessionStart
    } else {
        $from = [DateTime]::Today.AddDays(-($Days - 1))
    }
    Save-Daily

    $events = @()
    if (Test-Path -LiteralPath $EventsPath) {
        try {
            $events = @(Import-Csv -LiteralPath $EventsPath | ForEach-Object {
                try {
                    [pscustomobject]@{
                        Time   = [DateTime]::ParseExact($_.Time, 'yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
                        Type   = $_.Type
                        Value  = [double]::Parse($_.Value, [Globalization.CultureInfo]::InvariantCulture)
                        Detail = $_.Detail
                    }
                } catch { }      # a damaged line: skip it
            } | Where-Object { $_.Time -ge $from -and $_.Time -lt $now })
        } catch { $events = @() }
    }
    $netOuts = @($events | Where-Object { $_.Type -eq 'NETOUT' } | Sort-Object Time)
    $outages = @($events | Where-Object { $_.Type -eq 'OUTAGE' } | Sort-Object Time)
    $downs   = @($events | Where-Object { $_.Type -eq 'DOWN' } | Sort-Object Time)
    $spikes  = @($events | Where-Object { $_.Type -eq 'SPIKE' })
    $queues  = @($events | Where-Object { $_.Type -eq 'QUEUE' } | Sort-Object Time)

    $L = New-Object 'System.Collections.Generic.List[string]'
    if ($SaveTo) { $L.Add(('MONTHLY CONNECTION REPORT - {0}' -f $from.ToString('MMMM yyyy', [Globalization.CultureInfo]::InvariantCulture))) }
    else { $L.Add('INTERNET CONNECTION REPORT') }
    $L.Add(('Period:    {0:yyyy-MM-dd HH:mm} to {1:yyyy-MM-dd HH:mm}  (times are this computer''s local time, {2})' -f $from, $now, [TimeZoneInfo]::Local.StandardName))
    $L.Add(('Generated: {0:yyyy-MM-dd HH:mm} by PingWatch' -f $now))
    $L.Add('')
    $L.Add('HOW IT WAS MEASURED')
    $L.Add(('  Each target below was checked every {0} s (ping, a TCP connection for host:port, or a DNS lookup for dns), with a {1} ms timeout.' -f [int]$numInterval.Value, [int]$numTimeout.Value))
    $L.Add(('  A target counts as DOWN after {0} missed checks in a row. A SPIKE is a single reply slower than {1} ms.' -f [int]$numThreshold.Value, [int]$numSpike.Value))
    if ($chkPathOrder.Checked) { $L.Add('  Targets are listed in path order, from this computer outwards:') } else { $L.Add('  Targets:') }
    for ($i = 0; $i -lt [int]$numCount.Value; $i++) {
        $t = $Rows[$i].Box.Text.Trim()
        if (-not $t) { continue }
        $nm = $Rows[$i].NameBox.Text.Trim()
        if ($nm) { $L.Add(('    {0}. {1} - {2}' -f ($i + 1), $nm, $t)) } else { $L.Add(('    {0}. {1}' -f ($i + 1), $t)) }
    }
    $L.Add('')

    # the outage box's outages: the whole local network or the whole internet side down
    $L.Add('CONNECTION OUTAGES (the local network or the internet as a whole was down)')
    $watchSec = 0.0
    $fromK = $from.ToString('yyyy-MM-dd'); $toK = $now.AddSeconds(-1).ToString('yyyy-MM-dd')
    foreach ($dayKey in @($script:Daily.Keys)) {
        if ($dayKey -lt $fromK -or $dayKey -gt $toK) { continue }
        $dayMax = 0.0
        foreach ($tk in @($script:Daily[$dayKey].Keys)) { $dayMax = [Math]::Max($dayMax, [double]$script:Daily[$dayKey][$tk].ActiveSec) }
        $watchSec += $dayMax
    }
    $netTotal = 0.0
    if ($netOuts.Count -eq 0) { $L.Add('  None recorded in this period.') }
    else {
        foreach ($o in $netOuts) {
            $L.Add(('  {0:yyyy-MM-dd HH:mm:ss}  lasted {1}  {2}' -f $o.Time, (Format-Duration ([TimeSpan]::FromSeconds($o.Value))), $o.Detail))
            $netTotal += $o.Value
        }
        $L.Add(('  Total: {0} outage(s), {1} down in all.' -f $netOuts.Count, (Format-Duration ([TimeSpan]::FromSeconds($netTotal)))))
    }
    if ($watchSec -gt 0 -and ($SaveTo -or $Days -ge 1)) {      # whole days only: a session's share of a day isn't known
        $upPct = [Math]::Max(0.0, 100.0 * (1 - $netTotal / $watchSec))   # 0.0, not 0: with 0 PowerShell picks the whole-number Max and rounds
        $L.Add(('  PingWatch was watching for about {0}; the connection was up {1:0.00}% of that time.' -f (Format-Duration ([TimeSpan]::FromSeconds($watchSec))), $upPct))
    }
    $L.Add('')

    $L.Add('OUTAGES (several targets failing together, with where the break was)')
    if ($outages.Count -eq 0) {
        if ($chkPathOrder.Checked) { $L.Add('  None recorded in this period.') }
        else { $L.Add('  Not tracked: turn on "Rows Are in Path Order" to record these.') }
    } else {
        $total = 0.0; $longest = 0.0; $breaks = 0
        foreach ($o in $outages) {
            $L.Add(('  {0:yyyy-MM-dd HH:mm:ss}  lasted {1}  {2}' -f $o.Time, (Format-Duration ([TimeSpan]::FromSeconds($o.Value))), $o.Detail))
            if ($o.Detail -like 'only *') { continue }      # those targets, not the connection
            $breaks++
            $total += $o.Value
            if ($o.Value -gt $longest) { $longest = $o.Value }
        }
        if ($breaks -lt $outages.Count) {
            $L.Add(('  {0} of these had only some targets down while the connection itself worked; they are not in the total.' -f ($outages.Count - $breaks)))
        }
        $L.Add(('  Total: {0} outage(s), {1} down in all, longest {2}.' -f $breaks,
            (Format-Duration ([TimeSpan]::FromSeconds($total))), (Format-Duration ([TimeSpan]::FromSeconds($longest)))))
        $L.Add('  Where the breaks were:')
        foreach ($grp in @($outages | Group-Object { ($_.Detail -split ' \(down:')[0] } | Sort-Object Count -Descending)) {
            $L.Add(('    {0} x {1}' -f $grp.Count, $grp.Name))
        }
    }
    $L.Add('')

    $L.Add('INDIVIDUAL TARGETS THAT WENT DOWN')
    if ($downs.Count -eq 0) { $L.Add('  None in this period.') }
    else {
        foreach ($grp in @($downs | Group-Object Detail | Sort-Object Count -Descending)) {
            $sumSec = ($grp.Group | Measure-Object -Property Value -Sum).Sum
            $L.Add(('  {0}: {1} time(s), {2} down in all' -f $grp.Name, $grp.Count, (Format-Duration ([TimeSpan]::FromSeconds($sumSec)))))
        }
    }
    $L.Add('')

    $L.Add(('LATENCY SPIKES (single replies over {0} ms)' -f [int]$numSpike.Value))
    if ($spikes.Count -eq 0) { $L.Add('  None recorded in this period.') }
    else {
        $L.Add(('  {0} spike event(s). Largest:' -f $spikes.Count))
        foreach ($sp in @($spikes | Sort-Object Value -Descending | Select-Object -First 10)) {
            $L.Add(('    {0:yyyy-MM-dd HH:mm:ss}  up to {1:0} ms  {2}' -f $sp.Time, $sp.Value, $sp.Detail))
        }
        $whereGroups = @($spikes | Where-Object { $_.Detail -match ' - ' } | Group-Object { ($_.Detail -split ' - ', 2)[1] } | Sort-Object Count -Descending)
        if ($whereGroups.Count -gt 0) {
            $L.Add('  Where the delay started:')
            foreach ($grp in $whereGroups) { $L.Add(('    {0} x {1}' -f $grp.Count, $grp.Name)) }
        }
    }
    $L.Add('')

    $L.Add('QUEUE CHECKS (where delay built up while this computer''s own traffic filled the line)')
    if ($queues.Count -eq 0) { $L.Add('  None recorded in this period.') }
    else {
        foreach ($q in @($queues | Select-Object -Last 10)) {
            $L.Add(('  {0:yyyy-MM-dd HH:mm:ss}  busy for {1}  {2}' -f $q.Time, (Format-Duration ([TimeSpan]::FromSeconds($q.Value))), $q.Detail))
        }
        if ($queues.Count -gt 10) { $L.Add(('  ({0} in all; the last 10 are shown)' -f $queues.Count)) }
    }
    $L.Add('')

    $L.Add('SUMMARY BY TARGET')
    $sumText = Get-SummaryText $Days $FromKey $ToKey
    foreach ($line in ($sumText -split "`r`n" | Select-Object -Skip 2)) { $L.Add('  ' + $line) }

    if ($SaveTo) {
        [System.IO.File]::WriteAllText($SaveTo, (($L -join "`r`n") + "`r`n"), (New-Object System.Text.UTF8Encoding($true)))
        return
    }

    $sfd = New-Object System.Windows.Forms.SaveFileDialog
    $sfd.Filter = 'Text files (*.txt)|*.txt|All files (*.*)|*.*'
    $sfd.FileName = 'PingWatch-report-{0:yyyyMMdd-HHmm}.txt' -f $now
    $sfd.InitialDirectory = $AppDir
    if ($sfd.ShowDialog() -ne [System.Windows.Forms.DialogResult]::OK) { return }
    try {
        [System.IO.File]::WriteAllText($sfd.FileName, (($L -join "`r`n") + "`r`n"), (New-Object System.Text.UTF8Encoding($true)))
        Write-Log ("ISP report saved: {0}" -f $sfd.FileName)
        Invoke-Item -LiteralPath $sfd.FileName
    } catch {
        [void][System.Windows.Forms.MessageBox]::Show("Could not save the report: $($_.Exception.Message)", 'PingWatch')
    }
}

function Export-History {
    $withData = @($Rows | Where-Object { $_.History.Count -gt 0 })
    if ($withData.Count -eq 0) {
        [void][System.Windows.Forms.MessageBox]::Show('There are no checks to export yet.', 'PingWatch')
        return
    }
    $sfd = New-Object System.Windows.Forms.SaveFileDialog
    $sfd.Filter = 'CSV files (*.csv)|*.csv|All files (*.*)|*.*'
    $sfd.FileName = 'PingWatch-{0:yyyyMMdd-HHmm}.csv' -f (Get-Date)
    $sfd.InitialDirectory = $AppDir
    if ($sfd.ShowDialog() -ne [System.Windows.Forms.DialogResult]::OK) { return }

    $out = New-Object 'System.Collections.Generic.List[object]'
    foreach ($r in $withData) {
        $kindText = 'ping'
        if ($r.Port -gt 0) { $kindText = 'tcp' }
        if ($r.IsDns) { $kindText = 'dns' }
        $prev = $null
        for ($j = 0; $j -lt $r.History.Count; $j++) {
            $v = $r.History[$j]
            if ($v -is [double] -and [double]::IsNaN($v)) { $prev = $null; continue }   # restart gap marker
            $result = 'ok'; $latency = $v; $jitter = ''
            if ($null -eq $v) { $result = 'lost'; $latency = ''; $prev = $null }
            else {
                if ($null -ne $prev) { $jitter = [Math]::Abs($v - $prev) }
                $prev = $v
            }
            $out.Add([pscustomobject]@{
                Time      = $r.HistTime[$j].ToString('yyyy-MM-dd HH:mm:ss.fff')
                Name      = $r.Label
                Target    = $r.Target
                Check     = $kindText
                Result    = $result
                LatencyMs = $latency
                JitterMs  = $jitter
                UnderLoad = $(if ($r.LoadTimes.Contains($r.HistTime[$j].Ticks)) { 'yes' } else { '' })
            })
        }
    }
    try {
        $out | Sort-Object Time | Export-Csv -LiteralPath $sfd.FileName -NoTypeInformation -Encoding UTF8
        Write-Log ("Exported {0} checks to {1}" -f $out.Count, $sfd.FileName)
    } catch {
        [void][System.Windows.Forms.MessageBox]::Show("Could not save the file: $($_.Exception.Message)", 'PingWatch')
    }
}

# ------------------------------------------------------------------ auto-detect path
# Builds a target list in path order: Router (default gateway) -> Modem (if a cable modem
# answers at 192.168.100.1) -> any private upstream router -> ISP (first provider router that
# answers ping) -> Cloudflare, Quad9, Google. Runs only while stopped; takes a few seconds.
$ModemAddress = '192.168.100.1'      # the status address most cable modems use

# ------------------------------------------------------------------ Tailscale
# Tailscale gives each device an address in 100.64.0.0/10 (IPv6 fd7a:115c:a1e0::/48) and keeps
# 100.100.100.100 for itself. While Tailscale is up on this PC, those addresses are TAILNET rows:
# they count toward neither LOCAL NETWORK nor INTERNET. (When it isn't, 100.64.x.x is treated as
# a provider's carrier-grade NAT address, as before.)
$script:TailscaleUp = $false
$script:TailnetIps  = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
function Test-TailscaleAdapter {
    try {
        foreach ($ni in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
            if ($ni.OperationalStatus -ne [System.Net.NetworkInformation.OperationalStatus]::Up) { continue }
            if ($ni.Description -match 'Tailscale' -or $ni.Name -match 'Tailscale') { return $true }
        }
    } catch { }
    return $false
}

function Test-TailnetAddress([System.Net.IPAddress]$Ip) {
    if (-not $script:TailscaleUp) { return $false }
    $txt = $Ip.ToString()
    if ($txt -eq '100.100.100.100') { return $true }
    $b = $Ip.GetAddressBytes()
    if ($Ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
        if (-not ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127)) { return $false }
        # when we know the actual tailnet IPs, match them exactly so ISP CGNAT (100.64.0.0/10) isn't misclassified
        if ($script:TailnetIps.Count -gt 0) { return $script:TailnetIps.Contains($txt) }
        return $true
    }
    return ($b.Length -eq 16 -and $b[0] -eq 0xFD -and $b[1] -eq 0x7A -and $b[2] -eq 0x11 -and $b[3] -eq 0x5C -and $b[4] -eq 0xA1 -and $b[5] -eq 0xE0)
}

# is this target text (as typed in a row) a tailnet device?
function Test-TailnetTarget([string]$Text) {
    if (-not $Text) { return $false }
    $parsed = ConvertFrom-TargetText $Text
    if ($parsed.IsDns) { return $false }
    if ($parsed.HostName -match '\.ts\.net\.?$') { return $true }
    $ip = $null
    if ([System.Net.IPAddress]::TryParse($parsed.HostName, [ref]$ip)) { return (Test-TailnetAddress $ip) }
    return $false
}

# Tailscale's own install folder comes first; the PATH is only a fallback, so a stray
# tailscale.exe somewhere else is never run in its place.
function Get-TailscaleExe {
    foreach ($dir in @($env:ProgramFiles, ${env:ProgramFiles(x86)})) {
        if (-not $dir) { continue }
        $candidate = Join-Path $dir 'Tailscale\tailscale.exe'
        if (Test-Path -LiteralPath $candidate) { return $candidate }
    }
    $cmd = Get-Command 'tailscale.exe' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($cmd -and $cmd.Path) { return $cmd.Path }
    return $null
}

# Asks the Tailscale command-line tool for this tailnet's devices.
# @{ Ok; Why; Peers = @( @{ Name; Ip; Os; Online; IsExitNode } ); ExitNode = name or '' }
function Get-TailscaleStatus {
    $exe = Get-TailscaleExe
    if (-not $exe) { return @{ Ok = $false; Why = 'Tailscale is not installed on this PC (tailscale.exe was not found).' } }
    # run "tailscale status --json" with no window, and give up after 5 seconds so a stuck
    # Tailscale can never freeze PingWatch
    try {
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $exe
        $psi.Arguments = 'status --json'
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.StandardOutputEncoding = New-Object System.Text.UTF8Encoding($false)
        $proc = [System.Diagnostics.Process]::Start($psi)
        try {
            $outTask = $proc.StandardOutput.ReadToEndAsync()
            $errTask = $proc.StandardError.ReadToEndAsync()
            if (-not $proc.WaitForExit(5000)) {
                try { $proc.Kill() } catch { }
                return @{ Ok = $false; Why = "Tailscale didn't answer within 5 seconds. Check that the Tailscale app is running, then try again." }
            }
            if (-not $outTask.Wait(2000)) {
                return @{ Ok = $false; Why = "Tailscale closed slowly while reporting status. Try again." }
            }
            $raw = $outTask.Result
            $errText = ''
            if ($errTask.Wait(500)) { $errText = ([string]$errTask.Result).Trim() }
            if ($proc.ExitCode -ne 0 -and -not $raw.Trim()) {
                $why = "Tailscale exited with code $($proc.ExitCode)."
                if ($errText) { $why = "Tailscale reported: $errText" }
                return @{ Ok = $false; Why = $why }
            }
        } finally { $proc.Dispose() }
        $st = $raw | ConvertFrom-Json
    } catch {
        return @{ Ok = $false; Why = "Couldn't read Tailscale's status: $($_.Exception.GetBaseException().Message)" }
    }
    if (-not $st) { return @{ Ok = $false; Why = "Tailscale didn't report its status." } }
    if ([string]$st.BackendState -ne 'Running') {
        return @{ Ok = $false; Why = "Tailscale isn't connected on this PC (its state is: $($st.BackendState))." }
    }
    $knownIps = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    [void]$knownIps.Add('100.100.100.100')
    if ($st.Self -and $st.Self.TailscaleIPs) {
        foreach ($a in @($st.Self.TailscaleIPs)) { if ($a) { [void]$knownIps.Add([string]$a) } }
    }
    $peers = New-Object 'System.Collections.Generic.List[object]'
    $exitName = ''
    if ($st.Peer) {
        foreach ($prop in $st.Peer.PSObject.Properties) {
            $pv = $prop.Value
            $v4 = ''; $v6 = ''
            foreach ($a in @($pv.TailscaleIPs)) {
                $s = [string]$a
                if (-not $s) { continue }
                [void]$knownIps.Add($s)
                if (-not $v4 -and $s -match '^\d+\.\d+\.\d+\.\d+$') { $v4 = $s }
                elseif (-not $v6 -and $s -match ':') { $v6 = $s }
            }
            $ip = $v4
            if (-not $ip) { $ip = $v6 }
            if (-not $ip) { continue }
            $nm = ''
            if ($pv.DNSName) { $nm = ([string]$pv.DNSName).Split('.')[0] }
            if (-not $nm) { $nm = [string]$pv.HostName }
            if (-not $nm) { $nm = $ip }
            $isExit = [bool]$pv.ExitNode
            if ($isExit) { $exitName = $nm }
            $peers.Add(@{ Name = $nm; Ip = $ip; Os = [string]$pv.OS; Online = [bool]$pv.Online; IsExitNode = $isExit })
        }
    }
    $script:TailnetIps = $knownIps
    $sorted = @($peers | Sort-Object -Property @{ Expression = { -not $_.Online } }, @{ Expression = { $_.Name } })
    return @{ Ok = $true; Why = ''; Peers = $sorted; ExitNode = $exitName }
}

# The device picker: returns @{ Picked = @(peers); Suffix = '' or ':port' }, or $null if canceled
# or nothing was checked. Used by Add Presets... > Tailscale Devices and by Auto-Detect Path.
function Select-TailscaleDevices($Peers) {
    $dlg = New-Object System.Windows.Forms.Form
    $dlg.Text = 'PingWatch - Add Tailscale Devices'
    $dlg.FormBorderStyle = [System.Windows.Forms.FormBorderStyle]::FixedDialog
    $dlg.MaximizeBox = $false; $dlg.MinimizeBox = $false; $dlg.ShowInTaskbar = $false
    $dlg.StartPosition = [System.Windows.Forms.FormStartPosition]::CenterParent
    $dlg.Font = $form.Font
    $dlg.ClientSize = New-Object System.Drawing.Size(470, 440)

    $intro = New-Object System.Windows.Forms.Label
    $intro.Location = New-Object System.Drawing.Point(14, 12)
    $intro.Size = New-Object System.Drawing.Size(442, 48)
    $intro.Text = 'Check the devices to watch. They are added after your current targets and count as TAILNET: one going down turns the bar orange, but never says your local network or internet is down.'
    $dlg.Controls.Add($intro)

    $list = New-Object System.Windows.Forms.CheckedListBox
    $list.Location = New-Object System.Drawing.Point(14, 66)
    $list.Size = New-Object System.Drawing.Size(442, 230)
    $list.CheckOnClick = $true
    $list.IntegralHeight = $false
    $peerList = @($Peers)
    foreach ($pe in $peerList) {
        $state = 'offline'
        if ($pe.Online) { $state = 'online' }
        $extra = ''
        if ($pe.IsExitNode) { $extra = ', exit node' }
        $os = $pe.Os
        if (-not $os) { $os = 'unknown OS' }
        [void]$list.Items.Add(('{0}   {1}   ({2}, {3}{4})' -f $pe.Name, $pe.Ip, $os, $state, $extra))
    }
    $dlg.Controls.Add($list)

    $lblHow = New-Object System.Windows.Forms.Label
    $lblHow.Location = New-Object System.Drawing.Point(14, 309)
    $lblHow.Size = New-Object System.Drawing.Size(80, 20)
    $lblHow.Text = 'Check with'
    $dlg.Controls.Add($lblHow)
    $cmbHow = New-Object System.Windows.Forms.ComboBox
    $cmbHow.DropDownStyle = [System.Windows.Forms.ComboBoxStyle]::DropDownList
    $cmbHow.Location = New-Object System.Drawing.Point(96, 306)
    $cmbHow.Size = New-Object System.Drawing.Size(240, 23)
    [void]$cmbHow.Items.AddRange(@('Ping', 'Remote Desktop (port 3389)', 'SSH (port 22)', 'Web (port 443)', 'Web (port 80)'))
    $cmbHow.SelectedIndex = 0
    $dlg.Controls.Add($cmbHow)

    $note = New-Object System.Windows.Forms.Label
    $note.Location = New-Object System.Drawing.Point(14, 338)
    $note.Size = New-Object System.Drawing.Size(442, 52)
    $note.ForeColor = [System.Drawing.Color]::DimGray
    $note.Text = "Windows PCs often don't answer ping because of their firewall. If a device shows DOWN while it's on, change its row's target to a port it really uses, such as 100.x.y.z:3389 for Remote Desktop."
    $dlg.Controls.Add($note)

    $btnAdd = New-Object System.Windows.Forms.Button
    $btnAdd.Text = 'Add'
    $btnAdd.Size = New-Object System.Drawing.Size(90, 28)
    $btnAdd.Location = New-Object System.Drawing.Point(270, 398)
    $btnAdd.DialogResult = [System.Windows.Forms.DialogResult]::OK
    $btnCancel = New-Object System.Windows.Forms.Button
    $btnCancel.Text = 'Cancel'
    $btnCancel.Size = New-Object System.Drawing.Size(90, 28)
    $btnCancel.Location = New-Object System.Drawing.Point(366, 398)
    $btnCancel.DialogResult = [System.Windows.Forms.DialogResult]::Cancel
    $dlg.Controls.Add($btnAdd); $dlg.Controls.Add($btnCancel)
    $dlg.AcceptButton = $btnAdd; $dlg.CancelButton = $btnCancel

    $result = $dlg.ShowDialog($form)
    $picked = @($list.CheckedIndices | ForEach-Object { $peerList[[int]$_] })
    $suffix = @('', ':3389', ':22', ':443', ':80')[$cmbHow.SelectedIndex]
    $dlg.Dispose()
    if ($result -ne [System.Windows.Forms.DialogResult]::OK -or $picked.Count -eq 0) { return $null }
    return @{ Picked = $picked; Suffix = $suffix }
}

# ---- clearing targets (right-click a row, or Settings > Clear All Targets...)
# Only the Name and Target boxes change; history, outage records and settings are kept.
# A row's graph lines are dropped with it, so a new target doesn't show an old one's line.
function Set-RowText($Row, [string]$Name, [string]$Target, [bool]$On = $true) {
    if ($Row.Box.Text -ne $Target) {
        $Row.History.Clear(); $Row.HistTime.Clear(); $Row.LoadTimes.Clear()
        $Row.Loss.Text = ''                           # the old target's Lost figure goes with it
        $toolTip.SetToolTip($Row.Loss, '')
    }
    $Row.NameBox.Text = $Name
    $Row.Box.Text = $Target
    $Row.Check.Checked = $On
}

function Test-WellKnownTarget([string]$Target) {
    $t = $Target.Trim().ToLowerInvariant()
    if (-not $t) { return $false }
    if ($WellKnownRetired -contains $t) { return $true }
    foreach ($wk in $WellKnownTargets) { if ($wk.Target.ToLowerInvariant() -eq $t) { return $true } }
    return $false
}

function Test-CanEditRows([string]$Title) {
    if (-not $script:Running) { return $true }
    [void][System.Windows.Forms.MessageBox]::Show($form, 'Stop watching first (click the big bar), then try again.', $Title)
    return $false
}

function Clear-OneRow($Row) {
    if (-not (Test-CanEditRows 'PingWatch - Clear Row')) { return }
    $was = $Row.Box.Text.Trim()
    Set-RowText $Row '' ''
    Save-FormSettings
    if ($script:ShowPlot) { $script:PlotBox.Refresh() }    # redraw the graph now, without that row
    if ($was) { Write-Log "Cleared row $($Row.Index + 1) ($was)" -ToFile }
}

# takes out the rows Add Presets added and moves the rest up, in the same order
function Remove-WellKnownRows {
    if (-not (Test-CanEditRows 'PingWatch - Remove Well-Known Checks')) { return }
    $keep = New-Object System.Collections.ArrayList
    $gone = New-Object System.Collections.ArrayList
    for ($i = 0; $i -lt $MaxTargets; $i++) {
        $r = $Rows[$i]
        $tx = $r.Box.Text.Trim()
        if (-not $tx -and -not $r.NameBox.Text.Trim()) { continue }
        if (Test-WellKnownTarget $tx) { [void]$gone.Add($r.NameBox.Text.Trim()); continue }
        [void]$keep.Add(@{ Name = $r.NameBox.Text; Target = $r.Box.Text; On = $r.Check.Checked })
    }
    if ($gone.Count -eq 0) {
        [void][System.Windows.Forms.MessageBox]::Show($form, 'There are no well-known internet checks in your list.', 'PingWatch - Remove Well-Known Checks')
        return
    }
    for ($i = 0; $i -lt $MaxTargets; $i++) {
        if ($i -lt $keep.Count) { Set-RowText $Rows[$i] $keep[$i].Name $keep[$i].Target $keep[$i].On }
        else { Set-RowText $Rows[$i] '' '' }
    }
    # show just the rows that are left (Add Presets raises it again when it fills rows)
    $numCount.Value = [decimal][Math]::Max(1, $keep.Count)
    Save-FormSettings
    if ($script:ShowPlot) { $script:PlotBox.Refresh() }    # redraw the graph now, without that row
    Write-Log ('Removed well-known internet checks: ' + ($gone -join ', ')) -ToFile
}

function Clear-AllTargets {
    if (-not (Test-CanEditRows 'PingWatch - Clear All Targets')) { return }
    $used = @($Rows | Where-Object { $_.Box.Text.Trim() }).Count
    if ($used -eq 0) {
        [void][System.Windows.Forms.MessageBox]::Show($form, 'The target list is already empty.', 'PingWatch - Clear All Targets')
        return
    }
    $ans = [System.Windows.Forms.MessageBox]::Show($form,
        "Clear all $used target(s)?`r`n`r`nEvery Name and Target box is emptied. Your history, outage records and settings are kept.",
        'PingWatch - Clear All Targets', [System.Windows.Forms.MessageBoxButtons]::YesNo, [System.Windows.Forms.MessageBoxIcon]::Warning,
        [System.Windows.Forms.MessageBoxDefaultButton]::Button2)
    if ($ans -ne [System.Windows.Forms.DialogResult]::Yes) { return }
    foreach ($r in $Rows) { Set-RowText $r '' '' }
    Save-FormSettings
    if ($script:ShowPlot) { $script:PlotBox.Refresh() }    # redraw the graph now, without that row
    Write-Log "Cleared all targets ($used)" -ToFile
    $again = [System.Windows.Forms.MessageBox]::Show($form, 'Run Auto-Detect Path now to fill in your router, provider and the internet targets?',
        'PingWatch - Clear All Targets', [System.Windows.Forms.MessageBoxButtons]::YesNo, [System.Windows.Forms.MessageBoxIcon]::Question)
    if ($again -eq [System.Windows.Forms.DialogResult]::Yes) { Invoke-Redetect }
}

# the right-click menu on a row: the usual Cut/Copy/Paste when it's a text box, then clearing
$mnuRow = New-Object System.Windows.Forms.ContextMenuStrip
$miRowCut   = New-Object System.Windows.Forms.ToolStripMenuItem('Cut')
$miRowCopy  = New-Object System.Windows.Forms.ToolStripMenuItem('Copy')
$miRowPaste = New-Object System.Windows.Forms.ToolStripMenuItem('Paste')
$miRowAll   = New-Object System.Windows.Forms.ToolStripMenuItem('Select All')
$sepRowEdit = New-Object System.Windows.Forms.ToolStripSeparator
$miRowClear = New-Object System.Windows.Forms.ToolStripMenuItem('Clear This Row')
$miRowRemoveWk = New-Object System.Windows.Forms.ToolStripMenuItem('Remove Well-Known Checks')
$miRowRemoveWk.ToolTipText = 'Take out only the rows Add Presets added and keep your own'
$miRowClearAll = New-Object System.Windows.Forms.ToolStripMenuItem('Clear All Targets...')
foreach ($mi in @($miRowCut, $miRowCopy, $miRowPaste, $miRowAll, $sepRowEdit, $miRowClear, $miRowRemoveWk,
                  (New-Object System.Windows.Forms.ToolStripSeparator), $miRowClearAll)) { [void]$mnuRow.Items.Add($mi) }
$script:MenuRow = $null
$mnuRow.add_Opening({
    $srcCtl = $mnuRow.SourceControl
    $script:MenuRow = $null
    foreach ($r in $Rows) {
        foreach ($c in @($r.Num, $r.NameBox, $r.Box, $r.Kind, $r.Status, $r.Loss)) { if ($c -eq $srcCtl) { $script:MenuRow = $r } }
    }
    $isText = $srcCtl -is [System.Windows.Forms.TextBox]
    foreach ($mi in @($miRowCut, $miRowCopy, $miRowPaste, $miRowAll, $sepRowEdit)) { $mi.Visible = $isText }
    if ($isText) {
        $hasSel = $srcCtl.SelectionLength -gt 0
        $miRowCut.Enabled = $hasSel -and $srcCtl.Enabled
        $miRowCopy.Enabled = $hasSel
        $miRowPaste.Enabled = $srcCtl.Enabled -and [System.Windows.Forms.Clipboard]::ContainsText()
    }
    $edit = -not $script:Running
    $miRowClear.Enabled = $edit -and $null -ne $script:MenuRow
    $miRowRemoveWk.Enabled = $edit
    $miRowClearAll.Enabled = $edit
    $miRowClear.Text = 'Clear This Row'
    if ($script:MenuRow) { $miRowClear.Text = "Clear Row $($script:MenuRow.Index + 1)" }
    if (-not $edit) { $miRowClear.Text += ' (stop watching first)' }
})
$miRowCut.add_Click({ $mnuRow.SourceControl.Cut() })
$miRowCopy.add_Click({ $mnuRow.SourceControl.Copy() })
$miRowPaste.add_Click({ $mnuRow.SourceControl.Paste() })
$miRowAll.add_Click({ $mnuRow.SourceControl.SelectAll() })
$miRowClear.add_Click({ if ($script:MenuRow) { Clear-OneRow $script:MenuRow } })
$miRowRemoveWk.add_Click({ Remove-WellKnownRows })
$miRowClearAll.add_Click({ Clear-AllTargets })
$miClearAll.add_Click({ Clear-AllTargets })

# ---- DNS redirection: does a lookup sent to Google's DNS (8.8.8.8) really reach Google?
# Some networks catch every DNS lookup and answer it themselves (a filter or security service),
# whatever server it was sent to. Two tests:
#  1. timing: an answer can't come back from 8.8.8.8 faster than a ping to 8.8.8.8 does
#  2. who asks Google's servers: o-o.myaddr.l.google.com (TXT) answers with the address of the
#     resolver that asked; Google publishes the ranges its own resolvers use
#     (https://www.gstatic.com/ipranges/publicdns.json), downloaded once per run when needed
# If either says "redirected", lookups to any public DNS server here measure the redirect.
$GoogleDnsListUrl = 'https://www.gstatic.com/ipranges/publicdns.json'
$script:GoogleDnsNets = $null        # list of @{ B; Bits }, empty if the download failed
$script:DnsRedirect   = $null        # last result: @{ Redirected; Note; At }
# Cloudflare's published ranges (https://www.cloudflare.com/ips-v4/), only to name the resolver
$CloudflareNets = @('173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '141.101.64.0/18',
    '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20', '197.234.240.0/22', '198.41.128.0/17',
    '162.158.0.0/15', '104.16.0.0/13', '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22')

function ConvertTo-NetList($Texts) {
    $list = New-Object System.Collections.ArrayList
    foreach ($t in $Texts) {
        if ($t -match '^(\d{1,3}(?:\.\d{1,3}){3})/(\d{1,2})$') {
            [void]$list.Add(@{ B = ([System.Net.IPAddress]::Parse($Matches[1])).GetAddressBytes(); Bits = [int]$Matches[2] })
        }
    }
    return ,$list
}

function Test-InNets([string]$Ip, $Nets) {
    $addr = $null
    if (-not [System.Net.IPAddress]::TryParse($Ip, [ref]$addr)) { return $false }
    $b = $addr.GetAddressBytes()
    if ($b.Length -ne 4) { return $false }
    foreach ($n in $Nets) {
        $left = $n.Bits; $same = $true
        for ($i = 0; $i -lt 4 -and $left -gt 0; $i++) {
            $mask = 255
            if ($left -lt 8) { $mask = (0xFF -shl (8 - $left)) -band 0xFF }
            if (($b[$i] -band $mask) -ne ($n.B[$i] -band $mask)) { $same = $false; break }
            $left -= 8
        }
        if ($same) { return $true }
    }
    return $false
}

function Get-GoogleDnsNets {
    if ($null -ne $script:GoogleDnsNets) { return ,$script:GoogleDnsNets }
    $found = @()
    try {
        [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12
        $req = [System.Net.HttpWebRequest]::Create($GoogleDnsListUrl)
        $req.Timeout = 5000; $req.ReadWriteTimeout = 5000
        $resp = $req.GetResponse()
        try {
            $sr = New-Object System.IO.StreamReader($resp.GetResponseStream())
            $text = $sr.ReadToEnd()
            $sr.Close()
        } finally { $resp.Close() }
        $found = @([regex]::Matches($text, '\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}') | ForEach-Object { $_.Value })
    } catch { }
    $script:GoogleDnsNets = ConvertTo-NetList $found
    return ,$script:GoogleDnsNets
}

function Test-DnsRedirect {
    $res = @{ Redirected = $false; Note = ''; At = [DateTime]::Now }
    $google = [System.Net.IPAddress]::Parse('8.8.8.8')
    # 1. timing: best of three lookups and three pings
    $dnsBest = -1; $pingBest = -1
    Initialize-TcpHelper
    if ($script:DnsType) {
        for ($i = 0; $i -lt 3; $i++) {
            try {
                $task = $script:DnsType::Query($google, $DnsTestName, 2000)
                while (-not $task.IsCompleted) { [System.Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 10 }
                if (-not $task.IsFaulted -and $task.Result.RCode -eq 0) {
                    $ms = [int]$task.Result.Ms
                    if ($dnsBest -lt 0 -or $ms -lt $dnsBest) { $dnsBest = $ms }
                }
            } catch { }
        }
    }
    $pinger = New-Object System.Net.NetworkInformation.Ping
    try {
        for ($i = 0; $i -lt 3; $i++) {
            try {
                $reply = $pinger.Send($google, 1000)
                if ($reply.Status -eq [System.Net.NetworkInformation.IPStatus]::Success) {
                    $ms = [int]$reply.RoundtripTime
                    if ($pingBest -lt 0 -or $ms -lt $pingBest) { $pingBest = $ms }
                }
            } catch { }
            [System.Windows.Forms.Application]::DoEvents()
        }
    } finally { $pinger.Dispose() }
    $tooFast = ($dnsBest -ge 0 -and $pingBest -ge 0 -and $dnsBest -lt ($pingBest / 2.0) -and ($pingBest - $dnsBest) -ge 6)
    # 2. who asked Google's servers for us
    $via = ''
    try {
        foreach ($rec in @(Resolve-DnsName -Name 'o-o.myaddr.l.google.com' -Type TXT -Server '8.8.8.8' -DnsOnly -QuickTimeout -ErrorAction Stop)) {
            foreach ($t in @($rec.Strings)) { if (-not $via -and $t -match '^\d{1,3}(\.\d{1,3}){3}$') { $via = $t } }
        }
    } catch { }
    $notGoogle = $false
    if ($via) {
        $nets = Get-GoogleDnsNets
        if ($nets.Count -gt 0 -and -not (Test-InNets $via $nets)) { $notGoogle = $true }
    }
    if (-not ($tooFast -or $notGoogle)) { return $res }
    $res.Redirected = $true
    $why = @()
    if ($tooFast) { $why += "it answered in $dnsBest ms, faster than a ping to 8.8.8.8 takes ($pingBest ms)" }
    if ($notGoogle) {
        $owner = ''
        if (Test-InNets $via (ConvertTo-NetList $CloudflareNets)) { $owner = ' (Cloudflare)' }
        $why += "Google's servers were asked by $via$owner, not by Google"
    }
    $res.Note = "This network redirects DNS: a lookup sent to Google DNS (8.8.8.8) is answered by something else - " + ($why -join ', and ') + ". Lookups sent to any public DNS server here measure that redirect, not the company asked."
    return $res
}

# the last test if it's recent, otherwise a new one (the window waits a second or two)
function Get-DnsRedirect {
    if ($script:DnsRedirect -and ([DateTime]::Now - $script:DnsRedirect.At).TotalMinutes -lt 10) { return $script:DnsRedirect }
    $old = $form.Cursor
    $form.Cursor = [System.Windows.Forms.Cursors]::WaitCursor
    try { $script:DnsRedirect = Test-DnsRedirect } finally { $form.Cursor = $old }
    if ($script:DnsRedirect.Redirected) { Write-Log $script:DnsRedirect.Note -ToFile }
    return $script:DnsRedirect
}

# Well-known internet checks: each from a different company, checked the way it is meant to
# be used - a DNS lookup sent to a public DNS server, or a connection to a website's port 443
# (what a browser opens first). None of them are pinged: big targets often throttle pings.
$WellKnownTargets = @(
    @{ Name = 'Google DNS';        Target = 'dns:8.8.8.8' },
    @{ Name = 'OpenDNS';           Target = 'dns:208.67.222.222' },
    @{ Name = 'AdGuard DNS';       Target = 'dns:94.140.14.14' },
    @{ Name = 'Control D DNS';     Target = 'dns:76.76.2.0' },
    @{ Name = 'DNS.SB';            Target = 'dns:185.222.222.222' },
    @{ Name = 'Cloudflare DNS';    Target = 'dns:1.0.0.1' },
    @{ Name = 'Microsoft';         Target = 'www.microsoft.com:443' },
    @{ Name = 'Amazon';            Target = 'www.amazon.com:443' },
    @{ Name = 'Apple';             Target = 'www.apple.com:443' },
    @{ Name = 'GitHub';            Target = 'github.com:443' },
    @{ Name = 'Wikipedia';         Target = 'www.wikipedia.org:443' },
    @{ Name = 'Facebook';          Target = 'www.facebook.com:443' },
    @{ Name = 'Netflix';           Target = 'www.netflix.com:443' },
    @{ Name = 'Cloudflare Site';   Target = 'www.cloudflare.com:443' },
    @{ Name = 'Bing';              Target = 'www.bing.com:443' }
)
# taken off the list (it missed lookups too often), but still not a sign that a re-detect is needed
$WellKnownRetired = @('dns:185.228.168.9')

# Adds well-known checks after the current targets (never in a gap between them, so the
# path order stays as it is), as many as there is room for, skipping any already there.
# -AfterDetect: asked right after Auto-Detect Path filled in the path.
function Add-WellKnownTargets([switch]$AfterDetect) {
    if ($script:Running) {
        [void][System.Windows.Forms.MessageBox]::Show($form, 'Stop watching first (click the big bar), then try again.', 'PingWatch - Add Presets')
        return
    }
    $count = [int]$numCount.Value
    $existing = @{}
    for ($i = 0; $i -lt $count; $i++) {
        $tx = $Rows[$i].Box.Text.Trim()
        if ($tx) { $existing[$tx.ToLowerInvariant()] = $true }
    }
    while ($count -gt 0 -and -not $Rows[$count - 1].Box.Text.Trim()) { $count-- }     # reuse empty rows at the end
    $room = $MaxTargets - $count
    if ($room -le 0) {
        if (-not $AfterDetect) { [void][System.Windows.Forms.MessageBox]::Show($form, "All $MaxTargets rows are in use. Clear or remove a row to make room.", 'PingWatch - Add Presets') }
        return
    }
    # a VPN usually lets this PC use only its own DNS server (leak protection), so lookups
    # sent to other companies' DNS servers would always fail: leave them out
    $vpn = Get-VpnAdapter
    $pool = @($WellKnownTargets)
    $redirect = $null
    if (-not $vpn) { $redirect = Get-DnsRedirect }
    if ($vpn -or ($redirect -and $redirect.Redirected)) { $pool = @($pool | Where-Object { $_.Target -notlike 'dns:*' }) }
    $todo = @($pool | Where-Object { -not $existing.ContainsKey($_.Target.ToLowerInvariant()) } | Select-Object -First $room)
    if ($todo.Count -eq 0) {
        if (-not $AfterDetect) { [void][System.Windows.Forms.MessageBox]::Show($form, 'All the well-known internet checks are already in your list.', 'PingWatch - Add Presets') }
        return
    }
    $listText = ($todo | ForEach-Object { '  {0} - {1}' -f $_.Name, $_.Target }) -join "`r`n"
    $how = "Rows starting with dns: ask that company's DNS server to look up a name; the others open a connection to that website, as a browser does. None of them are pinged."
    if ($redirect -and $redirect.Redirected) {
        $how = "Each opens a connection to that website, as a browser does; none of them are pinged.`r`n`r`nDNS lookups to Google DNS, OpenDNS and the like are left out: " + $redirect.Note
    }
    if ($vpn) {
        $how = "Each opens a connection to that website, as a browser does; none of them are pinged.`r`n`r`nDNS lookups to other companies (Google DNS, OpenDNS and the like) are left out: this PC's traffic goes through a VPN ($($vpn.Name)), and VPNs usually only allow their own DNS server, so those lookups would always fail. Disconnect the VPN and add them again to include them."
    }
    if ($AfterDetect) {
        $q = "There's room for $room more target(s). Fill them with well-known internet checks?`r`n`r`n$listText`r`n`r`n$how"
    } else {
        $q = "Add these well-known internet checks after your current targets?`r`n`r`n$listText`r`n`r`n$how"
    }
    $ans = [System.Windows.Forms.MessageBox]::Show($form, $q, 'PingWatch - Add Presets',
        [System.Windows.Forms.MessageBoxButtons]::YesNo, [System.Windows.Forms.MessageBoxIcon]::Question)
    if ($ans -ne [System.Windows.Forms.DialogResult]::Yes) { return }
    foreach ($wk in $todo) {
        $r = $Rows[$count]
        $r.NameBox.Text = $wk.Name
        $r.Box.Text = $wk.Target
        $r.Check.Checked = $true
        $count++
    }
    if ($count -gt [int]$numCount.Value) { $numCount.Value = [decimal]$count }
    Save-FormSettings
    Write-Log ('Added well-known internet checks: ' + (($todo | ForEach-Object { $_.Name }) -join ', ')) -ToFile
}

# Add Presets... > Tailscale Devices: pick tailnet devices and add them after the current targets.
function Show-TailscaleDialog {
    if ($script:Running) {
        [void][System.Windows.Forms.MessageBox]::Show($form, 'Stop watching first (click the big bar), then try again.', 'PingWatch - Tailscale')
        return
    }
    $form.Cursor = [System.Windows.Forms.Cursors]::WaitCursor
    $script:TailscaleUp = Test-TailscaleAdapter
    $ts = Get-TailscaleStatus
    $form.Cursor = [System.Windows.Forms.Cursors]::Default
    if (-not $ts.Ok) {
        [void][System.Windows.Forms.MessageBox]::Show($form, $ts.Why, 'PingWatch - Tailscale',
            [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Information)
        return
    }
    if (@($ts.Peers).Count -eq 0) {
        [void][System.Windows.Forms.MessageBox]::Show($form, 'Tailscale is connected, but no other devices are in your tailnet yet.', 'PingWatch - Tailscale')
        return
    }

    $choice = Select-TailscaleDevices $ts.Peers
    if (-not $choice) { return }
    $picked = $choice.Picked
    $suffix = $choice.Suffix

    # add after the targets already in use, skipping ones already there
    $count = [int]$numCount.Value
    $existing = @{}
    for ($i = 0; $i -lt $count; $i++) {
        $tx = $Rows[$i].Box.Text.Trim()
        if ($tx) { $existing[$tx.ToLowerInvariant()] = $true }
    }
    # a trailing empty row (or several) gets reused rather than skipped
    while ($count -gt 0 -and -not $Rows[$count - 1].Box.Text.Trim()) { $count-- }
    $added = @(); $skipped = @()
    foreach ($pe in $picked) {
        $target = $pe.Ip + $suffix
        if ($existing.ContainsKey($target.ToLowerInvariant())) { continue }
        if ($count -ge $MaxTargets) { $skipped += $pe.Name; continue }
        $r = $Rows[$count]
        $r.NameBox.Text = $pe.Name + '-TS'      # -TS marks a target checked over Tailscale
        $r.Box.Text = $target
        $r.Check.Checked = $true
        $count++
        $added += ($pe.Name + '-TS')
    }
    if ($count -gt [int]$numCount.Value) { $numCount.Value = [decimal]$count }
    Save-FormSettings
    if ($added.Count -gt 0) { Write-Log ('Added Tailscale devices: ' + ($added -join ', ')) -ToFile }
    if ($skipped.Count -gt 0) {
        [void][System.Windows.Forms.MessageBox]::Show($form,
            ("PingWatch watches up to $MaxTargets targets, so these weren't added: " + ($skipped -join ', ') + "`r`n`r`nTo make room, uncheck or clear rows you don't need."),
            'PingWatch - Tailscale', [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Information)
    }
}

# -SkipIfIndex: leave out that adapter's routes (the VPN's, so Router is this building's router)
function Get-DefaultGateway([int]$SkipIfIndex = -1) {
    try {
        $upIdx = @{}
        foreach ($ni in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
            if ($ni.OperationalStatus -ne [System.Net.NetworkInformation.OperationalStatus]::Up) { continue }
            try { $upIdx[$ni.GetIPProperties().GetIPv4Properties().Index] = $true } catch { }
        }
        $route = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction Stop |
            Where-Object { $_.NextHop -and $_.NextHop -ne '0.0.0.0' -and $_.InterfaceAlias -notmatch 'Tailscale' -and $_.InterfaceIndex -ne $SkipIfIndex -and ($upIdx.Count -eq 0 -or $upIdx.ContainsKey([int]$_.InterfaceIndex)) } |
            Sort-Object { [int]$_.RouteMetric + [int]$_.InterfaceMetric } | Select-Object -First 1
        if ($route) { return [string]$route.NextHop }
    } catch { }
    # fallback if the NetTCPIP cmdlets aren't available
    foreach ($ni in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
        if ($ni.OperationalStatus -ne [System.Net.NetworkInformation.OperationalStatus]::Up) { continue }
        if ($ni.NetworkInterfaceType -eq [System.Net.NetworkInformation.NetworkInterfaceType]::Loopback) { continue }
        if ($ni.Description -match 'Tailscale' -or $ni.Name -match 'Tailscale') { continue }
        if ($SkipIfIndex -ge 0) {
            $idx = -1
            try { $idx = $ni.GetIPProperties().GetIPv4Properties().Index } catch { }
            if ($idx -eq $SkipIfIndex) { continue }
        }
        foreach ($gw in $ni.GetIPProperties().GatewayAddresses) {
            if ($gw.Address.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork -and $gw.Address.ToString() -ne '0.0.0.0') {
                return $gw.Address.ToString()
            }
        }
    }
    return $null
}

# 'private' (10/8, 172.16/12, 192.168/16), 'cgnat' (100.64/10), 'linklocal' (169.254/16) or 'public'
function Get-AddressKind([string]$Ip) {
    $b = ([System.Net.IPAddress]::Parse($Ip)).GetAddressBytes()
    if ($b.Length -ne 4) { return 'public' }
    if ($b[0] -eq 10 -or ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or ($b[0] -eq 192 -and $b[1] -eq 168)) { return 'private' }
    if ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127) { return 'cgnat' }
    if ($b[0] -eq 169 -and $b[1] -eq 254) { return 'linklocal' }
    return 'public'
}

# ordinary ping, a few tries; keeps the window responsive between tries
function Test-Answers([string]$Ip, [int]$Tries = 2) {
    $pinger = New-Object System.Net.NetworkInformation.Ping
    try {
        for ($i = 0; $i -lt $Tries; $i++) {
            if ($script:Closing) { return $false }
            try {
                $reply = $pinger.Send([System.Net.IPAddress]::Parse($Ip), 1000)
                if ($reply.Status -eq [System.Net.NetworkInformation.IPStatus]::Success) { return $true }
            } catch { }
            [System.Windows.Forms.Application]::DoEvents()
        }
    } finally { $pinger.Dispose() }
    return $false
}

# traceroute toward a public address: list of @{ Ttl; Addr } for hops that answered
function Get-RouteHops([string]$Toward, [int]$MaxHops = 10) {
    $hops = New-Object 'System.Collections.Generic.List[object]'
    $pinger = New-Object System.Net.NetworkInformation.Ping
    try {
        for ($ttl = 1; $ttl -le $MaxHops; $ttl++) {
            if ($script:Closing) { break }
            $lblOverall.Text = "Detecting path... tracing hop $ttl"
            [System.Windows.Forms.Application]::DoEvents()
            try {
                $opts = New-Object System.Net.NetworkInformation.PingOptions($ttl, $true)
                $reply = $pinger.Send([System.Net.IPAddress]::Parse($Toward), 1000, $TraceBuffer, $opts)
                $code = [int]$reply.Status
                if ($code -eq 0 -or $code -eq 11013 -or $code -eq 11041) {
                    $hops.Add(@{ Ttl = $ttl; Addr = $reply.Address.ToString() })
                    if ($code -eq 0) { break }       # reached the far end
                }
            } catch { }
        }
    } finally { $pinger.Dispose() }
    return ,$hops
}

# Computers this PC has network drives on (\\server\share), from Windows' drive mappings
# and the remembered ones in the registry. Returns @{ Host; Drives } per computer.
function Get-ShareHosts {
    $paths = New-Object System.Collections.ArrayList
    try {
        foreach ($m in @(Get-SmbMapping -ErrorAction Stop)) { [void]$paths.Add(@{ Local = [string]$m.LocalPath; Remote = [string]$m.RemotePath }) }
    } catch { }
    try {
        foreach ($k in @(Get-ChildItem -LiteralPath 'HKCU:\Network' -ErrorAction Stop)) {
            try {
                $rp = [string](Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction Stop).RemotePath
                if ($rp) { [void]$paths.Add(@{ Local = ($k.PSChildName + ':').ToUpperInvariant(); Remote = $rp }) }
            } catch { }
        }
    } catch { }
    $byHost = [ordered]@{}
    foreach ($p in $paths) {
        if ($p.Remote -notmatch '^\\\\([^\\@]+)\\') { continue }      # \\host\share only (not WebDAV)
        $h = $Matches[1]
        if ($h -match '^(localhost|127\.|tsclient$)' -or $h -eq $env:COMPUTERNAME) { continue }
        $hk = $h.ToLowerInvariant()
        if (-not $byHost.Contains($hk)) { $byHost[$hk] = @{ Host = $h; Drives = (New-Object System.Collections.ArrayList) } }
        $d = $p.Local
        if (-not $d) { $d = $p.Remote }
        if (-not $byHost[$hk].Drives.Contains($d)) { [void]$byHost[$hk].Drives.Add($d) }
    }
    return @($byHost.Values)
}

function Invoke-DetectPath {
    if ($script:Running) {
        [void][System.Windows.Forms.MessageBox]::Show($form, 'Press Stop first, then try again.', 'PingWatch')
        return
    }
    Set-RedetectHint $false

    # network drives: ask first (only when this PC has some), so the rest can run unattended.
    # Asked every time, also about computers already in the list (they keep their names).
    $shareRows = New-Object System.Collections.ArrayList
    $shareHosts = @(Get-ShareHosts)
    if ($shareHosts.Count -gt 0) {
        $watched = @{}
        for ($i = 0; $i -lt [int]$numCount.Value; $i++) {
            $tx = $Rows[$i].Box.Text.Trim()
            if ($tx -match '^(.+):445$') { $watched[$Matches[1].ToLowerInvariant()] = $Rows[$i].NameBox.Text.Trim() }
        }
        $listText = ($shareHosts | ForEach-Object {
            $line = '  {0}  ({1})' -f $_.Host, ($_.Drives -join ', ')
            if ($watched.ContainsKey($_.Host.ToLowerInvariant())) { $line += '  - already in your list' }
            $line
        }) -join "`r`n"
        $ask = [System.Windows.Forms.MessageBox]::Show($form,
            "This PC has network drives on:`r`n`r`n$listText`r`n`r`nWould you like PingWatch to watch these computers too? Each gets its own row, checked on the file-sharing port (445) instead of by ping.`r`n`r`nNo leaves them out of the new list.",
            'PingWatch - Auto-Detect Path', [System.Windows.Forms.MessageBoxButtons]::YesNo, [System.Windows.Forms.MessageBoxIcon]::Question)
        if ($ask -eq [System.Windows.Forms.DialogResult]::Yes) {
            foreach ($sh in $shareHosts) {
                $nm = ''
                $hk = $sh.Host.ToLowerInvariant()
                if ($watched.ContainsKey($hk)) { $nm = $watched[$hk] }    # keeps the name you gave it
                [void]$shareRows.Add(@{ Name = $nm; Target = "$($sh.Host):445" })
            }
        }
        $num = 0
        foreach ($sr in $shareRows) {
            if ($sr.Name) { continue }
            $num++
            $sr.Name = 'File Server'
            if ($num -gt 1) { $sr.Name = "File Server $num" }
        }
    }

    $btnDetect.Enabled = $false
    $btnStart.Enabled = $false
    $form.Cursor = [System.Windows.Forms.Cursors]::WaitCursor
    $lblOverall.Text = 'Detecting path...'
    $script:OvText = $null; $script:OvHint = $null
    $script:OverallHover = $false
    $script:OverallColor = $Colors['Idle']
    $lblOverall.BackColor = $Colors['Idle']
    $lblOverallHint.Text = ''
    $lblOverall.Cursor = [System.Windows.Forms.Cursors]::WaitCursor
    $lblOverallHint.Cursor = [System.Windows.Forms.Cursors]::WaitCursor
    [System.Windows.Forms.Application]::DoEvents()
    $found = New-Object 'System.Collections.Generic.List[object]'   # @{ Name; Target }
    $notes = New-Object 'System.Collections.Generic.List[string]'
    $keepTail = New-Object 'System.Collections.Generic.List[object]'   # Tailscale rows to keep
    try {
        # Tailscale: read tailnet IPs first so ISP CGNAT (100.64/10) isn't misclassified as Tailscale
        $script:TailscaleUp = Test-TailscaleAdapter
        if ($script:TailscaleUp) {
            $tsNow = Get-TailscaleStatus
            for ($i = 0; $i -lt [int]$numCount.Value; $i++) {
                $tx = $Rows[$i].Box.Text.Trim()
                if (Test-TailnetTarget $tx) { $keepTail.Add(@{ Name = $Rows[$i].NameBox.Text.Trim(); Target = $tx }) }
            }
            if ($tsNow.Ok -and $tsNow.ExitNode) {
                $notes.Add("This PC sends its internet traffic through the Tailscale exit node $($tsNow.ExitNode). The ISP and internet rows then describe that device's connection, not this building's. Turn the exit node off in Tailscale and run Auto-Detect again for this building's path.")
            }
        }

        # a VPN carrying this PC's traffic: the hops found below are the VPN's, not this building's
        $vpn = Get-VpnAdapter
        if ($vpn) {
            $notes.Add("This PC sends its internet traffic through a VPN ($($vpn.Name)). The routers found past your own router are the VPN's, so they're named VPN Gateway and VPN Hop instead of Upstream router and ISP, and the internet rows describe the VPN's path, not this building's connection. Name Lookup uses the VPN's DNS server, which only answers while the VPN is connected. To watch this building's own connection, disconnect the VPN and run Auto-Detect Path again.")
        }

        # 1. router = default gateway (with a VPN: the one on this building's own adapter)
        $skipIf = -1
        if ($vpn) { try { $skipIf = $vpn.GetIPProperties().GetIPv4Properties().Index } catch { } }
        $gateway = Get-DefaultGateway $skipIf
        $routerName = 'Router'
        if (-not $gateway -and $skipIf -ge 0) {
            # the VPN took over the only default route: its gateway is all there is to watch
            $gateway = Get-DefaultGateway
            $routerName = 'VPN Gateway'
            $notes.Add("This PC's only router right now is the VPN's ($gateway), so the first row watches that. This building's own router can't be found while the VPN is connected.")
        }
        if (-not $gateway) {
            [void][System.Windows.Forms.MessageBox]::Show($form, 'No default gateway found. Is this PC connected to a network?', 'PingWatch')
            return
        }
        $found.Add(@{ Name = $routerName; Target = $gateway })

        # 2. cable modem at its usual status address (only if it isn't the router itself)
        $modem = $null
        if ($gateway -ne $ModemAddress) {
            $lblOverall.Text = "Detecting path... checking for a cable modem at $ModemAddress"
            [System.Windows.Forms.Application]::DoEvents()
            if (Test-Answers $ModemAddress 2) {
                $modem = $ModemAddress
                $found.Add(@{ Name = 'Modem'; Target = $modem })
            } else {
                $notes.Add("No separate cable modem answered at $ModemAddress (the router may include the modem).")
            }
        }

        # 3. routers between here and the internet, from a short traceroute to 1.1.1.1
        $hops = Get-RouteHops '1.1.1.1' 10
        $isp = $null
        $upstream = $null
        foreach ($h in $hops) {
            $addr = $h.Addr
            if ($addr -eq $gateway -or $addr -eq $modem -or $addr -eq '1.1.1.1') { continue }
            if (Test-TailnetAddress ([System.Net.IPAddress]::Parse($addr))) { continue }   # a Tailscale hop (exit node), not the provider
            $kind = Get-AddressKind $addr
            if ($kind -eq 'private' -and -not $upstream -and -not $isp) {
                # a second private router before the provider (e.g. a provider gateway or double NAT)
                if (Test-Answers $addr 2) { $upstream = $addr }
                continue
            }
            if ($kind -eq 'public' -or $kind -eq 'cgnat') {
                $lblOverall.Text = "Detecting path... checking provider router $addr"
                [System.Windows.Forms.Application]::DoEvents()
                if (Test-Answers $addr 3) { $isp = @{ Addr = $addr; Hop = $h.Ttl; Kind = $kind }; break }
                $notes.Add("Hop $($h.Ttl) ($addr) answers traceroute but not ping, so it was skipped.")
            }
        }
        if ($upstream) {
            if ($vpn -and $routerName -eq 'VPN Gateway') { $found.Add(@{ Name = 'VPN Gateway 2'; Target = $upstream }) }
            elseif ($vpn) { $found.Add(@{ Name = 'VPN Gateway'; Target = $upstream }) }
            else {
                $found.Add(@{ Name = 'Upstream router'; Target = $upstream })
                $notes.Add("Found another private router ($upstream) before your provider: possibly a provider gateway or a second router (double NAT).")
            }
        }
        if ($isp) {
            $ispName = 'ISP'
            if ($isp.Kind -eq 'cgnat') { $ispName = 'ISP (shared address)' }
            if ($vpn) { $ispName = 'VPN Hop' }
            $found.Add(@{ Name = $ispName; Target = $isp.Addr })
            $silent = $isp.Hop - 1 - @($hops | Where-Object { $_.Ttl -lt $isp.Hop }).Count
            if ($silent -gt 0) { $notes.Add("$silent hop(s) before the $ispName didn't answer; that's common and harmless.") }
        } else {
            $notes.Add('No provider router answered ping within 10 hops, so there is no ISP row.')
        }

        # 4. the internet
        $found.Add(@{ Name = 'Cloudflare'; Target = '1.1.1.1' })
        $found.Add(@{ Name = 'Quad9'; Target = '9.9.9.9' })
        $found.Add(@{ Name = 'Google'; Target = 'www.google.com' })

        # 5. this PC's DNS server, timed directly
        $dnsSrv = Get-SystemDnsServer -Fresh
        if ($dnsSrv) {
            # the server's address goes in the target, so the list shows which DNS server is timed
            $found.Add(@{ Name = 'Name Lookup'; Target = "dns:$dnsSrv" })
            $notes.Add("Name Lookup asks this PC's DNS server ($dnsSrv) to look up a name on every check (it doesn't ping) and times the answer (see Help). If this PC's DNS server ever changes, edit that target, or type just dns to always follow the PC's current one.")
            if ($dnsSrv -eq '100.100.100.100') { $notes.Add("That DNS server is Tailscale's own resolver on this PC (MagicDNS), so Name Lookup times Tailscale's answer, which it gets from your real DNS server.") }
        }

        # 6. a DNS server that's a separate box on this network (not the router): ping it too,
        # so a dead box can be told apart from a DNS service that stopped answering
        $pathAddrs = @($found | ForEach-Object { [string]$_.Target })
        $dnsIp = $null
        if ($dnsSrv -and -not $vpn -and [System.Net.IPAddress]::TryParse($dnsSrv, [ref]$dnsIp) -and
            $dnsIp.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork -and
            (Get-AddressKind $dnsSrv) -eq 'private' -and $pathAddrs -notcontains $dnsSrv) {
            $lblOverall.Text = "Detecting path... checking DNS server $dnsSrv"
            [System.Windows.Forms.Application]::DoEvents()
            if (Test-Answers $dnsSrv 2) {
                $found.Add(@{ Name = 'DNS Server'; Target = $dnsSrv })
                $notes.Add("This PC's DNS server ($dnsSrv) is a separate device on your network, not your router. The DNS Server row pings it, so you can tell the device being off from its DNS service failing (Name Lookup down, DNS Server up).")
            } else {
                $notes.Add("This PC's DNS server ($dnsSrv) is a separate device on your network, but it doesn't answer ping, so only Name Lookup watches it.")
            }
        }

        # 6b. does DNS sent to a public server really reach it? (not under a VPN: those block it)
        if (-not $vpn) {
            $lblOverall.Text = 'Detecting path... checking whether DNS is redirected'
            [System.Windows.Forms.Application]::DoEvents()
            $script:DnsRedirect = Test-DnsRedirect
            if ($script:DnsRedirect.Redirected) {
                $notes.Add($script:DnsRedirect.Note)
                Write-Log $script:DnsRedirect.Note -ToFile
            }
        }

        # 7. computers with this PC's network drives (asked about before detecting)
        foreach ($sr in $shareRows) {
            if ($found.Count -ge $MaxTargets) { $notes.Add("No room for $($sr.Target) (PingWatch watches up to $MaxTargets targets)."); continue }
            $found.Add(@{ Name = $sr.Name; Target = $sr.Target })
        }
        if ($shareRows.Count -gt 0) {
            $notes.Add("File Server rows check the file-sharing port (445) of the computers this PC has network drives on, instead of pinging them: Windows' firewall often blocks pings between PCs but allows file sharing.")
        }
    } finally {
        if (-not $script:Closing) {
            $form.Cursor = [System.Windows.Forms.Cursors]::Default
            $btnDetect.Enabled = $true
            $btnStart.Enabled = $true
            Update-Overall
        }
    }
    if ($script:Closing) { return }                  # PingWatch was closed while detecting
    if ($found.Count -eq 0) { return }
    # Tailscale rows the user already had go back in after the path, skipping any already added (e.g. a share on a Tailscale host)
    $haveBeforeTail = @{}
    foreach ($f in $found) { $haveBeforeTail[([string]$f.Target).ToLowerInvariant()] = $true }
    $keptTail = @()
    foreach ($kt in $keepTail) {
        if ($found.Count -ge $MaxTargets) { break }
        $tk = ([string]$kt.Target).ToLowerInvariant()
        if ($haveBeforeTail.ContainsKey($tk)) { continue }
        $haveBeforeTail[$tk] = $true
        $found.Add(@{ Name = $kt.Name; Target = $kt.Target; Tail = $true })
        $keptTail += $kt.Target
    }
    if ($keptTail.Count -gt 0) { $notes.Add("Your Tailscale rows are kept after the path ($($keptTail.Count)).") }

    # Tailscale running here? Offer to add devices from the tailnet before showing the list
    if ($script:TailscaleUp) {
        $tsAsk = $tsNow                              # already asked at the start
        if ($tsAsk.Ok -and @($tsAsk.Peers).Count -gt 0) {
            $room = $MaxTargets - $found.Count
            if ($room -le 0) {
                $notes.Add("Tailscale is running, but all $MaxTargets rows are used, so no Tailscale devices were offered.")
            } else {
                $ask = [System.Windows.Forms.MessageBox]::Show($form,
                    "Tailscale detected on this PC.`r`n`r`nWould you like to add Tailscale devices to watch? (Room for $room more.)",
                    'PingWatch - Auto-Detect Path', [System.Windows.Forms.MessageBoxButtons]::YesNo, [System.Windows.Forms.MessageBoxIcon]::Question)
                if ($ask -eq [System.Windows.Forms.DialogResult]::Yes) {
                    $choice = Select-TailscaleDevices $tsAsk.Peers
                    if ($choice) {
                        $have = @{}
                        foreach ($f in $found) { $have[([string]$f.Target).ToLowerInvariant()] = $true }
                        $left = @()
                        foreach ($pe in $choice.Picked) {
                            $target = $pe.Ip + $choice.Suffix
                            if ($have.ContainsKey($target.ToLowerInvariant())) { continue }
                            if ($found.Count -ge $MaxTargets) { $left += $pe.Name; continue }
                            $found.Add(@{ Name = $pe.Name + '-TS'; Target = $target; Tail = $true; New = $true })
                        }
                        if ($left.Count -gt 0) { $notes.Add("No room for: $($left -join ', ') (PingWatch watches up to $MaxTargets targets).") }
                    }
                }
            }
        }
    }

    $msg = "Detected path, from this PC outwards:`r`n`r`n"
    for ($i = 0; $i -lt $found.Count; $i++) {
        $tag = ''
        if ($found[$i].Tail -and $found[$i].New) { $tag = '  (Tailscale)' }
        elseif ($found[$i].Tail) { $tag = '  (Tailscale, kept)' }
        $msg += ('  {0}. {1} - {2}{3}' -f ($i + 1), $found[$i].Name, $found[$i].Target, $tag) + "`r`n"
    }
    if ($notes.Count -gt 0) { $msg += "`r`nNotes:`r`n"; foreach ($n in $notes) { $msg += "  - $n`r`n" } }
    $msg += "`r`nReplace your current targets with this list?"
    $answer = [System.Windows.Forms.MessageBox]::Show($form, $msg, 'PingWatch - Auto-Detect Path',
        [System.Windows.Forms.MessageBoxButtons]::YesNo, [System.Windows.Forms.MessageBoxIcon]::Question)
    if ($answer -ne [System.Windows.Forms.DialogResult]::Yes) { return }

    for ($i = 0; $i -lt $MaxTargets; $i++) {
        $r = $Rows[$i]
        if ($i -lt $found.Count) {
            Set-RowText $r $found[$i].Name $found[$i].Target $true
        } else {
            Set-RowText $r '' '' $r.Check.Checked
        }
    }
    $numCount.Value = [decimal][Math]::Min($found.Count, $MaxTargets)
    $chkPathOrder.Checked = $true
    Save-FormSettings
    if ($script:ShowPlot) { $script:PlotBox.Refresh() }
    Write-Log ('Auto-detected path: ' + (($found | ForEach-Object { '{0} {1}' -f $_.Name, $_.Target }) -join ' > ')) -ToFile
    if ($found.Count -lt $MaxTargets) { Add-WellKnownTargets -AfterDetect }     # offer to fill the rest
}

# ------------------------------------------------------------------ plotter
# Latency chart drawn with GDI+ (works in Windows PowerShell 5.1 and PowerShell 7).
# One line per target; a lost check breaks the line and shows an x in the "lost" lane.
$PlotFont  = New-Object System.Drawing.Font('Segoe UI', 8)
$PlotFontB = New-Object System.Drawing.Font('Segoe UI', 9)

function Get-NiceCeiling([double]$Value) {
    $exp = [Math]::Pow(10, [Math]::Floor([Math]::Log10($Value)))
    foreach ($m in 1, 2, 2.5, 5, 10) { if ($m * $exp -ge $Value) { return $m * $exp } }
    return 10 * $exp
}

function F([double]$v) { return [float]$v }

function Show-PlotNoData($g, [int]$W, [int]$H, [string]$Text) {
    $sf = New-Object System.Drawing.StringFormat
    $sf.Alignment = [System.Drawing.StringAlignment]::Center
    $sf.LineAlignment = [System.Drawing.StringAlignment]::Center
    $rect = New-Object System.Drawing.RectangleF((F 0), (F 0), (F $W), (F $H))
    $g.DrawString($Text, $PlotFontB, [System.Drawing.Brushes]::Gray, $rect, $sf)
    $sf.Dispose()
}

function Invoke-DrawPlot($g, [System.Drawing.Size]$Size) {
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.Clear([System.Drawing.Color]::White)
    $W = $Size.Width; $H = $Size.Height
    $legendW = 232
    $N = $script:PlotPoints
    $series = @($Rows | Where-Object { $_.History.Count -gt 0 -and ($_.State -ne 'Off' -or -not $script:Running) })
    if ($series.Count -eq 0) {
        Show-PlotNoData $g $W $H 'No checks yet. Press Start.'
        return
    }

    # "lost" lane under the graph: only there when a check shown on the graph was lost, with
    # one thin row per target that lost one, so x marks never hide each other. At most about
    # a fifth of the graph's height, so a short graph keeps its room.
    $laneOf = @{}
    foreach ($s in $series) {
        $hist = $s.History
        for ($j = [Math]::Max(0, $hist.Count - $N); $j -lt $hist.Count; $j++) {
            if ($null -eq $hist[$j]) { $laneOf[$s.Index] = $laneOf.Count; break }
        }
    }
    if ($laneOf.Count -gt 0) {
        $laneBudget = [Math]::Min(52, [Math]::Max(16, [int]($H * 0.2)))
        $laneStep = [Math]::Max(2, [Math]::Min(8, [int](($laneBudget - 4) / $laneOf.Count)))
        $laneH    = [Math]::Max(20, $laneOf.Count * $laneStep + 4)    # at least 20 so "lost" clears the "0 ms" label
        $markR    = [Math]::Max(1.5, [Math]::Min(3.5, $laneStep / 2.0 - 0.5))
        $laneOff  = ($laneH - $laneOf.Count * $laneStep) / 2.0           # center the rows in the lane
    } else {
        $laneStep = 0; $laneH = 0; $markR = 0; $laneOff = 0
    }

    $L = 62; $T = 14; $R = $W - $legendW - 12
    $legendTop = $T                              # the legend stays put when the pinned note appears
    if ($laneH -gt 0) { $B = $H - $laneH - 34 } else { $B = $H - 28 }
    # a pinned target gets a note above the lines; the graph starts lower to make room for it
    # (on a very short graph the note is drawn over the top of the lines instead)
    $pinRow = $null
    foreach ($s in $series) { if ($s.Index -eq $script:PlotPin) { $pinRow = $s; break } }
    if ($pinRow -and ($B - $T - 18) -ge 40) { $T += 18 }
    $laneTop = $B + 6
    $laneMid = $laneTop + $laneH / 2.0
    if ($laneH -gt 0) { $labelY = $laneTop + $laneH + 4 } else { $labelY = $B + 6 }
    if (($R - $L) -lt 80 -or ($B - $T) -lt 40) { return }

    # vertical scale from the visible points
    $max = 0
    foreach ($s in $series) {
        $hist = $s.History
        for ($j = [Math]::Max(0, $hist.Count - $N); $j -lt $hist.Count; $j++) {
            $hv = $hist[$j]
            if ($null -ne $hv -and -not ($hv -is [double] -and [double]::IsNaN($hv)) -and $hv -gt $max) { $max = $hv }
        }
    }
    $yTop = Get-NiceCeiling ([Math]::Max($max * 1.15, 5))
    # "normal range": size the graph to the usual readings (95th percentile) and clip spikes
    $clipAt = $null
    if ($script:PlotScale -eq 'Normal') {
        $visVals = New-Object 'System.Collections.Generic.List[double]'
        foreach ($s in $series) {
            $hist = $s.History
            for ($j = [Math]::Max(0, $hist.Count - $N); $j -lt $hist.Count; $j++) {
                $hv = $hist[$j]
                if ($null -ne $hv -and -not ($hv -is [double] -and [double]::IsNaN($hv))) { $visVals.Add([double]$hv) }
            }
        }
        if ($visVals.Count -ge 5) {
            $visVals.Sort()
            $normTop = Get-NiceCeiling ([Math]::Max((Get-ExactPercentile $visVals 0.95) * 1.5, 5))
            if ($normTop -lt $yTop) { $yTop = $normTop; $clipAt = $normTop }
        }
    }
    $clips = New-Object 'System.Collections.Generic.List[object]'

    $gridPen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(225, 225, 225))
    $axisPen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(150, 150, 150))
    $right = New-Object System.Drawing.StringFormat
    $right.Alignment = [System.Drawing.StringAlignment]::Far
    $right.LineAlignment = [System.Drawing.StringAlignment]::Center
    $center = New-Object System.Drawing.StringFormat
    $center.Alignment = [System.Drawing.StringAlignment]::Center

    # horizontal grid + latency labels: 5, 4 or 2 steps, whichever keeps the labels apart
    $gridSteps = 2
    foreach ($try in @(5, 4)) { if ((($B - $T) / $try) -ge 22) { $gridSteps = $try; break } }
    for ($k = 0; $k -le $gridSteps; $k++) {
        $y = $B - $k * ($B - $T) / $gridSteps
        $g.DrawLine($gridPen, (F $L), (F $y), (F $R), (F $y))
        $label = '{0:0.#} ms' -f ($yTop * $k / $gridSteps)
        $rect = New-Object System.Drawing.RectangleF((F 0), (F ($y - 8)), (F ($L - 6)), (F 16))
        $g.DrawString($label, $PlotFont, [System.Drawing.Brushes]::DimGray, $rect, $right)
    }
    $axisBottom = $B
    if ($laneH -gt 0) { $axisBottom = $laneTop + $laneH }
    $g.DrawLine($axisPen, (F $L), (F $T), (F $L), (F $axisBottom))
    $g.DrawLine($axisPen, (F $L), (F $B), (F $R), (F $B))
    if ($laneH -gt 0) {
        $rect = New-Object System.Drawing.RectangleF((F 0), (F ($laneMid - 8)), (F ($L - 6)), (F 16))
        $g.DrawString('lost', $PlotFont, [System.Drawing.Brushes]::DimGray, $rect, $right)
    }

    # dashed line at the slow threshold, if it fits on the scale
    $slowLine = [int]$numSlow.Value
    if ($slowLine -gt 0 -and $slowLine -le $yTop) {
        $slowPen = New-Object System.Drawing.Pen($Colors['Warn'], (F 1))
        $slowPen.DashStyle = [System.Drawing.Drawing2D.DashStyle]::Dash
        $sy = $B - ($slowLine / $yTop) * ($B - $T)
        $g.DrawLine($slowPen, (F $L), (F $sy), (F $R), (F $sy))
        $slowBrush = New-Object System.Drawing.SolidBrush($Colors['Warn'])
        $g.DrawString('slow', $PlotFont, $slowBrush, (F ($R - 28)), (F ($sy - 14)))
        $slowPen.Dispose(); $slowBrush.Dispose()
    }

    # x positions: newest check on the right
    $step = ($R - $L) / ($N - 1)
    $every = [Math]::Max(1, [int][Math]::Ceiling($N / 10))
    for ($i = 0; $i -lt $N; $i++) {
        $ago = $N - 1 - $i
        if ($ago % $every -ne 0) { continue }
        $x = $L + $i * $step
        if ($ago -eq 0) { $text = 'now' } else { $text = "-$ago" }
        $rect = New-Object System.Drawing.RectangleF((F ($x - 20)), (F $labelY), (F 40), (F 16))
        $g.DrawString($text, $PlotFont, [System.Drawing.Brushes]::DimGray, $rect, $center)
    }

    # legend spacing: two lines per target if there is room, otherwise one; with many targets
    # a smaller font, and if that still doesn't fit, two columns of names
    $legendAvail = $H - $legendTop - 4
    $legendStep = [Math]::Min(30, [int]($legendAvail / $series.Count))
    $twoLine = $legendStep -ge 28
    $legendFont = $PlotFontB
    $legendCols = 1
    if ($legendStep -lt 15) {
        $legendFont = $PlotFont
        if ($legendStep -lt 13) {
            $legendCols = 2
            $legendStep = [Math]::Min(30, [int]($legendAvail / [Math]::Ceiling($series.Count / 2.0)))
        }
    }
    $perCol = [int][Math]::Ceiling($series.Count / [double]$legendCols)
    $colW = [int](($W - $R - 18) / $legendCols)
    $boxS = [Math]::Max(6, [Math]::Min(12, $legendStep - 3))

    # focus: a legend entry under the mouse (or clicked to keep it) draws its line thicker and
    # on top; the other lines fade and their lost marks and spike markers are left out
    $focus = $script:PlotHover
    if ($focus -lt 0) { $focus = $script:PlotPin }
    if (-not @($series | Where-Object { $_.Index -eq $focus }).Count) { $focus = -1 }
    $slotOf = @{}
    for ($q = 0; $q -lt $series.Count; $q++) { $slotOf[$series[$q].Index] = $q }
    $drawOrder = @($series)
    if ($focus -ge 0) { $drawOrder = @($series | Where-Object { $_.Index -ne $focus }) + @($series | Where-Object { $_.Index -eq $focus }) }
    $hits = New-Object System.Collections.ArrayList
    $boldFont = New-Object System.Drawing.Font($legendFont, [System.Drawing.FontStyle]::Bold)

    # one line per target
    foreach ($s in $drawOrder) {
        $k = $slotOf[$s.Index]                      # legend position stays in row order
        $faded = ($focus -ge 0 -and $s.Index -ne $focus)
        $color = $SeriesColors[$s.Index]
        $lineColor = $color
        $penW = 2
        if ($faded) { $lineColor = [System.Drawing.Color]::FromArgb(45, $color); $penW = 1.5 }
        elseif ($focus -ge 0) { $penW = 3 }
        $pen   = New-Object System.Drawing.Pen($lineColor, (F $penW))
        $brush = New-Object System.Drawing.SolidBrush($lineColor)
        $keyBrush = New-Object System.Drawing.SolidBrush($color)
        $hist  = $s.History
        $cnt   = [Math]::Min($N, $hist.Count)
        $first = $hist.Count - $cnt
        $seg   = New-Object 'System.Collections.Generic.List[System.Drawing.PointF]'
        $last  = $null
        $sum = 0; $ok = 0; $lost = 0
        $prevV = $null; $jitSum = 0.0; $jitCnt = 0

        for ($j = 0; $j -le $cnt; $j++) {
            $end = ($j -eq $cnt)
            $v = $null
            $gap = $false
            if (-not $end) {
                $v = $hist[$first + $j]; $x = $L + ($N - $cnt + $j) * $step
                $gap = ($v -is [double] -and [double]::IsNaN($v))      # restart marker: break the line, no x
            }
            if ($end -or $gap -or $null -eq $v) {
                $prevV = $null
                # flush the current unbroken run
                if ($seg.Count -ge 2) { $g.DrawLines($pen, $seg.ToArray()) }
                # a dot on each check only on a short graph (20 checks or fewer)
                if ($N -le 20) { foreach ($p in $seg) { $g.FillEllipse($brush, (F ($p.X - 3)), (F ($p.Y - 3)), (F 6), (F 6)) } }
                elseif ($seg.Count -eq 1) { $g.FillEllipse($brush, (F ($seg[0].X - 2)), (F ($seg[0].Y - 2)), (F 4), (F 4)) }
                $seg.Clear()
                if (-not $end -and -not $gap) {
                    if (-not $faded) {
                        $my = $laneTop + $laneOff + $laneOf[$s.Index] * $laneStep + $laneStep / 2.0
                        $g.DrawLine($pen, (F ($x - $markR)), (F ($my - $markR)), (F ($x + $markR)), (F ($my + $markR)))
                        $g.DrawLine($pen, (F ($x - $markR)), (F ($my + $markR)), (F ($x + $markR)), (F ($my - $markR)))
                    }
                    $lost++
                    $last = 'LOST'
                }
            } else {
                $yv = $v
                if ($null -ne $clipAt -and $v -gt $clipAt) { $yv = $clipAt; if (-not $faded) { $clips.Add(@{ X = $x; V = $v; C = $color }) } }
                $y = $B - ($yv / $yTop) * ($B - $T)
                $seg.Add((New-Object System.Drawing.PointF((F $x), (F $y))))
                $sum += $v; $ok++
                if ($null -ne $prevV) { $jitSum += [Math]::Abs($v - $prevV); $jitCnt++ }
                $prevV = $v
                $last = "$v ms"
            }
        }

        # legend
        $ly = $legendTop + ($k % $perCol) * $legendStep
        $lx = $R + 18 + [int][Math]::Floor($k / $perCol) * $colW
        $g.FillRectangle($keyBrush, (F $lx), (F ($ly + 3)), (F $boxS), (F $boxS))
        [void]$hits.Add(@{ Idx = $s.Index; R = (New-Object System.Drawing.RectangleF((F $lx), (F $ly), (F ($colW - 4)), (F $legendStep))) })
        $name = $s.Display
        $maxName = 22
        if ($legendCols -gt 1) { $maxName = 10 }
        if ($name.Length -gt $maxName) { $name = $name.Substring(0, $maxName - 1) + '~' }
        $title = '{0}. {1}' -f ($s.Index + 1), $name
        if (-not $twoLine -and $legendCols -eq 1) { $title += "  $last" }
        $titleFont = $legendFont; $titleBrush = [System.Drawing.Brushes]::Black
        if ($focus -eq $s.Index) { $titleFont = $boldFont } elseif ($faded) { $titleBrush = [System.Drawing.Brushes]::Gray }
        $g.DrawString($title, $titleFont, $titleBrush, (F ($lx + $boxS + 5)), (F $ly))
        $avg = '-'
        if ($ok -gt 0) { $avg = '{0:0.#}' -f ($sum / $ok) }
        if ($twoLine) {
            $jitText = '-'
            if ($jitCnt -gt 0) { $jitText = '{0:0.0}' -f ($jitSum / $jitCnt) }
            $g.DrawString(('last {0}  avg {1}  jitter {2}  lost {3}' -f $last, $avg, $jitText, $lost), $PlotFont, [System.Drawing.Brushes]::DimGray, (F ($lx + 17)), (F ($ly + 15)))
        }
        $pen.Dispose(); $brush.Dispose(); $keyBrush.Dispose()
    }
    $script:LegendHits = $hits
    $boldFont.Dispose()
    # spikes above a "normal range" scale: a small triangle at the top edge with the real value
    foreach ($c in $clips) {
        $cb = New-Object System.Drawing.SolidBrush($c.C)
        $tri = [System.Drawing.PointF[]]@(
            (New-Object System.Drawing.PointF((F ($c.X - 4)), (F ($T + 1)))),
            (New-Object System.Drawing.PointF((F ($c.X + 4)), (F ($T + 1)))),
            (New-Object System.Drawing.PointF((F $c.X), (F ($T - 6)))))
        $g.FillPolygon($cb, $tri)
        $rect = New-Object System.Drawing.RectangleF((F ($c.X - 30)), (F ($T + 2)), (F 60), (F 14))
        $g.DrawString(('{0}' -f $c.V), $PlotFont, $cb, $rect, $center)
        $cb.Dispose()
    }
    # the pinned note, so a highlight that stays on is never mistaken for a stuck graph
    if ($pinRow) {
        $noteFormat = New-Object System.Drawing.StringFormat([System.Drawing.StringFormatFlags]::NoWrap)
        $noteFormat.Trimming = [System.Drawing.StringTrimming]::EllipsisCharacter
        $noteFormat.LineAlignment = [System.Drawing.StringAlignment]::Center
        $pinName = [string]$pinRow.Display
        if ($pinName.Length -gt 32) { $pinName = $pinName.Substring(0, 31) + '~' }
        $noteText = 'Pinned: {0} - click to clear' -f $pinName
        $noteW = [Math]::Min(($R - $L - 4), ($g.MeasureString($noteText, $PlotFontB).Width + 24))
        $noteBack = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(255, 244, 206))
        $noteKey  = New-Object System.Drawing.SolidBrush($SeriesColors[$pinRow.Index])
        $g.FillRectangle($noteBack, (F ($L + 4)), (F 3), (F $noteW), (F 18))
        $g.FillRectangle($noteKey, (F ($L + 9)), (F 8), (F 8), (F 8))
        $rect = New-Object System.Drawing.RectangleF((F ($L + 20)), (F 3), (F ($noteW - 16)), (F 18))
        $g.DrawString($noteText, $PlotFontB, [System.Drawing.Brushes]::Black, $rect, $noteFormat)
        $noteBack.Dispose(); $noteKey.Dispose(); $noteFormat.Dispose()
    }
    $gridPen.Dispose(); $axisPen.Dispose(); $right.Dispose(); $center.Dispose()
}

# legend focus: hover a name to highlight its line, click it to keep it highlighted
$script:PlotHover  = -1
$script:PlotPin    = -1
$script:LegendHits = @()
function Get-LegendHit([int]$X, [int]$Y) {
    foreach ($h in $script:LegendHits) { if ($h.R.Contains([single]$X, [single]$Y)) { return [int]$h.Idx } }
    return -1
}
$script:PlotBox.add_MouseMove({
    param($src, $evt)
    $hit = Get-LegendHit $evt.X $evt.Y
    if ($hit -eq $script:PlotHover) { return }          # redraw only when the focus changes
    $script:PlotHover = $hit
    if ($hit -ge 0) { $src.Cursor = [System.Windows.Forms.Cursors]::Hand } else { $src.Cursor = [System.Windows.Forms.Cursors]::Default }
    $src.Invalidate()
})
$script:PlotBox.add_MouseLeave({
    if ($script:PlotHover -lt 0) { return }
    $script:PlotHover = -1
    $script:PlotBox.Cursor = [System.Windows.Forms.Cursors]::Default
    $script:PlotBox.Invalidate()
})
# A click that only brings PingWatch to the front must not pin or clear anything. Windows
# activates the window just before it delivers that click's mouse-down, so a mouse-down this
# soon after activation is the same click.
$PlotActivateMs = 250
$script:ActivatedClock = $null
$script:PlotSkipClick  = $false
$script:PlotSkippedBefore = $false
$form.add_Activated({ $script:ActivatedClock = [System.Diagnostics.Stopwatch]::StartNew() })
$script:PlotBox.add_MouseDown({
    $script:PlotSkippedBefore = $script:PlotSkipClick
    $script:PlotSkipClick = ($null -ne $script:ActivatedClock -and $script:ActivatedClock.ElapsedMilliseconds -lt $PlotActivateMs)
    $script:ActivatedClock = $null                       # only the first click after activation counts
})
function Set-PlotPin([int]$X, [int]$Y) {
    $hit = Get-LegendHit $X $Y
    if ($hit -ge 0 -and $hit -ne $script:PlotPin) { $script:PlotPin = $hit } else { $script:PlotPin = -1 }
    $script:PlotBox.Invalidate()
}
$script:PlotBox.add_MouseClick({
    param($src, $evt)
    if ($script:PlotSkipClick) { return }
    Set-PlotPin $evt.X $evt.Y
})
# a quick second click arrives as a double-click; it counts if the first one was ignored
$script:PlotBox.add_MouseDoubleClick({
    param($src, $evt)
    if ($script:PlotSkippedBefore) { Set-PlotPin $evt.X $evt.Y }
})

$script:PlotBox.add_Paint({
    param($src, $evt)
    try { Invoke-DrawPlot $evt.Graphics $src.ClientSize }
    catch {
        Write-CrashLog $_ 'graph'
        $evt.Graphics.DrawString("Plot error: $($_.Exception.Message)", $PlotFont, [System.Drawing.Brushes]::Red, (F 10), (F 10))
    }
})
$cmbPoints.add_SelectedIndexChanged({
    $script:PlotPoints = [int]$cmbPoints.SelectedItem
    $Settings['PlotPoints'] = $script:PlotPoints
    Save-Settings
    $script:PlotBox.Invalidate()
})

function Switch-Plot {
    $script:ShowPlot = -not $script:ShowPlot
    $Settings['ShowPlot'] = $script:ShowPlot
    Save-Settings
    Update-Layout
}

function Show-Main {
    $form.Show()
    if ($form.WindowState -eq [System.Windows.Forms.FormWindowState]::Minimized) {
        $form.WindowState = [System.Windows.Forms.FormWindowState]::Normal
    }
    # briefly topmost, so it lands in front of other windows even when Windows is reluctant
    $form.TopMost = $true
    $form.TopMost = $false
    $form.Activate()
}

# ------------------------------------------------------------------ events
$timer = New-Object System.Windows.Forms.Timer
$timer.Interval = 200
$timer.add_Tick({
    try { Test-ClockAndSleep } catch { Write-CrashLog $_ 'clock check' }
    try { $tickNow = [DateTime]::Now; Step-Health $tickNow; Step-MonthlyReport $tickNow; Step-EventsTrim $tickNow } catch { Write-CrashLog $_ 'daily jobs' }
    try { Step-CustomSound; if ($tickNow -ge $script:SoundsWarmAt) { Initialize-SoundCache } } catch { }
    # this PC's traffic: speed readout and data-used totals, whether watching or not
    try {
        $tickNow = [DateTime]::Now
        Add-TrafficSample $tickNow
        Update-TrafficLabel $tickNow
        Update-TrafficTip $tickNow
        if ($tickNow -ge $script:DataSaveAt) { Save-DataDaily }
    } catch { Write-CrashLog $_ 'traffic' }
    try { Invoke-Tick }
    catch { Write-CrashLog $_ 'timer' }
    try { Update-RowsHint } catch { }
})

foreach ($r in $Rows) {
    foreach ($c in @($r.Num, $r.NameBox, $r.Box, $r.Kind, $r.Status, $r.Loss)) { $c.ContextMenuStrip = $mnuRow }
    $r.Box.add_TextChanged({
        param($src, $evt)
        try { Update-RowKind $Rows[[int]$src.Tag] } catch { }
        if (-not $script:Running) { Update-Overall }
    })
    Update-RowKind $r
    $r.Check.add_CheckedChanged({
        param($src, $evt)
        try { Switch-Row $Rows[[int]$src.Tag] }
        catch { Write-Log "Internal error: $($_.Exception.Message)" }
    })
}

$lblRowsHint.add_Click({ Show-HintRow })
$pnlRows.add_Scroll({ Update-RowsHint })
$numCount.add_ValueChanged({
    Update-Layout
    $Settings['Count'] = [int]$numCount.Value
    Save-Settings
})
$btnStart.add_Click({ if ($script:Running) { Stop-Watch } else { Start-Watch } })
foreach ($c in @($lblOverall, $lblOverallHint, $lblLocalSide, $lblNetSide)) {
    $c.add_Click({ Invoke-OverallClick })
    $c.add_MouseEnter({ Set-OverallHover $true })
    $c.add_MouseLeave({ Set-OverallHover $false })
    $toolTip.SetToolTip($c, 'Click to start or stop watching')
}
$btnSilence.add_Click({ Switch-Mute })
$btnTest.add_Click({ Invoke-Chime 'Down' -Force })
$btnPlot.add_Click({ Switch-Plot })
$btnSummary.add_Click({ Show-Summary })
$btnExport.add_Click({ Export-History })
$btnReset.add_Click({ Reset-Counters })
# ------------------------------------------------------------------ help
$HelpText = @'
PINGWATCH - HOW IT WORKS
========================

PingWatch keeps an eye on your network connection, one step at a time, and plays a
gentle chime when something stops answering. It also keeps a record, so you can see
afterwards what failed, when, for how long, and where along the path it started.

Nothing is installed. PingWatch contacts the targets in your list, your DNS server and
the routers along your path (Auto-Detect traces the route toward 1.1.1.1). To test
whether your network redirects DNS, it also asks Google's DNS server (8.8.8.8), and may
download Google's public list of DNS server addresses. No accounts, no telemetry, no
update checks. ReadMe.txt has the full list, under PRIVACY AND NETWORK TRAFFIC.


QUICK START
-----------
1. Click the blue  Auto-Detect Path...  button (top left). PingWatch finds your
   router, your cable modem (if it has one), your provider's first router, adds three
   big internet services and a DNS lookup test (named Name Lookup), and shows you the
   list before using it. If this PC has network drives, it first asks whether to watch
   the computers they're on (File Server rows); if this PC's DNS server is a separate
   device on your network, it adds a DNS Server row that pings it.
2. Click the big bar in the middle ("Click here to start watching").
3. Leave it running. Minimize puts it on the taskbar as usual; the X button closes
   it. To keep it watching out of sight instead, turn on Settings > X Button Hides
   PingWatch in the Notification Area.


THE MAIN WINDOW
---------------
Top row        Auto-Detect Path; Add Presets (well-known internet checks or Tailscale
               devices); Start Watching / Stop Watching (same as clicking the big bar).
Second row     How many targets (rows, up to 20), and chime volume.
Third row      How often to check, and how many misses in a row before the alarm.
Target rows    One per thing being watched (see TARGETS below). Up to 10 show at
               once (fewer, down to 5, on a small screen, so the graph keeps its
               room); with more, the list gets its own scrollbar and a line under it
               says which rows are out of view. That line turns red and blinks when
               a row out of view goes DOWN, until you've scrolled it into view (then
               it stays red while the row is down). Click the line to scroll there.
                 On     checkbox. Uncheck to pause just that row, even while running.
                 Name   optional friendly name used in the log, graph and reports.
                 Target what to check.
                 Check  how it's checked, in words: Ping, Lookup (a DNS lookup, not a
                        ping), or a port named for what it's used for - Web 443 (the
                        secure web port big sites always answer), Files 445 (Windows
                        file sharing, often open when ping is blocked), RDP 3389...
                        Hover over it for why that check.
               Right-click a row for: Clear Row (empties it), Remove Well-Known
               Checks (takes out only the rows Add Presets added, keeps your own,
               moves them up and sets Number of Targets to match), and Clear All
               Targets... (asks first, then offers
               Auto-Detect Path; also in the Settings menu). Only the Name and Target
               boxes change: history, outage records and settings are kept. These
               work while stopped.
                 Status what happened on the last check, and how long it took.
                 Lost   checks with no answer on a quiet line since you last started
                        watching (or pressed Reset Counters), out of the quiet-line
                        checks. "+3 load" = 3 more lost while this PC's own traffic
                        was filling the line (see BUSY LINE AND THE QUEUE CHECK). Hover
                        over it for the full split.
Buttons        Mute, Test Sound, Show/Hide Plotter, Summary..., Export CSV...,
               Reset Counters (starts the Lost column, Summary's "This Session" and
               the "Down since" line afresh; saved history and the graph are kept).
The big bar    The overall picture, and the Start / Stop button (like the Start
               Watching button at the top). Click it to start or stop. The small
               line at its bottom says what a click will do.
               While watching, its left end says LOCAL NETWORK and its right end
               INTERNET, each OK, PARTIAL (some down), DOWN (none answering) or
               "Not Checked" (see LOCAL NETWORK AND INTERNET below).
Top right      The last outage, how many there were today and in the last 30 days,
               and how many times each target has gone down since PingWatch opened.
Events         What happened, newest first. Click a line and press Ctrl+C to copy it
               (Ctrl+A then Ctrl+C copies everything). The line to the right of the
               "Events" heading is the queue check (see BUSY LINE AND THE QUEUE CHECK).
Graph          Latency of the last 10 to 100 checks for every target (see THE GRAPH).

Colors: green = answering, orange = missed a check, slow, or some targets down,
red = the local network or the internet is down, gray = stopped or paused (or
"NO REPLY, Path OK", see INCIDENTS), blue = nothing set up yet.

Settings that change how checks are made are grayed out while watching. Click the
bar to stop, change them, then start again.


LOCAL NETWORK AND INTERNET
--------------------------
Each row counts toward one end of the big bar, by its address:
  LOCAL NETWORK  private addresses (192.168.x.x, 10.x.x.x, 172.16-31.x.x): your
                 router, modem and other devices in the building.
  INTERNET       public addresses: your provider's router, Cloudflare, Quad9,
                 Google, and any other site on the internet.
  The DNS lookup row, Tailscale rows and DEVICES count toward neither; if one
  fails, the middle says so and the bar turns orange.
  A DEVICE is something on your network that isn't a step on the way to the
  internet: an address on this PC's own subnet that isn't your router (a server,
  NAS or printer), or a private address listed after the first internet row (such
  as File Server and DNS Server rows). One going down never means your network is
  down, and the path-order "break" in INCIDENT lines leaves devices out.
OK means every row on that side answers. PARTIAL means some are down. DOWN means
none answer. "Not Checked" means no rows of that kind are in the list - run
Auto-Detect Path... to add them. Hover over either end to see which rows it uses.

The bar turns red only when one side is DOWN. One target down while others on the
same side still answer turns it orange, so one busy server isn't treated as an
internet outage. Each red spell is logged as an OUTAGE and kept for the top-right
panel and its counts.


TAILSCALE
---------
If this PC runs Tailscale, Add Presets... > Tailscale Devices (also Settings > Add
Tailscale Devices...) lists the devices in your tailnet - name, Tailscale address,
system and whether Tailscale sees it online. Check the ones to watch and choose
how to check them: Ping, or a port such as Remote Desktop (3389). They are added
after your current targets, named after the device with -TS on the end (e.g.
office-pc-TS), so it's clear the check goes over Tailscale.
  - Tailscale rows are TAILNET: they count toward neither LOCAL NETWORK nor
    INTERNET. One going down turns the bar orange and names it in the middle, but
    never says your own connection is down.
  - They are left out of the path-order "break" in INCIDENT lines, since they are
    not steps on this building's path to the internet.
  - Windows PCs often don't answer ping because of their firewall. If a device
    shows DOWN while it is on, use a port it really uses, e.g. 100.x.y.z:3389.
  - A device's Tailscale address stays the same wherever it is, so its row keeps
    working when it changes networks.
With a VPN connected, Auto-Detect Path says so: the routers it finds past your own
router are the VPN's (named VPN Gateway and VPN Hop), and the internet rows then
describe the VPN's path, not this building's. Disconnect the VPN and run it again to
watch this building's own connection.

While watching, a VPN connecting or disconnecting is noted in Events ("VPN connected" /
"VPN disconnected", with the new DNS server) and in a notification. Plain "dns" rows
and the DNS hijack check move to the new DNS server straight away, and checks lost
while the traffic moved over aren't counted. If the targets were set up for the other
path, it suggests Auto-Detect Path: the Auto-Detect Path button turns orange and can
be clicked even while watching, and clicking the notification does the same. Either
way PingWatch stops, runs Auto-Detect Path (it still asks before replacing your
targets) and starts watching again. A VPN takes a few seconds to connect or
disconnect, and the internet can drop meanwhile: an outage that ended just before
PingWatch saw the change isn't counted either.

VPN Gateway has a private address, but it belongs to the VPN, so it counts toward
neither LOCAL NETWORK nor INTERNET. It goes DOWN when the VPN is off; that's expected.

A hop row (VPN Gateway, VPN Hop, ISP, Upstream router) can drop off the path without
going down: a VPN often picks another server when it reconnects. The old hop still
answers, just slower than the targets after it. When a hop's fastest reply in the last
minute is clearly slower than every internet target after it, Events notes "PATH
CHANGED" and the Auto-Detect Path button turns orange, with a notification if
notifications are on. Run Auto-Detect Path to update the targets.

A network adapter (Ethernet, Wi-Fi) switched off in Windows - in Network Connections,
Device Manager or by a script - is noted in Events ("Network adapter disabled in
Windows: Ethernet (...)" and "...enabled again", with how long it was off), with a
notification if notifications are on. If an outage starts after an adapter was
switched off, the OUTAGE line names it. Adapters already off when watching starts
get one line then. Hidden, virtual, VPN and Bluetooth adapters are left out. That
outage always counts, even if the VPN reconnects or the PC changes connection as the
adapter comes back.

Auto-Detect Path... asks whether to add Tailscale devices when Tailscale is running
(Yes opens the same device list), keeps your Tailscale rows, skips Tailscale hops when
looking for your provider, and warns if this PC sends its internet traffic through a
Tailscale exit node (the path would then be that device's connection, not this
building's).
Tailscale Devices needs Tailscale installed and connected on this PC; it only
reads the device list from Tailscale and changes nothing there.


WELL-KNOWN INTERNET CHECKS
--------------------------
Add Presets... > Well-Known Internet Checks (also Settings > Add Well-Known Internet
Checks...) fills the rows after your targets with checks of big companies: the
public DNS servers of Google, OpenDNS, AdGuard, Control D, DNS.SB and
Cloudflare (dns: rows - a name lookup each check), then the websites of Microsoft,
Amazon, Apple, GitHub, Wikipedia, Facebook, Netflix, Cloudflare and Bing (port 443 -
the connection a browser opens first). None are pinged: big targets often throttle
pings, which would look like lost checks. Each is a different company, so when many
fail together it's your connection, not one of them. Ones already in your list are
skipped. Auto-Detect Path offers the same after it fills in the path, when rows are
left. While a VPN is connected the DNS ones are left out: VPNs usually only let this
PC use their own DNS server, so lookups to other companies would always fail.
They're also left out when this network redirects DNS. Auto-Detect Path (and Add
Presets, when it hasn't checked in the last 10 minutes) tests whether a lookup sent
to Google DNS (8.8.8.8) really reaches Google: whether it answers faster than a ping
to 8.8.8.8 can (then something nearby answered), and which DNS server Google's own
servers were asked by (o-o.myaddr.l.google.com, checked against the ranges Google
publishes for its DNS servers). If it's redirected - a filter or security service on
the router, say - lookups to any public DNS server only time that redirect, and the
notes and Events say so.


TARGETS - WHAT A ROW CAN CHECK
------------------------------
192.168.1.1  or  example.com
    Ping. The simplest "are you there?" check. Shows the round-trip time in ms.

example.com:443  (any host:port)
    Port check. Opens a TCP connection to that port and closes it again, timing how
    long the connection takes. Use it for things that ignore ping, or to check that a
    particular service (a web server on 443, a camera DVR, etc.) is really listening.
    "port closed" means the device answered but nothing is listening on that port.

dns
    DNS lookup test - see the next section.

dns:1.1.1.1  (or any DNS server's address)
    The same DNS lookup test, aimed at that DNS server instead of this PC's own.


THE DNS LOOKUP TEST  (target: dns)
----------------------------------
What DNS is:  every website and app first has to turn a name like www.google.com into
an address before it can connect. That lookup is done by a DNS server - usually your
router, your provider, or a public service such as Quad9 (9.9.9.9) or Cloudflare
(1.1.1.1). Windows shows which one this PC uses; PingWatch finds it automatically: the
DNS server of the connection Windows sends internet traffic through. With a VPN
connected, that's the VPN's DNS server, and a plain "dns" row follows the VPN
connecting and disconnecting (within a minute).

What the test does:  on every check, PingWatch sends one question - "what is the
address of www.google.com?" - straight to that DNS server and times the answer.
It deliberately skips the answers Windows has saved (its DNS cache), so the time you
see is the server really answering, not a copy kept on this PC. A normal time is a
few ms for a router, and roughly 5 to 40 ms for a server out on the internet.

Why it is worth watching:  ping and DNS can fail separately.
  - DNS down, everything else up:  "connected, but nothing loads". Websites and apps
    stop working even though the connection itself is fine. Things that connect by
    address keep working. The fix is usually the DNS server or its setting, not the
    line - try a different DNS server.
  - DNS slow, pings fast:  pages hesitate for a moment before they start loading.
  - DNS down along with everything past the modem:  an ordinary internet outage;
    DNS failed because nothing outside could be reached.

What the messages mean:
  "DNS server x looked up www.google.com in 21 ms"   working normally
  "timed out"                     no answer within the timeout
  "nothing answering on that port"  the address answered, but it is not a DNS server
  "failed the lookup (SERVFAIL)"   the server is up but could not get an answer itself
  "refused the lookup"            the server will not answer this PC
  "says www.google.com does not exist"  something is badly wrong with that server
  "no DNS server is set on this PC"  the network adapter has no DNS server

The DNS row is not counted as a step along the path, so it never moves the "break"
in an INCIDENT line. Use dns:1.1.1.1 or dns:9.9.9.9 in a spare row to compare a
public DNS server against your own.


DNS HIJACK CHECK  (automatic, every time you start)
---------------------------------------------------
PingWatch asks this PC's DNS server about a made-up name that cannot exist. An honest
server answers "no such name", and the log says "DNS hijack check passed". Some
routers and providers instead answer with an address of their own, so that mistyped
web addresses land on an ad or search page. That is DNS hijacking: it hides real
errors and can break some programs. If it happens you get a WARNING line in Events
and a notification. Using a public DNS server such as Quad9 or Cloudflare (set on the
router or the network adapter) usually avoids it.


ALARMS AND SOUNDS
-----------------
- A row turns DOWN only after "Misses Before Alarm" misses in a row, so a single lost
  packet is never an alarm. Before that it shows MISSED 1/3, 2/3 in orange.
- Down: a soft falling chime, repeated every "Repeat Alarm" seconds while anything is
  down. Back up: a rising chime (can be turned off). Slow: a soft two-note chime (can
  be turned off).
- Down Sound and Back Up Sound (More Settings) choose the sound: Chime, Bell, Beeps,
  Glide, or Custom File... for a .wav, .mp3 or .wma of your own. Play tries it. A
  custom file follows the Volume setting, stops after 15 seconds, and if it's missing
  or won't play, PingWatch plays Chime instead and says so in Events.
- Mute turns all chimes off until you click Unmute. It is not remembered: PingWatch
  always starts with sound on.
- Quiet Hours: no chimes between two times of day. Everything else carries on.
- Test Sound plays the Down sound at the chosen volume.


SETTINGS MENU
-------------
Start with Windows (in tray)    adds a shortcut to your Startup folder; PingWatch then
                                starts hidden in the tray and begins watching.
Chime When a Target Comes Back  rising chime when a down target answers again.
Chime When a Target Is Slow     soft chime when a row turns SLOW.
Windows Notifications           a Windows notification each time a target goes down,
                                comes back or turns slow, and for DNS hijacking.
                                Off by default; everything is in Events and the log
                                either way. The one-time "still running in the tray"
                                reminder always shows.
Quiet Hours                     no chimes during the hours set in More Settings.
Trace Route When a Target Goes Down
                                once per outage, traces the route to that target and
                                logs where the replies stop.
Rows Are in Path Order          turn on if row 1 is nearest this PC (router, modem, ISP,
                                internet). PingWatch then works out where along the
                                path a failure or delay starts (see INCIDENTS).
X Button Hides PingWatch in the Notification Area
                                off (normal): the X button closes PingWatch. On: X
                                hides it in the notification area and it keeps
                                watching; Exit (tray menu or Settings) closes it.
More Settings...                the numbers below.
Exit PingWatch                  stops watching and closes PingWatch completely.

MORE SETTINGS
-------------
Timeout (ms)            how long to wait for each answer (default 1000).
Repeat Alarm (s)        how often the down sound repeats; 0 = once (default 30).
Down Sound              Chime, Bell, Beeps, Glide or Custom File... (see ALARMS AND
Back Up Sound           SOUNDS). The Play button beside each tries it.
Slow Over (ms)          a row turns SLOW after "Misses Before Alarm" replies in a row
                        slower than this; 0 = off.
Spike Over (ms)         any single reply slower than this is logged as a SPIKE
                        (default 250); 0 = off.
Busy Line Over (Mb/s)   checks made while this PC sends or receives at least this
                        much count as "under load". 0 = automatic (default): half
                        the highest rate PingWatch has seen on this network adapter.
Keep History (days)     how long the daily check files are kept (default 31).
Quiet Hours from / to   the times used by Quiet Hours.
Clear History...        deletes every saved check, the daily totals and the outage and
                        spike record, and clears the graph and counters (after a test,
                        for example). Settings, targets and PingWatch.log are kept.
                        Only while stopped; it asks first, and can't be undone.


INCIDENTS, SPIKES AND WHERE THE PROBLEM IS
------------------------------------------
With "Rows Are in Path Order" turned on:
- INCIDENT lines appear when rows go down together, and say where the break is, for
  example "break between Modem and ISP" (inside your provider) or "break at the first
  step: this PC, its network connection, or Router" (inside your home or office).
- If only one row is down while rows further along still answer, the line says it is
  that target, not the connection.
- When the incident is over, its line names the worst break it had (the one closest to
  this PC) and every row that was down during it. If the break moved, for example
  because the router came back before the VPN, it adds what was left and for how long.
  A smaller break that goes on for 30 seconds or more gets its own incident.
- A hop - the router, the cable modem's status address (192.168.100.1), or a row named
  ISP, Router, Modem, Gateway, Upstream or Hop - that stops answering while a row
  further along still answers shows "NO REPLY, Path OK" (gray) instead of DOWN: no
  alarm, and it isn't counted as an outage. Traffic is clearly getting through it;
  busy routers and modems often skip replies to pings sent to themselves (a cable
  modem moving close to a gigabit, for example). If the rows past it stop answering
  too, it turns DOWN as usual, counted from when they stopped.
- The same kind of hop missing a single ping while this PC's own traffic fills the line,
  with rows further along still answering, shows "MISSED 1/3 (busy)" in gray and
  leaves the big bar green ("busy line, skipping pings: Modem"). Events still lists
  the miss, marked "(under load)".
- SPIKE lines group slow replies from the same round and say where the delay starts.

THIS PC'S OWN TRAFFIC
- Above the graph, "This PC: in / out Mb/s" shows how busy this PC's connection is
  right now (megabits per second).
- DOWN, SLOW, SPIKE and INCIDENT lines end with what this PC was doing at the time,
  for example [this PC was receiving 48.2 Mb/s and sending 0.3 Mb/s] or
  [this PC's own traffic was light]. A spike while this PC was busy is likely its
  own traffic filling the line. A spike while it was quiet points to the network or
  the provider.
- Only this PC is measured. Other computers, phones or TVs on the same network are
  not visible from here.


BUSY LINE AND THE QUEUE CHECK
-----------------------------
- A check is "under load" when this PC's own traffic was at least the busy level
  while it was out: half the highest rate PingWatch has seen on this network adapter
  (learned by itself, separately for Wi-Fi and cable), or "Busy Line Over" in More
  Settings. A few lost or slow replies then are expected: the line is full and its
  queue is overflowing. So they are counted apart:
    Lost column   quiet-line loss first, "+N load" for the rest
    Summary       "Idle Loss" and "Load Lost" columns
    Events        "missed 1 of 3 (under load)"
    History CSV   Load column = busy;  Export CSV: UnderLoad = yes
- The queue check (right of the Events heading) runs whenever the line is busy - run
  a speed test such as waveform.com/tools/bufferbloat while watching. PingWatch
  compares each path row's replies with its quiet-line replies:
    the first row (router) slows down     queue on this PC's own link, often Wi-Fi
    only the internet rows slow down      queue past the router: modem or provider
    nothing slows down much (< 15 ms)     no meaningful bufferbloat
  Downloads and uploads are judged separately. When the line goes quiet again, one
  QUEUE CHECK line goes to Events, the log and the ISP report. Rows between the router
  and the provider (such as the modem's own address) are left out: a busy modem is
  slow to answer pings to itself, which says nothing about traffic passing through.
  Needs "Rows Are in Path Order" and a few quiet-line replies first.


THE GRAPH
---------
- One colored line per target, the same color as its row number. The bottom axis
  counts checks ago; "now" is the latest.
- Lost checks break the line and show an x in the "lost" lane under the graph. The
  lane only appears while a lost check is on the graph.
- Legend: last, average and jitter (how much the time jumps between replies, in ms)
  and lost, for the checks shown. Hover over a name to highlight its line: it's drawn
  thicker and on top, and the other lines fade (their lost marks are hidden). Click
  the name to pin it: the highlight stays, and "Pinned: (name) - click to clear" shows
  above the lines. Click it again, or anywhere else on the graph, to go back to all
  lines; click another name to switch. A click that only brings PingWatch to the front
  doesn't pin or clear anything.
- Scale: "Fit All" fits the biggest value. "Normal Range" keeps rare spikes from
  flattening everything; spikes above the top are marked with a small triangle and
  their real value.


SUMMARY, REPORTS AND HISTORY
----------------------------
Summary...      uptime, outages, longest outage, latency (min / average / median /
                95th percentile / max), jitter and spikes for each target, for this
                session, today, or the last 7, 30 or 365 days. Copy, Export CSV,
                History Folder, and ISP Report... buttons are at the bottom.
ISP Report...   a plain-text file for the chosen period that lists outages and
                spikes and where they started, ready to send to your provider.
Export CSV...   saves the checks currently in memory (with latency and jitter).

Files, all kept in the same folder as PingWatch.ps1:
  PingWatch.settings.json   your settings and targets
  PingWatch.log             the event log (rolls over to PingWatch.old.log at 1 MB)
  history\                  one CSV of every check per day, daily totals, and an
                            events file of outages and spikes
If that folder can't be written to, they go to %LOCALAPPDATA%\PingWatch instead.
To share PingWatch without your own targets, send only PingWatch.ps1 and
PingWatch.cmd.


KEEPING ITS RECORDS RIGHT
-------------------------
- Sleep: when the PC sleeps or hibernates, anything that was down is closed at the
  moment it went to sleep (sleep isn't counted as an outage), and checks resume 15
  seconds after waking, once the network is back. Events says "Back after ...".
- Clock changes: when daylight saving time starts or ends, the time zone changes, or
  Windows corrects its clock, outages and timers in progress are adjusted so their
  lengths stay right. Events says what changed.
- A different network: if this PC's router changes while watching (another site, a
  phone hotspot, Wi-Fi instead of cable), Events and a notification say so. Targets of
  the network it left (router, modem, local devices) show "Other Network" and are
  paused - not counted as down - and they resume by themselves when the PC is back,
  with a "Back on the original network" notification.
  Anything that stopped answering during the switch isn't counted as an outage. A cable
  or Wi-Fi drop with no other network joined still counts, as before.
- The same router through a different connection: unplugging the cable while Wi-Fi to
  the same router is up (or the other way around) isn't a different network. Events says
  "Connection changed", and checks lost while Windows moved its traffic over aren't
  counted as loss or outages. To watch the new
  network instead, stop, run Auto-Detect Path, and start again.
- Power outages: settings and daily totals are saved to a temporary file and swapped in,
  keeping the previous copy as .bak; a damaged file is replaced by its .bak at the next
  start. A history or events line cut short is skipped.
- Errors: if something unexpected goes wrong, PingWatch notes it in Events, saves the
  details in PingWatch-crash.log beside PingWatch.ps1, and keeps running.
- Health check: 10 minutes after opening, then once a day, Events and the log show how
  much memory and how many Windows handles PingWatch is using, and how much that has
  changed. Numbers that keep climbing day after day point to a leak.


WI-FI, REPORTS AND COPYING SETTINGS
-----------------------------------
- Wi-Fi: on a PC using Wi-Fi, the signal strength is recorded every 10 seconds while
  watching (history\PingWatch-wifi-yyyy-MM-dd.csv) and shown beside the traffic
  readout: green at 60% or more, amber at 40-59%, red under 40%. (In the readout,
  download "in" is green and upload "out" is red.) Events notes a new network, access
  point or channel, and an OUTAGE line says what the signal was doing when it started,
  to tell weak Wi-Fi from an internet problem. On Windows 11 24H2 and later, Windows
  only shows apps the network name and access point when Location is on (Settings >
  Privacy & security > Location); the signal is recorded either way.
- Monthly report: on the 1st of each month (or the next time PingWatch runs), last
  month's report is saved to the reports folder (Settings > Monthly Reports Folder):
  outages, how long the connection was up, where the breaks were, and a summary by
  target - ready to send to your internet provider.
- Data used: hover over the speed readout above the graph to see how much this PC has
  downloaded (in) and uploaded (out) today and this month. It counts whenever PingWatch
  is open, watching or not; other devices aren't included. Summary and the reports show
  it for their period. 1 GB = 1,000 MB.
- Export Settings / Import Settings (Settings menu): copy the targets and settings to
  another PC. Import asks first, keeps that PC's history, saves its old settings as
  PingWatch.settings.before-import.json and restarts PingWatch. Stop watching first.


TRAY AND STARTING UP
--------------------
- The X button closes PingWatch. Turn on Settings > X Button Hides PingWatch in the
  Notification Area to have X hide it there instead; it keeps watching.
- Minimize puts it on the taskbar as usual.
- The tray icon shows the worst state (gray, green, orange, red). Double-click it
  to open PingWatch; right-click it for Show, Mute and Exit.
- To close PingWatch completely: Exit in the tray icon's menu, or Settings > Exit
  PingWatch.
- Only one PingWatch runs per folder. Starting it again (for example while Start
  with Windows already has it in the tray) just brings the running one to the
  front. Copies in different folders run separately, each with its own files.
- PingWatch.cmd starts it without a console window. It also accepts options:
    -Target 192.168.1.1,example.com:443,dns   watch these instead of the saved list
    -Interval 5  -Threshold 3                 override those two settings
    -AutoStart                                start watching straight away
    -Minimized                                start hidden in the tray
'@

$script:HelpForm = $null
$script:HelpBox  = $null
# opens (or brings forward) the help window, scrolled to a heading if one is given
function Show-Help([string]$Heading = '') {
    if (-not $script:HelpForm -or $script:HelpForm.IsDisposed) {
        $hf = New-Object System.Windows.Forms.Form
        $hf.Text = 'PingWatch - Help'
        $hf.StartPosition = [System.Windows.Forms.FormStartPosition]::CenterScreen
        $hf.ShowInTaskbar = $true
        $hf.Icon = $form.Icon
        $wa = [System.Windows.Forms.Screen]::FromControl($form).WorkingArea
        $hf.Size = New-Object System.Drawing.Size([Math]::Min(760, $wa.Width - 40), [Math]::Min(720, $wa.Height - 40))
        $hf.MinimumSize = New-Object System.Drawing.Size(420, 300)

        $hb = New-Object System.Windows.Forms.TextBox
        $hb.Multiline = $true
        $hb.ReadOnly = $true
        $hb.WordWrap = $true
        $hb.ScrollBars = [System.Windows.Forms.ScrollBars]::Vertical
        $hb.BackColor = [System.Drawing.Color]::White
        $hb.Font = New-Object System.Drawing.Font('Consolas', 10)
        $hb.Dock = [System.Windows.Forms.DockStyle]::Fill
        $hb.Text = $HelpText -replace "`r?`n", "`r`n"

        $bottom = New-Object System.Windows.Forms.Panel
        $bottom.Dock = [System.Windows.Forms.DockStyle]::Bottom
        $bottom.Height = 44
        $bClose = New-Object System.Windows.Forms.Button
        $bClose.Text = 'Close'
        $bClose.Size = New-Object System.Drawing.Size(90, 28)
        $bClose.Anchor = [System.Windows.Forms.AnchorStyles]::Top -bor [System.Windows.Forms.AnchorStyles]::Right
        $bClose.Location = New-Object System.Drawing.Point(($bottom.Width - 102), 8)
        $bClose.add_Click({ $script:HelpForm.Close() })
        $bottom.Controls.Add($bClose)
        $bottom.add_Resize({ param($src, $evt) $src.Controls[0].Left = $src.ClientSize.Width - 102 })

        $hf.Controls.Add($hb)
        $hf.Controls.Add($bottom)
        $hf.CancelButton = $bClose
        $script:HelpForm = $hf
        $script:HelpBox = $hb
        $hf.Show($form)
    } else {
        if ($script:HelpForm.WindowState -eq [System.Windows.Forms.FormWindowState]::Minimized) {
            $script:HelpForm.WindowState = [System.Windows.Forms.FormWindowState]::Normal
        }
        $script:HelpForm.Activate()
    }
    # jump to the heading (or the top), with nothing highlighted
    $hb = $script:HelpBox
    $pos = 0
    if ($Heading) { $pos = [Math]::Max(0, $hb.Text.IndexOf($Heading)) }
    $hb.SelectionStart = $hb.Text.Length
    $hb.ScrollToCaret()
    $hb.SelectionStart = $pos
    $hb.SelectionLength = 0
    $hb.ScrollToCaret()
    $script:HelpForm.ActiveControl = $hb
}

function Show-About {
    $msg = "$AppTitle`r`n`r`n" +
        "Watches your router, modem, provider and the internet, and chimes when something stops answering.`r`n`r`n" +
        "No install and no admin rights. No accounts, no telemetry, no update checks. It only contacts what its checks and tests need; ReadMe.txt lists everything.`r`n`r`n" +
        "Settings, log and history are kept in:`r`n$AppDir`r`n`r`n" +
        "Copyright (C) 2026 LastGoodHop. Free software under the GNU GPL v3.0, with no warranty (see LICENSE.txt)."
    [void][System.Windows.Forms.MessageBox]::Show($form, $msg, 'About PingWatch',
        [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Information)
}

$miHelp.add_Click({ Show-Help })
$miHelpDns.add_Click({ Show-Help 'THE DNS LOOKUP TEST' })
$miAbout.add_Click({ Show-About })

# Deletes the saved history (every check, daily totals, outage and spike record) and clears the
# graph and counters in the window. Settings, targets and PingWatch.log are kept. Only while stopped.
function Clear-History {
    if ($script:Running) { return }
    $msg = "Delete all saved history?`r`n`r`n" +
        "This permanently deletes:`r`n" +
        "  - every saved check (the history folder, one file per day)`r`n" +
        "  - the daily totals that Summary uses`r`n" +
        "  - the outage and spike record used by the ISP report and the outage box`r`n" +
        "  - the daily totals of data used`r`n" +
        "and clears the graph, the Lost column and the outage counts.`r`n`r`n" +
        "Your settings, targets and the log file (PingWatch.log) are kept.`r`n`r`n" +
        "This can't be undone."
    $ans = [System.Windows.Forms.MessageBox]::Show($dlgSettings, $msg, 'PingWatch - Clear History',
        [System.Windows.Forms.MessageBoxButtons]::YesNo, [System.Windows.Forms.MessageBoxIcon]::Warning,
        [System.Windows.Forms.MessageBoxDefaultButton]::Button2)
    if ($ans -ne [System.Windows.Forms.DialogResult]::Yes) { return }

    Close-HistoryWriter
    $deleted = 0; $failed = 0
    if (Test-Path -LiteralPath $HistoryDir) {
        foreach ($f in @(Get-ChildItem -LiteralPath $HistoryDir -File -Filter 'PingWatch-*')) {
            try { Remove-Item -LiteralPath $f.FullName -Force -ErrorAction Stop; $deleted++ } catch { $failed++ }
        }
    }
    $script:Daily = @{}
    $script:DataDaily = @{}
    $script:SessionIn = 0.0
    $script:SessionOut = 0.0
    $script:NetOutages.Clear()
    $script:NetOutStart = $null
    $script:DownCounts.Clear()
    $script:AppOpened = [DateTime]::Now
    $script:SessionStart = [DateTime]::MinValue
    foreach ($r in $Rows) {
        Reset-RowStats $r
        $r.Loss.Text = ''
        $r.TipLoss = ''
    }
    $script:OutPanelKey = ''
    Update-OutagePanel
    Request-PlotRedraw
    if ($failed -gt 0) {
        Write-Log ("History cleared: {0} file(s) deleted, {1} could not be deleted (open in another program?)" -f $deleted, $failed) -ToFile
        [void][System.Windows.Forms.MessageBox]::Show($dlgSettings,
            "$failed history file(s) could not be deleted. They may be open in another program, such as Excel. Close it and try again.",
            'PingWatch - Clear History', [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Warning)
    } else {
        Write-Log ("History cleared: {0} file(s) deleted" -f $deleted) -ToFile
    }
}
$btnClearHist.add_Click({ Clear-History })

function Show-MoreSettings {
    $btnClearHist.Enabled = -not $script:Running
    [void]$dlgSettings.ShowDialog($form)
    $miQuiet.Text = Get-QuietText
    Save-FormSettings
    Update-Overall
    if ($script:ShowPlot) { $script:PlotBox.Invalidate() }
}
$miMore.add_Click({ Show-MoreSettings })
$miExportSet.add_Click({ Export-SettingsFile })
$miImportSet.add_Click({ Import-SettingsFile })
$miReports.add_Click({ Open-ReportsFolder })
$btnAdd.add_Click({ $mnuAdd.Show($btnAdd, (New-Object System.Drawing.Point(0, $btnAdd.Height))) })
$miAddTailscale.add_Click({ Show-TailscaleDialog })
$miTailscale.add_Click({ Show-TailscaleDialog })
$miAddWellKnown.add_Click({ Add-WellKnownTargets })
$miWellKnown.add_Click({ Add-WellKnownTargets })
$btnDetect.add_Click({ Invoke-Redetect })
$cmbVolume.add_SelectedIndexChanged({
    $Settings['Volume'] = [string]$cmbVolume.SelectedItem
    $script:SoundsWarmAt = [DateTime]::Now.AddSeconds(1)
    Save-Settings
})
$chkRecovery.add_CheckedChanged({
    $Settings['RecoveryChime'] = $chkRecovery.Checked
    Save-Settings
})
$chkNotify.add_CheckedChanged({
    $Settings['Notify'] = $chkNotify.Checked
    Save-Settings
})
$chkCloseToTray.add_CheckedChanged({
    $Settings['CloseToTray'] = $chkCloseToTray.Checked
    Save-Settings
})
$chkTrace.add_CheckedChanged({
    $Settings['TraceOnDown'] = $chkTrace.Checked
    Save-Settings
})
$chkPathOrder.add_CheckedChanged({
    $Settings['PathOrder'] = $chkPathOrder.Checked
    Save-Settings
})
$numSpike.add_ValueChanged({
    $Settings['SpikeMs'] = [int]$numSpike.Value
    Save-Settings
})
$cmbScale.add_SelectedIndexChanged({
    if ($cmbScale.SelectedIndex -eq 1) { $script:PlotScale = 'Normal' } else { $script:PlotScale = 'All' }
    $Settings['PlotScale'] = $script:PlotScale
    Save-Settings
    $script:PlotBox.Invalidate()
})
$numHistDays.add_ValueChanged({
    $Settings['HistoryDays'] = [int]$numHistDays.Value
    Save-Settings
})
$chkSlowChime.add_CheckedChanged({
    $Settings['SlowChime'] = $chkSlowChime.Checked
    Save-Settings
})
$numSlow.add_ValueChanged({ if ($script:ShowPlot) { $script:PlotBox.Invalidate() } })
foreach ($ctl in @($chkQuiet, $dtpQuietFrom, $dtpQuietTo)) {
    if ($ctl -is [System.Windows.Forms.CheckBox]) { $ctl.add_CheckedChanged({ Save-FormSettings; Update-Overall }) }
    else { $ctl.add_ValueChanged({ Save-FormSettings; Update-Overall }) }
}
$chkStartup.add_CheckedChanged({
    if ($script:SyncingStartup) { return }
    Set-StartupShortcut $chkStartup.Checked
    # show what actually happened (e.g. if creating the shortcut failed)
    $script:SyncingStartup = $true
    $chkStartup.Checked = Test-StartupShortcut
    $script:SyncingStartup = $false
})

# Hides the window to the notification area; PingWatch keeps watching. The first time in a run
# it says where it went (not when it starts hidden, e.g. with Windows).
function Hide-ToTray([switch]$Quiet) {
    $form.Hide()
    if (-not $Quiet -and -not $script:TrayHintShown) {
        $script:TrayHintShown = $true
        Show-Balloon 'Still running' 'PingWatch is in the notification area. Double-click its icon to open it; right-click it and choose Exit to close it.' 'Info' -Always
    }
}
$lstLog.add_KeyDown({
    param($src, $evt)
    if ($evt.Control -and $evt.KeyCode -eq [System.Windows.Forms.Keys]::C) {
        Copy-LogLines; $evt.Handled = $true; $evt.SuppressKeyPress = $true
    } elseif ($evt.Control -and $evt.KeyCode -eq [System.Windows.Forms.Keys]::A) {
        Select-AllLogLines; $evt.Handled = $true; $evt.SuppressKeyPress = $true
    }
})
# right-clicking a line that isn't selected selects just that line first
$lstLog.add_MouseDown({
    param($src, $evt)
    if ($evt.Button -ne [System.Windows.Forms.MouseButtons]::Right) { return }
    $idx = $lstLog.IndexFromPoint($evt.Location)
    if ($idx -ge 0 -and -not $lstLog.GetSelected($idx)) {
        $lstLog.ClearSelected()
        $lstLog.SetSelected($idx, $true)
    }
})
$miLogCopy.add_Click({ Copy-LogLines })
$miLogCopyAll.add_Click({ Copy-LogLines -All })
$miLogSelAll.add_Click({ Select-AllLogLines })

$tray.add_DoubleClick({ Show-Main })
# clicking a notification: run Auto-Detect Path if that one offered it, otherwise show PingWatch
$tray.add_BalloonTipClicked({
    $act = $script:BalloonAction
    $script:BalloonAction = ''
    if ($act -eq 'Redetect') { Invoke-Redetect -FromNotice } else { Show-Main }
})
$miShow.add_Click({ Show-Main })
$miSilence.add_Click({ Switch-Mute })
$script:ReallyExit = $false
$script:Closing = $false       # set once the window is really closing
$miExit.add_Click({ $script:ReallyExit = $true; $form.Close() })
$miExitApp.add_Click({ $script:ReallyExit = $true; $form.Close() })

$form.add_Shown({
    # a Startup shortcut made by an older version ran powershell.exe directly, which leaves an
    # empty Windows Terminal window open on Windows 11; remake it to go through conhost.exe
    if ($chkStartup.Checked) {
        try {
            $oldLnk = (New-Object -ComObject WScript.Shell).CreateShortcut($StartupLnk)
            if ($oldLnk.TargetPath -notmatch 'conhost\.exe$') { Set-StartupShortcut $true }
        } catch { }
    }
    # now that the window is on its screen, fit it to that screen
    Update-Layout
    Update-Overall
    # first run on this computer: offer to set the targets up straight away
    if ($FirstRun -and -not $AutoStart -and -not $Minimized) {
        $ask = [System.Windows.Forms.MessageBox]::Show("Welcome to PingWatch.`r`n`r`nFind your router, modem and internet provider automatically and set up the targets now?`r`n`r`n(You can do this any time with the blue Auto-Detect Path button.)",
            'PingWatch - First Run', [System.Windows.Forms.MessageBoxButtons]::YesNo, [System.Windows.Forms.MessageBoxIcon]::Question)
        if ($ask -eq [System.Windows.Forms.DialogResult]::Yes) { Invoke-DetectPath }
    }
    if ($StorageFallback) { Write-Log "Script folder is read-only; settings and log are in $AppDir" }
    else { Write-Log "Settings and log are saved in $AppDir" }
    if ($script:SettingsNote) { Write-Log $script:SettingsNote -ToFile }
    if ($script:DailyNote) { Write-Log $script:DailyNote -ToFile }
    if ($AutoStart) {
        $hasTarget = $false
        for ($i = 0; $i -lt [int]$numCount.Value; $i++) { if ($Rows[$i].Box.Text.Trim()) { $hasTarget = $true } }
        if ($hasTarget) { Start-Watch }
    }
    if ($Minimized) { $form.BeginInvoke([System.Windows.Forms.MethodInvoker]{ Hide-ToTray -Quiet }) | Out-Null }
})
$form.add_FormClosing({
    param($src, $evt)
    # the X button (or Alt+F4) closes PingWatch, unless set to hide it in the notification area;
    # Exit in the menus, a Windows shutdown or sign-out, or Task Manager always close it
    if ($evt.CloseReason -eq [System.Windows.Forms.CloseReason]::UserClosing -and -not $script:ReallyExit -and $chkCloseToTray.Checked) {
        $evt.Cancel = $true
        Hide-ToTray
        return
    }
    $script:Closing = $true
    $timer.Stop()
    foreach ($r in $Rows) { Stop-Trace $r }
    # anything still going on is recorded first, as Stop does: otherwise an outage that was
    # still in progress at Exit or a Windows shutdown would be missing from the records
    if ($script:Running) {
        try {
            $why = 'PingWatch was closed'
            if ($script:Incident) { Close-Incident ([DateTime]::Now) $why }
            Close-NetOutage "still down when $why"
            Invoke-SpikeFlush ([DateTime]::Now) -Force
            Complete-LoadEpisode
            foreach ($r in $Rows) { if ($r.State -ne 'Off') { Close-RowSession $r $why } }
        } catch { Write-CrashLog $_ 'closing' }
    }
    Save-Daily
    Close-HistoryWriter
    if ($script:Running) { Write-Log 'Closed while watching' -ToFile }
    Save-FormSettings
    Stop-Chime
    $tray.Visible = $false
    $tray.Dispose()
})

Import-Daily
Import-DataDaily
Import-NetOutages
Update-OutagePanel
$outageTimer = New-Object System.Windows.Forms.Timer
$outageTimer.Interval = 30000
$outageTimer.add_Tick({ Update-OutagePanel })
$outageTimer.Start()
# another copy started from this folder asks this one to come to the front
$showTimer = New-Object System.Windows.Forms.Timer
$showTimer.Interval = 400
$showTimer.add_Tick({ if ($script:ShowSignal.WaitOne(0)) { Show-Main } })
$showTimer.Start()
$timer.Start()
$script:StartupDone = $true
try {
    [System.Windows.Forms.Application]::Run($form)
} catch {
    Write-CrashLog $_ 'main window'
    try {
        [void][System.Windows.Forms.MessageBox]::Show("PingWatch stopped because of an error:`r`n`r`n$($_.Exception.Message)`r`n`r`nDetails were saved in PingWatch-crash.log beside PingWatch.ps1.", 'PingWatch',
            [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Error)
    } catch { }
}

# after Import Settings: let go of this folder's single-instance lock, then start a fresh copy
if ($script:RestartAfterExit) {
    try { $script:InstanceMutex.ReleaseMutex() } catch { }
    try { $script:InstanceMutex.Dispose(); $script:ShowSignal.Dispose() } catch { }
    try {
        $hostExe = [System.Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
        $relaunchArgs = '"{0}" -NoProfile -ExecutionPolicy Bypass -STA -WindowStyle Hidden -File "{1}"' -f $hostExe, $ScriptPath
        Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\conhost.exe') -ArgumentList $relaunchArgs -WorkingDirectory (Split-Path -Parent $ScriptPath)
    } catch { }
}
