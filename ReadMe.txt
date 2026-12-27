PINGWATCH  -  READ ME
=====================
Version 1.0.0

PingWatch watches your network connection one step at a time - your router, your
modem, your internet provider, and a few big internet services - and plays a gentle
chime when something stops answering. It keeps a record of every check, so you can
see afterwards what failed, when, for how long, and where along the path it started.

It is a single PowerShell script with a small launcher. Nothing is installed, no admin
rights are needed, and there are no accounts, telemetry or update checks.

For a full guide to every feature, open PingWatch and press F1 (Help menu).


WHAT'S NEW IN 1.0.0
-------------------
First public release.


WHAT YOU NEED
-------------
- Windows 10 or Windows 11 (Windows PowerShell 5.1 is built in). PowerShell 7 also
  works.
- PingWatch.cmd and PingWatch.ps1, kept together in one folder.


THE FILES THAT COME WITH IT
---------------------------
PingWatch.cmd    The launcher. Double-click this to start PingWatch. It starts the
                 script with no console window.
PingWatch.ps1    The program itself.
PingWatch.ico    The PingWatch icon, for shortcuts (optional - PingWatch draws its
                 own window and tray icons). Keep it beside PingWatch.ps1 and
                 "Start with Windows" uses it for its shortcut too.
ReadMe.txt       This file.
LICENSE.txt      The license: GNU General Public License v3.0.


HOW TO RUN IT
-------------
1. Put PingWatch.cmd and PingWatch.ps1 in a folder you can write to, for example
   a folder on your Desktop or in Documents. (Avoid C:\Program Files - see FILES IT
   CREATES below.)
2. Double-click PingWatch.cmd.
3. The first time, PingWatch offers to find your network path automatically. Click
   Yes, check the list it shows, and click Yes again. (You can do this any time with
   the blue "Auto-Detect Path..." button at the top left.)
4. Click the big bar in the middle of the window ("Click here to start watching").
5. Minimize puts PingWatch on the taskbar as usual, and X closes it. To keep it
   watching out of sight instead, turn on Settings > X Button Hides PingWatch in the
   Notification Area: X then hides it by the clock (double-click its icon to bring
   it back), and Exit in the icon's right-click menu or Settings > Exit PingWatch
   closes it.

To have it start by itself: Settings menu > Start with Windows (in tray).

A desktop shortcut with the PingWatch icon: right-click PingWatch.cmd > Show more
options > Send to > Desktop (create shortcut). Then right-click the new shortcut >
Properties > Change Icon... > Browse..., and pick PingWatch.ico.


IF IT WON'T START
-----------------
Nothing happens, or a window flashes and closes:
- Files downloaded from the internet or received by email are marked as "from the
  internet" and can be blocked. Right-click PingWatch.ps1 > Properties, check
  "Unblock" at the bottom of the General tab (if it is there), click OK. Do the same
  for PingWatch.cmd. Or, in PowerShell, from the PingWatch folder:
      Unblock-File .\PingWatch.ps1, .\PingWatch.cmd
  Only do this for a copy you trust.
- A company or school PC may have a Group Policy that controls PowerShell script
  execution. Group Policy overrides the launcher's own setting, so PingWatch may be
  blocked on such PCs. Ask whoever manages the PC.
- Some antivirus products block scripts launched from .cmd files. Check its history
  or quarantine.

To see an error message instead of a silent failure, open PowerShell in the
PingWatch folder and run:
      powershell.exe -NoProfile -ExecutionPolicy Bypass -STA -File .\PingWatch.ps1


WHAT IT DOES
------------
- Watches 1 to 20 targets at once, every 2 seconds by default. Up to 10 rows show at
  once (as few as 5 on a small screen); with more, the list scrolls, and a line
  under it says which rows are out of view. It blinks red when a row out of view
  goes DOWN (until you've scrolled to it) and scrolls there when clicked.
- Alarm only after 3 misses in a row (adjustable), so one lost packet is never an
  alarm. Gentle synthesized chimes: down, slow, and back up. Mute at any time.
  Quiet Hours turns chimes off overnight.
- Choose the Down and Back Up sounds in Settings > More Settings: Chime, Bell, Beeps,
  Glide, or a .wav, .mp3 or .wma file of your own (Custom File...). Play tries each
  one. Repeat Alarm, in the same window, sets how often the Down sound repeats while
  anything is down (0 = once). A custom file follows the Volume setting and stops
  after 15 seconds; if it's missing or won't play, PingWatch plays Chime instead.
- Windows notifications for down / back up / slow are OFF by default, so testing
  doesn't flood the notification center. Turn them on in Settings > Windows
  Notifications. Everything is in Events and the log either way.
- Check column: how each row is checked, in words - Ping, Lookup (a DNS lookup, not a
  ping), or a port named for what it's used for (Web 443, Files 445, RDP 3389...).
  Hover over it for why that check.
- Right-click a row (while stopped) to clear it, to Remove Well-Known Checks (only the
  rows Add Presets added; your own rows are kept and move up, and Number of Targets
  drops to match), or to Clear All
  Targets... (asks first, then offers Auto-Detect Path; also in the Settings menu).
  History, outage records and settings are kept.
- Status per row: UP / MISSED / SLOW / DOWN with the reply time. The big bar shows
  the overall state and is the Start / Stop button, as is the green Start Watching
  (red Stop Watching) button at the top. Its two ends say whether the
  LOCAL NETWORK (private addresses: router, modem) and the INTERNET (public
  addresses) are OK, PARTIAL or DOWN. It turns red only when a whole side is down.
  The tray dot shows the worst state (gray, green, orange, red).
- Top right: the last outage (when, how long, how long ago), outages today and in
  the last 30 days, and how many times each target has gone down since PingWatch
  was opened. Outages are kept in the history folder, so they survive restarts.
- Live graph of the last 10 to 100 checks per target, with average, jitter and loss.
  Hover over a name in the legend to highlight that target's line (the others fade);
  click the name to pin it (keep it highlighted), and click it again, or anywhere
  else on the graph, to go back. A note above the lines shows which one is pinned.
- "Rows Are in Path Order": when several targets fail or slow down together, one
  line says where along the path it starts, for example "break between Modem and
  ISP" (your provider) or "break at the first step" (inside your building).
- A router, modem or provider hop that stops answering pings while the rows past it
  still answer shows "NO REPLY, Path OK" instead of DOWN - no alarm, no outage.
  Busy modems often ignore pings sent to themselves while passing traffic fine.
  A single missed ping from such a hop while this PC fills the line shows gray
  "MISSED 1/3 (busy)" and leaves the big bar green.
- Switching between cable and Wi-Fi on the same router is noted as "Connection
  changed"; checks lost during the switch aren't counted as loss or outages.
- Busy line: checks made while this PC's own traffic fills the line (a speed test, a
  big download) are counted apart. The Lost column shows quiet-line loss, with
  "+N load" for the rest; Summary has "Idle Loss" and "Load Lost" columns.
- Queue check: while the line is busy, PingWatch works out where the delay builds -
  on this PC's own link (often Wi-Fi), past the router (modem or provider), or
  nowhere much - and writes one QUEUE CHECK line when the line goes quiet. Run a
  bufferbloat test (waveform.com/tools/bufferbloat) while watching to use it.
- Reset Counters button: starts the Lost column, Summary's "This Session" and the
  "Down since" line afresh, keeping saved history and the graph.
- Optional route trace when a target goes down, to show where replies stop.
- Spikes (single slow replies) are logged and grouped.
- Every spike, slow, down and incident line notes this PC's own traffic at the time,
  so you can tell "this PC was busy" from "the line was quiet - it's the network".
  Only this PC is measured; other devices on the network are not visible.
- DNS hijack check each time you start (see below).
- Summary: uptime, outages, latency (median, 95th percentile), jitter and spikes for
  this session, today, or the last 7, 30 or 365 days.
- ISP report: a plain-text report of outages and spikes for a period, ready to send
  to your internet provider.
- Export of the checks to a CSV file for a spreadsheet.


WHAT A TARGET CAN BE
--------------------
192.168.1.1 or example.com   Ping. "Are you there?" plus the round-trip time.
example.com:443              Port check: opens a TCP connection to that port. Use for
                             devices that ignore ping, or to check a service (web
                             server, camera recorder, etc.) is really listening.
dns                          DNS lookup test of this PC's own DNS server.
dns:1.1.1.1                  DNS lookup test of that DNS server instead.
100.x.y.z (Tailscale)        Any of the above for a device in your tailnet; see
                             TAILSCALE DEVICES. Counted as TAILNET.

Auto-Detect fills in: Router, Modem (if one answers at 192.168.100.1), ISP (your
provider's first router), Cloudflare 1.1.1.1, Quad9 9.9.9.9, Google, and Name Lookup.
Name Lookup doesn't ping: on every check it asks the DNS server this PC uses to look
up a name and times the answer. Its target shows that server's address (for example
dns:192.168.50.1).
If the PC's DNS server ever changes, edit it, or type just dns to always follow the
PC's current DNS server.

If this PC has network drives, Auto-Detect Path first asks whether to watch the
computers they're on. Each gets a File Server row (for example SERVER:445) that checks
the file-sharing port instead of pinging, since Windows' firewall often blocks pings
between PCs. It asks every time, also about computers already in your list. If this
PC's DNS server is a separate device on your network (not the router), a DNS Server
row pings it, so you can tell the device being off from its DNS service failing.

Devices: a target on this PC's own subnet that isn't a router (a server, NAS or
printer), or a private address listed after the first internet row, counts as a
device, not as LOCAL NETWORK. One going down turns the bar orange and names it, but
never says your network is down, and the path-order INCIDENT analysis leaves it out.

With a VPN connected: PingWatch uses the DNS server of the connection Windows sends
internet traffic through, which is the VPN's, so a plain dns row follows the VPN
connecting and disconnecting. Auto-Detect Path also says when a VPN is in the way:
the routers it finds past your own router are the VPN's (named VPN Gateway and VPN
Hop), and the internet rows describe the VPN's path, not this building's. Disconnect
the VPN and run Auto-Detect Path again to watch this building's own connection.

While watching, a VPN connecting or disconnecting is noted in Events ("VPN connected"
or "VPN disconnected", with the new DNS server) and in a Windows notification. Plain
dns rows and the DNS hijack check move to the new DNS server straight away, and
checks lost while the traffic moved over aren't counted. If the targets were set up
for the other path, PingWatch suggests running Auto-Detect Path again: the
Auto-Detect Path button turns orange and can be clicked even while watching, and
clicking the notification does the same. PingWatch then stops, runs Auto-Detect Path
(it still asks before replacing your targets) and starts watching again. A VPN takes
a few seconds to connect or disconnect, and the internet can drop meanwhile: an
outage that ended just before PingWatch saw the change isn't counted either.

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
Windows" and "...enabled again", with how long it was off), with a notification if
notifications are on. If an outage starts after an adapter was switched off, the
OUTAGE line names it. Adapters already off when watching starts get one line then.
Hidden, virtual, VPN and Bluetooth adapters are left out. That outage always counts,
even if the VPN reconnects or the PC changes connection as the adapter comes back.


WELL-KNOWN INTERNET CHECKS
--------------------------
Add Presets... > Well-Known Internet Checks (also Settings > Add Well-Known Internet
Checks...) fills the rows after your targets, as many as there's room for, with:
  DNS lookups:  Google dns:8.8.8.8, OpenDNS dns:208.67.222.222, AdGuard
                dns:94.140.14.14, Control D dns:76.76.2.0, DNS.SB
                dns:185.222.222.222, Cloudflare dns:1.0.0.1
  Websites:     www.microsoft.com, www.amazon.com, www.apple.com, github.com,
                www.wikipedia.org, www.facebook.com, www.netflix.com,
                www.cloudflare.com, www.bing.com (all on port 443)
None are pinged: big targets often throttle pings, which would look like lost checks.
Each is a different company, so when many fail together it's your connection. Ones
already in your list are skipped. After Auto-Detect Path fills in the path, it offers
to fill the remaining rows the same way.
While a VPN is connected the DNS lookups are left out: VPNs usually only let this PC
use their own DNS server, so lookups to other companies would always fail.
They're also left out when this network redirects DNS (a filter or security service
on the router answering every lookup itself). Auto-Detect Path tests for that: a
lookup sent to Google DNS (8.8.8.8) that answers faster than a ping to 8.8.8.8 can,
or one that reaches Google's servers from a DNS server that isn't Google's (checked
against the list Google publishes at www.gstatic.com/ipranges/publicdns.json, which
PingWatch downloads once per run for this). The notes and Events say what it found.


TAILSCALE DEVICES
-----------------
If this PC runs Tailscale, Add Presets... > Tailscale Devices on the main window
(also Settings > Add Tailscale Devices...) lists the devices in your tailnet. Check the
ones to watch and pick how to check them (ping, or a port such as Remote Desktop
3389); they are added after your current targets, named after each device with
-TS on the end (e.g. office-pc-TS), so it's clear the check goes over Tailscale.

- Tailscale rows count as TAILNET: neither LOCAL NETWORK nor INTERNET. A remote
  device going down turns the bar orange and names it, but never claims your own
  connection is down. They are also left out of the path-order INCIDENT analysis.
- Windows PCs often don't answer ping through their firewall. If a device shows
  DOWN while it's on, check a port it uses instead, e.g. 100.x.y.z:3389.
- Auto-Detect Path asks "Tailscale detected - add Tailscale devices?" when
  Tailscale is running; Yes opens the same device list before the summary.
- Auto-Detect Path keeps your Tailscale rows, ignores Tailscale hops when finding
  your provider, and warns if this PC uses a Tailscale exit node (the detected
  path would then be the exit node's connection, not this building's).
- PingWatch only reads the device list (tailscale status); it changes nothing in
  Tailscale. The button needs Tailscale installed and connected on this PC. It uses
  the tailscale.exe in Tailscale's own Program Files folder, and gives up after 5
  seconds if Tailscale doesn't answer, so PingWatch never freezes waiting for it.


THE DNS LOOKUP TEST
-------------------
Every website and app first has to turn a name like www.google.com into an address.
That is DNS, and it is done by a DNS server (your router, your provider, or a public
service such as Quad9 or Cloudflare). If DNS fails, the internet seems "connected
but nothing loads", even though pings still work.

A "dns" row sends the question "what is the address of www.google.com?" straight to
the DNS server this PC uses, on every check, and times the answer. It skips the
answers Windows has saved, so the time is the server really answering.
  DNS down, other rows up   ->  lookups are failing; the line itself is fine.
  DNS slow, pings fast      ->  pages hesitate before they start loading.
  DNS down with everything  ->  an ordinary internet outage.

DNS hijack check: each time you start, PingWatch asks the DNS server about a made-up
name that cannot exist. An honest server says "no such name" ("DNS hijack check
passed" in Events). If it answers with an address instead, your router or provider
is redirecting failed lookups (usually to an ad or search page) and you get a
WARNING line in Events (and a Windows notification, if those are turned on).


KEEPING ITS RECORDS RIGHT
-------------------------
- Sleep and hibernate: anything down is closed at the moment the PC went to sleep, so
  sleep is never counted as an outage, and checks resume 15 seconds after waking, once
  the network is back. Events says "Back after ...".
- Clock changes: when daylight saving time starts or ends, the time zone changes, or
  Windows corrects its clock, outages and timers in progress are adjusted so their
  lengths stay right. Events says what changed.
- A different network: if this PC's router changes while watching (another site, a
  phone hotspot, or Wi-Fi instead of cable), Events and a notification say so. Targets
  of the network it left (router, modem, local devices) show "Other Network" and are
  paused - not counted as down - and they resume by themselves when the PC is back on
  that network, with a "Back on the original network" notification. Anything that
  stopped answering during the switch isn't counted as an outage either. A cable or
  Wi-Fi drop with no other network joined still counts as an outage, as before. To
  watch the new network instead: stop, Auto-Detect Path, start.
- Power outages: settings and daily totals are saved to a temporary file and then
  swapped in, keeping the previous copy as .bak. A damaged file is replaced by its
  .bak at the next start (Events says so). A history or events line cut short is
  skipped.
- Errors: if something unexpected goes wrong, PingWatch notes it in Events, saves the
  details in PingWatch-crash.log and keeps running. If it can't start at all, it says
  so in a message instead of silently doing nothing. If you report a problem on
  PingWatch's GitHub page, the details in PingWatch-crash.log help. Remove any names
  or addresses you don't want others to see first.


HEALTH CHECK
------------
10 minutes after opening, then once a day, Events and PingWatch.log get a line like:
  Health check: PingWatch open 3 d 4 h; memory 92 MB, handles 640, GDI objects 85,
  USER objects 60 (since the first check: memory +2 MB, handles +5, GDI +0, USER +0)
On a PC left running for weeks, numbers that keep climbing day after day point to a
leak. A WARNING line appears if they get much higher than normal; restarting
PingWatch frees it.


WI-FI SIGNAL
------------
On a PC using Wi-Fi, while watching, PingWatch records the signal every 10 seconds:
- beside the traffic readout above the graph ("Wi-Fi 82%"; hover for details):
  green at 60% or more, amber at 40-59%, red under 40% (the signal is barely
  reaching). In the same readout, download ("in") is green and upload ("out") red;
- in history\PingWatch-wifi-yyyy-MM-dd.csv (time, network, signal %, dBm, channel,
  access point), deleted with the other history after "Keep History (days)";
- in Events when it joins a network, moves to another access point or channel, or
  disconnects;
- on the OUTAGE line, so you can tell weak Wi-Fi from an internet problem, e.g.
  "OUTAGE - internet down (since 14:02:10) [Wi-Fi signal 31%, weakest in the last
  minute 18% - weak]".
Windows 11 24H2 and later only show apps the network name and access point when
Location is on: Settings > Privacy & security > Location (and "Let desktop apps
access your location"). With it off, the signal is still recorded and Events says
the name is hidden. PCs on a cable skip all of this.


MONTHLY REPORT
--------------
On the 1st of each month (or the next time PingWatch runs), last month's report is
saved as reports\PingWatch-report-yyyy-MM.txt: connection outages and how long the
connection was up, outages with where the break was, targets that went down, latency
spikes, and a summary by target. Open the folder with Settings > Monthly Reports
Folder. It's the same layout as the ISP Report... button in Summary, for a whole
month.


DATA USED
---------
PingWatch counts how much this PC downloads ("in") and uploads ("out") whenever it is
open, whether it is watching or not. Hover over the speed readout above the graph to
see today's and this month's totals. Summary shows the total for its period, and the
ISP and monthly reports include it.
- Only this PC's traffic is counted, not other devices on the network, and only
  while PingWatch is open.
- It uses Windows' IPv4 interface statistics, the same counters as the speed
  readout. Microsoft's documentation doesn't say whether IPv6 traffic is included;
  on a network with IPv6 turned off it makes no difference.
- 1 KB = 1,000 bytes, 1 MB = 1,000 KB, 1 GB = 1,000 MB.
- Daily totals are kept for about 400 days in history\PingWatch-data.json.


COPYING SETTINGS TO ANOTHER PC
------------------------------
Settings > Export Settings... saves the targets, names and all settings to a .json
file (no history). On the other PC: stop watching, then Settings > Import Settings...
and pick the file. It shows the targets and asks first, keeps that PC's history,
saves its old settings as PingWatch.settings.before-import.json and restarts
PingWatch. Start with Windows is not copied: turn it on for each PC.


FILES IT CREATES
----------------
Everything PingWatch creates goes in the SAME FOLDER AS PingWatch.ps1:

  PingWatch.settings.json            Your settings, target list and names.
  PingWatch.log                      Event log (state changes, outages, spikes).
  PingWatch.old.log                  The previous log. The log rolls over at 1 MB,
                                     so the two together stay around 2 MB.
  PingWatch-crash.log                Only if something unexpected goes wrong: the
                                     details needed to fix it (rolls over at
                                     512 KB to PingWatch-crash.log.old).
  PingWatch-notify.png               The icon shown on PingWatch's Windows
                                     notifications (made automatically).
  PingWatch.settings.before-import.json
                                     Only after Import Settings: the settings
                                     this PC had before.
  reports\PingWatch-report-yyyy-MM.txt
                                     The monthly report, one per month.
  PingWatch.settings.json.bak        The previous copy of the settings, kept in case
                                     a save is ever interrupted (power outage).
  PingWatch.settings.damaged.json    Only if the settings file was ever found
                                     damaged: kept to look at, never used.
  history\                           Folder of saved checks:
    PingWatch-yyyy-MM-dd.csv         One file per day with every single check
                                     (Load column: "busy" when this PC's own
                                     traffic was filling the line; a "gap"
                                     line marks a lost check that was really
                                     a network or VPN switch).
                                     Deleted after "Keep History (days)"
                                     (default 31; Settings > More Settings).
                                     Written to disk every 10 seconds.
    PingWatch-daily.json             Daily totals for the Summary (about a year).
                                     Saved every 5 minutes. A .bak copy of the
                                     previous save sits beside it.
    PingWatch-wifi-yyyy-MM-dd.csv    Wi-Fi signal log per day (when using Wi-Fi),
                                     deleted after "Keep History (days)".
    PingWatch-data.json              Data used by this PC, per day (about 400 days).
    PingWatch-events.csv             Outages, spikes and queue checks, used by
                                     the ISP report and the top-right outage
                                     panel. Trimmed once a day to the last 400
                                     days.
  PingWatch-report-yyyyMMdd-HHmm.txt ISP reports - saved here unless you choose
                                     another place when saving.
  PingWatch-yyyyMMdd-HHmm.csv        Export CSV files - saved here unless you choose
                                     another place when saving.

Saving: Stop, Exit and a normal Windows shutdown save everything first. A crash or a
power outage can lose up to the last 10 seconds of checks and 5 minutes of daily
totals.

Disk space: the daily check files are the big ones. With 7 targets checked every
2 seconds, expect roughly 15 to 20 MB per day, so about 0.5 GB for 31 days. Fewer
targets, a longer check interval, or fewer days of history all reduce this.

Exceptions - the only things written anywhere else:
- "Start with Windows" puts a shortcut named PingWatch.lnk in your personal Startup
  folder (shell:startup). Turning it off removes the shortcut.
- If the PingWatch folder can't be written to (for example under C:\Program Files),
  all of the files above go to  %LOCALAPPDATA%\PingWatch  instead. The first line in
  Events always says where they are being saved.


MOVING, UPDATING AND REMOVING
-----------------------------
Updating:  replace PingWatch.ps1 (and PingWatch.cmd) with the new copies. Your
           settings, log and history stay, because they are separate files.
Moving:    if "Start with Windows" is on, turn it off first, move the whole folder,
           then turn it on again. The shortcut points at the old location otherwise.
Clearing:  Settings > More Settings > Clear History... (while stopped) deletes the
           history folder's files and resets the graph and counters - handy after
           testing. Settings, targets and PingWatch.log are kept.
Removing:  turn off Settings > Start with Windows, exit PingWatch, then delete the
           folder (check %LOCALAPPDATA%\PingWatch too if Events ever said files
           were saved there). One small registry entry stays behind: the name
           "PingWatch" for its notifications. It's harmless, but to remove it,
           delete this key in Registry Editor (your user account only):
             HKEY_CURRENT_USER\Software\Classes\AppUserModelId\PingWatch.NetworkMonitor


SHARING IT WITH SOMEONE ELSE
----------------------------
Send only PingWatch.cmd, PingWatch.ps1, PingWatch.ico, LICENSE.txt and this ReadMe.txt.
Do not send the settings file, the log, the history folder or the reports folder: they
contain your addresses, names, Wi-Fi network names and your connection history.
An exported settings file contains your targets and names too, so only give it to
PCs you look after. The script itself contains none of your targets.


COMMAND-LINE OPTIONS
--------------------
PingWatch.cmd passes options through to the script, for example from a shortcut:

  PingWatch.cmd -Target "192.168.1.1,example.com:443,dns" -AutoStart -Minimized

  -Target a,b,c    Watch these instead of the saved list (up to 20). The saved list
                   is not overwritten.
  -Interval 5      Seconds between checks (1-3600).
  -Threshold 3     Misses in a row before the alarm (1-100).
  -AutoStart       Start watching straight away.
  -Minimized       Start hidden in the notification area.

Only one PingWatch runs per folder: starting it again (for example while Start with
Windows already has it in the notification area) brings the running one to the
front instead of opening a second copy. Two copies sharing a folder would fight
over its files and double every chime. To watch two separate sets of targets at
the same time, put a copy of PingWatch in a second folder - each folder has its
own settings, log and history.


PRIVACY AND NETWORK TRAFFIC
---------------------------
PingWatch only contacts:
- the targets in your list, once per check (a ping, a TCP connection, or a DNS
  question for www.google.com sent to your DNS server);
- your DNS server once per Start, for the hijack check (a made-up name);
- when a target goes down and route tracing is on, the routers along the path;
- during Auto-Detect, your router, 192.168.100.1, and the routers on the way to
  1.1.1.1;
- Google's DNS server (8.8.8.8), when Auto-Detect Path or Add Presets tests whether
  this network redirects DNS (not while a VPN is connected). For that test it may also
  download one small file, Google's public list of DNS server addresses, from
  www.gstatic.com, at most once per run.
There are no accounts, no telemetry and no update checks, and PingWatch never downloads
or installs programs. All data stays in the files listed above.


LICENSE
-------
Copyright (C) 2026 LastGoodHop. Licensed under the GNU GPL v3.0.
You can use, change and share PingWatch. If you share a changed version, you have to
share its code under the same license. It comes with no warranty. The full terms are in
LICENSE.txt.
