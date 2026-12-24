# PingWatch

I made PingWatch because I wanted something simple that would chime when part of my network stopped answering, and then tell me which part it was. It started out as a very simple program, and with the help of Claude, it became a fun project!

It watches your router, your modem, your internet provider and a few big sites, all at the same time. When something goes down you hear it, and PingWatch will tell you what part of your network isn't responding. That makes it a lot easier to tell if network issues are because of your router, modem, DNS, or a bigger outage at your provider. PingWatch will also detect Tailscale devices and ask if you would like to add them to the list of things to watch. It will also ask to add the computers behind any mapped network drives you have.

PingWatch is a large PowerShell script for Windows 10 and 11. There's nothing to install and you don't need admin rights. I run it on several of my own home computers as well as several office locations.

![PingWatch watching eight targets, with the live graph at the bottom](screenshot.png)

*Some of the names and addresses in this screenshot were swapped for examples.*

## Before you run it

This is a script you're downloading from the internet, so be careful with it like you would with any other. I encourage you or your AI to examine the code.

- Get it from the Releases page here, not from a copy someone else posted.
- It's plain text. Open `PingWatch.ps1` in Notepad and look it over first if you want to.
- It isn't digitally signed, so Windows or your browser might warn you about it.
- Please don't turn off your antivirus, SmartScreen or Smart App Control to get it running. If your antivirus says it found something, stop and [let me know](../../issues).
- If it's a work or school PC, ask whoever takes care of it first.

## Getting started

1. Download `PingWatch.zip` from the [latest release](../../releases/latest).
2. Before you extract it, and only if you trust it, right-click the zip and open Properties. Check Unblock at the bottom and click OK. If there's no Unblock box, skip this step.
3. Right-click the zip, pick Extract All, and put the folder on your Desktop or in Documents. Don't run it from inside the zip, and don't put it in Program Files.
4. Double-click `PingWatch.cmd`. The PingWatch.cmd is an easy way to run a PowerShell .ps1 file.
5. It'll offer to find your router, modem, provider, and DNS server for you. Click Yes, look over the list, and click Yes again.
6. Click the big bar in the middle to start watching.

**Smart App Control blocked it, nothing happened, or a window flashed and closed?** Windows probably blocked the files because they were downloaded. Delete the folder you extracted, then go back to step 2 and unblock the zip before you extract it again. That's what got it running on my Windows 11 laptop with Smart App Control on. If you've already been using PingWatch, don't delete the folder, because your settings and history are in it. Unblock `PingWatch.ps1` and `PingWatch.cmd` the same way instead. `ReadMe.txt` has a few more things to try.

## What you'll see the first time

Setup only takes a minute. Here's what it looked like on one of my PCs. I was connected to a VPN, so yours will probably say Modem and ISP where mine says VPN.

<details>
<summary><b>Show the setup screenshots</b></summary>

**1. PingWatch offers to set itself up.** Click Yes.

![The welcome message, offering to find your router, modem and internet provider](images/first-run-1-welcome.png)

**2. If you have network drives, it asks about those too.** Click Yes to watch the computers they're on, or No to skip them.

![A question asking whether to watch computers that this PC has network drives on](images/first-run-2-network-drives.png)

**3. It shows you what it found.** Look over the list and click Yes to use it.

![The list of targets PingWatch found, with notes](images/first-run-3-path-found.png)

**4. It offers to add some well-known websites.** This part is optional.

![A question offering to add well-known websites to the list](images/first-run-4-presets.png)

**5. You're ready.** Click the big gray bar to start watching.

![The main window with the list filled in, stopped and ready to start](images/first-run-5-ready.png)

**6. Green means it's answering.** Facebook is blocked on my network, so PingWatch said it was down and I unchecked it. You can do the same with anything you don't want to watch.

![PingWatch running with 16 targets up and the live graph](images/first-run-6-watching.png)

*Some of the names and addresses in these screenshots were swapped for examples.*

</details>

### If you use Tailscale

If Tailscale is running on your PC, setup has a couple of extra steps. These are from my Windows 11 laptop. If you don't use Tailscale, you won't see any of this.

<details>
<summary><b>Show the Tailscale screenshots</b></summary>

**1. PingWatch notices Tailscale and asks about your devices.** Click Yes to pick some, or No to skip it.

![A question asking whether to add Tailscale devices to watch](images/tailscale-1-found.png)

**2. Check the ones you want to watch and click Add.** A lot of Windows PCs don't answer pings. If one says DOWN when you know it's on, the note at the bottom tells you what to try.

![A list of Tailscale devices with one checked](images/tailscale-2-pick-devices.png)

**3. They show up in the list with -TS on the end of the name.** Click Yes to use the list.

![The list of targets PingWatch found, with a Tailscale device at the end](images/tailscale-3-path-found.png)

**4. Now they're watched along with everything else.** If only a Tailscale device goes down, the bar turns orange and names it. It won't tell you your own network or internet is down.

![PingWatch running with 20 targets up, including a Tailscale device](images/tailscale-4-watching.png)

*The device names and some of the addresses in these screenshots were swapped for examples.*

</details>

You can add more later with Add Presets > Tailscale Devices.

## What it does

- Watches up to 20 things at once by ping, port or DNS lookup
- Waits for 3 misses in a row before it chimes, so one lost ping won't bother you (you can change that)
- Shows a live graph. Click a name next to it to pin that line.
- Keeps a history of outages, and can write up a report to send to your provider
- Shows where things slow down when your connection is busy (bufferbloat)
- Notices when a VPN connects or disconnects
- Can watch your Tailscale devices too, if you use Tailscale.

Press F1 in the program for the full guide.

## What it connects to

No accounts, no telemetry, no update checks. Your settings and history stay on your PC.

It does have to talk to some things to do its job:

- Obviously, anything on your list. Each one gets a ping, a port check, or a DNS lookup.
- Your DNS server, including one lookup of a made-up name each time you start watching
- The router(s) between you and the internet, when it's finding your path or tracing an outage
- Google's DNS server, to check whether your network redirects DNS. It may also download Google's public list of DNS server addresses for that.

If you want to share PingWatch with someone, send them the zip, not your own folder. PingWatch saves your settings, logs, and history in its folder, and they have your addresses and device names in them. You may want to keep some of that to yourself.

## Updating or removing it

To update, exit PingWatch, download a new .zip from GitHub, and copy the new files over the old ones. Your settings and history will remain intact.

To remove it, turn off Start with Windows in Settings if you turned it on, exit, and delete the folder. It leaves one small, harmless registry entry for notifications. `ReadMe.txt` tells you how to remove that too.

## Found a problem?

[Open an issue](../../issues) and tell me what version you have and what happened. Issues are public, so take out any addresses or names you don't want people to see.

This is the first thing I've ever put on GitHub. It's a hobby project, so it comes as is, with no warranty. I hope it helps someone at least half as much as it has helped me!

Ken

## License

Copyright (C) 2026 LastGoodHop. PingWatch is licensed under the [GNU GPL v3.0](LICENSE). You can use it, change it, and share it. If you share a changed version, you have to share its code under the same license.
