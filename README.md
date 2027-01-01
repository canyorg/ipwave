<img src="assets/icon.svg" alt="SysNet Monitoring logo" width="96">

# SysNet Monitoring

**English** · [Türkçe](README.tr.md) · [Deutsch](README.de.md) · [Русский](README.ru.md)

SysNet Monitoring watches the network, security and system of one computer. A small panel on your desktop shows at a glance how you are online, and a click tells you **which program talks to whom, whether that is dangerous, and how to stop it**. For Linux and Windows.

Up to version 2.3 it was called IPWave.

![Closed panel, open panel and menu](assets/screenshot.png)

**Contents**

- [What it is for](#what-it-is-for)
- [Install](#install)
- [How to use it](#how-to-use-it)
  - [Where do I find what?](#where-do-i-find-what)
  - [What each row means](#what-each-row-means)
  - [Who your computer talks to](#who-your-computer-talks-to)
  - [History, most contacted sites and beaconing](#history-most-contacted-sites-and-beaconing)
  - [Full view with root rights](#full-view-with-root-rights)
  - [Risk score](#risk-score)
  - [Block an address or a website](#block-an-address-or-a-website)
  - [DNS test results](#dns-test-results)
  - [Speed report and history](#speed-report-and-history)
- [System and processes](#system-and-processes)
- [Security watch: autostarts, camera, USB, logins](#security-watch-autostarts-camera-usb-logins)
- [Weekly summary](#weekly-summary)
- [Security: score, kill switch, new programs, home network](#security-score-kill-switch-new-programs-home-network)
- [Traffic report: who got how much](#traffic-report-who-got-how-much)
- [Browser log: the exact website behind every address](#browser-log-the-exact-website-behind-every-address)
- [Automatic check and report](#automatic-check-and-report)
- [Connect an AI as your security analyst](#connect-an-ai-as-your-security-analyst)
- [Words explained](#words-explained)
- [What a good setup looks like](#what-a-good-setup-looks-like)
- [How often it refreshes](#how-often-it-refreshes)
- [Privacy](#privacy)
- [Limits](#limits)
- [How SysNet protects itself](#how-sysnet-protects-itself)
- [For developers](#for-developers)

## What it is for

- **See whether your VPN is really on.** The light is green when your traffic goes through a VPN and red when it does not. You get a notification when the VPN drops for more than 8 seconds, and another when it is back.
- **Find DNS leaks.** A VPN can be on while your own provider still sees which sites you look up.
- **Measure your internet.** Download, upload and ping, with a history, so you can show your provider how fast the line really is.
- **Find out what is slow.** Ping, packet loss and the busiest app tell you whether it is the line, a download or just one website.
- **Block what you do not want.** Any IP address or website, for 15 minutes, a week or until you remove it (Linux).
- **See where your data goes.** Download and upload per website, IP address, app and country, for today, the week or the month (Linux).
- **Spot dangerous addresses.** Every connection gets a risk score from 1 (green) to 10 (red), and a dangerous one triggers a notification.
- **Watch the computer itself.** Processor, cores, temperature, memory, disk, battery and its health, and all processes, with an alarm when the processor gets too hot.
- **Rate your protection.** A score out of 100, what is missing and how to fix it.
- **Cut the internet when the VPN drops** (kill switch), if you want (Linux).
- **Name every program**, tell you when one goes online for the first time, and block a whole program (Linux).
- **Connect an AI as your security analyst**, if you want: Claude or ChatGPT investigates every connection with your own API key. Off by default.
- **Know where you appear to be.** Public IP, country, city and provider, as websites see them.

## Install

**Fedora, Ubuntu, Debian**

```bash
git clone https://github.com/canyorg/sysnet-monitoring.git
cd sysnet-monitoring
bash install.sh
```

Update: `git pull && bash install.sh`. Coming from IPWave, your settings, history and blocks move over by themselves. Remove: `bash install.sh --uninstall`.

**Windows**: download `SysNetMonitoring.exe` from [Releases](https://github.com/canyorg/sysnet-monitoring/releases). It is not code-signed, so SmartScreen may warn you.

## How to use it

![Open panel with numbers](assets/panel.png)

| No. | What you see | What a click does |
|---|---|---|
| 1 | Your public IP address, as websites see it | Copies it |
| 2 | ↻ New IP | Runs the alias `newip` from your shell, otherwise `nordvpn connect` or the command of Mullvad. Another command: right-click → **Settings** → **Command for a new IP**. It runs in the background, so it cannot ask for a password. |
| 3 | Robot: the AI | Opens the AI window |
| 4 | **Menu** | Opens every function. A right-click anywhere on the panel does the same. |
| 5 | VPN light: green on, red off, with a ring when the kill switch is on | |
| 6 | Small arrow | Shows or hides the details |
| 7 | Last speed test | Starts a test (about 17 seconds), a second click stops it |
| 8 | Busiest program | Shows it in the system window |
| 9 | Servers you download most from (↓) and upload most to (↑) | Opens the connections with history and beaconing |
| 10 | Your local IP and Wi-Fi | Shows the devices in your home network |
| 11 | Processor, temperature, memory, battery | Opens the system window |
| 12 | Traffic of the last 30 seconds: blue comes in, orange goes out | |

**Good to know**

- **Move the panel** by dragging it. It remembers its place.
- **Sharing your screen?** Menu → **Hide IP** first.
- **Settings** in the menu: how often the speed test runs, temperature alarm, warnings, start at login. The language is in the menu too.

**First start:** open it once with the VPN **off**. SysNet then knows your own provider and can recognise a leak later.

### Where do I find what?

| You want to know … | Open |
|---|---|
| Is my VPN on, and is there a DNS leak? | The panel: VPN light and **Test** row |
| Which program is talking to whom right now? | Menu → **Connections** → **Now** |
| What happened yesterday at 3 a.m.? | **Connections** → **History** |
| Which sites and IP addresses do I contact most? | **Connections** → **Most contacted** |
| Is there malware that calls home regularly? | **Connections** → **Regular (beaconing)** |
| Who is in my home network, and which system do they run? | The **LAN** row, or menu → **Devices in my network** |
| What used up my data? | Menu → **Traffic report** |
| Why is the internet slow? | Menu → **Connection report** and **Speed report** |
| Why is the computer hot or slow? | Menu → **System and processes** |
| How do I make it cooler and quieter? | **System and processes** → **Power** |
| What made it hot at 3 p.m. yesterday? | **System and processes** → **Temperature**, then click the point in the chart |
| Did something new install itself to start with the computer? | Menu → **Security watch** |
| Who used my camera or microphone? | **Security watch** → **Camera and microphone** |
| Is my disk about to fail or fill up? | **System and processes** → **Disks** |
| Why does the computer start so slowly? | **System and processes** → **Start-up** |
| What happened this week? | Menu → **Weekly summary** |
| How well am I protected? | Menu → **Security** |
| How do I stop an address, a site or a program? | Right-click it in the connections list, or menu → **Block** |
| What does all this mean for me? | The robot icon: **Connect an AI** |

**Example: the computer feels strange, what now?**

1. Open **Security** and fix what is red.
2. Open **Connections** → **Now**. Red rows stand at the top. Double-click a program you do not know.
3. Open **Regular (beaconing)**. "Suspicious" with "belongs to no installed package" is the strongest sign.
4. Right-click → **Block program**. That stops it right away without deleting anything.
5. Unsure? Let the AI look at it, or save the history as JSON and show it to somebody who knows.

### What each row means

| Row | Meaning |
|---|---|
| Place | Country and city of your IP address |
| ISP | The provider that websites see. With a VPN this is the VPN's network. |
| DNS | The DNS server your system is set to use |
| OS | Your operating system and version |
| Test | Who really answers your DNS lookups |
| Speed | The last speed test, or the running one |
| App | The app with the most traffic (Windows: with the most connections). Click it to see its processes. |
| ↓ and ↑ | The server you download most from and upload most to: site, IP address and port |
| Data | Data used today and this month |
| LAN | Your address in the home network and the Wi-Fi name. Click it to see the devices in your network. |
| Sys | Processor, temperature, memory and battery. Click it for the system window. `+` means charging, `=` on power. |
| ↓ ms ↑ | Traffic now, with ping and packet loss in the middle |

Blue waves are incoming traffic, orange waves are outgoing, over the last 30 seconds.

### Who your computer talks to

![Connections window](assets/connections.png)

**What is it?** A live list of every connection your computer has open right now.

**What is it for?** To see who receives your data, find a program you do not know, or check that everything really goes through the VPN.

**How to use it.** Click the ↓ or ↑ row, or right-click → **Connections**. The list is live and shows for every connection: app, site, IP, port, and how much goes in and out. With a VPN it lists the connections **inside** the tunnel and names the VPN server separately.

- **Sites are recognised by their address.** Many websites sit behind Cloudflare, Fastly or Amazon. SysNet looks up a fixed list of almost 400 popular addresses in the DNS and compares them, so you see `chatgpt.com (Cloudflare)`. A site that is not on the list appears as "unknown site (Cloudflare)", and another site can share the same address.
- **The country and its flag** show where the address is registered. The table is built into the app, nothing is looked up online. Cloudflare, Google and others use one address all over the world, so the server that answers can be much closer.
- **"VPN/proxy"** (198.18.x.x) is a virtual address inside your computer, usually from a VPN or proxy.
- **Port 443** is normal encrypted web traffic, 22 is SSH, 53 is DNS. An app you do not know, or a lot of upload to a strange address, is worth a closer look.
- **Double-click a row: "What is this?"** shows the program's file, the package it came with, the service, who runs it, and the command to check it yourself. Look here first when a name means nothing to you.
- **"(system)"** marks a system service; `nordvpnd (system)`, for example, is NordVPN itself. **"Kernel, or just closed"** means the program behind the row is gone.
- **The faint rows at the bottom** do not go through the VPN: the tunnel itself and your home network. A yellow **"NOT through the VPN"** means that connection bypasses the VPN, so look into it.
- **"Hide IP"** also hides the ↓ and ↑ rows, because they show which sites you use.

### History, most contacted sites and beaconing

![History of connections](assets/past.png)

**What is it?** A diary of all connections of the last 90 days, with rankings and a search for beaconing. Beaconing means that a program reports to the same address again and again at the same interval.

**What is it for?** To answer "what was my computer doing last night?", to see which sites you contact most, and to find hidden malware, which often gives itself away by its steady rhythm.

**How to use it.** The connections window has four tabs. **Now** is the live list. The others look back over the last hour, 24 hours, 7 days, 30 days or everything, and you can search them for a site, IP, app or port.

- **History** lists every connection: date and time, how long, which program, where to, and how much. A double-click shows the program, a right-click blocks it.
- **Most contacted** counts connections per website and per IP address. Double-click a row to see them in the history.
- **Regular (beaconing)** finds programs that call an address at fixed intervals, the way malware asks its server for orders. For each one it shows the interval, how steady it is, a picture of the last 60 contacts and what speaks for or against it: blacklists, no package, unknown site, unusual port.
- **Download as JSON** saves the chosen period with connections, rankings and regular contacts, for example for a SIEM or your own script.

![Most contacted sites and addresses](assets/top.png)

![Regular contacts](assets/beacons.png)

**How far to trust it.** Mail, chat, push messages and updates are regular too, so a rhythm alone proves nothing, and "probably normal" is no guarantee either. At least 11 contacts are needed, and intervals below 25 seconds cannot be told from steady traffic. In simulations, intervals that vary by up to 20 % were found almost every time and random traffic was mistaken for a rhythm in at most 2 of 100 cases. With intervals that vary by half it takes 30 or more contacts. Connections shorter than the 10 seconds between two looks appear without a duration; the **full view** counts even those that nobody else sees, but not always with the name of the program.

### Full view with root rights

!["What is this?" window](assets/details.png)

**What is it?** Permission for SysNet to see what only the administrator (root) of a Linux computer may see.

**What is it for?** So that every row has a name. Without it some system services remain vague, and that makes people worry for no reason.

**How to use it.** Linux shows other users' programs in full only to root. SysNet asks at the first start; enter your password **once** and you see the program, file and user behind every connection, and QUIC sites such as YouTube are counted per address. To change it later: right-click → **Full view**.

The SysNet window itself does **not** run as root, because one bug in such a large program would then give away the whole computer. Instead a small service (`sysnet-view`) runs as root and starts with the computer. It answers only your user, accepts no commands and does not reveal program arguments. Changes always need your password. If you say no, SysNet still names system services.

### Risk score

**What is it?** A number from 1 to 10 for every address, from green to red.

**What is it for?** To see at a glance which connection deserves attention, without knowing anything about IP addresses.

| Score | Meaning |
|---|---|
| 1–3, green | Nothing known against it. An unknown owner, an unencrypted or an unusual port adds a point each. |
| 4–6, yellow | On one or two blacklists. Often a false alarm. |
| 7–10, red | On three or more blacklists, or in a network run by criminals (Spamhaus DROP). The row turns red and moves to the top. |

**How to use it.** Point at the score to see the reason. SysNet downloads the lists [IPsum](https://github.com/stamparm/ipsum) and [Spamhaus DROP](https://www.spamhaus.org/drop/) once a day and compares them **on your computer**, so nobody learns which addresses you use. It also checks every 10 seconds while no window is open and notifies you about each red address at most once a day. Very short connections in between can be missed. A 1 does not prove that an address is safe, and a red one does not prove an infection: look at the app first. Switch it off under right-click → **Settings** → **Warn about risky addresses**.

### Block an address or a website

![Block window](assets/block.png)

**What is it?** A switch that cuts an address or a website off from your computer, for a while or for good.

**What is it for?** To stop a suspicious connection at once, or to keep distracting sites away while you study.

**How to use it.** Linux only. Right-click a row in the connections list to block its IP, or right-click the panel → **Block** and enter an IP address, a range (`203.0.113.0/24`) or a website. Choose 15 minutes, 1, 3 or 8 hours, 1 or 7 days, or no end. To change the time later, for example to no end, select the row, choose the new time and click **Change time**, or right-click the row. Linux asks for your password on every change.

- **IP addresses** are blocked in the firewall in both directions, also through a VPN. Open connections break at once. One address can serve many websites; SysNet warns you when the owner is Cloudflare, Google or similar, and when it is your DNS or VPN server.
- **Websites** are blocked by name in `/etc/hosts`, together with `www.` and `m.`. Other subdomains and the servers a site loads videos from have other names. To block a website, use this rather than its IP.
- **It ends on time** (within a minute), even if SysNet is closed, and survives a restart. A small systemd timer does this. When the last block ends, SysNet removes its firewall table, its lines in `/etc/hosts` and the timer.
- **It is a helper, not a lock.** Anyone with the admin password can undo it, and a browser with its own proxy or VPN add-on can get around a blocked name.

### DNS test results

**What is it?** DNS turns names like `example.com` into IP addresses. The test finds out who does this for you.

**What is it for?** Whoever answers sees every website you look up. If your own provider answers although the VPN is on, that is a DNS leak.

**How to use it.** It runs by itself after every change of the address. Right-click → **Run DNS test** starts it now; the answer stands in the **Test** row.

| Result | Meaning |
|---|---|
| Name only | No VPN. This company answers your lookups. |
| No leak | Your VPN answers them. |
| Check | Someone else answers, for example Google or Cloudflare. Fine if you chose them. |
| **LEAK** | Your own provider answers them although the VPN is on. |

### Speed report and history

![Speed report](assets/speeds.png)

**What is it?** The record of your speed tests as a chart and averages.

**What is it for?** To prove to your provider that the line is too slow, and to see whether the VPN or the evening rush is to blame.

**How to use it.** The report shows your earlier speeds for the last day, week, month or all time: a chart, averages with and without VPN and by time of day, and how many tests were slow. Point at the chart to see a single test. You can copy the report or save it as CSV, for example for your provider.

![History window](assets/history.png)

**Under load** is the ping while the line is busy. If it is much higher than the normal ping, calls and games stutter whenever somebody downloads something. This is called bufferbloat.

## System and processes

![System window](assets/system.png)

**What is it?** A task manager in the style of btop: processor, memory, disk, battery and every running program.

**What is it for?** To find out why the fan is loud, why the computer is slow, how healthy the battery is, and to end a program that hangs.

**How to use it.** Click the **App** button or the **Sys** row on the panel, or right-click → **System and processes**.

- **Processor**: total use, use and temperature of every core, clock and load average. Two threads share one core, so their temperature is the same. The load average says how many tasks wanted to run at once over the last 1, 5 and 15 minutes; below the number of cores all is well.
- **Memory and disk**: how full and how much is free. "Free" memory is what programs can get right away.
- **Battery**: time left at the present use, power drawn, number of cycles, and **health**, the share of its original charge that it still holds. 80% and more is good, below 60% it is worn. Windows gives only the percentage and the time left. If a battery claims to be like new after many cycles, SysNet does not believe it and says **Health unclear**. Use it once from full to below 20% (with SysNet running, at least 50 points): it measures the energy delivered and shows the real health.
- **Processes**: search, click a column to sort, group by program. A double-click shows what it is, a right-click can block the program from the internet. **End process** asks politely, **Force to end** does not wait. Processes of the system need your password, and SysNet does not end those the computer needs to run.
- **Temperature alarm**: when the processor stays at 90 °C or more for 15 seconds, a notification names the busiest program. Change the limit or switch it off under right-click → **Settings** → **Temperature alarm**. It also warns when the processor never reaches that limit but stays at 80 °C (10 below the limit) or more on average for 10 minutes. Windows does not reveal the temperature.
- **Temperature** tab: average, highest and lowest temperature for the last 24 hours, week, month and year, the time at 80 °C or more, a chart, and how long the computer ran at which temperature. It measures only while SysNet is running; sleep and shutdown do not count. Up to 80 °C is comfortable for laptop processors.

![Temperature report](assets/heat.png)

### CPU usage report

![CPU usage report](assets/cpu.png)

**What is it?** The record of how busy the processor was, all cores together.

**What is it for?** To see whether the computer really had work to do when it was hot. Hot while it was idle points to dust or a blocked fan; hot and busy points to a program.

**How to use it.** Open the tab **CPU** and choose 24 hours, week, month or year. The chart shows average, lowest and highest, the bars below how long it ran at which usage. **Copy report** gives you a text, **Save report…** a CSV or JSON file; both contain usage and temperature of the chosen time. It measures only while SysNet is running and begins with version 3.3.

### Processor limit

![Processor limit](assets/limit.png)

**What is it?** The highest speed the processor may use, in percent of what it can reach.

**What is it for?** Less heat, a quieter fan and a longer battery, because the highest speeds cost the most power. Browsing, video and writing feel almost the same; games, video export and big calculations take longer.

**How to use it.** Open the tab **Power**, lower or raise the value with **−**, **+**, the slider or one of the four buttons, then click **Apply**. 70% is a good start for a laptop that gets too hot. **Remove the limit** goes back to 100%.

- **It stays.** SysNet sets it again after every start, also when the panel is closed, and checks once a minute because energy services can change it. So a value you set by hand in the terminal goes back too while a limit is on.
- On Linux with an Intel processor it does the same as `echo 70 | sudo tee /sys/devices/system/cpu/intel_pstate/max_perf_pct`, which alone is gone after a restart. Other processors are limited through `scaling_max_freq`. Linux asks for your password.
- On Windows it changes "Maximum processor state" in the active energy plan.
- Virtual machines usually do not allow it; the page says so.
- Uninstalling on Linux removes the limit. On Windows, click **Remove the limit** first.

**Automatic.** Tick **Automatic** to use one limit on battery and another one when plugged in. On Linux a third one starts when the processor reaches 90 °C and ends when it has cooled down to 75 °C. A small service of SysNet looks every 3 seconds; it has no network access.

### Battery protection

**What is it?** Charging stops at 60, 70, 80 or 90%.

**What is it for?** A lithium battery ages fastest when it is always full and warm. For a laptop that is mostly plugged in, 80% is a good value. Choose **Charge fully** before a long trip.

**How to use it.** Below the limit on the tab **Power**. It stays after a restart. The laptop has to support it (many ThinkPads, ASUS and others do); the page says so if it does not. On Windows only the program of the maker can do this.

### Which program was it?

Every 30 seconds SysNet notes how busy each program is. Click any point in the charts of temperature, CPU, memory or fan: on the right you see the programs of that moment. Without a click you see the busiest of the whole time. The records go back 90 days and contain only names of programs.

### Memory and fan

![Memory](assets/memory.png)
![Fan](assets/fan.png)

- **RAM** shows how full the memory was and which programs held most of it. Often above 90% means that the computer has to swap and becomes slow.
- **Fan** shows its speed. SysNet only looks and never controls the fan. If the processor is hot but the fan stands still, it says so. Some laptops and Windows do not reveal the speed.

### Disks

![Disks](assets/disks.png)

**What is it?** What the disks say about their own health (SMART), and how fast they fill up.

**What is it for?** To make a backup before a disk fails. A notification comes when a disk reports that it is failing.

**How to use it.** Open the tab **Disks**. "Life used" is the estimate of the maker for SSDs. After 5 days of records SysNet estimates when the disk will be full. A disk can also fail without a warning, so a backup is always worth it.

### Start of the computer

![Start of the computer](assets/start.png)

**What is it?** How long the last start took, which service took how long, and which programs start with the login.

**How to use it.** Open the tab **Start-up**. Select a service and click **Do not start it**. SysNet only offers this for a fixed list of services that nobody needs to work, log in or go online, such as `NetworkManager-wait-online`, and explains each. Programs at the login can be switched off in the lower table. Both can be switched on again in the same place. Windows shows the time of the start only to administrators.

## Security watch: autostarts, camera, USB, logins

![Security watch](assets/autostarts.png)

**What is it?** Four lists that write down what attackers leave behind. The first look only learns; after that a notification tells you about new things. Each kind can be switched off.

**What is it for?** To notice what an antivirus does not say: a new cron job, a strange keyboard, a program at the microphone.

**How to use it.** Right-click → **Security watch**.

- **Starts by itself** (persistence): autostart files, systemd services and timers, cron, shell files such as `.bashrc`, SSH keys, `ld.so.preload`, kernel modules, udev, PAM and, once a day, SUID programs. On Windows: Run keys, the startup folder, services, scheduled tasks and Winlogon. Every line has its [MITRE ATT&CK](https://attack.mitre.org/) number. **Unusual** marks commands like `curl … | sh` or files in `/tmp`; that is a hint, not a proof. What belongs to an installed package causes no notification. Click **I know these** when an entry is yours.
- **Camera and microphone**: which program used them, when and for how long. SysNet never sees or hears what is recorded.
- **USB**: which device was plugged in when. A new device that acts as a keyboard gets a warning, because a stick can pretend to be one and type commands (BadUSB).
- **Logins**: wrong passwords (login screen, `sudo`, SSH) and logins over SSH. A notification comes after 5 wrong passwords within 10 minutes or after an SSH login from a new address. Linux only.

![Camera and microphone](assets/camera.png)
![USB](assets/usb.png)
![Logins](assets/logins.png)

It looks for USB and camera every 5 seconds and for autostarts and logins every 5 minutes (Windows: 15). Something that is gone again in between can be missed.

## Weekly summary

![Weekly summary](assets/week.png)

Temperature, usage, data, new programs, events and the security score of the last 7 days on one page, with what is worth a look on top. Right-click → **Weekly summary**. Once a week a notification says that it is ready. You can copy it or save it as a web page that loads nothing from the internet.

## Security: score, kill switch, new programs, home network

![Security window](assets/security.png)

**What is it?** A check-up of your protection, a list of all programs that were online, and a list of the devices in your home network.

**What is it for?** To see what is missing and fix it, to notice a new program or an unknown device, and to stay protected when the VPN drops.

**How to use it.** Right-click → **Security**.

- **Score.** Updates, disk encryption, firewall, services open to the network, SELinux/AppArmor, screen lock, Wi-Fi encryption, DNS leak, kill switch and more. Select a row to read why it matters and what to do; some things SysNet does itself with **Fix now**. It counts only what it can read, and a high score is no guarantee. On Windows it checks fewer things.
- **Kill switch** (Linux). Turn it on in the menu while the VPN is connected. When the VPN drops, programs lose the internet and continue once it is back. It also holds after a restart. A ring around the VPN dot shows that it is on. The home network keeps working, and system services may still go online so that the VPN can reconnect. Virtual machines and containers are not covered. **Switch it off before you sign in to a hotel or café Wi-Fi.**
- **New programs.** SysNet learns your programs for one day, then tells you about each one that goes online for the first time. The **Programs** tab lists them all with package and data. "No package" may be something you downloaded yourself; if you do not know it, look closer.

  ![Programs that were online](assets/programs.png)

- **Block a program** (Linux). Right-click the program or its connection → **Block program**. It cannot go online through any address, its open connections are cut at once, and programs it starts are blocked too. A program that copies its file and runs it under another name can get around this.
- **Home network.** **Look for devices** shows the devices in your network with local IP, operating system, maker and name; so does a click on the **LAN** row. It looks every 15 minutes and reports new ones. This is on by default, but in a new network SysNet first asks once whether it is yours, and never scans one you said no to. **Only use it in your own network**, not in a dormitory or at work. If NordVPN blocks the home network: `nordvpn set lan-discovery on`.

  The operating system is a careful guess: SysNet pings the device and asks for its Windows name (NetBIOS), Bonjour and UPnP. It scans no ports and logs in nowhere. Point at the system to see what it was recognised by. Phones often hide everything, so "probably" stands next to a guess.

  ![Devices in the home network](assets/network.png)

## Traffic report: who got how much

![Traffic report](assets/traffic.png)

**What is it?** A bill of your data: who sent you how much and who got how much from you.

**What is it for?** To find out what used up your data plan, and whether a program uploads more than it should.

**How to use it.** Linux only. Right-click → **Traffic report** shows how much you downloaded from and uploaded to each website. Choose today, 7 days, 30 days or everything, and group by website, IP address, app or country. Click a column to sort: **↑ Upload** shows who got most of your data. Search for a name, point at a cell with "+2" to see all of them, right-click a row to block it, or save the report as CSV.

- **TCP connections are counted by the kernel**, so the amounts are close to exact. Missing are packet headers and connections that open and close within the 10 seconds between two looks.
- **UDP/QUIC.** YouTube, Google and many Cloudflare sites use it in the browser. With the **full view** on it is counted per address; without it nobody can tell which site got it, so it has its own row. For exact website names use the browser log.
- SysNet counts only while it runs. Days older than 90 are deleted. **Clear this list** removes everything, and with "Keep history" off nothing is recorded.

## Browser log: the exact website behind every address

![Browser log](assets/browser.png)

**What is it?** A recording that the browser itself makes of its connections for a few minutes.

**What is it for?** To know the exact website instead of a guess, and to catch browser extensions that send your data somewhere.

**How to use it.** From outside, SysNet can only guess the website from the address. The browser knows it exactly, also for QUIC. Right-click → **Browser log** reads the network log that Brave, Chrome, Chromium, Edge and Vivaldi can write.

- **Start with recording** (Linux): choose the browser and 1 to 15 minutes. If it is open, SysNet asks first, closes it properly and starts it again with your tabs. The log ends by itself and is deleted after reading. Private windows and unsent text are lost in the restart. On older browsers (before version 137) close the browser to end the recording.
- **By hand**: open `brave://net-export` (`chrome://net-export`), keep "Strip private information", start and stop logging. While the window is open, SysNet finds the file in your downloads. The file lists the pages you visited, so delete it afterwards.

You see each host with requests, amounts, address, country, risk, and **which page loaded it**. At the top stands what matters: risky addresses, certificate errors, unencrypted requests, **which extension contacts which hosts**, and whether the browser bypasses the DNS of your VPN. SysNet keeps only host names and amounts, no page addresses. For a week it also uses these names in the connections list and the traffic report.

## Automatic check and report

**What is it?** A speed test that runs by itself and speaks up only when something is wrong.

**What is it for?** So that you notice a bad line without testing by hand, and get suggestions on what to do.

**How to use it.** SysNet tests your speed **every three hours by itself** while it is running. Right-click → **Settings** → **Automatic speed test** changes this to 1, 6, 12 or 24 hours or turns it off. It waits until you have been on the same network for five minutes and nobody is using the line, and it skips connections marked as metered. Good results go quietly into the history.

If a result is low, SysNet measures again three minutes later. Only when it is still low do you get a notification, and for the same trouble at most every 12 hours. **Show suggestions** opens the report, which you also find under right-click → **Connection report**.

![Connection report](assets/report.png)

The suggestions fit your situation: Wi-Fi band and signal, Linux power saving, cable speed, VPN and ping under load.

**When is it "low"?** Below half of your usual speed, compared only with tests made the same way (VPN on or off). This needs three earlier tests; until then only very slow lines are reported (under 5 Mbps down or 1 Mbps up). Better: enter your contract speed under right-click → **Settings** → **Speed in my contract**. High ping, packet loss and bufferbloat are reported too.

SysNet **starts at login by default**. You can turn this off in the menu.

## Connect an AI as your security analyst

![AI security analyst](assets/ai.png)

**What is it?** A connection to Claude or ChatGPT with your own API key.

**What is it for?** To have somebody explain in plain words what is suspicious, why, and what to do, and to fix it after your approval.

**How to use it.** Claude or ChatGPT investigates your computer the way a level 3 security analyst would. **Off by default.** Click the robot icon right of the address, or right-click → **Connect an AI**. You can use a picture of your own as the icon: right-click → **Settings** → **AI icon**.

1. Choose Claude or ChatGPT and click **Get a key**. API use is billed separately from a Claude or ChatGPT subscription.
2. Paste the key and click **Connect**. It goes into your desktop's keyring if there is one (`secret-tool`), otherwise into a file that only you can read.
3. Click **Show what is sent** to read the exact data first, then **Investigate everything now**.
4. Tick **Investigate automatically and warn me** for an investigation every 6 hours (1 to 24 can be chosen) and after a red address appears.

**What it checks**

- **Every connection** SysNet has seen in the last day: program, site, owner, country, port, risk, how often and how much. Up to 200 at once, risky ones first.
- **The programs behind them**: where the file is, which package it came with, what started it.
- **What starts by itself**, open ports, the hosts file, `ld.so.preload`, the number of SSH keys, firewall, SELinux and failed services.
- **The reports of the last week**: who received how much data, speed by time of day, changes of network and VPN, and what earlier investigations found.
- **The browser log** of the last day, if you recorded one. When a browser connection looks suspicious, the AI can ask you for one.
- VPN, DNS, line quality, load, memory and disk.

**What you get**: every problem with its severity, how sure the AI is, the cause in detail, what it is based on, the MITRE ATT&CK technique, how to make sure and what to do. It also sums up what the records show, with a verdict on all connections. The last result stands beside the icon: `✓` or, for example, `8/10`. From severity 5 you get a notification, at most once a day for the same problem.

**Letting it fix things.** Below the report the AI can propose changes, each with its reason: block or unblock an address, turn the firewall on, turn Wi-Fi power saving off, switch on SysNet's warnings, record the browser log, block a program, or turn the kill switch on. **Nothing happens until you tick a change and click Apply selected.** Linux then asks for your password once. The reason for every block stays visible in the block window, where you can change or remove it. SysNet accepts only these kinds of changes, only addresses that really appear in your data, and never the VPN or DNS server in use. When you are away, the notification tells you that proposals are waiting.

To undo: remove blocks in the block window, delete `/etc/NetworkManager/conf.d/wifi-powersave-off.conf`, or turn the firewall off with `sudo systemctl disable --now firewalld` (Ubuntu: `sudo ufw disable`). A firewall can stop programs that other devices connect to.

- **What leaves your computer**: exactly this data, so also which sites and apps you used in the last week. Not your own IP, Wi-Fi name, user name, files, page contents or program arguments.
- **What it costs**: with the preset small models usually around one cent or less. Larger models are more thorough and cost much more. The tokens used are shown below each report.
- **What it cannot do**: it sees no packet contents, and it can be wrong in both directions. SysNet never runs commands it writes. Check a command before you use it.

## Words explained

| Word | In short |
|---|---|
| IP address | The number that identifies a computer in a network. The **public** one is seen by websites, the **local** one only by your home network. |
| VPN | An encrypted tunnel to another computer. Websites see its address instead of yours. |
| DNS | The phone book of the internet: it finds the IP address for a name. |
| Ping | How long a small packet travels to a server and back. Low is good for calls and games. |
| Packet loss | The share of packets that never arrive. |
| Port | A numbered door on a computer. 443 is encrypted web traffic, 22 is SSH. |
| TCP, UDP, QUIC | Ways of sending data. QUIC is the fast web protocol over UDP that YouTube, for example, uses. |
| Firewall | Decides which connections may come in or go out. |
| Kill switch | Cuts your programs off from the internet when the VPN drops, so that they do not reveal your real address. |
| Beaconing | A program reports to a server at steady intervals. Typical for malware, but also for mail and chat. |
| Blacklist | A public list of addresses that attacked others. |
| Process | A running program. One program can have many. |
| Root | The administrator account of Linux. |
| MAC address | The fixed number of a network card. Its beginning reveals the maker. |

## What a good setup looks like

These are rules of thumb, not standards.

| | Good | Acceptable | Look into it |
|---|---|---|---|
| Ping | under 30 ms | 30–80 ms | over 100 ms |
| Packet loss | 0% | under 1%, briefly | 1% or more, constantly |
| Extra ping under load | under 30 ms | 30–100 ms | over 100 ms |
| Download by cable | 90% or more of your contract | 70–90% | under 50% |
| Speed with the VPN | 80% or more of the speed without | 50–80% | under 50% |

**The ideal setup**

- **VPN on, light green, DNS test "no leak", kill switch on.** The kill switch of your VPN app works too, also together with this one.
- **Let the VPN start at login**, and SysNet too.
- **Use the VPN's own DNS** while the VPN is on. Without a VPN, choose a DNS provider you trust.
- **Use a network cable** for the computer that matters, or 5 GHz / 6 GHz Wi-Fi close to the router.
- **Keep the router up to date**, with WPA3 or WPA2 and its own admin password. If ping rises a lot under load, turn on SQM or QoS in the router.

**Watch out for**

- **The browser's "secure DNS".** It can bypass the system's DNS. The DNS test does not see that, but the browser log shows it.
- **Public Wi-Fi.** Turn the VPN on before you do anything else. An unexpected country or provider is a reason to stop.
- **A fair speed test.** Pause downloads, use a cable, test at different times of day, and compare with the VPN on and off. One result says little.
- **Data limits.** A test at 100 Mbps uses about 100 MB down plus the upload. One test never uses much more than 750 MB. At 100 Mbps the automatic test every three hours can add up to about 1 GB a day; choose a longer interval if your data is limited.
- **Screenshots.** Use "Hide IP". Location, provider and Wi-Fi name stay visible.

## How often it refreshes

Traffic every 0.5 s · ping every 2 s · network and VPN changes every 1.5 s · apps and connections every 3 s while you can see them, otherwise every 10 s for the risk check and the traffic report · blacklists once a day · DNS every 15 s · public IP every 60 s · DNS test after an IP change and every 10 minutes · location only for a new address · speed test every 3 hours and when you start it.

## Privacy

No account, no telemetry. Saved are the history of connections with time, program, address and amount (90 days, readable only by you), the amounts per day, app and address for the traffic report (90 days, readable only by you), the addresses you were warned about in the last day and the AI reports, if you use them. History, totals and temperatures (13 months) stay on your computer in `~/.local/share/sysnet-data` (Windows: `%LOCALAPPDATA%\sysnet-data`). You can clear them in the history and traffic windows or turn "Keep history" off. The list of blocks is in `/var/lib/sysnet` and can be read by every user of the computer. The lists of programs that were online and of devices at home stay with you as well. The AI is not told about devices at home. The records of usage and programs, autostarts, USB devices, camera, microphone and logins stay on this computer too (events up to 400 days). The AI is not told which USB devices, cameras, microphones or logins there were.

These services see your IP, as any website does:

| Service | Why |
|---|---|
| `api.ipify.org` (fallbacks `checkip.amazonaws.com`, `icanhazip.com`) | your public address |
| `ipwho.is` (fallback `ipinfo.io`) | location and provider of that address and of your DNS resolver |
| `whoami.ds.akahelp.net` | a DNS lookup that returns your resolver's address |
| `1.1.1.1` | ping |
| your own DNS server | names of the addresses in the connections list and the traffic report |
| your own DNS server | also: a fixed list of popular websites, the same for everyone, every 3 hours, and the network owner of addresses without a name (`asn.cymru.com`) |
| `raw.githubusercontent.com`, `www.spamhaus.org` | the blacklists, once a day (can be turned off) |
| `api.anthropic.com` or `api.openai.com` | the AI investigation, only if you connect it |
| `speed.cloudflare.com` | speed test, every three hours (can be changed or turned off) and when you start one |

## Limits

- The location is an estimate and can be the wrong city.
- A VPN is recognised by its network adapter. One that runs on the router, or IPsec without its own adapter, is not seen.
- Without the full view, QUIC and other UDP traffic cannot be assigned to an app. The panel says so when that is most of the traffic.
- Full view, kill switch and program blocks need nftables and systemd; program blocks also need cgroup v2 (Fedora, Ubuntu 22.04+, Debian 11+).
- Windows shows speeds per connection only to administrators, so there the list has no speeds and the history no amounts.
- Blocking works on Linux with nftables and systemd (Fedora, Ubuntu, Debian), not on Windows.
- Data totals count only while SysNet is running.
- Windows 11 may hide the Wi-Fi name unless location access is on.
- The speed test measures the way to the nearest Cloudflare server. Other tests use other servers and give other numbers. SysNet is not affiliated with Cloudflare.
- IPv6 is shown only when there is no public IPv4.
- Security watch does not see programs of other users at the camera, and malware with root rights can hide from it.

## How SysNet protects itself

A tool that watches your security must not be a weak spot itself. Every change is attacked by automatic tests on GitHub.

- **Little power.** The window runs as you. Only two small parts run as root, after your password; nothing listens on the network.
- **Suspicious by nature.** A program cannot hide behind a forged name or the path of another file ("other file"), and a server cannot call itself Google unless the name really points to it.
- **Known files only.** `install.sh` compares every library with a known checksum, and keeps the old version if an update fails.
- **Errors** are written to `errors.log` in the data folder. Look into it before you send it to anybody: it can contain names of programs and folders.

It is no virus scanner, and a computer that is already taken over can lie to it. Details and how to report a problem: [SECURITY.md](SECURITY.md).

## For developers

`pip install . pytest && pytest` · `sysnet --speed-test` runs a test in the terminal · texts are in `sysnet/i18n.py` · `assets/screenshot.py` redraws the pictures · `assets/update_geo.py` renews the country table. All pictures show sample data.

Vibe-coded with Claude. Flags: [flag-icons](https://github.com/lipis/flag-icons) (MIT). Countries: [ip-location-db](https://github.com/sapics/ip-location-db) (CC0), as of June 2026. SysNet is MIT licensed.
