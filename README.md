# IPWave

**English** · [Türkçe](README.tr.md) · [Deutsch](README.de.md) · [Русский](README.ru.md)

A small panel that floats on your desktop and answers one question at a glance: **how am I connected right now, and is it safe and fast?** For Linux and Windows.

![Closed panel, open panel and menu](assets/screenshot.png)

## What it is for

- **See whether your VPN is really on.** The light is green when your traffic goes through a VPN and red when it does not. You get a notification when the VPN drops for more than 8 seconds, and another when it is back.
- **Find DNS leaks.** A VPN can be on while your own provider still sees which sites you look up.
- **Measure your internet.** Download, upload and ping, with a history, so you can show your provider how fast the line really is.
- **Find out what is slow.** Ping, packet loss and the busiest app tell you whether it is the line, a download or just one website.
- **Know where you appear to be.** Public IP, country, city and provider, as websites see them.

## Install

**Fedora, Ubuntu, Debian**

```bash
git clone https://github.com/canyorg/ipwave.git
cd ipwave
bash install.sh
```

Update: `git pull && bash install.sh`. Remove: `bash install.sh --uninstall`.

**Windows**: download `IPWave.exe` from [Releases](https://github.com/canyorg/ipwave/releases). It is not code-signed, so SmartScreen may warn you.

## How to use it

1. **Move it**: drag the panel anywhere. It remembers its place.
2. **Open the details**: click the small arrow.
3. **Copy your IP**: click it.
4. **Test your speed**: click the **Speed** row (▶). Click again to stop. It takes about 17 seconds.
5. **See the history**: right-click → **History**. One tab for speed tests, one for IP addresses.
6. **Everything else**: right-click. Hide the IP before you share your screen, turn the daily test or start at login on and off, or change the language.

**First start:** open it once with the VPN **off**. IPWave then knows your own provider and can recognise a leak later.

### What each row means

| Row | Meaning |
|---|---|
| ISP | The provider that websites see. With a VPN this is the VPN's network. |
| DNS | The DNS server your system is set to use |
| OS | Your operating system and version |
| Test | Who really answers your DNS lookups |
| Speed | The last speed test, or the running one |
| App | The app with the most traffic (Windows: with the most connections) |
| Data | Data used today and this month |
| LAN | Your address in the home network and the Wi-Fi name |
| ↓ ms ↑ | Traffic now, with ping and packet loss in the middle |

Blue waves are incoming traffic, orange waves are outgoing, over the last 30 seconds.

### DNS test results

| Result | Meaning |
|---|---|
| Name only | No VPN. This company answers your lookups. |
| No leak | Your VPN answers them. |
| Check | Someone else answers, for example Google or Cloudflare. Fine if you chose them. |
| **LEAK** | Your own provider answers them although the VPN is on. |

### Speed test history

![History window](assets/history.png)

**Under load** is the ping while the line is busy. If it is much higher than the normal ping, calls and games stutter whenever somebody downloads something. This is called bufferbloat.

## Daily check and report

IPWave tests your speed **once a day by itself**. It waits until you have been on the same network for five minutes and nobody is using the line, and it skips connections marked as metered. Good results go quietly into the history.

If a result is low, IPWave measures again three minutes later. Only when it is still low do you get a notification. **Show suggestions** opens the report, which you also find under right-click → **Connection report**.

![Connection report](assets/report.png)

The suggestions fit your situation: Wi-Fi band and signal, Linux power saving, cable speed, VPN and ping under load.

**When is it "low"?** Below half of your usual speed, compared only with tests made the same way (VPN on or off). This needs three earlier tests; until then only very slow lines are reported (under 5 Mbps down or 1 Mbps up). Better: enter your contract speed under right-click → **Speed in my contract**. High ping, packet loss and bufferbloat are reported too.

IPWave **starts at login by default**. Both this and "Daily speed test" can be turned off in the menu.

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

- **VPN on, light green, DNS test "no leak".** Turn on the kill switch in your VPN app. IPWave tells you about a drop, but it cannot block traffic.
- **Let the VPN start at login**, and IPWave too.
- **Use the VPN's own DNS** while the VPN is on. Without a VPN, choose a DNS provider you trust.
- **Use a network cable** for the computer that matters, or 5 GHz / 6 GHz Wi-Fi close to the router.
- **Keep the router up to date**, with WPA3 or WPA2 and its own admin password. If ping rises a lot under load, turn on SQM or QoS in the router.

**Watch out for**

- **The browser's "secure DNS".** It can bypass the system's DNS. IPWave does not see that; check it in the browser settings.
- **Public Wi-Fi.** Turn the VPN on before you do anything else. An unexpected country or provider is a reason to stop.
- **A fair speed test.** Pause downloads, use a cable, test at different times of day, and compare with the VPN on and off. One result says little.
- **Data limits.** A test at 100 Mbps uses about 100 MB down plus the upload. One test never uses much more than 750 MB. Avoid it on mobile data.
- **Screenshots.** Use "Hide IP". Location, provider and Wi-Fi name stay visible.

## How often it refreshes

Traffic every 0.5 s · ping every 2 s · network and VPN changes every 1.5 s · busiest app every 4 s while the details are open · DNS every 15 s · public IP every 60 s · DNS test after an IP change and every 10 minutes · location only for a new address · speed test once a day and when you start it.

## Privacy

No account, no telemetry. History and totals stay on your computer in `~/.local/share/ipwave-data` (Windows: `%LOCALAPPDATA%\ipwave-data`). You can clear them in the history window or turn "Keep history" off.

These services see your IP, as any website does:

| Service | Why |
|---|---|
| `api.ipify.org` (fallbacks `checkip.amazonaws.com`, `icanhazip.com`) | your public address |
| `ipwho.is` (fallback `ipinfo.io`) | location and provider of that address and of your DNS resolver |
| `whoami.ds.akahelp.net` | a DNS lookup that returns your resolver's address |
| `1.1.1.1` | ping |
| `speed.cloudflare.com` | speed test, once a day (can be turned off) and when you start one |

## Limits

- The location is an estimate and can be the wrong city.
- A VPN is recognised by its network adapter. One that runs on the router, or IPsec without its own adapter, is not seen.
- Without root, QUIC and other UDP traffic cannot be assigned to an app. The panel says so when that is most of the traffic.
- Data totals count only while IPWave is running.
- Windows 11 may hide the Wi-Fi name unless location access is on.
- The speed test measures the way to the nearest Cloudflare server. Other tests use other servers and give other numbers. IPWave is not affiliated with Cloudflare.
- IPv6 is shown only when there is no public IPv4.

## For developers

`pip install . pytest && pytest` · `ipwave --speed-test` runs a test in the terminal · texts are in `ipwave/i18n.py` · `assets/screenshot.py` redraws the pictures. All pictures show sample data.

Vibe-coded with Claude. Flags: [flag-icons](https://github.com/lipis/flag-icons) (MIT). IPWave is MIT licensed.
