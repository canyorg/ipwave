# IPWave

A tiny panel that floats on your desktop: public IP, location with flag, ISP, DNS, VPN state, ping, OS, and live traffic drawn as waves. Linux and Windows.

[Türkçe](README.tr.md)

![IPWave, closed and open](assets/screenshot.png)

- **VPN light.** Green when your traffic goes through a VPN, red when it does not, with a notification when the VPN drops.
- **DNS leak check.** Shows who really does your DNS lookups.
- **Ping and packet loss** to 1.1.1.1, over the last minute.
- **Busiest app**, no root needed.
- **Data used** today and this month, **LAN address** and **Wi-Fi name**.
- **IP history**: when you had which address, in which country.

Drag the panel anywhere; it remembers its place. Click the small arrow for details, click the IP to copy it, right-click for everything else.

## Install

**Fedora, Ubuntu, Debian**

```bash
git clone https://github.com/canyorg/ipwave.git
cd ipwave
bash install.sh
```

Remove it with `bash install.sh --uninstall`.

**Windows**: download `IPWave.exe` from [Releases](https://github.com/canyorg/ipwave/releases). It is not code-signed, so SmartScreen may warn you.

**From source**: `pip install .` then `ipwave`

## Reading the DNS test

| Result | Meaning |
|---|---|
| Name only | No VPN. This is who answers your DNS lookups. |
| No leak | The VPN provider answers them. |
| Check | Someone else answers, for example Google or Cloudflare because you chose them. |
| LEAK | Your own internet provider answers them although the VPN is on. |

IPWave has to see your connection once without the VPN before it can tell "check" from "LEAK".

## How often it refreshes

| What | When |
|---|---|
| Traffic | every 0.5 s |
| Ping | every 2 s |
| Network or VPN change | checked every 3 s, then everything refreshes |
| Busiest app | every 4 s, only while the details are open |
| DNS | every 15 s |
| Public IP | every 60 s (10 s while offline) |
| DNS test | after an IP change and every 10 minutes |
| Location and ISP | only for a new address |

## Privacy

No account, no telemetry. IP history and data totals stay in `~/.local/share/ipwave-data` (Windows: `%LOCALAPPDATA%\ipwave-data`). You can clear the history or switch it off in the menu.

IPWave contacts these services, and they see your IP as any website does:

| Service | Why |
|---|---|
| `api.ipify.org` (fallbacks `checkip.amazonaws.com`, `icanhazip.com`) | your public address |
| `ipwho.is` (fallback `ipinfo.io`) | location and ISP of that address and of your DNS resolver |
| `whoami.ds.akahelp.net` | a DNS lookup that returns your resolver's address |
| `1.1.1.1` | ping |

## Limits

- The location is an estimate from the IP and can be the wrong city.
- The DNS test covers the **system's** DNS. A browser with its own "secure DNS" can use another server.
- A VPN is recognised by its network adapter. One that runs on your router, or IPsec without an adapter of its own, is not seen.
- Busiest app on Linux counts TCP of your own programs. QUIC and other UDP traffic cannot be assigned to an app without root, so the panel says "UDP/QUIC or other" when that is most of the traffic. On Windows it shows the app with the most open connections, because per-app bytes need administrator rights.
- Data totals count only while IPWave is running, on the active adapter.
- Windows 11 may hide the Wi-Fi name unless location access is on.
- IPv6 is shown only when there is no public IPv4.

## Credits

Vibe-coded with Claude. Flags: [flag-icons](https://github.com/lipis/flag-icons) (MIT). IPWave is MIT licensed.
