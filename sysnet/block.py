#!/usr/bin/python3
"""The part of SysNet that needs root on Linux: blocks, kill switch and full view.

This file has two sides. The panel imports it to check input and read the list.
The same file is started as root (pkexec asks for the password) to change
the firewall, so it uses nothing but the standard library.

- IP addresses: an own nftables table, "inet sysnet". Other rules stay untouched.
- Websites: a marked section in /etc/hosts.
- A systemd timer ends blocks on time, also when SysNet is closed, and sets
  them again after a restart. When the last block goes, all of this is removed.
- Programs: moved into a control group of their own that the firewall refuses.
- Kill switch: only the VPN, the home network and the VPN's own service get out.
- Internet: a few settings of the kernel and of Wi-Fi. What was there before is written down and comes back.
- Full view: a small service that tells one user which program or service owns
  each connection. It only answers; it takes no orders. Orders need the password.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path("/")            # tests use another folder
BEGIN, END = "# SysNet blocks: begin", "# SysNet blocks: end"
NEVER = [ipaddress.ip_network(n) for n in ("0.0.0.0/8", "127.0.0.0/8", "224.0.0.0/3",
                                           "::/127", "ff00::/8")]
LABEL = re.compile(r"(?!-)[a-z0-9_-]{1,63}(?<!-)")
LONGEST = 366 * 86400

SERVICE = """[Unit]
Description=SysNet: end or restore blocked addresses
Wants=network-pre.target
Before=network-pre.target

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I /usr/local/libexec/sysnet-block apply
LogLevelMax=notice

[Install]
WantedBy=multi-user.target
"""
TIMER = """[Unit]
Description=SysNet: check blocked addresses every minute

[Timer]
OnBootSec=5
OnUnitActiveSec=60
AccuracySec=5

[Install]
WantedBy=timers.target
"""


def state_file() -> Path:
    return ROOT / "var/lib/sysnet/blocks.json"


def helper_file() -> Path:
    return ROOT / "usr/local/libexec/sysnet-block"


VIEW_SERVICE = """[Unit]
Description=SysNet: names of programs and services behind connections
After=network-pre.target

[Service]
ExecStart=/usr/bin/python3 -I /usr/local/libexec/sysnet-block serve
# Only the service itself is told to stop. Otherwise the nft that cleans up at the end would be stopped too.
KillMode=mixed
Restart=on-failure
RestartSec=5
LogLevelMax=notice
UMask=0022
RuntimeDirectory=sysnet
# Root, but only with the few rights it needs: firewall, looking at processes, holding a blocked program.
CapabilityBoundingSet=CAP_NET_ADMIN CAP_SYS_PTRACE CAP_SYS_ADMIN CAP_DAC_READ_SEARCH CAP_DAC_OVERRIDE CAP_CHOWN CAP_FOWNER
ProtectSystem=strict
ProtectHome=read-only
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
SystemCallArchitectures=native
IPAddressDeny=any
RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6

[Install]
WantedBy=multi-user.target
"""
POWER_SERVICE = """[Unit]
Description=SysNet: processor limit on battery, when plugged in and when hot

[Service]
ExecStart=/usr/bin/python3 -I /usr/local/libexec/sysnet-block power
Restart=on-failure
RestartSec=10
LogLevelMax=notice
UMask=0022
# Root only to write one file in /sys; it needs no network and no other right.
CapabilityBoundingSet=
NoNewPrivileges=yes
PrivateNetwork=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
RestrictAddressFamilies=none
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native

[Install]
WantedBy=multi-user.target
"""
SOCKET = Path("/run/sysnet/view.sock")
GROUP = "sysnet-blocked"                    # control group of blocked programs
FREE = "sysnet-free"                        # for programs whose own group is gone when the block ends
# Without these the computer could not go online again, or not start properly.
NEEDED = re.compile(r"/usr/(lib|lib64|libexec)/systemd/|/(systemd|init|NetworkManager|dbus-daemon|dbus-broker|"
                    r"dbus-broker-launch|pkexec|polkitd|sudo)$")
ADAPTER = re.compile(r"[A-Za-z0-9_.-]{1,15}")
NOTHING = {"view": None, "kill": [], "apps": [], "cpu": None, "auto": None, "charge": None, "off": [], "net": {}}
# Settings for a faster internet. "net" holds each one that is on, together with what was there before.
TUNING = ("wifi", "buffers", "bbr", "mtu")
BUFFERS = {"core/rmem_max": 7_500_000, "ipv4/tcp_rmem": 33_554_432, "ipv4/tcp_wmem": 16_777_216}      # bytes, only ever raised
WIFI_TEXT = b"# written by SysNet, delete this file to undo\n[connection]\nwifi.powersave = 2\n"
LEAST_CHARGE = 50                           # percent; the battery stops charging at 50 to 95
HOT, COOL = 90, 75                          # °C: from here the lower limit counts, and up to there it stays
# What may be switched off at the start. None of it is needed to work, to log in or to go online.
OPTIONAL = ("NetworkManager-wait-online.service", "ModemManager.service", "cups.service", "avahi-daemon.service", "bluetooth.service",
            "abrtd.service", "abrt-journal-core.service", "docker.service", "libvirtd.service", "switcheroo-control.service",
            "plocate-updatedb.timer", "dnf-makecache.timer", "fwupd-refresh.timer")
SLOWEST = 20                                # percent; below that a computer can hardly be used


def options_file() -> Path:
    return ROOT / "var/lib/sysnet/options.json"


def parse_program(path: str) -> str:
    """A program file that may be blocked. ValueError otherwise."""
    if not re.fullmatch(r"/[^\x00-\x1f\"\\]{1,250}", path) or ".." in path.split("/") or NEEDED.search(path):
        raise ValueError(path)
    return path


def is_auto(x) -> bool:
    return isinstance(x, dict) and all(type(x.get(k)) is int and SLOWEST <= x[k] <= 100 for k in ("battery", "plugged", "hot"))


def is_before(name: str, x) -> bool:
    """Could this be the value that a setting had before?"""
    if name == "buffers":
        return isinstance(x, dict) and all(k in BUFFERS and isinstance(v, str) and re.fullmatch(r"[0-9]{1,10}( [0-9]{1,10}){0,2}", v) for k, v in x.items())
    return isinstance(x, str) and bool(re.fullmatch({"wifi": "on|off", "bbr": "[a-z0-9_-]{1,15}", "mtu": "[012]"}[name], x))


def read_options(file: Path | None = None) -> dict:
    """{"view": user id or None, "kill": adapters or [], "apps": [{"path", "until"}],
    "cpu": highest speed of the processor in percent or None, "auto": {"battery", "plugged", "hot"} in its place or None,
    "charge": where the battery stops charging or None, "off": services not started,
    "net": {setting for the internet: what was there before}}, each part checked again"""
    try:
        raw = json.loads((file or options_file()).read_text(encoding="utf-8"))
        view = raw.get("view")
        return {"view": int(view) if view is not None else None,
                "kill": [a for a in raw.get("kill", []) if ADAPTER.fullmatch(str(a))],
                "apps": [{"path": parse_program(a["path"]), "until": None if a["until"] is None else float(a["until"])}
                         for a in raw.get("apps", [])],
                "cpu": cpu if type(cpu := raw.get("cpu")) is int and SLOWEST <= cpu < 100 else None,
                "auto": {k: auto[k] for k in ("battery", "plugged", "hot")} if is_auto(auto := raw.get("auto")) else None,
                "charge": stop if type(stop := raw.get("charge")) is int and LEAST_CHARGE <= stop <= 95 else None,
                "off": [n for n in raw.get("off") or [] if n in OPTIONAL],
                "net": {n: raw["net"][n] for n in TUNING if n in (raw.get("net") or {}) and is_before(n, raw["net"][n])}}
    except (OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError, RecursionError):
        return dict(NOTHING)


def parse_target(text: str) -> tuple[str, str]:
    """("ip" or "site", value in one fixed spelling). ValueError if it cannot be blocked."""
    s = re.sub(r"^[a-z][a-z0-9+.-]*://", "", text.strip().lower())
    host = re.split(r"[/?#]", s)[0]
    m = re.fullmatch(r"\[([0-9a-f:.]+)\](?::\d+)?|(\d+\.\d+\.\d+\.\d+):\d+", host)
    host = (m[1] or m[2]) if m else host
    is_range = re.fullmatch(r"[0-9a-f:.]+/\d+", s)
    try:
        net = ipaddress.ip_network(s if is_range else host, strict=False)
    except ValueError:
        if is_range:
            raise
    else:
        mapped = getattr(net.network_address, "ipv4_mapped", None)
        if mapped and net.prefixlen == 128:
            net = ipaddress.ip_network(mapped)
        if net.prefixlen < (8 if net.version == 4 else 16) or any(
                n.version == net.version and n.overlaps(net) for n in NEVER):
            raise ValueError(text)
        single = net.prefixlen == net.max_prefixlen
        return "ip", str(net.network_address) if single else str(net)
    host = re.sub(r":\d+$", "", host).rstrip(".")
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        raise ValueError(text) from None
    host = host.removeprefix("www.")
    labels = host.split(".")
    if (len(host) > 250 or len(labels) < 2 or labels[-1].isdigit() or labels[-1] == "localhost"
            or not all(LABEL.fullmatch(x) for x in labels)):
        raise ValueError(text)
    return "site", host


def migrate():
    """Takes over from the time when this program was called IPWave: same blocks, same switches, nothing old left."""
    old = ROOT / "usr/local/libexec/ipwave-block"
    if not old.exists():
        return
    folder = ROOT / "var/lib/ipwave"
    blocks, options = active(read_blocks(folder / "blocks.json")), read_options(folder / "options.json")
    if subprocess.run(["/usr/bin/python3", "-I", str(old), "reset"], capture_output=True).returncode:
        subprocess.run(["/usr/bin/python3", "-I", str(old), "clear"], capture_output=True)      # before 2.0
    if old.exists():
        raise Failed("the old root part could not be removed")
    if blocks:
        change([], blocks)
    options["apps"] = active(options["apps"])
    if options["view"] is not None or options["kill"] or options["apps"]:
        set_options(dict(NOTHING), options)


OWNER = re.compile(r'\("(.{0,15})",pid=(\d+),fd=(\d+)\)', re.S)


def tidy_ss(text: str) -> str:
    """Output of ss in which program names cannot pretend to be anything else.

    A program chooses its name freely, 15 characters, also with quotes and line breaks. So
    'x",pid=1,fd=1' would pass as process 1, and a line break would hide the program. The longest
    match is always the real one, because the next entry is more than 15 characters away.
    """
    def entry(m) -> str:
        name = "".join(c if c.isprintable() and c != '"' else "?" for c in m[1])
        return f'("{name}",pid={m[2]},fd={m[3]})'
    return OWNER.sub(entry, text)


def exe_of(pid: int) -> str:
    """The program file of a process. A process in a container, or one that hides behind the name of
    a known program, runs another file than the one at this place; then the path says so."""
    link = f"/proc/{pid}/exe"
    path = os.readlink(link)
    if path.endswith(" (deleted)") or not path.startswith("/"):
        return path
    try:
        mine, there = os.stat(link), os.stat(path)
        same = (mine.st_dev, mine.st_ino) == (there.st_dev, there.st_ino)
    except PermissionError:
        return path
    except OSError:
        same = False
    if same:
        return path
    try:
        inside = os.path.exists(f"/proc/{pid}/root/.flatpak-info")
    except OSError:
        inside = False
    return path + (FLATPAK if inside else OTHER)


FLATPAK, OTHER = " (flatpak)", " (other file)"


def is_program(target: str) -> bool:
    return target.startswith("/")


def active(blocks: list[dict], now: float | None = None) -> list[dict]:
    now = time.time() if now is None else now
    return [b for b in blocks if b["until"] is None or b["until"] > now]


def read_blocks(file: Path | None = None) -> list[dict]:
    """The current list. Everyone may read it, and each entry is checked again."""
    try:
        data = json.loads((file or state_file()).read_text(encoding="utf-8"))
        out = []
        for b in data:
            kind, target = parse_target(b["target"])
            until = None if b["until"] is None else float(b["until"])
            out.append({"kind": kind, "target": target, "until": until})
        return out
    except (OSError, ValueError, TypeError, KeyError):
        return []


# ------------------------------------------------------------ the panel's side

def supported() -> bool:
    return sys.platform.startswith("linux")


def ask_root(*args: str) -> tuple[bool, str]:
    """Runs this file as root. (done, error text); no text when the user cancelled."""
    # not from the user's own folders, where something else could wait for the password
    tool = next((t for name in ("pkexec", "run0") if (t := shutil.which(name, path="/usr/bin:/bin:/usr/sbin:/sbin:/run/wrappers/bin"))), None)
    if not tool:
        return False, "pkexec is missing (package: polkit)"
    mine = Path(__file__).resolve()
    try:       # prefer the copy that only root can change
        if helper_file().read_bytes() == mine.read_bytes():
            mine = helper_file()
    except OSError:
        pass
    try:
        p = subprocess.run([tool, "/usr/bin/python3", "-I", str(mine), *args],
                           stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=300)
    except (OSError, subprocess.TimeoutExpired) as e:
        return False, str(e)
    if p.returncode == 126:              # password window closed
        return False, ""
    lines = p.stderr.strip().splitlines()
    return p.returncode == 0, lines[-1] if lines else f"error {p.returncode}"


# ------------------------------------------------------------- the root's side

class Failed(Exception):
    pass


def tool(*cmd: str, text: str | None = None, check=True) -> bool:
    try:
        p = subprocess.run(cmd, input=text, capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise Failed(f"{cmd[0]}: {e}") from None
    if check and p.returncode:
        raise Failed(f"{cmd[0]}: {(p.stderr.strip().splitlines() or ['failed'])[0]}")
    return p.returncode == 0


def rules(ips: list[str]) -> str:
    """Input for nft; the whole text takes effect at once or not at all."""
    out, into = [], []
    for ip in ips:
        family = "ip6" if ":" in ip else "ip"
        out += [f"    {family} daddr {ip} meta l4proto tcp reject with tcp reset",
                f"    {family} daddr {ip} reject"]
        # our own "refused" answers come in through lo and must reach the app
        into.append(f'    iifname != "lo" {family} saddr {ip} drop')
    text = "table inet sysnet\ndelete table inet sysnet\n"
    if ips:
        text += ("table inet sysnet {\n  chain output {\n    type filter hook output priority 0;\n"
                 + "\n".join(out) + "\n  }\n  chain input {\n    type filter hook input priority 0;\n"
                 + "\n".join(into) + "\n  }\n}\n")
    return text


def hosts_text(old: str, sites: list[str]) -> str:
    """/etc/hosts with our section replaced; every other line stays as it is."""
    text = re.sub(rf"(?ms)^{BEGIN}$.*?^{END}$\n?", "", old)
    if not sites:
        return text
    if text and not text.endswith("\n"):
        text += "\n"
    lines = [f"{ip} {s} www.{s} m.{s}" for s in sites for ip in ("0.0.0.0", "::")]
    return text + "\n".join([BEGIN, *lines, END]) + "\n"


def put(path: Path, data: bytes, mode: int):
    """Replaces a file at once, readable for everyone, writable for root."""
    try:
        if path.read_bytes() == data:
            return
    except OSError:
        pass
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
    tmp = path.with_name(path.name + ".new")
    with open(tmp, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())               # a power cut must not leave an empty file
    tmp.chmod(mode)
    os.replace(tmp, path)


def set_firewall(blocks: list[dict]):
    ips = [b["target"] for b in blocks if b["kind"] == "ip"]
    if ips or shutil.which("nft"):
        tool("nft", "-f", "-", text=rules(ips))


def set_hosts(blocks: list[dict]):
    path = ROOT / "etc/hosts"
    old = path.read_bytes().decode("utf-8", "surrogateescape") if path.exists() else ""
    new = hosts_text(old, [b["target"] for b in blocks if b["kind"] == "site"])
    if new != old:
        # Written in place: keeps owner, rights and the SELinux label. Shortened last, so it is never empty.
        with open(path, "r+b" if path.exists() else "wb") as f:
            f.write(new.encode("utf-8", "surrogateescape"))
            f.truncate()
            f.flush()
            os.fsync(f.fileno())


def set_timer(on: bool):
    units = ROOT / "etc/systemd/system"
    options = read_options()
    if on or options["kill"] or options["apps"] or options["cpu"] or options["charge"] or options["net"]:
        put(helper_file(), Path(__file__).read_bytes(), 0o755)
        put(units / "sysnet-block.service", SERVICE.encode(), 0o644)
        put(units / "sysnet-block.timer", TIMER.encode(), 0o644)
        tool("systemctl", "daemon-reload")
        tool("systemctl", "enable", "--now", "sysnet-block.timer")
        tool("systemctl", "enable", "sysnet-block.service")          # at the start, before the network
    elif (units / "sysnet-block.timer").exists():
        tool("systemctl", "disable", "--now", "sysnet-block.timer", check=False)
        tool("systemctl", "disable", "sysnet-block.service", check=False)
        for name in ("sysnet-block.timer", "sysnet-block.service"):
            (units / name).unlink(missing_ok=True)
        tool("systemctl", "daemon-reload", check=False)


def set_state(blocks: list[dict]):
    if blocks:
        put(state_file(), json.dumps(blocks).encode(), 0o644)
    else:
        state_file().unlink(missing_ok=True)
        if not options_file().exists():
            helper_file().unlink(missing_ok=True)
        if state_file().parent.is_dir() and not any(state_file().parent.iterdir()):
            state_file().parent.rmdir()


def change(old: list[dict], new: list[dict]):
    """All steps, or back to how it was."""
    steps = (lambda b: set_firewall(b), lambda b: set_hosts(b),
             lambda b: set_timer(bool(b)), lambda b: set_state(b))
    try:
        for step in steps:
            step(new)
    except (Failed, OSError) as e:
        for step in steps:
            try:
                step(active(old))
            except (Failed, OSError):
                pass
        raise Failed(str(e)) from None


KILL_LAN = "10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255"
TUNNELS = ("tun", "tap", "wg", "nordlynx", "nordtun", "ppp", "proton", "mullvad", "wt")


def kill_rules(adapters: list[str]) -> str:
    """While this is on, a program of the user reaches the internet through the VPN or not at all.

    System services and marked packets stay allowed, because the VPN itself is made of them.
    DNS to the home network is refused: it would tell the router every website.
    """
    text = "table inet sysnet_kill\ndelete table inet sysnet_kill\n"
    if not adapters:
        return text
    names = [f'    oifname "{a}" accept' for a in dict.fromkeys(adapters)] + [f'    oifname "{t}*" accept' for t in TUNNELS]
    return text + "\n".join([
        "table inet sysnet_kill {", "  chain output {", "    type filter hook output priority 10;",
        '    oifname "lo" accept', *names, "    meta skuid 0 accept", "    meta mark != 0 accept",
        "    meta l4proto { tcp, udp } th dport { 53, 853 } reject",
        "    meta skuid 1-999 accept",             # system accounts: openvpn runs as one
        "    meta l4proto ipv6-icmp accept", f"    ip daddr {{ {KILL_LAN} }} accept",
        "    ip6 daddr { fe80::/10, fc00::/7, ff00::/8 } accept", "    meta l4proto tcp reject with tcp reset",
        "    reject", "  }", "}"]) + "\n"


def app_rules(on: bool) -> str:
    text = "table inet sysnet_apps\ndelete table inet sysnet_apps\n"
    if on:
        text += ("table inet sysnet_apps {\n  chain output {\n    type filter hook output priority 0;\n"
                 '    oifname "lo" accept\n'
                 f'    socket cgroupv2 level 1 "{GROUP}" meta l4proto tcp reject with tcp reset\n'
                 f'    socket cgroupv2 level 1 "{GROUP}" reject\n  }}\n}}\n')
    return text


def check_apps(groups=Path("/sys/fs/cgroup")):
    """Can this kernel block programs? Better an error now than a block that does nothing."""
    if not (groups / "cgroup.controllers").exists():
        raise Failed("blocking programs needs cgroup v2")
    made = not (groups / GROUP).exists()
    try:
        (groups / GROUP).mkdir(exist_ok=True)
        tool("nft", "--check", "-f", "-", text=app_rules(True))
    except Failed as e:
        raise Failed(f"this kernel cannot block programs, the module nft_socket is missing ({e})") from None
    finally:
        if made:
            try:
                (groups / GROUP).rmdir()
            except OSError:
                pass


def set_apps(new: list[dict], replace: set[str]):
    """Adds these blocked programs and drops the ones to replace."""
    options = read_options()
    apps = [a for a in active(options["apps"]) if a["path"] not in replace] + new
    if new or apps != options["apps"]:
        set_options(options, {**options, "apps": apps})


def set_options(old: dict, new: dict):
    """Everything besides the blocked addresses; all of it or back to how it was."""
    units = ROOT / "etc/systemd/system"
    other = old != new and all(old[k] == new[k] for k in ("view", "apps", "kill"))      # no matter of the view service

    def carry_out(o: dict):
        serve = o["view"] is not None or bool(o["apps"])
        try:
            same = helper_file().read_bytes() == Path(__file__).read_bytes()
        except OSError:
            same = False
        if o["apps"]:
            check_apps()
        if o["kill"] or shutil.which("nft"):
            tool("nft", "-f", "-", text=kill_rules(o["kill"]))
        if (old["cpu"], old["auto"]) != (new["cpu"], new["auto"]):
            able = any(cpu_files())
            if not able and (o["cpu"] or o["auto"]):
                raise Failed(NO_LIMIT)
            if o["auto"] is None:
                set_power(False)
                if able:                              # not in another computer with the same disk
                    set_cpu(o["cpu"] or 100)
        if old["charge"] != new["charge"] and (o["charge"] or charge_files()):
            set_charge(o["charge"] or 100)
        for name in TUNING if old["net"] != new["net"] else ():
            if name in o["net"]:
                net_on(name)
            elif name in old["net"] or name in new["net"]:
                net_off(name, {**new["net"], **old["net"]}[name])
        for name in sorted({*old["off"], *new["off"]} if old["off"] != new["off"] else ()):
            tool("systemctl", "disable" if name in o["off"] else "enable", name, check=name in o["off"])      # it may be uninstalled by now
        if any(o[k] for k in o if k != "view") or o["view"] is not None:
            put(helper_file(), Path(__file__).read_bytes(), 0o755)
            put(options_file(), json.dumps(o).encode(), 0o644)
        else:
            options_file().unlink(missing_ok=True)
        blocks = active(read_blocks())
        set_timer(bool(blocks))
        if o["auto"] and not (same and old["auto"] == new["auto"]):
            set_power(True)
        if serve and other and same and (units / "sysnet-view.service").exists():
            pass                                  # the service has nothing to do with it and keeps running
        elif serve:
            put(helper_file(), Path(__file__).read_bytes(), 0o755)
            put(units / "sysnet-view.service", VIEW_SERVICE.encode(), 0o644)
            tool("systemctl", "daemon-reload")
            tool("systemctl", "enable", "sysnet-view.service")
            tool("systemctl", "restart", "sysnet-view.service")
        elif (units / "sysnet-view.service").exists():
            tool("systemctl", "disable", "--now", "sysnet-view.service", check=False)
            for table in ("sysnet_count", "sysnet_apps"):       # gone already, unless the service ended the hard way
                output("nft", "delete", "table", "inet", table)
            (units / "sysnet-view.service").unlink(missing_ok=True)
            tool("systemctl", "daemon-reload", check=False)
        set_state(blocks)                       # also removes this file when nothing is left
    try:
        carry_out(new)
    except (Failed, OSError) as e:
        try:
            carry_out(old)
        except (Failed, OSError):
            pass
        raise Failed(str(e)) from None


def knob(name: str) -> Path:
    return ROOT / "proc/sys/net" / name


def turn(name: str, value: str):
    """Writes one setting of the kernel, if it is another one now"""
    try:
        if knob(name).read_text().split() != value.split():
            knob(name).write_text(value)
    except OSError as e:
        raise Failed(f"net/{name}: {e.strerror}") from None


def raised(name: str, now: str) -> str:
    """This buffer setting with a higher upper end; the other numbers stay"""
    parts = now.split()
    return " ".join([*parts[:-1], str(max(int(parts[-1]), BUFFERS[name]))])


def wifi_file() -> Path:
    return ROOT / "etc/NetworkManager/conf.d/wifi-powersave-off.conf"


def wifi_kept(by_hand=True) -> bool:
    """Is our file there? by_hand: also the one from the command that older versions showed"""
    try:
        text = wifi_file().read_bytes()
    except OSError:
        return False
    return text == WIFI_TEXT or (by_hand and text == WIFI_TEXT.split(b"\n", 1)[1])


def wifi_adapters() -> list[str]:
    return [p.parent.name for p in sorted((ROOT / "sys/class/net").glob("*/wireless")) if ADAPTER.fullmatch(p.parent.name) and p.parent.name[0] != "-"]


def wifi_saves(nic: str) -> bool | None:
    m = re.search(r"Power save: (on|off)", output("iw", "dev", nic, "get", "power_save"))
    return m[1] == "on" if m else None


def net_before(name: str) -> str | dict:
    """What is there now, to come back to it later"""
    try:
        if name == "wifi":
            return "off" if {wifi_saves(n) for n in wifi_adapters()} == {False} else "on"
        if name == "buffers":
            return {n: " ".join(knob(n).read_text().split()) for n in BUFFERS}
        return knob("ipv4/tcp_congestion_control" if name == "bbr" else "ipv4/tcp_mtu_probing").read_text().strip()
    except OSError as e:
        raise Failed(f"{name}: {e.strerror}") from None


def net_on(name: str):
    if name == "wifi":                            # for now with iw, for later with a NetworkManager setting; the connection stays up
        put(wifi_file(), WIFI_TEXT, 0o644)
        if shutil.which("nmcli"):
            tool("nmcli", "general", "reload", "conf", check=False)
        for nic in wifi_adapters() if shutil.which("iw") else ():
            tool("iw", "dev", nic, "set", "power_save", "off", check=False)      # it may be switched off right now
    elif name == "buffers":
        for n in BUFFERS:
            turn(n, raised(n, knob(n).read_text()))
    elif name == "bbr":
        if "bbr" not in knob("ipv4/tcp_available_congestion_control").read_text().split():
            tool("modprobe", "tcp_bbr", check=False)
        turn("ipv4/tcp_congestion_control", "bbr")
    else:
        turn("ipv4/tcp_mtu_probing", "1")


def net_off(name: str, before: str | dict):
    """Back to what was there, but only where our value still stands"""
    if name == "wifi":
        if wifi_kept():
            wifi_file().unlink()
        if shutil.which("nmcli"):
            tool("nmcli", "general", "reload", "conf", check=False)
        for nic in wifi_adapters() if before == "on" and shutil.which("iw") else ():
            tool("iw", "dev", nic, "set", "power_save", "on", check=False)
        return
    values = before if name == "buffers" else {"ipv4/tcp_congestion_control" if name == "bbr" else "ipv4/tcp_mtu_probing": before}
    for n, value in values.items():
        ours = raised(n, value) if name == "buffers" else "bbr" if name == "bbr" else "1"
        if knob(n).exists() and knob(n).read_text().split() == ours.split():
            turn(n, value)


def net_again(names):
    """After a start everything in the kernel is new; the energy saving of Wi-Fi can also return after sleeping"""
    for name in names:
        try:
            if name != "wifi":
                net_on(name)
            elif shutil.which("iw"):
                for nic in wifi_adapters():
                    if wifi_saves(nic):
                        tool("iw", "dev", nic, "set", "power_save", "off", check=False)
        except (Failed, OSError, ValueError) as e:     # the blocked addresses matter more
            print(e, file=sys.stderr)


def set_net(names: list[str]):
    """Exactly these settings are on"""
    if len(set(names)) != len(names) or not set(names) <= set(TUNING):
        raise Failed("unknown setting")
    options = read_options()
    if "wifi" not in options["net"] and wifi_kept():        # from an older version
        options["net"] = {**options["net"], "wifi": "on"}
    new = {n: options["net"][n] if n in options["net"] else net_before(n) for n in TUNING if n in names}
    set_options(options, {**options, "net": new})


NO_LIMIT = "the speed of this processor cannot be limited here"


def cpu_files() -> tuple[Path | None, list[Path]]:
    """(the one file of Intel's driver, or the folders of the general way)"""
    base = ROOT / "sys/devices/system/cpu"
    one = base / "intel_pstate/max_perf_pct"
    try:
        int(one.read_text())                      # there, but not readable while another driver is at work
        return one, []
    except (OSError, ValueError):
        return None, sorted(p for p in base.glob("cpufreq/policy*") if (p / "scaling_max_freq").exists() and (p / "cpuinfo_max_freq").exists())


def cpu_now() -> int | None:
    """Highest speed the processor may use right now, in percent of what it can. None: cannot be set here."""
    one, several = cpu_files()
    try:
        if one:
            return int(one.read_text())
        return min((round(100 * int((p / "scaling_max_freq").read_text()) / int((p / "cpuinfo_max_freq").read_text())) for p in several), default=None)
    except (OSError, ValueError, ZeroDivisionError):
        return None


def set_cpu(percent: int):
    """What 'echo 70 | sudo tee /sys/devices/system/cpu/intel_pstate/max_perf_pct' does, and the same for other processors"""
    one, several = cpu_files()
    if one:
        one.write_text(str(percent))
    elif several:
        for p in several:
            top = int((p / "cpuinfo_max_freq").read_text())
            try:
                least = int((p / "cpuinfo_min_freq").read_text())
            except (OSError, ValueError):
                least = 0
            (p / "scaling_max_freq").write_text(str(max(least, top * percent // 100)))
    else:
        raise Failed(NO_LIMIT)


def charge_files() -> list[Path]:
    """The batteries of the laptop that can stop earlier"""
    return sorted(p for p in (ROOT / "sys/class/power_supply").glob("BAT*") if (p / "charge_control_end_threshold").exists())


def charge_now() -> int | None:
    """Where charging stops right now; None: cannot be set here"""
    try:
        return max((int((p / "charge_control_end_threshold").read_text()) for p in charge_files()), default=None)
    except (OSError, ValueError):
        return None


def set_charge(stop: int):
    batteries = charge_files()
    if not batteries:
        raise Failed("this laptop cannot stop charging earlier")
    for p in batteries:
        start = p / "charge_control_start_threshold"
        if start.exists():                        # it must never be above the end, so it goes down first
            try:
                start.write_text("0")
            except OSError:
                pass
        (p / "charge_control_end_threshold").write_text(str(stop))
        if start.exists():
            try:
                start.write_text(str(stop - 5 if stop < 100 else 0))      # charging begins again a little lower
            except OSError:
                pass


def plugged_in() -> bool:
    found, draining = [], False
    for p in (ROOT / "sys/class/power_supply").glob("*"):
        try:
            kind = (p / "type").read_text().strip()
            if (p / "scope").exists() and (p / "scope").read_text().strip() == "Device":
                continue                          # a mouse or a headset
            if kind == "Battery":
                draining |= (p / "status").read_text().strip() == "Discharging"
            else:
                found.append((p / "online").read_text().strip() == "1")
        except OSError:
            continue
    return any(found) if found else not draining


def cpu_heat() -> float | None:
    for p in sorted((ROOT / "sys/class/hwmon").glob("hwmon*")):
        try:
            if (p / "name").read_text().strip() in ("coretemp", "k10temp", "zenpower"):
                return int((p / "temp1_input").read_text()) / 1000
        except (OSError, ValueError):
            continue
    return None


class Profile:
    """Which limit counts now? Heat wins; it must have lasted a moment, and the computer must really cool down again."""
    LASTED, AT_LEAST = 2, 60                      # looks, seconds

    def __init__(self, auto: dict):
        self.auto, self.looks, self.since = auto, 0, None

    def target(self, plugged: bool, heat: float | None, now: float) -> int:
        self.looks = self.looks + 1 if heat is not None and heat >= HOT else 0
        if self.looks >= self.LASTED:
            self.since = now if self.since is None else self.since
        elif self.since is not None and now - self.since >= self.AT_LEAST and (heat is None or heat <= COOL):
            self.since = None
        usual = self.auto["plugged" if plugged else "battery"]
        return min(usual, self.auto["hot"]) if self.since is not None else usual


def set_power(on: bool):
    unit = ROOT / "etc/systemd/system/sysnet-power.service"
    if on:
        put(helper_file(), Path(__file__).read_bytes(), 0o755)
        put(unit, POWER_SERVICE.encode(), 0o644)
        tool("systemctl", "daemon-reload")
        tool("systemctl", "enable", "sysnet-power.service")
        tool("systemctl", "restart", "sysnet-power.service")
    elif unit.exists():
        tool("systemctl", "disable", "--now", "sysnet-power.service", check=False)
        unit.unlink(missing_ok=True)
        tool("systemctl", "daemon-reload", check=False)


def power() -> int:
    """Runs as a service while the automatic limit is on."""
    import signal
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    auto = read_options()["auto"]
    if not auto:
        return 0
    profile, last = Profile(auto), None
    while True:
        want, now = profile.target(plugged_in(), cpu_heat(), time.monotonic()), cpu_now()
        if want != last or (now is not None and abs(now - want) > 2):       # other programs may change it too
            try:
                set_cpu(want)
                last = want
            except (Failed, OSError) as e:
                print(e, file=sys.stderr)
                return 1
        time.sleep(3)


def firewall_on():
    """Starts the firewall that is installed; it then refuses connections from outside."""
    if shutil.which("firewall-cmd"):
        tool("systemctl", "enable", "--now", "firewalld")
    elif shutil.which("ufw"):
        tool("ufw", "--force", "enable")
    else:
        raise Failed("no firewall is installed (firewalld or ufw)")


def end_process(pid: int, ticks: str, force: bool):
    """Ends a process of the system or another user, if it still is the one that was meant."""
    import signal
    base = Path("/proc") / str(pid)
    try:
        handle = os.pidfd_open(pid)                   # from here on the number cannot pass to another process
    except (OSError, ValueError, OverflowError):
        raise Failed("this process is gone") from None
    try:
        now = (base / "stat").read_text(errors="replace").rsplit(")", 1)[1].split()[19]
        exe = os.readlink(base / "exe").removesuffix(" (deleted)")               # kernel threads have none
    except (OSError, IndexError):
        os.close(handle)
        raise Failed("this process is gone or belongs to the kernel") from None
    try:
        if now != ticks:
            raise Failed("this process is gone")
        if pid < 2 or NEEDED.search(exe):
            raise Failed(f"the computer needs {exe}")
        signal.pidfd_send_signal(handle, signal.SIGKILL if force else signal.SIGTERM)
    except ProcessLookupError:
        pass
    finally:
        os.close(handle)


def wifi_powersave_off():
    set_net([*(n for n in read_options()["net"] if n != "wifi"), "wifi"])


FIXES = {"firewall_on": firewall_on, "wifi_powersave_off": wifi_powersave_off}


def batch(old: list[dict], blocks: list[dict], steps: list[dict]):
    """Several approved changes with one password. Every step is checked again here."""
    if not isinstance(steps, list) or len(steps) > 50:
        raise Failed("bad list of changes")
    fixes, touched, before = [], False, active(read_options()["apps"])
    apps, kill = {a["path"]: a for a in before}, []
    for s in steps:
        if s["do"] in FIXES:
            fixes.append(s["do"])
            continue
        if s["do"] == "kill_on":
            if not ADAPTER.fullmatch(str(s["target"])):
                raise Failed("bad adapter name")
            kill = [s["target"]]
            continue
        if s["do"] in ("add", "remove") and is_program(str(s["target"])):
            seconds = int(s.get("seconds", 0))
            if not 0 <= seconds <= LONGEST:
                raise Failed("bad time")
            path = parse_program(s["target"])
            apps.pop(path, None)
            if s["do"] == "add":
                apps[path] = {"path": path, "until": time.time() + seconds if seconds else None}
            continue
        kind, target = parse_target(s["target"])
        blocks = [b for b in blocks if b["target"] != target]
        touched = True
        if s["do"] == "add":
            seconds = int(s["seconds"])
            if not 0 <= seconds <= LONGEST:
                raise Failed("bad time")
            blocks.append({"kind": kind, "target": target, "until": time.time() + seconds if seconds else None})
        elif s["do"] != "remove":
            raise Failed("unknown change")
    if touched:
        change(old, blocks)
    if list(apps.values()) != before:
        set_apps(list(apps.values()), {a["path"] for a in before})
    if kill:
        options = read_options()
        set_options(options, {**options, "kill": kill})
    errors = []
    for name in dict.fromkeys(fixes):
        try:
            FIXES[name]()
        except (Failed, OSError) as e:
            errors.append(f"{name}: {e}")
    if errors:
        raise Failed("; ".join(errors))


def command(args: list[str]):
    old = read_blocks()
    blocks = [dict(b) for b in active(old)]
    if args == ["apply"]:
        ips = any(b["kind"] == "ip" for b in blocks)
        options = read_options()
        if blocks != old or not (blocks or options["kill"] or options["cpu"] or options["charge"] or options["net"]):
            change(old, blocks)
        else:                     # after a restart, or when another program removed them
            if ips and not tool("nft", "list", "table", "inet", "sysnet", check=False):
                set_firewall(blocks)
            set_hosts(blocks)
        if options["kill"] and not tool("nft", "list", "table", "inet", "sysnet_kill", check=False):
            tool("nft", "-f", "-", text=kill_rules(options["kill"]))
        apps = active(options["apps"])
        if apps != options["apps"]:               # also ends the service when nobody needs it any more
            set_options(options, {**options, "apps": apps})
        if options["cpu"] and cpu_now() != options["cpu"]:       # new after every start; energy services may change it too
            try:
                set_cpu(options["cpu"])
            except (Failed, OSError) as e:        # the addresses above matter more
                print(e, file=sys.stderr)
        if options["charge"] and charge_now() != options["charge"]:
            try:
                set_charge(options["charge"])
            except (Failed, OSError) as e:
                print(e, file=sys.stderr)
        net_again(options["net"])
    elif args == ["migrate"]:
        migrate()
    elif args == ["clear"]:
        change(old, [])
        set_apps([], {a["path"] for a in read_options()["apps"]})
    elif len(args) >= 3 and args[0] in ("end", "kill-process") and len(args) % 2:
        errors = []
        for pid, ticks in zip(args[1::2], args[2::2]):
            try:
                end_process(int(pid), ticks, args[0] == "kill-process")
            except Failed as e:
                errors.append(str(e))
        if errors:
            raise Failed(errors[0])
    elif args == ["reset"]:                       # nothing of SysNet stays behind
        change(old, [])
        options = read_options()
        if "wifi" not in options["net"] and wifi_kept(by_hand=False):
            options["net"] = {**options["net"], "wifi": "on"}
        set_options(options, dict(NOTHING))
        set_power(False)                          # also when the list of options was lost
    elif len(args) == 2 and args[0] == "view":
        options = read_options()
        user = None if args[1] == "off" else int(args[1])
        if user is not None and not 0 <= user < 2**32 - 1:
            raise Failed("bad user")
        set_options(options, {**options, "view": user})
    elif len(args) >= 2 and args[0] == "kill":
        options = read_options()
        adapters = [] if args[1:] == ["off"] else args[1:]
        if not all(ADAPTER.fullmatch(a) for a in adapters):
            raise Failed("bad adapter name")
        set_options(options, {**options, "kill": adapters})
    elif len(args) == 2 and args[0] == "cpu" and re.fullmatch(r"off|[1-9][0-9]{1,2}", args[1]):
        percent = 100 if args[1] == "off" else int(args[1])
        if not SLOWEST <= percent <= 100:
            raise Failed(f"only {SLOWEST} to 100 percent")
        options = read_options()
        limit = percent if percent < 100 else None
        if limit is None and options["cpu"] is None and options["auto"] is None:
            set_cpu(100)                          # lowered by something else
        else:
            set_options(options, {**options, "cpu": limit, "auto": None})
    elif args == ["auto", "off"]:
        options = read_options()
        set_options(options, {**options, "auto": None})
    elif len(args) == 4 and args[0] == "auto" and all(re.fullmatch(r"[1-9][0-9]{1,2}", a) for a in args[1:]):
        auto = dict(zip(("battery", "plugged", "hot"), map(int, args[1:])))
        if not is_auto(auto):
            raise Failed(f"only {SLOWEST} to 100 percent")
        options = read_options()
        set_options(options, {**options, "auto": auto, "cpu": None})
    elif len(args) == 2 and args[0] == "charge" and re.fullmatch(r"off|[1-9][0-9]", args[1]):
        stop = None if args[1] == "off" else int(args[1])
        if stop and not LEAST_CHARGE <= stop <= 95:
            raise Failed(f"only {LEAST_CHARGE} to 95 percent")
        options = read_options()
        if stop is None and options["charge"] is None:
            set_charge(100)
        else:
            set_options(options, {**options, "charge": stop})
    elif len(args) >= 2 and args[0] == "net":
        set_net([] if args[1:] == ["off"] else args[1:])
    elif len(args) == 3 and args[0] == "boot" and args[1] in ("on", "off") and args[2] in OPTIONAL:
        options = read_options()
        off = [n for n in options["off"] if n != args[2]] + ([args[2]] if args[1] == "off" else [])
        if off == options["off"]:                 # switched off by somebody else
            tool("systemctl", "disable" if args[1] == "off" else "enable", args[2])
        else:
            set_options(options, {**options, "off": off})
    elif len(args) >= 3 and args[0] == "add" and args[-1].isdigit() and int(args[-1]) <= LONGEST:
        until = time.time() + int(args[-1]) if int(args[-1]) else None
        apps, args = [parse_program(a) for a in args[1:-1] if is_program(a)], [a for a in args if not is_program(a)]
        wanted = {target: kind for kind, target in map(parse_target, args[1:-1])}
        for b in blocks:                  # blocked already: only the time changes
            if b["target"] in wanted:
                wanted.pop(b["target"])
                b["until"] = until
        if len(args) > 2:
            change(old, blocks + [{"kind": k, "target": t, "until": until} for t, k in wanted.items()])
        set_apps([{"path": p, "until": until} for p in apps], set(apps))
    elif len(args) >= 2 and args[0] == "remove":
        apps, gone = {a for a in args[1:] if is_program(a)}, {parse_target(a)[1] for a in args[1:] if not is_program(a)}
        if gone:
            change(old, [b for b in blocks if b["target"] not in gone])
        set_apps([], apps)
    elif len(args) == 2 and args[0] == "batch":
        batch(old, blocks, json.loads(args[1]))
    else:
        raise Failed("usage: sysnet-block add ADDRESS|PROGRAM... SECONDS | remove ... | clear | apply | view UID|off | kill ADAPTER...|off | cpu PERCENT|off | auto BATTERY PLUGGED HOT|off | charge PERCENT|off | boot on|off SERVICE | net wifi|buffers|bbr|mtu...|off | reset")


# --------------------------------------------------- the service behind the full view

COUNT_RULES = "table inet sysnet_count\ndelete table inet sysnet_count\ntable inet sysnet_count {\n" + "".join(
    f"  set {way}{v} {{ typeof {way[0]}ifname . {ip} {side} . udp {port}; flags dynamic; counter; size 20000; timeout 30m; }}\n"
    for way, side, port in (("in", "saddr", "sport"), ("out", "daddr", "dport")) for v, ip in ((4, "ip"), (6, "ip6"))) + "".join(
    f"  set syn{v} {{ typeof oifname . {ip} daddr . tcp dport; flags dynamic; counter; size 20000; timeout 30m; }}\n"
    for v, ip in ((4, "ip"), (6, "ip6"))) + """\
  chain input {
    type filter hook input priority -300;
    iifname "lo" accept
    meta l4proto udp update @in4 { iifname . ip saddr . udp sport }
    meta l4proto udp update @in6 { iifname . ip6 saddr . udp sport }
  }
  chain output {
    type filter hook output priority 300;
    oifname "lo" accept
    meta l4proto udp update @out4 { oifname . ip daddr . udp dport }
    meta l4proto udp update @out6 { oifname . ip6 daddr . udp dport }
    tcp flags & (syn | ack) == syn update @syn4 { oifname . ip daddr . tcp dport }
    tcp flags & (syn | ack) == syn update @syn6 { oifname . ip6 daddr . tcp dport }
  }
}
"""


def output(*cmd: str) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def wire_counts() -> tuple[dict[str, list[int]], dict[str, int]]:
    """({"adapter address port": [UDP bytes in, bytes out]}, {the same: TCP connections begun}) since the start"""
    udp: dict[str, list[int]] = {}
    begun: dict[str, int] = {}
    try:
        items = json.loads(output("nft", "-j", "list", "table", "inet", "sysnet_count"))["nftables"]
        for item in items:
            s = item.get("set") or {}
            name = str(s.get("name", ""))
            for e in s.get("elem", []):
                e = e["elem"]
                nic, ip, port = e["val"]["concat"]
                if name.startswith("syn"):
                    begun[f"{nic} {ip} {port}"] = e["counter"]["packets"]
                else:
                    udp.setdefault(f"{nic} {ip} {port}", [0, 0])[name.startswith("out")] = e["counter"]["bytes"]
    except (ValueError, KeyError, TypeError):
        pass
    return udp, begun


def process_cards(pids: set[int]) -> dict[str, dict]:
    """Program file, user and service of each process. Command lines are left out: they can hold secrets."""
    import pwd
    out = {}
    for pid in sorted(pids)[:400]:
        base = Path("/proc") / str(pid)
        try:
            exe = exe_of(pid)
            uid = (base / "status").read_text(errors="replace").split("\nUid:")[1].split()[0]
            group = (base / "cgroup").read_text(errors="replace").strip().splitlines()[-1].split(":", 2)[2]
            try:
                user = pwd.getpwuid(int(uid)).pw_name
            except KeyError:
                user = uid
            out[str(pid)] = {"exe": exe, "user": user, "unit": group}
        except (OSError, IndexError, ValueError):
            continue
    return out


def answer() -> bytes:
    """Everything the panel may ask for"""
    tcp, udp, listening = (tidy_ss(output("ss", what)) for what in ("-tinpeHO", "-unpeHO", "-tulnpeHO"))
    pids = {int(m[2]) for text in (tcp, udp, listening) for m in OWNER.finditer(text)}
    counts, syns = wire_counts()                # after the lists, so that no connection in them is missing here
    return json.dumps({"version": 1, "tcp": tcp, "udp": udp, "listening": listening, "counts": counts, "syns": syns,
                       "processes": process_cards(pids)}).encode() + b"\n"


class Warden:
    """Keeps blocked programs in their control group."""

    def __init__(self, groups=Path("/sys/fs/cgroup")):
        self.groups, self.home, self.on = groups, {}, False       # home: process -> group it came from
        self.odd: set[int] = set()

    def paths(self) -> set[str]:
        now = time.time()
        return {a["path"] for a in read_options()["apps"] if a["until"] is None or a["until"] > now}

    def round(self):
        wanted = self.paths()
        if bool(wanted) != self.on:
            if wanted:
                (self.groups / GROUP).mkdir(exist_ok=True)
            tool("nft", "-f", "-", text=app_rules(bool(wanted)))
            self.on = bool(wanted)
        for pid in [int(p.name) for p in Path("/proc").iterdir() if p.name.isdigit()] if wanted else []:
            self.catch(pid, wanted)
        self.release(wanted)

    def release(self, wanted: set[str]):
        """Lets everything go that is neither blocked nor was started by a blocked program."""
        try:
            inside = [int(x) for x in (self.groups / GROUP / "cgroup.procs").read_text().split()]
        except OSError:
            return
        odd = {pid for pid in inside if not self.belongs(pid, wanted)}
        ready, self.odd = odd if not wanted else odd & self.odd, odd      # one that is just starting still has its old name
        for pid in inside:
            if pid in ready:
                home = self.home.pop(pid, None)
                if not (home and self.move(pid, home)):
                    (self.groups / FREE).mkdir(exist_ok=True)
                    self.move(pid, FREE)
        self.home = {pid: g for pid, g in self.home.items() if pid in inside}
        for name in (GROUP, FREE):
            if not wanted or name == FREE:
                try:
                    (self.groups / name).rmdir()
                except OSError:              # missing, or still in use
                    pass

    def belongs(self, pid: int, wanted: set[str]) -> bool:
        for _ in range(12):
            if self.exe(pid) in wanted:
                return True
            try:
                pid = int(Path(f"/proc/{pid}/stat").read_text(errors="replace").rsplit(")", 1)[1].split()[1])
            except (OSError, ValueError, IndexError):
                return False
            if pid < 2:
                return False
        return False

    @staticmethod
    def exe(pid: int) -> str | None:
        try:
            return os.readlink(f"/proc/{pid}/exe").removesuffix(" (deleted)")
        except OSError:
            return None

    def move(self, pid: int, group: str) -> bool:
        try:
            (self.groups / group.lstrip("/") / "cgroup.procs").write_text(str(pid))
            return True
        except OSError:
            return False

    @staticmethod
    def group(pid: int) -> str:
        try:
            return [x[3:] for x in Path(f"/proc/{pid}/cgroup").read_text(errors="replace").split("\n") if x.startswith("0::")][0]
        except (OSError, IndexError):
            return ""

    def catch(self, pid: int, wanted: set[str]):
        if self.exe(pid) not in wanted:
            return
        group = self.group(pid)
        if not group:
            return
        if group.strip("/") != GROUP and self.move(pid, GROUP):
            self.home[pid] = group
            self.cut(pid)

    @staticmethod
    def cut(pid: int):
        """Ends the connections it already has; the firewall only knows new ones by their group."""
        for kind in ("-t", "-u"):
            for line in tidy_ss(output("ss", kind + "npHO")).splitlines():
                f = [x for x in line.split() if re.search(r":\d+$", x)]      # local and other address
                if f"pid={pid}," in line and len(f) >= 2:
                    (here, a), (there, b) = f[0].rsplit(":", 1), f[1].rsplit(":", 1)
                    output("ss", "-K", kind, "src", here, "sport", "=", f":{a}", "dst", there, "dport", "=", f":{b}")


class Gate:
    """Holds a blocked program at its very start until it is in the control group.

    Moving a process takes the kernel up to some hundredths of a second, enough for a small
    program to go online. With fanotify the kernel asks before it runs the file. This lives in
    a process of its own that never starts anything: it could otherwise wait for itself.
    """
    ADD, PERM, CLASS, NONBLOCK, CLOEXEC, ALLOW = 1, 0x40000, 4, 2, 1, 1

    def __init__(self, warden: Warden):
        self.warden, self.pid, self.pipe = warden, 0, None

    def start(self):
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        try:
            fd = libc.fanotify_init(self.CLASS | self.NONBLOCK | self.CLOEXEC, os.O_RDONLY | os.O_CLOEXEC)
        except AttributeError:
            return
        if fd < 0:                              # an old kernel: catching right after the start has to do
            return
        read, write = os.pipe()
        self.pid = os.fork()
        if self.pid:
            os.close(fd)
            os.close(write)
            os.set_blocking(read, False)
            self.pipe = read
            return
        try:
            os.close(read)
            libc.prctl(1, 9)                    # end together with the service
            self._run(ctypes, libc, fd, write)
        finally:
            os._exit(0)

    def _run(self, ctypes, libc, fd, write):
        import select
        import signal
        import struct
        signal.signal(signal.SIGTERM, signal.SIG_DFL)
        marked, parent = {}, os.getppid()
        while os.getppid() == parent:
            wanted = self.warden.paths()
            for path in wanted:                 # after an update the same path is another file
                try:
                    s = os.stat(path)
                except OSError:
                    continue
                if marked.get(path) != (s.st_dev, s.st_ino) and libc.fanotify_mark(
                        fd, self.ADD, ctypes.c_uint64(self.PERM), -100, os.fsencode(path)) == 0:
                    marked[path] = (s.st_dev, s.st_ino)
            if not select.select([fd], [], [], 1)[0]:
                continue
            try:
                data = os.read(fd, 8192)
            except OSError:
                continue
            i, wanted = 0, self.warden.paths()
            while i + 24 <= len(data):
                size, _, _, _, _, file, pid = struct.unpack_from("=IBBHQii", data, i)
                i += size
                if file < 0:
                    continue
                try:
                    if os.readlink(f"/proc/self/fd/{file}").removesuffix(" (deleted)") in wanted:
                        group = self.warden.group(pid)
                        if group.strip("/") != GROUP and self.warden.move(pid, GROUP):
                            os.write(write, f"{pid} {group}\n".encode())
                except OSError:
                    pass
                finally:
                    os.write(fd, struct.pack("=iI", file, self.ALLOW))
                    os.close(file)

    def collect(self):
        """Learns from the gate where its processes came from."""
        try:
            text = os.read(self.pipe, 65536).decode() if self.pipe is not None else ""
        except OSError:
            return
        for line in text.splitlines():
            pid, _, group = line.partition(" ")
            if pid.isdigit() and group:
                self.warden.home.setdefault(int(pid), group)


def new_programs():
    """The kernel tells about every started program, so a blocked one has no head start."""
    import socket
    import struct
    try:
        s = socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, 11)          # NETLINK_CONNECTOR
        s.bind((os.getpid(), 1))
        body = struct.pack("=IIIIHHI", 1, 1, 0, 0, 4, 0, 1)                  # process events: listen
        s.send(struct.pack("=IHHII", 16 + len(body), 3, 0, 0, os.getpid()) + body)
        return s
    except OSError:
        return None


def serve() -> int:
    """Runs as a service until it is switched off."""
    import selectors
    import signal
    import socket
    import struct
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    SOCKET.parent.mkdir(mode=0o755, exist_ok=True)
    SOCKET.unlink(missing_ok=True)
    user = read_options()["view"]
    warden, selector, clients = Warden(), selectors.DefaultSelector(), set()
    door = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        door.bind(str(SOCKET))
        os.chmod(SOCKET, 0o600)
        if user is not None:
            os.chown(SOCKET, user, -1)
        door.listen(4)
        door.setblocking(False)
        selector.register(door, selectors.EVENT_READ, "door")
        tool("nft", "-f", "-", text=COUNT_RULES)
        try:
            warden.round()                     # the control group must be there before the gate opens
        except (Failed, OSError) as e:
            print(e, file=sys.stderr)
        gate = Gate(warden)
        gate.start()
        events = new_programs()
        if events:
            events.setblocking(False)
            selector.register(events, selectors.EVENT_READ, "events")
        due, last, said = 0.0, -1.0, b""
        while True:
            if time.monotonic() >= due:
                try:
                    gate.collect()
                    warden.round()
                except (Failed, OSError) as e:
                    print(e, file=sys.stderr)
                due = time.monotonic() + (2 if warden.on else 10)
            for key, _ in selector.select(max(0.05, due - time.monotonic())):
                if key.data == "events":
                    try:
                        data = key.fileobj.recv(4096)
                        what = struct.unpack_from("=I", data, 36)[0]
                        if what == 2 and warden.on:                          # a program was started
                            warden.catch(struct.unpack_from("=i", data, 56)[0], warden.paths())
                    except (OSError, struct.error):
                        pass
                elif key.data == "door":
                    c, _ = door.accept()
                    uid = struct.unpack("3i", c.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]
                    if uid not in (0, user) or len(clients) >= 8:
                        c.close()
                        continue
                    c.settimeout(1)                        # one that does not listen must not hold up the rest
                    clients.add(c)
                    selector.register(c, selectors.EVENT_READ, "client")
                else:
                    c = key.fileobj
                    try:
                        asked = c.recv(64)
                        if asked:
                            if time.monotonic() - last > 0.5:              # however often somebody asks
                                last, said = time.monotonic(), answer()
                            c.sendall(said)
                            continue
                    except OSError:
                        pass
                    selector.unregister(c)
                    clients.discard(c)
                    c.close()
    finally:
        SOCKET.unlink(missing_ok=True)
        for table in ("sysnet_count", "sysnet_apps"):
            output("nft", "delete", "table", "inet", table)
        warden.release(set())
        try:
            SOCKET.parent.rmdir()
        except OSError:
            pass


def main() -> int:
    import fcntl               # does not exist on Windows, where this never runs
    os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
    os.umask(0o022)
    if os.geteuid():
        print("must run as root", file=sys.stderr)
        return 1
    if sys.argv[1:] == ["serve"]:
        return serve()
    if sys.argv[1:] == ["power"]:
        return power()
    with open("/run/sysnet-block.lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)        # the timer may run at the same moment
        try:
            command(sys.argv[1:])
        except (Failed, ValueError, KeyError, TypeError, OSError) as e:
            print(str(e) or type(e).__name__, file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
