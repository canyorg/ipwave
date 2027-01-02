"""The whole way for real: a fresh Fedora in a virtual machine makes its own image, the image starts on an empty disk, brings everything back, and the copy starts.

Needs Linux with KVM, qemu, ovmf and cloud-image-utils. GitHub runs it whenever the root part changes (.github/workflows/image.yml)."""
import json
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

BASE = "https://dl.fedoraproject.org/pub/fedora/linux/releases/"
HERE = Path(tempfile.mkdtemp(prefix="image-vm", dir="/var/tmp"))
KEY, PORT = HERE / "key", "2222"
SECURE = "--secure-boot" in sys.argv               # with the keys of Microsoft, like most computers in a shop
FIRMWARE = "_4M.ms.fd" if SECURE else "_4M.fd"
PROOF = "the whole system came back"


def say(*text, kind="notice"):
    line = " ".join(map(str, text))
    print(f"::{kind}::" + line.replace("%", "%25").replace("\r", "").replace("\n", "%0A"), flush=True)


def page(url: str) -> str:
    return urllib.request.urlopen(url, timeout=60).read().decode()


def fedora() -> Path:
    versions = sorted({int(x) for x in re.findall(r'href="(\d+)/"', page(BASE))}, reverse=True)
    for v in ([int(x) for x in sys.argv[1:] if x.isdigit()] or versions[:3]):
        try:
            folder = f"{BASE}{v}/Cloud/x86_64/images/"
            name = re.findall(r'href="(Fedora-Cloud-Base-Generic-[\w.-]+\.qcow2)"', page(folder))[0]
        except (OSError, IndexError):
            continue
        say("testing with", name)
        subprocess.run(["curl", "-fsSL", "--retry", "8", "--retry-all-errors", "-C", "-", "-o", HERE / "disk.qcow2", folder + name], check=True)
        return HERE / "disk.qcow2"
    raise SystemExit("no Fedora image found")


class Machine:
    def __init__(self, disk: Path, *more, variables: Path | None = None):
        self.serial, self.log = HERE / f"serial-{time.time_ns()}", b""
        self.p = subprocess.Popen(["sudo", "qemu-system-x86_64", "-enable-kvm", "-machine", "q35,smm=on", "-global", "driver=cfi.pflash01,property=secure,value=on", "-cpu", "host", "-smp", "4", "-m", "4096", "-display", "none", "-vga", "std", "-monitor", "none",
                                   "-drive", f"if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE{FIRMWARE}", "-drive", f"if=pflash,format=raw,file={variables}",
                                   "-drive", f"if=virtio,format=qcow2,file={disk}", "-nic", f"user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:{PORT}-:22", "-chardev", f"socket,id=s,path={self.serial},server=on,wait=off", "-serial", "chardev:s", *more])
        for _ in range(100):
            if self.serial.exists():
                break
            time.sleep(0.1)
        subprocess.run(["sudo", "chmod", "666", self.serial], check=True)
        self.s = socket.socket(socket.AF_UNIX)
        self.s.connect(str(self.serial))
        self.s.settimeout(1)

    def until(self, pattern: str, seconds: float, after: int = 0) -> bool:
        end = time.time() + seconds
        while time.time() < end and self.p.poll() is None:
            try:
                self.log += self.s.recv(65536)
            except TimeoutError:
                pass
            if re.search(pattern.encode(), self.log[after:]):
                return True
        return False

    def type(self, text: str):
        self.s.sendall(text.encode() + b"\n")

    def tail(self, n=1800) -> str:
        return re.sub(r" {5,}", "\n", re.sub(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b[()][A-Z0-9]|[^\x20-\x7e\n]", "", self.log.decode("utf-8", "replace")))[-n:]

    def ssh(self, command: str, user="anna", timeout=120, check=True) -> str:
        r = subprocess.run(["ssh", "-i", KEY, "-p", PORT, "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=5", f"{user}@127.0.0.1", command], capture_output=True, text=True, timeout=timeout)
        if check and r.returncode:
            raise RuntimeError(f"{command}: {r.returncode}\n{r.stdout[-600:]}\n{r.stderr[-900:]}")
        return r.stdout.strip() if not r.returncode else ""

    def wait_ssh(self, seconds=420):
        end = time.time() + seconds
        while time.time() < end:
            self.until("$^", 2)                     # keeps the log flowing
            try:
                if self.ssh("echo here", check=False, timeout=15) == "here":
                    return
            except subprocess.TimeoutExpired:
                pass
        raise RuntimeError("the machine does not answer\n" + self.tail())

    def off(self):
        try:
            self.ssh("sudo systemctl poweroff", check=False, timeout=20)
            self.until("$^", 1)
            self.p.wait(90)
        except subprocess.TimeoutExpired:
            subprocess.run(["sudo", "pkill", "-P", str(self.p.pid)])
            self.p.wait(30)


def variables(name: str) -> Path:
    shutil.copy("/usr/share/OVMF/OVMF_VARS" + FIRMWARE, HERE / name)
    return HERE / name


def main():
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", KEY], check=True)
    disk = fedora()
    subprocess.run(["qemu-img", "resize", "-q", disk, "14G"], check=True)
    (HERE / "user").write_text("#cloud-config\nhostname: testpc\nusers:\n  - name: anna\n    groups: wheel\n    sudo: ALL=(ALL) NOPASSWD:ALL\n    shell: /bin/bash\n    ssh_authorized_keys: [" + json.dumps(KEY.with_suffix(".pub").read_text().strip()) + "]\n")
    subprocess.run(["cloud-localds", HERE / "seed.iso", HERE / "user"], check=True)
    m = Machine(disk, "-drive", f"if=virtio,format=raw,file={HERE}/seed.iso", variables=variables("first.fd"))
    m.wait_ssh()
    say(m.ssh("cat /etc/fedora-release; uname -r; getenforce; mokutil --sb-state; findmnt -rno TARGET,FSTYPE,SOURCE / /home /boot /boot/efi; for d in / /home /boot /boot/efi; do findmnt -rno TARGET,FSTYPE,SOURCE $d; done; df -h / | tail -1", check=False))
    m.ssh(f"mkdir -p ~/Documents/büro ~/.cache && echo '{PROOF}' > ~/Documents/büro/proof.txt && ln -s büro ~/Documents/link && echo junk > ~/.cache/junk && echo '{PROOF}' | sudo tee /etc/proof.conf && sudo setfattr -n user.sysnet -v yes /etc/proof.conf; sudo chmod 640 /etc/proof.conf; sudo useradd -m ben")
    subprocess.run(["scp", "-q", "-i", KEY, "-P", PORT, "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "sysnet/block.py", "anna@127.0.0.1:/tmp/block.py"], check=True)
    block = "sudo /usr/bin/python3 -I /tmp/block.py "
    m.ssh(block + "install image", timeout=900)
    if SECURE:                                    # a system that has gone back in time once is a copy itself; its image must work all the same
        m.ssh(block + "snap on")
        m.ssh("sleep 2")
        m.ssh(block + "snap back $(sudo ls /var/lib/sysnet/ >/dev/null; python3 -c 'import json; print(json.load(open(\"/var/lib/sysnet/snapshots.json\"))[\"rows\"][0][\"id\"])')")
        first = m.ssh("cat /proc/sys/kernel/random/boot_id")
        m.ssh("sudo systemctl reboot", check=False, timeout=30)
        for _ in range(100):
            m.until("$^", 3)
            try:
                if (now := m.ssh("cat /proc/sys/kernel/random/boot_id", check=False, timeout=15)) and now != first:
                    break
            except subprocess.TimeoutExpired:
                continue
        say("gone back once:", m.ssh("findmnt -rno SOURCE /; sudo btrfs subvolume list /"))
        subprocess.run(["scp", "-q", "-i", KEY, "-P", PORT, "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "sysnet/block.py", "anna@127.0.0.1:/tmp/block.py"], check=True)
    if not SECURE:                                # a home folder that is too big: with it there is no room, without it the image is made all the same
        m.ssh("head -c 7500M /dev/urandom > ~/film.mkv; sync", timeout=600)
        m.ssh(block + "image weekly home $(id -u) now")
        for _ in range(60):
            time.sleep(2)
            news = json.loads(m.ssh("cat /var/lib/sysnet-image/state.json", check=False) or "{}")
            if news.get("state") not in (None, "running"):
                break
        assert news.get("state") == "space", news
        m.ssh(block + "image weekly nohome $(id -u) now")
        for _ in range(300):
            time.sleep(3)
            news = json.loads(m.ssh("cat /var/lib/sysnet-image/state.json", check=False) or "{}")
            if news.get("state") not in (None, "running", "space"):
                break
        assert news.get("state") == "done", news
        say("only the system, beside a big home folder:", news)
        m.ssh("rm ~/film.mkv; sync; sudo btrfs filesystem sync / || true")
        m.ssh(block + "image clean")
    m.ssh(block + "image weekly home $(id -u) now")
    say(m.ssh("systemctl list-timers sysnet-image.timer --no-pager | head -2"))
    began = time.time()
    state = {}
    while time.time() - began < 1500:
        time.sleep(5)
        state = json.loads(m.ssh("cat /var/lib/sysnet-image/state.json", check=False) or "{}")
        if state.get("state") not in (None, "running"):
            break
    if state.get("state") != "done":
        raise RuntimeError(f"{state}\n" + m.ssh("sudo journalctl -u sysnet-image --no-pager | tail -20; sudo sh -c 'tail -c 1500 /var/log/rear/*.log'", check=False))
    say(f"image made in {time.time() - began:.0f} s:", state, m.ssh("ls -l /var/lib/sysnet-image/out; test ! -e /var/lib/sysnet-image/work && echo clean; rear --version; sudo ausearch -m avc -ts boot 2>/dev/null | grep -c denied || true"))
    iso = HERE / "system.iso"
    subprocess.run(["scp", "-q", "-i", KEY, "-P", PORT, "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "anna@127.0.0.1:/var/lib/sysnet-image/out/" + state["name"], iso], check=True)
    before = m.ssh("sudo sha256sum /etc/passwd /etc/shadow /etc/proof.conf | sha256sum; rpm -qa | sort | sha256sum")
    m.ssh(block + "image off")
    assert m.ssh("ls /var/lib/sysnet-image/out"), "the image is gone with its timer"
    m.ssh(block + "image clean")
    assert not m.ssh("ls /etc/systemd/system/sysnet-image.timer /var/lib/sysnet-image 2>/dev/null", check=False), "switched off, but something stays"
    m.off()

    new, fresh = HERE / "new.qcow2", variables("second.fd")               # another computer: an empty disk and an empty firmware
    subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", new, "14G"], check=True)
    m = Machine(new, "-drive", f"if=none,id=stick,format=raw,readonly=on,file={iso}", "-device", "qemu-xhci", "-device", "usb-storage,drive=stick,bootindex=0", variables=fresh)      # as a USB stick, the way people do it
    if not m.until("executed automatically", 120):
        raise RuntimeError("no start menu\n" + m.tail())
    say("the start menu:", m.tail(2500))
    for key in (b"\x10",) * (1 if SECURE else 2) + (b"\r",):          # "Boot next EFI" is highlighted, so that a forgotten stick deletes nothing; up to the entry that fits
        time.sleep(1)
        m.s.sendall(key)
    if not m.until(r"login: ", 300):
        raise RuntimeError("the ISO does not start\n" + m.tail())
    say("the ISO starts from a USB stick")
    m.type("root")
    time.sleep(5)
    start = len(m.log)
    m.type("rear -v recover; echo RESULT=$?")
    if not m.until(r"RESULT=\d", 1500, start) or b"RESULT=0" not in m.log[start:]:
        raise RuntimeError("bringing it back failed\n" + m.tail(3000))
    say("recovered", m.tail(700))
    start = len(m.log)
    m.type("grep -v '^#' /var/lib/rear/layout/disklayout.conf | grep btrfs; findmnt -rno TARGET,SOURCE | grep local; btrfs subvolume list /mnt/local; ls /mnt/local; sed -n '/Creating filesystem of type btrfs/,/had failed/p' /var/log/rear/*.log | cut -c1-220 | head -60; echo SEEN=$((1+1))")
    m.until(r"SEEN=\d", 60, start)
    say("what came back:", m.tail(200_000)[len(m.tail(200_000)) - len(m.log[start:].decode("utf-8", "replace")):][:9000])
    m.type("sync; poweroff")
    try:
        m.until("$^", 20)
        m.p.wait(60)
    except subprocess.TimeoutExpired:
        subprocess.run(["sudo", "pkill", "-P", str(m.p.pid)])
        m.p.wait(30)
    m = Machine(new, variables=fresh)
    m.wait_ssh(600)
    after = m.ssh("sudo sha256sum /etc/passwd /etc/shadow /etc/proof.conf | sha256sum; rpm -qa | sort | sha256sum")
    assert m.ssh("cat ~/Documents/link/proof.txt") == PROOF and m.ssh("sudo cat /etc/proof.conf") == PROOF
    assert m.ssh("stat -c %a /etc/proof.conf") == "640" and not m.ssh("cat ~/.cache/junk", check=False) and m.ssh("test -d /home/ben && echo yes") == "yes"
    say("the copy runs:", m.ssh("systemctl is-system-running; systemctl --failed --no-legend --plain; getenforce; findmnt -rno TARGET,FSTYPE,SOURCE /home", check=False), "same files and packages" if before == after else f"DIFFERENT {before} {after}")
    assert before == after
    m.off()


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        say(type(e).__name__, str(e)[-3500:], kind="error")
        raise
    finally:
        subprocess.run(["sudo", "pkill", "-f", str(HERE)])
        subprocess.run(["sudo", "rm", "-rf", HERE])
