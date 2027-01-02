"""Going back to the system of an earlier day. With root rights and btrfs-progs on a real btrfs; the rest without."""
import json
import os
import shutil
import subprocess
import time

import pytest

from sysnet import block
from sysnet.probe import LINUX

pytestmark = pytest.mark.skipif(not LINUX, reason="Linux only")
REAL = pytest.mark.skipif(not LINUX or os.geteuid() != 0 or not shutil.which("mkfs.btrfs") or not os.path.exists("/dev/loop-control"), reason="needs root and btrfs-progs")
KERNEL = os.uname().release if LINUX else ""

FEDORA = "30 1 0:27 /root / rw,relatime shared:1 - btrfs /dev/mapper/luks-1 rw,subvolid=256,subvol=/root\n31 30 0:27 /home /home rw - btrfs /dev/mapper/luks-1 rw\n32 30 8:2 / /boot rw - ext4 /dev/nvme0n1p2 rw\n"
FSTAB = "UUID=1 / btrfs subvol=root,compress=zstd:1 0 0\nUUID=1 /home btrfs subvol=home 0 0\n"


def test_which_systems_can_go_back():
    assert block.root_volume(FEDORA, FSTAB) == ("/dev/mapper/luks-1", "root", "root")
    assert block.root_volume(FEDORA.replace("/root / ", "/sysnet-snapshots/start-2027-01-01_12-00-00 / "), FSTAB)[1:] == ("root", "sysnet-snapshots/start-2027-01-01_12-00-00")
    assert block.root_volume(FEDORA.replace("/root / ", "/@ / "), "UUID=1 / btrfs defaults,subvol=/@ 0 1")[1:] == ("@", "@")
    for mounts, fstab in ((FEDORA.replace("btrfs", "ext4"), FSTAB), (FEDORA.replace("/root / ", "/@/.snapshots/1/snapshot / "), ""), (FEDORA.replace("/root / ", "/ / "), ""), (FEDORA, "x / btrfs subvol=../../etc 0 0"), ("", "")):
        with pytest.raises(block.Failed):
            block.root_volume(mounts, fstab)


def test_which_days_stay():
    day, now = 86400, time.mktime((2027, 6, 15, 12, 0, 0, 0, 0, -1))
    rows = [{"id": str(n), "at": now - n * day, "why": "auto", "kernel": ""} for n in range(200)] + [{"id": f"h{n}", "at": now - n * 50 * day, "why": "hand", "kernel": ""} for n in range(5)] + \
        [{"id": f"{w}{n}", "at": now - n * day, "why": w, "kernel": ""} for w in ("update", "back") for n in range(9)]
    stay = block.snap_stay(rows)
    assert {str(n) for n in range(7)} <= stay and {f"h{n}" for n in range(5)} <= stay and {"update0", "update1", "update2", "back0", "back1", "back2"} <= stay
    auto = sorted(int(x) for x in stay if x.isdigit())
    assert 9 <= len(auto) <= 14 and 42 <= auto[-1] <= 80 and not {"update3", "back3"} & stay, auto


@pytest.fixture
def disk(tmp_path, monkeypatch):
    """A btrfs of our own that looks like Fedora: a volume root, a volume home, and /boot apart"""
    image, top = tmp_path / "disk.img", tmp_path / "top"
    top.mkdir()
    subprocess.run(["truncate", "-s", "600M", image], check=True)
    subprocess.run(["mkfs.btrfs", "-q", "-M", image], check=True)
    dev = subprocess.run(["losetup", "-f", "--show", image], check=True, capture_output=True, text=True).stdout.strip()
    subprocess.run(["mount", "-t", "btrfs", dev, top], check=True)
    for v in ("root", "home"):
        subprocess.run(["btrfs", "-q", "subvolume", "create", top / v], check=True)
    root = tmp_path / "pc"
    for d in ("boot/loader/entries", "etc/systemd/system", "proc", "var/lib/sysnet"):
        (root / d).mkdir(parents=True)
    for d in (f"usr/lib/modules/{KERNEL}", "etc", "var/lib/sysnet", "var/lib/machines"):
        (top / "root" / d).mkdir(parents=True, exist_ok=True)
    (top / "root/etc/state").write_text("good")
    (root / f"boot/vmlinuz-{KERNEL}").write_bytes(b"kernel")
    (root / f"boot/initramfs-{KERNEL}.img").write_bytes(b"initramfs")
    (root / f"boot/loader/entries/abc123-{KERNEL}.conf").write_text(f"title Fedora Linux\nversion {KERNEL}\nlinux /vmlinuz-{KERNEL}\ninitrd /initramfs-{KERNEL}.img\noptions root=UUID=1 ro rootflags=subvol=root rhgb quiet\n")
    monkeypatch.setattr(block, "ROOT", root)
    runs = ["root"]
    monkeypatch.setattr(block, "root_volume", lambda *a: (dev, "root", runs[0]))
    monkeypatch.setattr(block, "boot_apart", lambda: True)
    real, asked = block.tool, []

    def tool(*cmd, **more):
        if cmd[0] in ("grubby", "systemctl", "restorecon", "nft"):
            asked.append(cmd)
            return True
        return real(*cmd, **more)
    monkeypatch.setattr(block, "tool", tool)
    monkeypatch.setattr(block, "change", lambda *a: None)
    clock = [time.time() - 60 * 86400]
    yield type("Disk", (), {"top": top, "root": root, "runs": runs, "asked": asked, "clock": clock})
    subprocess.run(["umount", "-l", "/run/sysnet-top"], capture_output=True)
    subprocess.run(["umount", top], check=True)
    subprocess.run(["losetup", "-d", dev], check=True)


def news(disk):
    return json.loads((disk.root / "var/lib/sysnet/snapshots.json").read_text())


@REAL
def test_back_to_yesterday_and_forward_again(disk, monkeypatch):
    block.snapshot("auto")
    (row,) = news(disk)["rows"]
    assert row["kernel"] == KERNEL and oct((disk.top / block.SNAPS).stat().st_mode)[-3:] == "700"
    (entry,) = (disk.root / "boot/loader/entries").glob("*-0-sysnet-*")
    assert entry.name.startswith("abc123-0-sysnet-") and f"subvol=sysnet-snapshots/start-{row['id']} rhgb" in entry.read_text() and "title SysNet: system of 20" in entry.read_text()
    with pytest.raises(OSError):
        (disk.top / block.SNAPS / row["id"] / "etc/state").write_text("changed")      # nobody can change the past
    (disk.top / "root/etc/state").write_text("broken by an update")
    (disk.top / "home/letter").write_text("written today")
    subprocess.run(["btrfs", "-q", "subvolume", "create", disk.top / "root/var/lib/images"], check=True)
    (disk.top / "root/var/lib/images/a.iso").write_text("iso")
    for p in (disk.root / "boot").glob(f"*{KERNEL}*"):
        p.unlink()                                                               # a few updates later the kernel of that day is gone
    (disk.root / f"boot/loader/entries/abc123-{KERNEL}.conf").unlink()
    time.sleep(1.1)
    block.go_back(row["id"])
    assert (disk.top / "root/etc/state").read_text() == "good" and (disk.top / "home/letter").read_text() == "written today"
    assert (disk.root / f"boot/vmlinuz-{KERNEL}").read_bytes() == b"kernel" and (disk.root / f"boot/loader/entries/abc123-{KERNEL}.conf").exists()
    assert ("grubby", "--set-default", f"/boot/vmlinuz-{KERNEL}") in disk.asked
    assert (disk.top / "root/var/lib/images/a.iso").read_text() == "iso"         # volumes inside belong to both days
    n = news(disk)
    assert n["pending"] == row["id"] and n["boot"] and [r["why"] for r in n["rows"]] == ["back", "auto"]
    disk.runs[0] = f"{block.SNAPS}/{n['rows'][0]['id']}"                         # until the restart the old one still runs
    block.snapshot("auto")
    assert news(disk)["state"] == "elsewhere" and len(news(disk)["rows"]) == 2
    with pytest.raises(block.Failed):
        block.drop_snap(n["rows"][0]["id"])
    disk.runs[0] = "root"
    time.sleep(1.1)
    block.go_back(n["rows"][0]["id"])                                            # changed my mind
    assert (disk.top / "root/etc/state").read_text() == "broken by an update"
    block.drop_snap(row["id"])
    assert row["id"] not in [r["id"] for r in news(disk)["rows"]]
    block.drop_snaps()
    assert sorted(os.listdir(disk.top)) == ["home", "root"], os.listdir(disk.top / block.SNAPS)
    assert not (disk.root / "var/lib/sysnet/snapshots.json").exists() and not list((disk.root / "boot/loader/entries").glob("*sysnet*"))


@REAL
def test_a_full_disk_lets_old_days_go(disk, monkeypatch):
    real = time.strftime
    for n in range(11):
        (disk.top / "root/film").write_bytes(os.urandom(50_000_000))
        os.sync()
        monkeypatch.setattr(block.time, "strftime", lambda f, *a, n=n: real(f, time.localtime(time.time() - (6.5 - 0.6 * n) * 86400)) if not a else real(f, *a))
        block.snapshot("auto")
    rows = news(disk)["rows"]
    assert 1 <= len(rows) < 11 and rows[0]["why"] == "auto" and shutil.disk_usage(disk.top).free > 20_000_000
    monkeypatch.setattr(block, "SNAP_MARGIN", 10**12)
    monkeypatch.setattr(block.os, "statvfs", lambda p: type("S", (), {"f_bavail": 1, "f_frsize": 1, "f_blocks": 1000})())
    monkeypatch.setattr(block.time, "strftime", real)
    block.snapshot("auto")
    assert news(disk)["state"] == "space" and len(news(disk)["rows"]) == 1       # the newest one is never given up
    with pytest.raises(block.Failed):
        block.snapshot("hand")


@REAL
def test_nothing_changes_when_it_fails(disk, monkeypatch):
    block.snapshot("hand")
    i = news(disk)["rows"][0]["id"]
    (disk.top / "root/etc/state").write_text("today")
    time.sleep(1.1)
    real = block.tool

    def broken(*cmd, **more):
        if cmd[:3] == ("btrfs", "subvolume", "snapshot") and cmd[-1].endswith("/root"):
            raise block.Failed("no")
        return real(*cmd, **more)
    monkeypatch.setattr(block, "tool", broken)
    with pytest.raises(block.Failed):
        block.go_back(i)
    assert (disk.top / "root/etc/state").read_text() == "today" and [r["id"] for r in news(disk)["rows"]] == [i]
    shutil.rmtree(disk.top / block.SNAPS / "boot")
    (disk.root / f"boot/vmlinuz-{KERNEL}").unlink()
    with pytest.raises(block.Failed, match="kernel"):                            # better not at all than a system that does not start
        block.go_back(i)
    for bad in (["snap", "back", "../../etc"], ["snap", "back", "2027-01-01_00-00-00"], ["snap", "drop", ""], ["snap", "x"]):
        with pytest.raises((block.Failed, ValueError)):
            block.command(bad)


def test_the_timer_comes_and_goes(tmp_path, monkeypatch):
    monkeypatch.setattr(block, "ROOT", tmp_path)
    ran, made = [], []
    monkeypatch.setattr(block, "tool", lambda *a, **k: ran.append(a) or True)
    monkeypatch.setattr(block, "change", lambda *a: None)
    monkeypatch.setattr(block, "snapshot", made.append)
    monkeypatch.setattr(block, "snap_able", lambda: "")
    monkeypatch.setattr(block, "drop_snaps", lambda: made.append("clean"))
    block.command(["snap", "on"])
    units = tmp_path / "etc/systemd/system"
    assert block.read_options()["snap"] and (units / "sysnet-snapshot.timer").exists() and made == ["auto"]
    block.command(["snap", "run"])
    block.command(["snap", "off"])
    block.command(["snap", "run"])
    assert made == ["auto", "auto"] and not list(units.glob("sysnet-snapshot*")) and not block.read_options()["snap"]
    block.command(["snap", "clean"])
    assert made[-1] == "clean"
    monkeypatch.setattr(block, "snap_able", lambda: "no btrfs")
    with pytest.raises(block.Failed):
        block.command(["snap", "on"])
    assert not block.read_options()["snap"] and not list(units.glob("sysnet-snapshot*"))


def test_the_page(tmp_path, monkeypatch):
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtCore import QSettings
    from PySide6.QtWidgets import QApplication
    qt = QApplication.instance() or QApplication([])
    from sysnet import app as A
    from sysnet import snappage as S
    from sysnet.backupwindow import BackupWindow
    from sysnet.i18n import LANGUAGES
    monkeypatch.setattr(block, "ROOT", tmp_path)
    monkeypatch.setattr(block, "snap_able", lambda: "")
    asked = []
    (tmp_path / "data").mkdir()
    w = A.Panel(QSettings(str(tmp_path / "x.ini"), QSettings.Format.IniFormat), tmp_path / "data")
    monkeypatch.setattr(w, "root_step", lambda *a, after=None: (asked.append(a), after(True)))
    now, file = time.time(), tmp_path / "var/lib/sysnet/snapshots.json"
    file.parent.mkdir(parents=True)
    rows = [{"id": time.strftime("%Y-%m-%d_12-00-00", time.localtime(now - d * 86400)), "at": now - d * 86400, "why": why, "kernel": "6.17"} for d, why in ((0, "update"), (1, "auto"), (8, "auto"), (35, "hand"))]
    file.write_text(json.dumps({"rows": [*rows, {"id": "../../etc", "at": 1, "why": "auto"}, {"id": rows[0]["id"], "at": "x", "why": "auto"}], "state": "", "pending": "", "boot": ""}))
    yes = S.QMessageBox.StandardButton.Yes
    monkeypatch.setattr(S.QMessageBox, "question", lambda *a: yes)
    ran = []
    monkeypatch.setattr(S.subprocess, "Popen", lambda cmd, **k: ran.append(cmd))
    for lang in LANGUAGES:
        A.T.set(lang)
        x = BackupWindow(w, 2)
        page = x.snaps
        assert len(page.items) == 4 and page.table.item(1, 1).text() == A.T["sn_yesterday"] and page.head.text() == A.T["sn_h_off"]
        page.table.selectRow(2)
        page.go()
        assert asked[-1] == ("snap", "back", rows[2]["id"]) and ran[-1] == ["systemctl", "reboot"]
        page.switch()
        assert asked[-1] == ("snap", "on")
        page.remove()
        assert asked[-1][:2] == ("snap", "drop")
        x.close()
    A.T.set("en")
    for state, pending, text in (("space", "", "sn_h_space"), ("elsewhere", "", "sn_h_elsewhere"), ("", rows[1]["id"], "sn_h_pending")):
        file.write_text(json.dumps({"rows": rows, "state": state, "pending": pending, "boot": block.boot_id()}))
        page = S.SnapPage(w)
        page.refresh()
        assert page.head.text() == A.T[text]
    file.write_text(json.dumps({"rows": rows, "state": "", "pending": rows[1]["id"], "boot": "another start"}))
    assert S.news()["pending"] == ""                                             # restarted since then
    for junk in ("", "[]", '{"rows": 5}', '{"rows": [5]}', "\x00"):
        file.write_text(junk)
        assert S.news()["rows"] == []
    monkeypatch.setattr(block, "snap_able", lambda: "this needs btrfs")
    page = S.SnapPage(w)
    page.refresh()
    assert not page.turn.isEnabled() and "btrfs" in page.more.text()
    w.close()
    qt.processEvents()
