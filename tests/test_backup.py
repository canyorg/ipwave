import json
import os
import random
import shutil
import subprocess
import threading
import time
from datetime import datetime, timedelta
from pathlib import Path

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from sysnet import backup, block
from sysnet.backup import Plans, Trouble, Work, tidy
from sysnet.probe import LINUX, WIN

qt = QApplication.instance() or QApplication([])
RESTIC, RCLONE, GPG = (pytest.mark.skipif(not backup.find(x), reason=f"needs {x}") for x in ("restic", "rclone", "gpg"))
LINUX_ONLY = pytest.mark.skipif(not LINUX, reason="Linux only")
PASSWORD = "correct-horse-battery"


@pytest.fixture
def home(tmp_path, monkeypatch):
    """A home folder with something in it, and something that does not belong into a backup"""
    h = tmp_path / "home"
    for name, text in (("Documents/thesis.txt", "one"), ("Documents/ü und 'quoted' $x.txt", "two"), ("Pictures/a.jpg", "three"), (".cache/junk", "no"), ("Documents/big.tmp", "no"), ("proj/node_modules/x.js", "no"),
                       (".local/share/sysnet-data/keys.json", "SECRET")):
        (h / name).parent.mkdir(parents=True, exist_ok=True)
        (h / name).write_text(text, encoding="utf-8")
    monkeypatch.setattr(backup.Path, "home", classmethod(lambda c: h))
    return h


def plan(tmp_path, **more):
    (tmp_path / "disk").mkdir(exist_ok=True)
    return tidy({"on": True, "what": "all", "way": "smart", "place": "usb", "skip": ["*.tmp", "node_modules"], "where": {"uuid": "1234-ABCD", "label": "STICK"}, **more})


def work(tmp_path, p, password=PASSWORD, **more):
    disk = [{"uuid": "1234-ABCD", "label": "STICK", "mount": str(tmp_path / "disk"), "free": 10**9, "total": 10**9}]
    return Work(p, tmp_path / "data", password, find_disks=lambda: disk, **more)


def names(folder):
    return sorted(str(p.relative_to(folder)).replace("\\", "/") for p in Path(folder).rglob("*") if p.is_file())


def same(back):
    """Everything there, unchanged, and nothing that was left out?"""
    found = {Path(n).name: n for n in names(back)}
    assert {"thesis.txt", "ü und 'quoted' $x.txt", "a.jpg"} <= set(found) and not {"junk", "big.tmp", "x.js"} & set(found), found
    assert (Path(back) / found["thesis.txt"]).read_text() == "one" and (Path(back) / found["ü und 'quoted' $x.txt"]).read_text() == "two"
    return found


# ------------------------------------------------------------ plans

def test_broken_plans_are_left_out(tmp_path):
    rnd = random.Random(2)
    junk = [None, 5, -1, "x", [], {}, True, 1e400, "a" * 5000, "smart", "ssh", "\x00\u202e", "../..", ["/a\nb", 5, "/ok"], {"host": "-oProxyCommand=x", "user": "a;b", "path": "$(id)", "port": 99999, "folder": "../../x", "uuid": "../x"}]
    rows = [{"what": "chosen", "place": "ssh", "id": "../x"}, 5, {"what": "x"}, *({"what": rnd.choice(["image", "all", "chosen"]), "place": rnd.choice(["usb", "ssh", "drive", "folder"]), **{k: rnd.choice(junk) for k in ("id", "name", "way", "paths", "skip", "home", "secret", "every", "keep", "limit", "where", "on", "done", "tried", "error")}} for _ in range(300))]
    (tmp_path / "backup.json").write_text(json.dumps(rows))
    plans = Plans(tmp_path)
    assert plans.data and plans.data[0]["id"] != "../x"
    for p in plans.data:
        assert p["every"] in backup.RHYTHMS and all(os.path.isabs(x) and "\n" not in x for x in p["paths"]) and not (p["way"] == "mirror" and (p["place"] in ("ssh", "drive") or p["secret"]))
        backup.flaw(p)
        backup.due(p, time.time())
    plans.summary()
    for where in ({"host": "-oProxyCommand=touch x", "user": "a"}, {"host": "h", "user": "-x"}, {"host": "h", "user": "a", "path": 'x" rm "y'}, {"host": "h", "user": "a", "path": "x\nrm y"}, {"host": "h;id", "user": "a"}):
        assert backup.flaw(tidy({"what": "all", "place": "ssh", "where": where})) == "ssh" or "\n" in where.get("path", ""), where
    assert backup.flaw(tidy({"what": "all", "place": "usb", "where": {"uuid": "1234-ABCD", "folder": "../../etc"}})) == "folder"


def test_when_a_backup_is_due(tmp_path):
    now, there = [1e9], lambda: [{"uuid": "1234-ABCD"}]
    plans = Plans(tmp_path, clock=lambda: now[0])
    p = plans.put({**plan(tmp_path), "every": "daily"})
    assert plans.next(there)["id"] == p["id"] and plans.summary()[0] == "late"
    outcome = [None]

    class Fake:
        def __init__(self, *a):
            pass

        def run(self):
            if outcome[0]:
                raise outcome[0]
            return {"size": 5, "files": 2, "unread": 0}
    assert plans.run(p["id"], "", Fake)["done"] == 1e9 and plans.summary()[0] == "good" and not plans.next(there)
    now[0] += 86000
    assert plans.next(there)
    outcome[0] = Trouble("offline", "no net")
    plans.run(p["id"], "", Fake)
    assert plans.get(p["id"])["error"] == "offline" and plans.summary()[0] == "bad" and not plans.next(there)      # tried again in half an hour
    now[0] += 1900
    assert plans.next(there)
    now[0] += 4 * 86400
    assert plans.summary()[0] == "late"
    outcome[0] = None
    plans.paused = now[0]                                                        # ransomware: the good copies stay
    assert not plans.next(there)
    plans.paused = 0
    plans.put({**plans.get(p["id"]), "on": False})
    assert not plans.next(there) and plans.summary()[0] == "off"
    outcome[0] = ValueError("odd")
    plans.run(p["id"], "", Fake)
    assert plans.get(p["id"])["error"] == "failed" and not plans.now
    outcome[0] = None
    plans.put({**plans.get(p["id"]), "on": True, "error": "", "done": 0})
    assert not plans.next(lambda: []) and plans.get(p["id"])["error"] == "unplugged" and plans.get(p["id"])["detail"]      # asks for the disk
    assert plans.next(there)["id"] == p["id"]                                    # and starts as soon as it is plugged in


def test_which_backups_stay():
    now = datetime(2027, 1, 2, 12)
    times = [(now - timedelta(days=d)).timestamp() for d in range(120)]
    stay = sorted((datetime.fromtimestamp(t) for t in backup.survivors(times, {"daily": 7, "weekly": 4, "monthly": 2})), reverse=True)
    assert stay[:7] == [now - timedelta(days=d) for d in range(7)] and datetime(2026, 12, 31, 12) in stay and len(stay) == 9        # 7 days and two more Sundays; this week, the last one and December are among the days
    assert backup.survivors(times, {"daily": 0, "weekly": 0, "monthly": 0}) == {max(times)} and backup.survivors([], {"daily": 1, "weekly": 1, "monthly": 1}) == set()


def test_the_password_can_be_copied():
    found = {backup.new_password() for _ in range(50)}
    assert len(found) == 50 and all(len(x) == 29 and not set(x) & set("lio01") for x in found)


# ------------------------------------------------------------ for real

@RESTIC
def test_smart_backup_and_back(tmp_path, home):
    p = plan(tmp_path)
    w = work(tmp_path, p)
    r = w.run()
    assert r["files"] >= 4 and r["size"] > 0 and not r["unread"] and not any(b"thesis" in f.read_bytes() for f in (tmp_path / "disk").rglob("*") if f.is_file())
    (home / "Documents/thesis.txt").write_text("changed")
    w.run()
    newest, oldest = w.snapshots()
    w.restore(oldest["id"], str(tmp_path / "back"))
    found = same(tmp_path / "back")
    assert "keys.json" in found                                                  # encrypted, so the keys may come along
    w.restore(newest["id"], str(tmp_path / "back2"))
    assert next((tmp_path / "back2").rglob("thesis.txt")).read_text() == "changed"
    with pytest.raises(Trouble, match="password"):
        work(tmp_path, p, "a wrong password").run()
    assert len(w.snapshots()) == 2
    for id in ("../x", "latest; id", ""):
        with pytest.raises(Trouble):
            w.restore(id, str(tmp_path / "back3"))


@RESTIC
def test_without_encryption_the_keys_stay_at_home(tmp_path, home):
    w = work(tmp_path, plan(tmp_path, secret=False))
    w.run()
    w.restore(w.snapshots()[0]["id"], str(tmp_path / "back"))
    assert "keys.json" not in same(tmp_path / "back") and w.password == backup.OPEN


@RESTIC
def test_the_limit_removes_the_oldest(tmp_path, home):
    w = work(tmp_path, plan(tmp_path, every="always"))
    for i in range(3):
        (home / "data.bin").write_bytes(os.urandom(2_000_000))
        w.run()
    assert len(w.snapshots()) == 3
    w.p["limit"] = 0.005
    assert w.shrink() <= 5_000_000 and len(w.snapshots()) == 2
    w.p["limit"] = 0.0001
    with pytest.raises(Trouble, match="limit"):
        w.shrink()
    assert len(w.snapshots()) == 1                                               # the newest always stays


@pytest.mark.parametrize("secret", [False, pytest.param(True, marks=[GPG, LINUX_ONLY])])
def test_single_file_and_back(tmp_path, home, secret):
    w = work(tmp_path, plan(tmp_path, way="single", secret=secret))
    r = w.run()
    made = names(tmp_path / "disk")
    assert r["files"] >= 3 and len(made) == 1 and made[0].endswith(".tar.gz.gpg" if secret else ".zip")
    if secret:
        assert b"thesis" not in (tmp_path / "disk" / made[0]).read_bytes()
        with pytest.raises(Trouble, match="password"):
            work(tmp_path, w.p, "a wrong password").restore(w.snapshots()[0]["id"], str(tmp_path / "no"))
    w.restore(w.snapshots()[0]["id"], str(tmp_path / "back"))
    assert ("keys.json" in same(tmp_path / "back")) == secret
    base = tmp_path / "disk" / "SysNet-Backup"
    for d in range(1, 40):                                                       # as if it had run for weeks
        at = datetime.now() - timedelta(days=d)
        shutil.copy(base / Path(made[0]).name, base / f"old-{w.p['id']}_{at:%Y-%m-%d_%H-%M}{w.ending()}")
    (base / "my own file.zip").write_text("x")
    (base / "other-aaaaaaaaaaaa_2020-01-01_10-00.zip").write_text("x")           # of another plan
    w.tidy_singles()
    assert 9 <= len(w.singles()) <= 13 and (base / "my own file.zip").exists() and (base / "other-aaaaaaaaaaaa_2020-01-01_10-00.zip").exists()


def test_mirror_keeps_what_was_changed_or_deleted(tmp_path, home):
    now = [time.time()]
    w = work(tmp_path, plan(tmp_path, way="mirror"), clock=lambda: now[0])
    w.run()
    base = tmp_path / "disk" / "SysNet-Backup"
    assert (base / "current/home/Documents/thesis.txt").read_text() == "one" and "keys.json" not in same(base / "current")
    (home / "Documents/thesis.txt").write_text("ENCRYPTED")
    (home / "Pictures/a.jpg").unlink()
    now[0] += 100
    w.run()
    assert (base / "current/home/Documents/thesis.txt").read_text() == "ENCRYPTED" and not (base / "current/home/Pictures").exists()
    older = names(base / "older")
    assert len(older) == 2 and next((base / "older").rglob("thesis.txt")).read_text() == "one" and next((base / "older").rglob("a.jpg")).read_text() == "three"
    assert [s["id"] for s in w.snapshots()][0] == "current" and w.restore(w.snapshots()[1]["id"], str(tmp_path / "back")) == 2
    now[0] += 90 * 86400
    w.run()
    assert not names(base / "older")


def test_nothing_goes_to_the_wrong_place(tmp_path, home):
    w = Work(plan(tmp_path, way="mirror"), tmp_path / "data", find_disks=lambda: [])
    with pytest.raises(Trouble, match="unplugged"):
        w.run()
    assert not names(tmp_path / "disk")
    with pytest.raises(Trouble, match="folder_gone"):                            # a disk that is mounted by hand and is not there now
        Work(tidy({"what": "all", "way": "mirror", "place": "folder", "where": {"path": str(tmp_path / "gone" / "backup")}}), tmp_path / "data").run()
    with pytest.raises(Trouble, match="inside"):
        Work(tidy({"what": "chosen", "paths": [str(home)], "way": "mirror", "place": "folder", "where": {"path": str(home)}}), tmp_path / "data").run()
    inner = Work(tidy({"what": "all", "way": "mirror", "place": "folder", "where": {"path": str(home / "Backup")}}), tmp_path / "data")
    inner.run()
    inner.run()
    assert not [n for n in names(home / "Backup/current") if "Backup/" in n]     # it does not swallow itself
    with pytest.raises(Trouble, match="password"):
        work(tmp_path, plan(tmp_path, way="single" if LINUX and backup.find("gpg") else "smart"), "short").run() if backup.find("gpg") and LINUX or backup.find("restic") else (_ for _ in ()).throw(Trouble("password"))


@pytest.mark.skipif(WIN, reason="links need rights there")
def test_links_are_not_followed(tmp_path, home):
    (tmp_path / "outside").mkdir()
    (tmp_path / "outside" / "private").write_text("x")
    (home / "Documents/link").symlink_to(tmp_path / "outside")
    (home / "Documents/file-link").symlink_to(tmp_path / "outside/private")
    os.mkfifo(home / "Documents/pipe")
    for way in ("mirror", "single"):
        w = work(tmp_path, plan(tmp_path, way=way, secret=False))
        w.run()
        w.restore(w.snapshots()[0]["id"], str(tmp_path / way))
        assert not [n for n in names(tmp_path / way) if "private" in n or "file-link" in n]


def test_stop(tmp_path, home):
    stop = threading.Event()
    stop.set()
    for way in ("single", "mirror"):
        with pytest.raises(Trouble, match="stopped"):
            work(tmp_path, plan(tmp_path, way=way, secret=False), cancel=stop).run()
    assert not [n for n in names(tmp_path / "disk") if n.endswith((".part", ".zip"))]


@RCLONE
@pytest.mark.parametrize("way", [pytest.param("smart", marks=RESTIC), "single"])
def test_drive_by_way_of_rclone(tmp_path, home, way):
    """A folder plays Google Drive; everything else is the real program"""
    (tmp_path / "data").mkdir()
    cloud = tmp_path / "cloud"
    cloud.mkdir()
    backup.rclone_file(tmp_path / "data").write_text(f"[sysnet]\ntype = alias\nremote = {cloud}\n")
    w = Work(tidy({"what": "all", "way": way, "place": "drive", "skip": ["*.tmp", "node_modules"], "secret": way == "smart", "where": {"folder": "My Backup"}}), tmp_path / "data", PASSWORD)
    w.run()
    assert names(cloud) and all(n.startswith("My Backup/") for n in names(cloud))
    w.restore(w.snapshots()[0]["id"], str(tmp_path / "back"))
    same(tmp_path / "back")
    backup.rclone_file(tmp_path / "data").unlink()
    with pytest.raises(Trouble, match="signin"):
        w.run()


@pytest.fixture
def server(tmp_path):
    """A real SSH server of our own"""
    sshd = shutil.which("sshd", path="/usr/sbin:/sbin")
    if not LINUX or not sshd or not backup.find("sftp"):
        pytest.skip("needs an SSH server")
    d = tmp_path / "sshd"
    d.mkdir(mode=0o700)
    for name in ("host", "me"):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(d / name)], check=True)
    shutil.copy(d / "me.pub", d / "allowed")
    (d / "config").write_text(f"ListenAddress 127.0.0.1\nHostKey {d}/host\nAuthorizedKeysFile {d}/allowed\nStrictModes no\nPasswordAuthentication no\nPidFile none\nUsePAM no\nSubsystem sftp internal-sftp\n")
    if os.geteuid() == 0:
        os.makedirs("/run/sshd", exist_ok=True)
    import socket
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    p = subprocess.Popen([sshd, "-D", "-e", "-p", str(port), "-f", str(d / "config")], stderr=subprocess.DEVNULL)
    time.sleep(0.8)
    yield port, d
    p.kill()
    p.wait()


@pytest.mark.parametrize("way", [pytest.param("smart", marks=RESTIC), "single"])
def test_server_over_ssh(tmp_path, home, server, monkeypatch, way):
    import getpass
    port, d = server
    known = tmp_path / "known"
    monkeypatch.setattr(Work, "ssh_options", lambda self: ["-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={known}", "-i", str(d / "me"), "-o", "IdentitiesOnly=yes", "-F", "none"])
    w = Work(tidy({"what": "all", "way": way, "place": "ssh", "skip": ["*.tmp", "node_modules"], "secret": way == "smart", "where": {"host": "127.0.0.1", "user": getpass.getuser(), "port": port, "path": str(tmp_path / "far away/deep")}}), tmp_path / "data", PASSWORD)
    with pytest.raises(Trouble, match="hostkey"):                                # nobody has confirmed this server yet
        w.run()
    prints, lines = backup.fingerprints("127.0.0.1", port)
    assert any("SHA256:" in x and "ED25519" in x for x in prints)
    backup.trust(lines)
    shutil.copy(home / ".ssh/known_hosts", known)
    w.run()
    assert names(tmp_path / "far away")
    w.restore(w.snapshots()[0]["id"], str(tmp_path / "back"))
    same(tmp_path / "back")
    (d / "allowed").write_text("")
    with pytest.raises(Trouble, match="login"):
        w.run()


# ------------------------------------------------- image, the root part

@LINUX_ONLY
def test_image_timer_comes_and_goes(tmp_path, monkeypatch):
    ran = []
    monkeypatch.setattr(block, "ROOT", tmp_path)
    monkeypatch.setattr(block, "tool", lambda *a, **k: ran.append(a) or True)
    monkeypatch.setattr(block, "output", lambda *a: "")
    monkeypatch.setattr(block.shutil, "which", lambda *a, **k: None)
    block.command(["image", "weekly", "home", "1000"])
    units = tmp_path / "etc/systemd/system"
    assert "Sun" in (units / "sysnet-image.timer").read_text() and block.read_options()["image"] == {"every": "weekly", "home": True, "user": 1000}
    (tmp_path / "var/lib/sysnet-image/out").mkdir(parents=True)
    block.command(["image", "now"])
    assert ("systemctl", "start", "--no-block", "sysnet-image.service") in ran
    block.command(["image", "off"])
    assert not list(units.glob("*")) and not (tmp_path / "var/lib/sysnet-image").exists() and not block.helper_file().exists()
    for bad in (["image", "hourly", "home", "0"], ["image", "daily", "x", "0"], ["image", "daily", "home", "-1"], ["image", "daily", "home", "99999999999"], ["image", "now"]):
        with pytest.raises(block.Failed):
            block.command(bad)


@LINUX_ONLY
def test_what_the_image_holds(tmp_path):
    info = "\n".join(("22 1 0:20 /root / rw - btrfs /dev/vda3 rw", "23 22 0:20 /home /home rw - btrfs /dev/vda3 rw", "24 22 252:2 / /boot rw - ext4 /dev/vda2 rw", "25 22 8:1 / /run/media/a\\040b rw - vfat /dev/sda1 rw", "26 22 0:20 /x /evil'$(id) rw - btrfs /dev/vda3 rw", "x"))
    mounted = block.mounts(info)
    assert ("/run/media/a b", "vfat", "/dev/sda1") in mounted
    for home in (True, False):
        text = block.image_config({"home": home}, tmp_path, "pc", mounted, "/boot/efi/EFI/fedora/shimx64.efi")
        assert ("BACKUP_PROG_INCLUDE+=( '/home/*' )" in text) == home and ("'/home/*'" in text.split("BACKUP_PROG_INCLUDE")[0]) != home and "$(id)" not in text and "shimx64" in text
        assert subprocess.run(["bash", "-n"], input=text, text=True).returncode == 0


@LINUX_ONLY
def test_the_finished_image_is_found(tmp_path, monkeypatch, home):
    monkeypatch.setattr(block, "ROOT", tmp_path)
    out = tmp_path / "var/lib/sysnet-image/out"
    out.mkdir(parents=True)
    assert backup.newest_image() is None and backup.image_news() == {}
    (out / "system-evil.iso").symlink_to("/etc/passwd")
    assert backup.newest_image() is None
    (out / "system-pc-2027-01-02.iso").write_bytes(b"ISO" * 1000)
    (out.parent / "state.json").write_text('{"state": "done", "size": 3000}')
    monkeypatch.setattr(backup, "missing", lambda p: [])
    plans = Plans(tmp_path / "data")
    p = plans.put(plan(tmp_path, what="image", way="single", secret=False, every="weekly"))
    disk = [{"uuid": "1234-ABCD", "label": "S", "mount": str(tmp_path / "disk")}]
    assert plans.next(lambda: disk)["id"] == p["id"]
    r = plans.run(p["id"], "", lambda *a: Work(*a, find_disks=lambda: disk))
    made = names(tmp_path / "disk")
    assert not r["error"] and made[0].endswith(".iso") and (tmp_path / "disk" / made[0]).read_bytes() == b"ISO" * 1000
    plans._clock = lambda: time.time() + 8 * 86400
    assert plans.next(lambda: disk) is None                                                  # the same image is not sent twice


# ------------------------------------------------------------- the window

@pytest.fixture
def panel(tmp_path, monkeypatch, home):
    from PySide6.QtCore import QSettings
    from sysnet import app as A
    monkeypatch.setattr(A.Panel, "root_step", lambda self, *a, after=None: asked.append(a))
    asked.clear()
    (tmp_path / "panel").mkdir()
    w = A.Panel(QSettings(str(tmp_path / "x.ini"), QSettings.Format.IniFormat), tmp_path / "panel")
    monkeypatch.setattr(backup, "disks", lambda: [{"uuid": "1234-ABCD", "label": "STICK", "mount": str(tmp_path / "disk"), "free": 10**9, "total": 2 * 10**9}])
    yield w
    w.close()


asked: list = []


def wait(until, seconds=60):
    end = time.time() + seconds
    while time.time() < end and not until():
        QApplication.processEvents()
        time.sleep(0.02)
    return until()


@RESTIC
def test_the_window_makes_a_plan_runs_it_and_brings_it_back(panel, tmp_path, monkeypatch):
    from PySide6.QtWidgets import QFileDialog
    from sysnet import app as A
    from sysnet import backupwindow as W
    (tmp_path / "disk").mkdir()
    assert panel.plans.summary()[0] == "off" and dict((n, s) for n, s, _ in panel.guards())["backup"] == "off"
    window = W.BackupWindow(panel)
    menu = window.plans.build_menu()
    assert menu.actions()[0].text() == A.T["bk_r_image"] and len(menu.actions()) == 4                    # the image comes first
    d = W.PlanDialog(panel, {**dict(W.READY)["all"], "name": "mine"})
    d.finish()
    assert d.result() == 0 and d.said.text() == A.T["bk_e_password"].format(detail="")                   # no password yet
    d.make_password()
    password = d.password.text()
    d.finish()
    assert d.result() == 0 and d.said.text() == A.T["bk_write_it"]
    d.written.setChecked(True)
    d.finish()
    assert d.result() == 1 and d.plan["on"] and d.plan["where"]["uuid"] == "1234-ABCD"
    p = panel.save_backup(d.plan, d.old_password)
    assert password not in (panel.folder / "backup.json").read_text()
    window.plans.refresh()
    window.plans.start()
    assert wait(lambda: panel.plans.get(p["id"])["done"] and not panel.plans.now), str(panel.plans.get(p["id"]))[-500:]
    window.plans.refresh()
    assert window.plans.table.item(0, 5).text().startswith("● " + A.T["bk_good"].split("{")[0]) and dict((n, s) for n, s, _ in panel.guards())["backup"] == "good"
    window.tabs.setCurrentIndex(1)
    assert wait(lambda: window.back.found)
    (tmp_path / "again").mkdir()
    monkeypatch.setattr(QFileDialog, "getExistingDirectory", lambda *a: str(tmp_path / "again"))
    monkeypatch.setattr(W.QDesktopServices, "openUrl", lambda *a: True)
    window.back.restore()
    assert wait(lambda: not window.back.busy) and list((tmp_path / "again").rglob("*.txt")), window.back.head.text()
    window.plans.table.item(0, 0).setCheckState(W.Qt.CheckState.Unchecked)
    assert not panel.plans.get(p["id"])["on"]
    window.close()


def test_another_target_makes_a_new_plan_and_keeps_the_old_one(panel, tmp_path):
    from sysnet import backupwindow as W
    p = panel.save_backup({"what": "all", "place": "usb", "on": True, "name": "mine", "where": {"uuid": "1234-ABCD", "label": "STICK"}}, PASSWORD)
    d = W.PlanDialog(panel, p, PASSWORD)
    d.every.setCurrentIndex(d.every.findData("weekly"))
    d.finish()
    assert d.plan["id"] == p["id"] and not d.replaced
    d = W.PlanDialog(panel, p, PASSWORD)
    d.folder.setText("other")
    d.finish()
    assert d.plan["id"] != p["id"] and d.replaced == p["id"]


def test_every_choice_shows_only_its_own_fields(panel, monkeypatch):
    from sysnet import app as A
    from sysnet import backupwindow as W
    from sysnet.i18n import LANGUAGES
    for lang in LANGUAGES:
        A.T.set(lang)
        d = W.PlanDialog(panel)
        for what in backup.WHAT:
            for place in backup.PLACES:
                for way in backup.WAYS:
                    for box, value in ((d.what, what), (d.place, place), (d.way, way)):
                        box.setCurrentIndex(box.findData(value))
                    p = d.collect()
                    assert p["what"] == what and p["place"] == place and (p["way"] == way or way == "mirror")
                    assert d.form.isRowVisible(d.rows["host"]) == (place == "ssh") and d.form.isRowVisible(d.rows["paths"]) == (what == "chosen")
        page = W.PlanPage(panel)
        for error in ("", "offline", "unplugged", "odd one"):
            panel.plans.data = [tidy({"on": True, "what": "all", "place": "usb", "error": error, "detail": "<b>x</b>", "where": {"uuid": "1234-ABCD"}})]
            page.refresh()
        panel.plans.paused = time.time()
        page.refresh()
        panel.plans.paused = 0
    A.T.set("en")


def test_the_image_asks_the_root_part(panel, monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda name, path=None: "/usr/sbin/" + name)
    p = panel.save_backup({"what": "image", "way": "single", "place": "usb", "on": True, "every": "weekly", "secret": False, "where": {"uuid": "1234-ABCD"}})
    if backup.LINUX:
        assert asked == [("image", "weekly", "home", str(os.getuid()))]
    else:
        assert not asked
    assert p["keep"]


def test_ransomware_pauses_the_backups(panel):
    panel.save_backup({"what": "all", "place": "usb", "on": True, "where": {"uuid": "1234-ABCD"}}, PASSWORD)
    panel.plans.paused = time.time()
    assert panel.plans.next() is None
