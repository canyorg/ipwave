"""For the CI: gets Proton's program the way a user does, and looks whether it still behaves as described. Nobody is signed in there."""
import tempfile
from pathlib import Path

from sysnet import backup

try:
    program = backup.fetch_proton()
except backup.Trouble as e:
    if e.key != "offline":                                         # a wrong checksum is serious, a server that does not answer is not
        raise
    print("::warning::proton.me did not answer", e)
    raise SystemExit
assert backup.proton() == program
print("::notice::proton", backup.call([program, "version"], timeout=60))
print("::notice::not signed in", backup.call([program, "filesystem", "list", "/my-files", "--json"], timeout=60))
w = backup.Work(backup.tidy({"what": "all", "place": "proton"}), Path(tempfile.mkdtemp()))
try:
    w.proton_list("/my-files")
except backup.Trouble as e:
    print("::notice::sysnet says", e)
else:
    raise SystemExit("signed in?")
Path(program).unlink()
