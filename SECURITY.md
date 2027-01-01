# Security

## Report a problem

Please use **[Report a vulnerability](https://github.com/canyorg/sysnet-monitoring/security/advisories/new)** (only the maintainer can read it) and not a public issue. Türkçe, English, Deutsch and Русский are all fine. Only the latest version gets fixes.

## What SysNet may do

| Part | Runs as | Can do |
|---|---|---|
| Panel and all windows | you | read what you may read, keep its history in your folder |
| Root helper (`/usr/local/libexec/sysnet-block`, Linux) | root, only after your password | change its own firewall tables, its own lines in `/etc/hosts`, end a process, turn the firewall on, turn Wi-Fi power saving off, change five network settings of the kernel to fixed values and back, set the highest speed of the processor (20 to 100%), stop the battery from charging at 50 to 95%, switch 13 named services at the start off and on |
| Automatic limit (`sysnet-power.service`, Linux, optional) | root, without any special right and without network | write the highest speed of the processor, depending on plug, battery and temperature |
| Security watch and weekly summary | you | read autostart places, the USB list, the sound service and the system's log; they change nothing |
| Full view (`sysnet-view.service`, Linux, optional) | root, with a reduced set of rights | tell your user which program owns a connection; hold blocked programs. It accepts no commands and opens no network port. |

Nothing listens on the network. There is no account, no telemetry and no automatic update.

## What it defends against

- **Programs that forge their name.** Quotes, line breaks or a fake process number in a name do not hide the real process. A program that runs behind the path of another file is marked "(other file)".
- **Servers that lie.** Whoever owns an address can call it `google.com` in the reverse DNS. SysNet believes a name only if it points back to the address.
- **Text from outside.** Names of programs, devices, Wi-Fi networks and servers, and answers of the AI are shown as text and never as HTML.
- **Hiding from the security watch.** A changed file of an installed package is reported although the package manager knows it, and so is a system program that suddenly runs as root. A program cannot use the name of a harmless one to listen to the microphone unseen: SysNet looks at the running file and at what it is connected to. Writing directions and control characters in names are removed.
- **Freezing.** Long lines, pipes and broken files do not stop the watch.
- **Rubbish.** Answers from the network and damaged files are checked; what does not fit is left out.
- **The AI.** It can only propose a few kinds of changes. Each is checked again and needs your click and your password.
- **Tampered downloads.** `install.sh` compares every library with a known checksum. The Windows file is built on GitHub from this source; check it with `gh attestation verify SysNetMonitoring.exe --repo canyorg/sysnet-monitoring` or with `SHA256SUMS.txt`.

## What it cannot do

- **Protect a computer that is already taken over.** Malware with your rights can change SysNet's files in your home folder, and malware with root rights can hide from it completely. A clean result is no proof.
- **See everything.** Without the full view, very short connections and the programs of other users can be missed. A blocked program that copies itself under another name gets around the block.
- **Look into encrypted traffic.** It sees who talks to whom and how much, not what.
- **Replace a virus scanner or a firewall.**

## How it is tested

Every change runs on GitHub: attack tests (`tests/test_attacks.py`), all other tests on Linux and Windows, the block, kill switch, full view and internet settings on a real system, a check of the libraries for known holes, and a trial installation.
