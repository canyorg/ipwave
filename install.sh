#!/usr/bin/env bash
# Installs SysNet Monitoring for the current user. Remove it with: ./install.sh --uninstall
set -euo pipefail
cd "$(dirname "$0")"
data="${XDG_DATA_HOME:-$HOME/.local/share}"
app="$data/sysnet"; bin="$HOME/.local/bin/sysnet"
desktop="$data/applications/sysnet.desktop"
icon="$data/icons/hicolor/256x256/apps/sysnet.png"

if [[ "${1:-}" == "--uninstall" ]]; then
  if [[ -e /usr/local/libexec/sysnet-block ]]; then
    echo "Removing the root part of SysNet: blocks, kill switch, full view (needs your password)."
    sudo /usr/bin/python3 -I /usr/local/libexec/sysnet-block reset || sudo /usr/bin/python3 -I /usr/local/libexec/sysnet-block clear
  fi
  rm -rf "$app"
  rm -f "$bin" "$desktop" "$icon" "${XDG_CONFIG_HOME:-$HOME/.config}/autostart/sysnet.desktop"
  echo "SysNet Monitoring removed."
  exit 0
fi

# Qt needs these libraries for its X11/XWayland window.
missing=0
for lib in cursor.so.0 icccm.so.4 image.so.0 keysyms.so.1 render-util.so.0 shape.so.0 xkb.so.1; do
  ldconfig -p 2>/dev/null | grep "libxcb-$lib" >/dev/null || missing=1
done
ldconfig -p 2>/dev/null | grep libxkbcommon-x11.so.0 >/dev/null || missing=1
if command -v apt-get >/dev/null && ! python3 -c "import ensurepip" 2>/dev/null; then missing=1; fi
if [[ $missing == 1 ]]; then
  if command -v dnf >/dev/null; then
    sudo dnf install -y xcb-util-cursor xcb-util-wm xcb-util-image xcb-util-keysyms \
      xcb-util-renderutil libxkbcommon-x11
  elif command -v apt-get >/dev/null; then
    sudo apt-get install -y python3-venv libxcb-cursor0 libxcb-icccm4 libxcb-image0 \
      libxcb-keysyms1 libxcb-render-util0 libxcb-shape0 libxcb-xkb1 libxkbcommon-x11-0
  else
    echo "Please install the xcb-util libraries (cursor, wm, image, keysyms, renderutil)." >&2
  fi
fi

# Up to version 2.3 this program was called IPWave. Its blocks and settings move over.
if [[ -e /usr/local/libexec/ipwave-block ]]; then
  echo "Moving the root part of IPWave over to its new name (needs your password)."
  sudo /usr/bin/python3 -I sysnet/block.py migrate || {
    echo "Nothing was changed; IPWave still works. Run this again when you have the password." >&2
    exit 1
  }
fi

# Close a running copy, otherwise the new one cannot start.
pkill -u "$(id -u)" -f "$data/ipwave/bin/" 2>/dev/null || true
pkill -u "$(id -u)" -f "$app/bin/" 2>/dev/null || true
python3 -m venv --clear "$app"
"$app/bin/pip" install --quiet --upgrade pip
"$app/bin/pip" install --quiet .
mkdir -p "$(dirname "$bin")" "$(dirname "$desktop")" "$(dirname "$icon")"
ln -sf "$app/bin/sysnet" "$bin"
cp sysnet/icon.png "$icon"
cat > "$desktop" <<EOF
[Desktop Entry]
Type=Application
Name=SysNet Monitoring
Comment=Public IP, ISP, DNS and live traffic
Exec="$app/bin/sysnet"
Icon=sysnet
Terminal=false
Categories=Network;Monitor;
EOF
if ! QT_QPA_PLATFORM=offscreen "$app/bin/sysnet" --smoke-test >/dev/null; then
  echo "SysNet was installed but does not start. Please report the error above:" >&2
  echo "https://github.com/canyorg/sysnet-monitoring/issues" >&2
  exit 1
fi
rm -rf "$data/ipwave"
rm -f "$HOME/.local/bin/ipwave" "$data/applications/ipwave.desktop" "$data/icons/hicolor/256x256/apps/ipwave.png"
echo "Done. Open SysNet Monitoring from the app menu, or run: $bin"
