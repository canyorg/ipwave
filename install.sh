#!/usr/bin/env bash
# Installs IPWave for the current user. Remove it with: ./install.sh --uninstall
set -euo pipefail
cd "$(dirname "$0")"
data="${XDG_DATA_HOME:-$HOME/.local/share}"
app="$data/ipwave"; bin="$HOME/.local/bin/ipwave"
desktop="$data/applications/ipwave.desktop"
icon="$data/icons/hicolor/256x256/apps/ipwave.png"

if [[ "${1:-}" == "--uninstall" ]]; then
  rm -rf "$app"
  rm -f "$bin" "$desktop" "$icon" "${XDG_CONFIG_HOME:-$HOME/.config}/autostart/ipwave.desktop"
  echo "IPWave removed."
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

# Close a running copy, otherwise the new one cannot start.
pkill -u "$(id -u)" -f "$app/bin/" 2>/dev/null || true
python3 -m venv --clear "$app"
"$app/bin/pip" install --quiet --upgrade pip
"$app/bin/pip" install --quiet .
mkdir -p "$(dirname "$bin")" "$(dirname "$desktop")" "$(dirname "$icon")"
ln -sf "$app/bin/ipwave" "$bin"
cp ipwave/icon.png "$icon"
cat > "$desktop" <<EOF
[Desktop Entry]
Type=Application
Name=IPWave
Comment=Public IP, ISP, DNS and live traffic
Exec="$app/bin/ipwave"
Icon=ipwave
Terminal=false
Categories=Network;Monitor;
EOF
if ! QT_QPA_PLATFORM=offscreen "$app/bin/ipwave" --smoke-test >/dev/null; then
  echo "IPWave was installed but does not start. Please report the error above:" >&2
  echo "https://github.com/canyorg/ipwave/issues" >&2
  exit 1
fi
echo "Done. Open IPWave from the app menu, or run: $bin"
