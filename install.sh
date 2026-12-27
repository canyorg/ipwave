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

# Qt needs this library for its X11/XWayland window.
if ! ldconfig -p 2>/dev/null | grep -q libxcb-cursor.so.0; then
  if command -v dnf >/dev/null; then sudo dnf install -y xcb-util-cursor
  elif command -v apt-get >/dev/null; then sudo apt-get install -y libxcb-cursor0 python3-venv
  else echo "Please install libxcb-cursor with your package manager." >&2; fi
fi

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
echo "Done. Open IPWave from the app menu, or run: $bin"
