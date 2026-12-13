#!/bin/bash
set -euo pipefail
[[ $EUID != 0 ]] || { echo 'Run as your desktop user, not root.'; exit 1; }
cd -- "$(dirname -- "$0")"
/usr/bin/python3 -c 'import PyQt6, gi; gi.require_version("NM", "1.0"); from gi.repository import NM'
for cmd in nmcli wg ip curl pkexec; do command -v "$cmd" >/dev/null || { echo "Missing dependency: $cmd"; exit 1; }; done
dest="$HOME/BlueCore/VPN"
menu="$HOME/.local/share/applications"
mkdir -p "$dest" "$menu"
if [[ -e "$dest/BlueCore_VPN.py" ]]; then
  echo 'Existing installation detected. No files replaced. Back up and update manually.'; exit 1
fi
install -m 600 BlueCore_VPN.py "$dest/BlueCore_VPN.py"
cat > "$menu/bluecore-vpn.desktop" <<DESKTOP
[Desktop Entry]
Type=Application
Name=BlueCore Aegis
Exec=/usr/bin/python3 "$dest/BlueCore_VPN.py"
Icon=network-vpn
Terminal=false
Categories=Network;Security;
DESKTOP
chmod 644 "$menu/bluecore-vpn.desktop"
echo 'Installed. No VPN or firewall settings changed.'
