#!/bin/bash
set -euo pipefail
[[ $EUID != 0 ]] || { echo 'Run as your desktop user, not root.'; exit 1; }
echo 'Quit Aegis and resolve any pending firewall operations first.'
read -r -p 'Remove application and launchers only? [y/N] ' answer
[[ "$answer" == y || "$answer" == Y ]] || exit 0
rm -f -- "$HOME/BlueCore/VPN/BlueCore_VPN.py" "$HOME/.local/share/applications/bluecore-vpn.desktop" "$HOME/.config/autostart/bluecore-vpn.desktop"
echo 'VPN profiles, firewall, recovery state and local data were not changed.'
