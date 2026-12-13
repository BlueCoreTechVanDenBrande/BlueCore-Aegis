# BlueCore Aegis

**Linux WireGuard VPN Security Center - developed by BlueCore Tech**

BlueCore Aegis provides a desktop interface for NetworkManager-managed WireGuard VPNs, UFW firewall management, protected profile switching, network diagnostics and real-time traffic monitoring.

## Screenshots

### VPN Control

WireGuard connection management, protected server switching,
network diagnostics and real-time traffic monitoring.

![VPN Control](screenshots/vpn-control.png)

### Security Overview

Firewall management, VPN kill switch and network security diagnostics.

![Security Overview](screenshots/security-overview.png)

### Network Configuration

Automatic network detection, manual configuration and WireGuard
configuration importing.

![Network Configuration](screenshots/network-configuration.png)

## Features

- Connect and disconnect existing WireGuard profiles.
- Import supported single-peer WireGuard configuration files without activating them.
- Detect and save network configuration locally.
- Configure a persistent UFW outgoing-deny kill switch with tunnel, endpoint and DHCP exceptions.
- Switch supported VPN profiles while retaining outgoing DENY, with recovery state and autoconnect preference transfer.
- Inspect public IP, routes, firewall and DNS configuration; monitor live traffic.
- System tray, local history and optional automatic reconnection.

## Compatibility

Developed and manually tested on Kali Linux XFCE with NetworkManager, WireGuard, UFW and systemd-resolved. Other Debian-based distributions may work but have not been validated. The supported import/switch workflow requires a single peer, numeric IPv4 endpoint and full IPv4 tunnel. Protected switching uses the existing physical interface and gateway. Native IPv6 tunnel protection has not been validated.

## Installation

On a Debian-based desktop with a working NetworkManager installation:

```sh
sudo apt install python3-pyqt6 python3-gi gir1.2-nm-1.0 network-manager wireguard-tools ufw curl iproute2 pkexec iptables nftables fonts-dejavu-core
bash install.sh
```

Use a normal desktop user, not root. A working graphical PolicyKit authentication agent is required for administrative operations. Installing dependencies is a separate administrator action; do not replace an existing network configuration to run Aegis. Launch BlueCore Aegis from the application menu, or run `/usr/bin/python3 ~/BlueCore/VPN/BlueCore_VPN.py`.

## Getting started

1. Import a supported WireGuard `.conf` or select an existing profile.
2. Connect and verify that the tunnel works.
3. In Configuration, detect network settings and validate/save the draft.
4. In Security, inspect the firewall. Enable the basic firewall if required, then explicitly enable the VPN kill switch.
5. Use Protected Switch to change profiles while the kill switch is active. Do not use external tools to switch profiles behind Aegis.

If a legacy recovery directory is rejected, inspect `/var/lib/bluecore-aegis` ownership and permissions. Only if it is a genuine root-owned directory (not a symlink), an administrator may restrict its permissions to `0700`. Do not delete recovery journals to bypass an error.

## Security and privacy

This is a public development preview, not an independently audited VPN or firewall. Aegis is a controller, not a VPN provider. Existing UFW exceptions, established flows, forwarding (including containers), early boot and external network changes can affect protection. DNS leak testing is not implemented in the GUI. Public IP checks contact `https://ip.me`; this service receives the source IP of the request. Local history and saved configuration remain on the machine. Never publish WireGuard private keys, configuration files, history or recovery state.

Administrative actions execute Python helpers via PolicyKit. Review the source before approving elevation. See [SECURITY.md](SECURITY.md).

## Uninstall

First use Disable / Restore in Aegis if you want to remove its kill-switch rules and restore the previous outgoing policy. Resolve any pending protected operation before uninstalling. Quit Aegis, then run `bash uninstall.sh`. The uninstaller deliberately leaves VPN profiles, firewall rules, recovery state, history and saved configuration untouched.

## License

GNU General Public License v3.0. See [LICENSE](LICENSE).
