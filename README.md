# Lintun – GUI for OpenVPN on Linux

A free, open-source graphical front end for [OpenVPN](https://openvpn.net/community/) on Linux.
Import your `.ovpn` files, click **Connect**, and the app handles the rest. A tray icon shows
whether you're connected.

> Not affiliated with OpenVPN Inc. "OpenVPN" is a registered trademark of OpenVPN Inc.

| Dark (default) | Light |
|---|---|
| ![Connected, dark theme](docs/connected.png) | ![Connected, light theme](docs/connected-light.png) |
| ![Sign-in dialog](docs/sign-in.png) | ![Settings](docs/settings.png) |
| ![Configuration → VPN](docs/add-vpn.png) | ![About](docs/about.png) |

## Features

- **Configuration → VPN** tab: import `.ovpn` / `.conf` files (button, drag and drop or paste from the
  clipboard), or set up a connection by hand: server, port, UDP/TCP, CA certificate, optional
  client certificate/key, optional `tls-crypt`/`tls-auth` key, username/password sign-in. The
  certificates are embedded in the new profile, so it is a single self-contained file.
- Imported profiles: certificates and keys they refer to by relative path are
  copied into private storage (`~/.config/lintun/profiles`, mode 0700), so deleting the
  download later doesn't break the profile.
- One click to connect or disconnect. Several profiles can be connected at once (see
  [Several VPNs at once](#several-vpns-at-once)).
- Supported prompts:
  - username/password (the username can be remembered; passwords are never saved)
  - private-key passphrase
  - HTTP-proxy credentials
  - static and dynamic (CRV1) challenge/response, e.g. OTP / 2FA
  - web / SSO login (`OPEN_URL`, `WEB_AUTH`) and `CR_TEXT` challenges
  - token-insertion (`NEED-OK`) and `NEED-STR` prompts
- Live status: state, VPN IPv4/IPv6 address, server, connection time, traffic counters,
  full log.
- Applies DNS servers pushed by the server (can be turned off per profile). On
  systemd-resolved systems (Ubuntu, Mint, Fedora…) the bundled `lintun/dns-resolved.sh` sets
  the VPN's DNS with a `~.` routing domain, so lookups don't leak to the local resolver. On
  systems with the real `resolvconf` package it uses `update-resolv-conf`. Profiles that
  define their own `up`/`down` scripts are left untouched.
- A modern Qt interface (PySide6) with dark and light themes, a sidebar, status cards and a
  live status shield. Drop `.ovpn` files onto the window to import them.
- System-tray icon with a per-profile connect/disconnect menu and desktop notifications.
  Optional start at login (hidden in the tray).
- Tunnels survive closing the GUI. The next launch re-attaches to them.
- Single instance: running `lintun file.ovpn` again imports into the window that's already
  open.

## Requirements

- Python 3.10+
- PySide6 6.5+ (Qt for Python). `install.sh` uses the system copy if there is one, otherwise
  it installs `PySide6-Essentials` into a private virtualenv. Ubuntu 24.04 and Mint 22 don't
  package PySide6, so this is automatic there; it needs `python3-venv` and internet access once.
- OpenVPN 2.4+ (2.6 recommended)
- polkit / `pkexec`, plus a polkit authentication agent. All major desktops ship one.

On Debian / Ubuntu / Linux Mint (amd64), the easiest way is the `.deb`. It includes
PySide6, and apt installs OpenVPN with it:

```sh
sudo apt install ./lintun_1.0.0_amd64.deb
```

From source instead:

```sh
sudo apt install openvpn python3-venv
./install.sh
```

On Fedora: `sudo dnf install openvpn python3-pyside6`. On Arch: `sudo pacman -S openvpn pyside6`.
On other distributions, install your distribution's PySide6 package if it has one, or just
run `./install.sh`.

## Run / install

```sh
bin/lintun                    # run straight from the source folder
./install.sh                  # install for your user (~/.local), adds a menu entry
sudo ./install.sh --system    # or system-wide (/usr/local)
./install.sh --uninstall      # remove (add --system if installed system-wide)
```

To start at login (hidden in the tray), turn on **Configuration → Settings → Start at login**.

## How it works

OpenVPN needs root to create the tunnel device and routes. The GUI itself never runs as root.

1. **Connect** runs `pkexec openvpn --config <profile> --management <socket> unix
   --management-client-user <you> --management-hold --management-query-passwords …`. polkit
   asks for your password once per connection.
2. OpenVPN creates a management **unix socket** in `$XDG_RUNTIME_DIR/lintun/`. Only your
   user may connect to it (`--management-client-user`), so other local users can't control or
   eavesdrop on the tunnel.
3. The GUI attaches to the socket, releases the hold and answers credential prompts. It also
   gets real-time state, log and byte-count updates.
4. **Disconnect** sends `signal SIGTERM` over the management interface.

OpenVPN runs detached from the GUI, so closing or crashing the GUI doesn't drop the VPN.

### Several VPNs at once

Each profile runs its own OpenVPN process with its own tunnel device (`tun0`, `tun1`, …), so
several can be connected together, for example the office VPN plus a home lab. Things to know:

![Three VPNs connected; one is flagged because another VPN already carries all traffic](docs/several-vpns.png)


- **Only one VPN can carry all your internet traffic.** If a profile uses `redirect-gateway`
  while another such VPN is connected, Lintun asks first. If a VPN that should carry all
  traffic doesn't (another VPN owns the routes, or the other one disconnected and traffic now
  leaves directly), the profile turns amber, shows a warning with **Reconnect**, and you get a
  notification.
- **DNS:** a full-tunnel VPN receives all DNS queries. A split-tunnel VPN only receives queries
  for the domains it pushes (or all queries if it pushes none and no other VPN takes them).
- If two VPNs use the same internal network (both `10.8.0.0/24`, say), addresses in that range
  reach only one of them. Lintun warns about it.
- Sign-in prompts of different VPNs are independent; answer them in any order.
- A profile that insists on a device name already in use (`dev tun0`) gets a free one instead.
- On systems that use `resolvconf` instead of systemd-resolved, DNS servers of all connected
  VPNs end up in one list, so internal names of the second VPN may not resolve.

### Connecting without an administrator password

By default every **Connect** asks for the administrator password (polkit), because OpenVPN
needs root to create the `tun` adapter, routes and DNS. The adapter is created when the VPN
starts and removed when it stops.

Turn on **Configuration → Settings → Connect without an administrator password** to skip
that prompt. It asks for the administrator password once, then installs:

- a small root-owned helper, `lintun-helper` (the `.deb` already ships it in
  `/usr/libexec/lintun/`; a source install copies it to `/usr/local/libexec/lintun/`)
- `/usr/share/polkit-1/actions/org.lintun.helper.policy`, which lets users of an active
  local session run that one helper without authenticating (remote/SSH sessions still need
  the password)

The helper only starts a *sanitised* OpenVPN client, so it can't be used to gain root:

- The profile and the files it refers to are read as the calling user, so root-only files
  can't be pulled in.
- Only ordinary client options are kept. Scripts (`up`, `down`, `script-security`, …),
  plugins, `config` includes, log/status/pid files, `management`, `user`/`chroot` and similar
  options are dropped, and the log lists what was ignored. Certificates and keys are embedded
  in the config, which is handed to OpenVPN in memory.
- Sockets, logs and pid files live in the root-owned `/run/lintun/<uid>/`.

Admins can also manage it from a terminal:
`sudo lintun/helper/setup-helper.sh install` (or `uninstall`).

### Security notes

- Passwords go straight from the dialog to OpenVPN over the private socket. They're never
  written to disk and never put on a command line.
- Imported profiles are stored readable only by you. A profile is run as root, so only
  import configs from sources you trust (this is true of any OpenVPN client).
- Web-auth URLs are opened only if they use `http(s)`.
- With the password-free helper on, any user signed in at the computer can start VPN
  connections (like NetworkManager's default). A VPN can change routes and DNS for the whole
  computer, so only turn it on where that's acceptable.

## Building the .deb

```sh
packaging/build-deb.py        # → dist/lintun_<version>_amd64.deb
```

It downloads the PySide6-Essentials wheels from PyPI (needs internet), keeps only the Qt
parts Lintun uses, and bundles them in `/usr/lib/lintun/vendor`. Qt and PySide6 stay
separate, replaceable libraries (LGPL-3.0).

## Previous name

Lintun was called "OpenVPN GUI" during development. On first start it copies your profiles
and settings from `~/.config/openvpn-gui` (the old folder is kept), replaces the old
autostart entry, and re-attaches to tunnels the old version left running.

## Development

```sh
python3 -m unittest discover -s tests -v
```

The tests use a fake `pkexec` and a fake `openvpn` (`tests/fakebin/`) that speak the
management protocol. They exercise the whole connection life-cycle without root.

Screenshots of any view on demo data (nothing is connected, your profiles are not touched):

```sh
QT_QPA_PLATFORM=offscreen bin/lintun --shot=/tmp/x.png \
    --view=connected|connecting|failed|empty|log|settings|login|remove|add|about|licenses [--light]
```

## Support

Questions, bug reports or ideas: vlad@minimax-converter.com

Lintun is free. If it's useful to you, you can support it:

- PayPal: https://paypal.me/mtstech
- Bitcoin (BTC): `1P7drxDQALyJDm8rCVSuhEXkiS5LnYFpRr`
- Ethereum (ETH): `0x21E4cC6BEf890000B1cD52e23F426382d5651B92`

The same details are on the **About** page in the app.

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).

Third-party licences (Qt / PySide6: LGPL-3.0, Lucide icons: ISC) are in
[`lintun/licenses/`](lintun/licenses) and on the **About → Licenses** tab in the app.
