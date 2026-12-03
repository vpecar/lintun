# Lintun – VPN GUI for Linux

A free, open-source graphical front end for VPN connections on Linux. Lintun connects to:

- **OpenVPN** – import your `.ovpn` files or set a connection up by hand
- **FortiGate SSL VPN** – through [openconnect](https://www.infradead.org/openconnect/) (or
  [openfortivpn](https://github.com/adrienverge/openfortivpn), if you prefer)
- **F5 BIG-IP** – through openconnect
- **FortiGate IPsec** (dial-up, as used by FortiClient) – through strongSwan's `charon-cmd`
- **Cisco AnyConnect** (Cisco ASA and Firepower Threat Defense gateways, the ones Cisco Secure
  Client connects to) – through openconnect (see [Cisco AnyConnect](#cisco-anyconnect))

Click **Connect** and the app handles the rest. A tray icon shows whether you're connected.
Several VPNs can be connected at the same time, and for FortiGate, F5, Cisco and IPsec Lintun sends
**only the networks you choose** through the VPN (see
[Split tunnelling](#split-tunnelling-only-the-networks-you-choose)).

Lintun is a GUI: the actual VPN work is done by the well-known open-source programs above.

> Not affiliated with or endorsed by Fortinet, F5, Cisco or OpenVPN Inc. FortiGate, FortiClient
> and FortiToken are trademarks of Fortinet, Inc.; F5 and BIG-IP are trademarks of F5, Inc.;
> Cisco, AnyConnect and Cisco Secure Client are trademarks of Cisco Systems, Inc.; "OpenVPN" is
> a registered trademark of OpenVPN Inc. All other trademarks belong to their respective
> owners.

| Dark (default) | Light |
|---|---|
| ![Connected, dark theme](docs/connected.png) | ![Connected, light theme](docs/connected-light.png) |
| ![Sign-in dialog](docs/sign-in.png) | ![Settings](docs/settings.png) |
| ![Configuration → VPN](docs/add-vpn.png) | ![About](docs/about.png) |

## Supported VPN types

| Type | Program used | Sign-in | Traffic |
|---|---|---|---|
| OpenVPN | `openvpn` | everything OpenVPN supports (see below) | what the profile says |
| FortiGate SSL VPN | `openconnect` (default) or `openfortivpn` | password, single sign-on (SAML), client certificate; FortiToken codes | only your networks (default), what the server sends, or everything |
| F5 BIG-IP | `openconnect` | password, single sign-on (SAML), client certificate; one-time codes | only your networks (default), what the server sends, or everything |
| FortiGate IPsec | `charon-cmd` (strongSwan) | IKEv1 (FortiClient default: pre-shared key + username/password) or IKEv2 (username/password) | only your networks (default) or everything |
| Cisco AnyConnect (ASA, FTD) | `openconnect` | password (with group, second password, Duo and other challenge codes), single sign-on (SAML), client certificate; optional HostScan report | only your networks (default), what the server sends, or everything |

FortiGate, F5, Cisco and IPsec connections are set up in **Configuration → VPN → Set up manually**:
pick the **Type** (for FortiGate, then the **SSL VPN** or **IPsec** tab), then fill in the server,
sign-in method and traffic. Importing files
(`.ovpn`) is for OpenVPN only.

## Split tunnelling: only the networks you choose

**Why this exists.** FortiClient (and most VPN clients set up the "normal" way) takes over all
of the computer's routing while connected: every packet goes to the company gateway. That is
often not what you want, and it breaks other VPNs – the office FortiGate connection takes over
and the customer's VPN, or your home lab VPN, stops working.

So for FortiGate, F5, Cisco and IPsec connections Lintun's **Traffic** setting defaults to
**Only these networks**:

- You list the networks that should go through the VPN, one per line or comma separated, e.g.
  `10.20.0.0/16`, `192.168.50.0/24` or `fd00:1::/64`.
- Only those networks use the tunnel. Everything else, including your internet traffic and
  other VPNs, uses your normal connection. The routes the server pushes, and any default route
  it asks for, are ignored.
- DNS (FortiGate, F5 and Cisco; not yet for IPsec): the VPN's DNS servers are asked only about the
  DNS domains the gateway sends (through systemd-resolved, on the tunnel only), so names in
  those domains resolve while everything else uses your normal DNS. You can turn VPN DNS off
  per profile.
  **If the gateway sends DNS servers but no domains** (common on FortiGates without a DNS
  suffix or split-DNS setting), the VPN's DNS servers are not used and no routes are added
  for them, so internal names don't resolve (the log says "the VPN sent no DNS domains").
  Ask the gateway's admin to add the domain (FortiGate: DNS suffix or split DNS), or use
  **Everything**. Lintun has no setting for your own DNS domains yet. A VPN DNS server is
  also skipped (and the log says why) when it is on your local network, is the VPN gateway
  or a special address, since a route to it could take over other traffic.

The other choices are **What the server sends** (the routes the gateway pushes, like
FortiClient – including a default route, if the gateway sends one) and **Everything** (all
traffic goes through the VPN, and the VPN's DNS servers answer all queries). With *What the
server sends*, DNS works like *Everything* if the gateway sends a default route, and like
*Only these networks* (only the gateway's domains) if it sends a list of networks.
FortiGate IPsec offers *Only these networks* (IPv4 only) and *Everything*.

To keep tunnels from stealing each other's traffic, Lintun refuses to connect a profile when a
network you listed is already routed through another Lintun tunnel.
You can change the networks later in the profile's **Settings** (right-click the profile).

## Features

- **Configuration → VPN** tab:
  - OpenVPN: import `.ovpn` / `.conf` files (button, drag and drop or paste from the
    clipboard), or set up a connection by hand: server, port, UDP/TCP, CA certificate, optional
    client certificate/key, optional `tls-crypt`/`tls-auth` key, username/password sign-in. The
    certificates are embedded in the new profile, so it is a single self-contained file.
  - FortiGate SSL VPN, F5 BIG-IP, FortiGate IPsec and Cisco AnyConnect: server, sign-in
    method, optional realm (FortiGate) or group and group URL path (Cisco), client certificate
    and key (copied into the profile), traffic and DNS.
- Imported profiles: certificates and keys they refer to by relative path are
  copied into private storage (`~/.config/lintun/profiles`, mode 0700), so deleting the
  download later doesn't break the profile.
- One click to connect or disconnect. Several profiles can be connected at once (see
  [Several VPNs at once](#several-vpns-at-once)).
- Supported OpenVPN prompts:
  - username/password (the username can be remembered; passwords are never saved)
  - private-key passphrase
  - HTTP-proxy credentials
  - static and dynamic (CRV1) challenge/response, e.g. OTP / 2FA
  - web / SSO login (`OPEN_URL`, `WEB_AUTH`) and `CR_TEXT` challenges
  - token-insertion (`NEED-OK`) and `NEED-STR` prompts
- FortiGate / F5 / Cisco / IPsec sign-in:
  - username and password (the username can be remembered; passwords are never saved)
  - one-time codes such as **FortiToken** (see [FortiToken](#fortitoken-and-other-one-time-codes))
  - Cisco groups, second passwords and **Duo** / challenge codes (see
    [Cisco AnyConnect](#cisco-anyconnect))
  - **single sign-on (SAML)** in a small sign-in window (see [below](#single-sign-on-saml-window))
  - client certificates (PEM certificate + key, the key may have a passphrase)
  - any other question the gateway asks is shown in a dialog
  - gateway certificates that your system doesn't trust (common with FortiGates that use their
    factory certificate): Lintun shows the SHA-256 fingerprint and asks whether to trust it.
    If you do, that exact certificate is remembered for the profile ("pinned"); its
    **Settings** have **Forget trusted certificate**.
- Live status: state, VPN IPv4/IPv6 address, server, connection time, traffic counters,
  full log.
- Applies DNS servers pushed by the server (can be turned off per profile). On
  systemd-resolved systems (Ubuntu, Mint, Fedora…) the bundled `lintun/dns-resolved.sh` sets
  an OpenVPN's DNS with a `~.` routing domain, so lookups don't leak to the local resolver. On
  systems with the real `resolvconf` package it uses `update-resolv-conf`. OpenVPN profiles
  that define their own `up`/`down` scripts are left untouched. FortiGate SSL VPN, F5 and
  Cisco DNS is set per tunnel with `resolvectl` as described in
  [Split tunnelling](#split-tunnelling-only-the-networks-you-choose); this needs
  systemd-resolved. Without it these tunnels still connect, but their DNS servers are not
  applied (the log says "resolvectl not found"). FortiGate IPsec DNS is not applied yet (see
  [FortiGate IPsec](#fortigate-ipsec-limitations)).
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
- polkit / `pkexec`, plus a polkit authentication agent. All major desktops ship one.
- For each VPN type you use:

  | Type | Packages (Debian / Ubuntu / Mint names) |
  |---|---|
  | OpenVPN | `openvpn` (2.4+, 2.6 recommended) |
  | FortiGate SSL VPN, F5 BIG-IP, Cisco AnyConnect | `openconnect` (9.12+), `vpnc-scripts`, `iproute2`, `systemd-resolved` (for VPN DNS) |
  | FortiGate with openfortivpn | `openfortivpn`, `ppp` |
  | FortiGate IPsec | `charon-cmd`, `libstrongswan-standard-plugins`, `libcharon-extauth-plugins`, `libcharon-extra-plugins`, `iproute2` |
  | Single sign-on (SAML) window | `python3-gi`, `gir1.2-gtk-3.0`, `gir1.2-webkit2-4.1`, `gir1.2-soup-3.0`; for Cisco also `python3-cryptography` |
  | Cisco HostScan report (optional) | `curl`, `xmlstarlet` (used by openconnect's `csd-post.sh`) |

  Some of these are in Ubuntu's *universe* component, which Linux Mint enables by default.

On Ubuntu 24.04 or newer, Linux Mint 22 or newer and distributions based on them (amd64),
the easiest way is the `.deb`. It includes PySide6, and apt installs the programs above with
it:

```sh
sudo apt install ./lintun_1.2.0_amd64.deb
```

The `.deb` does not install on Debian 12 or LMDE 6: their openconnect (9.01) is older than the
9.12 Lintun needs. Use the source install there (OpenVPN works; FortiGate, F5 and Cisco need a
newer openconnect). `systemd-resolved` is only *recommended* by the `.deb`, so apt never
replaces a system's `resolvconf` with it; without it, FortiGate, F5 and Cisco DNS is not
applied (see above).

From source instead (leave out what you don't need; `install.sh` tells you what is missing):

```sh
sudo apt install openvpn python3-venv
sudo apt install openconnect vpnc-scripts openfortivpn ppp charon-cmd \
    libstrongswan-standard-plugins libcharon-extauth-plugins libcharon-extra-plugins \
    systemd-resolved iproute2 python3-gi gir1.2-gtk-3.0 gir1.2-webkit2-4.1 gir1.2-soup-3.0 \
    python3-cryptography curl xmlstarlet
./install.sh
```

On Fedora: `sudo dnf install openvpn python3-pyside6`. On Arch: `sudo pacman -S openvpn pyside6`.
On other distributions, install your distribution's PySide6 package if it has one, or just
run `./install.sh`. The FortiGate, F5, Cisco and IPsec types need the equivalent packages there
(openconnect, openfortivpn, strongSwan's `charon-cmd`, WebKitGTK 4.1 with GObject
introspection, Python `cryptography`); they have only been tried on Ubuntu 24.04 / Mint 22.

## Run / install

```sh
bin/lintun                    # run straight from the source folder
./install.sh                  # install for your user (~/.local), adds a menu entry
sudo ./install.sh --system    # or system-wide (/usr/local)
./install.sh --uninstall      # remove (add --system if installed system-wide)
```

To start at login (hidden in the tray), turn on **Configuration → Settings → Start at login**.

FortiGate, F5, Cisco and IPsec connections work from a source install too. Unless the
[password-free helper](#connecting-without-an-administrator-password) is on (or the `.deb` is
installed), **Connect** runs the `lintun-helper` of the source folder or install folder through
`pkexec`, so it asks for the administrator password each time, like OpenVPN does. For safety
that helper only uses `tunnel-script.sh` and `charon-cmd.conf` when they and their folders
(`lintun/`, `lintun/helper/`) belong to the same user as the helper and are not writable by
others. Group write access (a clone made with the common desktop default umask 002 on
Ubuntu or Mint) is accepted for a folder you own; for a root-owned install nothing may be
group- or other-writable. `install.sh` sets strict permissions for you. If a connection fails
with "… has unsafe permissions", fix it once with:

```sh
chmod -R go-w lintun
```

## How it works

### OpenVPN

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

### FortiGate SSL VPN, F5 BIG-IP, Cisco AnyConnect and FortiGate IPsec

These also need root for the tunnel, routes and DNS. The GUI itself still never runs as root.

1. **Sign-in happens first, without root.** For openconnect connections, Lintun runs
   `openconnect --authenticate` as you and answers its questions (password, FortiToken code,
   Cisco group or Duo code, certificate check) in its own dialogs. For single sign-on it opens
   the sign-in window. The result is a short-lived session cookie.
2. **Connect** runs `pkexec lintun-helper tunnel <profile>`. The helper reads the profile as
   you, checks every value, and builds the command line for openconnect, openfortivpn or
   charon-cmd itself; nothing from the profile can choose programs, scripts or options.
   Passwords, codes, pre-shared keys and the session cookie are passed to it on its standard
   input – never on a command line, in the environment or in a file.
3. The helper stays running while the VPN is up. It sets up only the routes you asked for
   (openconnect does this through Lintun's small `tunnel-script.sh`, which wraps the standard
   `vpnc-script`), applies DNS on the tunnel with `resolvectl`, and reports state, log lines,
   traffic and any further questions to the GUI over a private socket in
   `/run/lintun/<uid>/` that only you can open.
4. **Disconnect** asks the helper to stop: it ends the VPN program (openconnect signs off from
   the gateway) and removes the routes and DNS settings it added.

Tunnel interfaces are called `tunlc00`… (openconnect: FortiGate, F5 and Cisco) and
`tunlf00`… (openfortivpn).
FortiGate IPsec has no interface of its own: the kernel's IPsec puts the VPN address on your
normal network interface, and Lintun adds routes for your networks with that address as the
source.

Like OpenVPN tunnels, these keep running when you close the GUI, and the next launch
re-attaches to them.

### Single sign-on (SAML) window

If the profile's sign-in is **Single sign-on (SAML)**, Lintun opens a small separate window
(`lintun/sso/lintun-sso`, built on WebKitGTK) with the company's sign-in page – Microsoft
Entra ID, Okta, and so on. When the sign-in is complete the window closes by itself and the
VPN connects:

- FortiGate: the window starts at the gateway's SAML page and finishes when the gateway hands
  back the sign-in result.
- F5 BIG-IP: the window starts at the gateway's start page and finishes once the BIG-IP
  session cookies exist.
- Cisco AnyConnect: Lintun first asks the gateway (itself, without a window) which group to
  use and where its sign-in page is, then opens that page and finishes when the gateway's
  final page is reached and the sign-in token exists. Gateways set to sign in "in the external
  browser" are handled the same way: the page opens in Lintun's window, not in your default
  browser. If the server has several groups, none is set in the profile and the server's
  default group does not sign in with single sign-on, Lintun asks which one to use first and
  can save your choice in the profile. Otherwise the server's default group is used; set
  **Group** in the profile to use another one.

The window only accepts the gateway's certificate if your system trusts it or you have
trusted it in Lintun. Its cookies ("keep me signed in") are kept per profile in
`~/.local/share/lintun/sso/<profile>` (readable only by you). If WebKit's sandbox cannot
start on your system, the window is reopened without it and says so.

### FortiToken and other one-time codes

- **FortiGate with openconnect** (default): you don't need to set anything. When the gateway
  asks for a code, Lintun shows a dialog. Leaving the code empty asks the gateway to send a
  **FortiToken Mobile push** instead (if the gateway offers it).
- **FortiGate with openfortivpn**: turn on **Ask for a FortiToken code**; Lintun then asks for
  the code together with the password. If the gateway asks for a code anyway, a dialog appears.
- **F5 BIG-IP**: the gateway's own questions (e.g. a one-time code) are shown in dialogs.
- **Cisco AnyConnect**: second passwords and challenges such as Duo are shown in a dialog
  (see [Cisco AnyConnect](#cisco-anyconnect)).
- **FortiGate IPsec**: turn on **Ask for a FortiToken code**. FortiGate expects the code
  appended to the password, so Lintun sends *password + code*. This is how FortiGate documents
  it, but it has **not been tested** with a real gateway yet.

### Cisco AnyConnect

Cisco ASA and Firepower Threat Defense (FTD) gateways are reached through openconnect's
AnyConnect protocol (`openconnect --protocol=anyconnect`). Set up a profile with **Type: Cisco**:

- **Server**: the gateway's address, e.g. `vpn.example.com`. If your address has a path
  (`vpn.example.com/employees`), that path is the **Group URL path**; type or paste the whole
  address (e.g. `https://vpn.example.com:8443/employees`) in Server and Lintun splits it into
  server, port and Group URL path for you.
- **Group** (optional): the name as it appears in the gateway's group list. If it is empty,
  the gateway's default group is used; if the gateway has several groups and its default one
  does not fit the sign-in, Lintun asks which one to use and saves your choice in the
  profile, so you are asked only once.
- **Sign-in**: *Password*, *Single sign-on* or *Certificate*. With *Password*, a second
  password or a challenge from the gateway (Duo, RSA, Okta Verify and the like) is shown in a
  "Two-factor authentication" dialog. For Duo you can type `push`, `phone`, `sms` or a
  passcode; while Lintun waits for you to approve a push on your phone there is no time
  limit. With *Certificate*, a username and password form may follow if the gateway asks for
  one; a passphrase-protected key is asked for in a dialog.
- **Send HostScan report** (*Password* and *Certificate* only, off by default): some gateways
  require a HostScan (posture) check before they let you in. Lintun cannot run Cisco's
  HostScan; with this switch on, openconnect's `csd-post.sh` sends a **generic report**
  instead: the operating system name, kernel version, architecture and the computer's host
  name, no antivirus or firewall, plus answers to file and process checks the gateway asks
  about. It needs `curl` and `xmlstarlet`. Whether a gateway accepts this report depends on
  its policy, and the gateway admin may not want you to use it, so ask them. Limitations:
  the report is sent to the gateway on port 443 only (a gateway on another port fails the
  check), and HostScan is not available with single sign-on.
- **User agent (advanced)**: leave it empty. Some gateways only accept certain AnyConnect
  versions; only then enter the user agent the admin tells you.

Things to know:

- **Load balancing**: an ASA cluster may send you to another member after sign-in. Lintun
  then connects to that member, but only if its certificate is the one checked during the
  same sign-in. If that member has a certificate your system does not trust, Lintun asks
  about it, and trusting it applies to that connection only: the profile keeps the
  certificate of the server you entered.
- The session cookie from the sign-in is used once to start the tunnel. If the gateway
  rejects it or the session ends, Lintun says "The Cisco session is no longer valid. Please
  sign in again." and you reconnect.
- Gateway messages such as "VPN service unavailable" or the reason the gateway ended the
  session (e.g. idle timeout) are shown (as plain text). If the connection drops and the
  gateway refuses every reconnect, its last reason is added to "The connection was lost and
  could not be restored".
- Lintun is not Cisco Secure Client and does not use its profiles (`.xml`); enter the server
  and group by hand.

### FortiGate IPsec limitations

- **DNS is not applied yet.** The VPN's DNS servers are written to the log ("VPN DNS servers
  (not applied for IPsec): …") and routed through the tunnel, but your system keeps using its
  normal DNS. Use IP addresses, or add the servers yourself, until this is done.
- Only IPv4 networks; the traffic choices are *Only these networks* and *Everything* (not
  *What the server sends*).
- Sign-in is pre-shared key + username/password (IKEv1, like FortiClient's default) or
  username/password over EAP (IKEv2). Certificates are not supported for IPsec.
- The pre-shared key can be remembered (IKEv1); it is then stored in the profile folder,
  readable only by you, and **Settings → Forget saved pre-shared key** removes it.
- FortiToken via *password + code* is untested (see above).
- Traffic counters may show 0 for IPsec.

### Several VPNs at once

Each profile runs its own VPN process with its own tunnel device (`tun0`, `tun1`, … for
OpenVPN, `tunlc00`, `tunlf00`, … for FortiGate, F5 and Cisco), so several can be connected
together, for example the office FortiGate plus a customer's OpenVPN plus a home lab. With
FortiGate, F5, Cisco and IPsec profiles set to *Only these networks* (the default), they don't get in each other's
way at all. Things to know:

![Three VPNs connected; one is flagged because another VPN already carries all traffic](docs/several-vpns.png)


- **Only one VPN can carry all your internet traffic.** If a profile uses `redirect-gateway`
  (or *Everything*) while another such VPN is connected, Lintun asks first. If a VPN that should carry all
  traffic doesn't (another VPN owns the routes, or the other one disconnected and traffic now
  leaves directly), the profile turns amber, shows a warning with **Reconnect**, and you get a
  notification.
- **DNS:** a full-tunnel VPN receives all DNS queries. A split-tunnel VPN only receives queries
  for the domains it pushes. If it pushes none, an OpenVPN profile receives all queries (unless
  another VPN already takes them), but a FortiGate, F5 or Cisco profile receives none (see
  [Split tunnelling](#split-tunnelling-only-the-networks-you-choose)).
- If two VPNs use the same internal network (both `10.8.0.0/24`, say), addresses in that range
  reach only one of them. Lintun warns about it, and refuses to connect a FortiGate, F5, Cisco
  or IPsec profile whose listed network is already routed through another Lintun tunnel.
- Sign-in prompts of different VPNs are independent; answer them in any order.
- A profile that insists on a device name already in use (`dev tun0`) gets a free one instead.
- On systems that use `resolvconf` instead of systemd-resolved, the DNS servers of all
  connected OpenVPN profiles end up in one list, so internal names of the second VPN may not
  resolve. FortiGate, F5 and Cisco DNS is not applied at all there (it needs `resolvectl`).

### Connecting without an administrator password

By default every **Connect** asks for the administrator password (polkit), because the VPN
programs need root to create the `tun` adapter, routes and DNS. The adapter is created when the VPN
starts and removed when it stops.

Turn on **Configuration → Settings → Connect without an administrator password** to skip
that prompt. It asks for the administrator password once, then installs:

- a small root-owned helper, `lintun-helper`, with the files it uses (`dns-resolved.sh`,
  `tunnel-script.sh`, `charon-cmd.conf`). The `.deb` already ships them in
  `/usr/libexec/lintun/`; a source install copies them to `/usr/local/libexec/lintun/`.
  After updating a source install, turn the switch off and on again so the copies are
  refreshed.
- `/usr/share/polkit-1/actions/org.lintun.helper.policy`, which lets users of an active
  local session run that one helper without authenticating (remote/SSH sessions still need
  the password)

The helper only starts *sanitised* VPN programs, so it can't be used to gain root:

- The profile and the files it refers to are read as the calling user, so root-only files
  can't be pulled in.
- Only ordinary client options are kept. Scripts (`up`, `down`, `script-security`, …),
  plugins, `config` includes, log/status/pid files, `management`, `user`/`chroot` and similar
  options are dropped, and the log lists what was ignored. Certificates and keys are embedded
  in the config, which is handed to OpenVPN in memory.
- FortiGate, F5, Cisco and IPsec profiles are small JSON files that are checked field by field
  (host name, port, networks, user name, …); anything unknown is refused. The helper picks the
  program (from fixed, root-owned locations), its options, scripts and interface names itself.
- Sockets, logs and pid files live in the root-owned `/run/lintun/<uid>/`.

Admins can also manage it from a terminal:
`sudo lintun/helper/setup-helper.sh install` (or `uninstall`).

### Security notes

- Passwords go straight from the dialog to OpenVPN over the private socket, or to the
  helper on its standard input (FortiGate, F5, Cisco, IPsec). They're never written to disk and
  never put on a command line. The only secret Lintun can store is an IPsec pre-shared key, and only
  if you ask it to (file readable only by you).
- Gateway certificates: FortiGate, F5, Cisco and the sign-in window use your system's trusted
  certificates; a certificate you trust in Lintun is pinned by its fingerprint for that one
  profile and gateway.
- Imported profiles are stored readable only by you. A profile is run as root, so only
  import configs from sources you trust (this is true of any OpenVPN client).
- Web-auth URLs are opened only if they use `http(s)`.
- With the password-free helper on, any user signed in at the computer can start VPN
  connections (like NetworkManager's default). A VPN can change routes and DNS for the whole
  computer, so only turn it on where that's acceptable.

## What has not been tested on real servers yet

Lintun was developed without access to real FortiGate, F5 or Cisco appliances. The sign-in
and connection logic follows the source code of openconnect 9.12, openfortivpn 1.21 and
strongSwan 5.9.13 (the versions in Ubuntu 24.04 / Mint 22), was checked against those real
programs where possible without a server, and is covered by tests with fake programs that
print the same messages. Not yet tried against real gateways:

- Connecting to a real **FortiGate SSL VPN** (openconnect or openfortivpn) or **F5 BIG-IP**,
  including FortiToken codes and push, realms and client certificates.
- **FortiGate IPsec** with a real FortiGate: IKEv1 and IKEv2, how the gateway asks for a
  FortiToken code, and *password + code*.
- **Single sign-on**: FortiGate SAML (tested only against a fake gateway) and F5 SAML. F5
  sign-in pages that rely on cookies without a `SameSite` attribute may not work in WebKitGTK.
- The sign-in window's WebKit sandbox on a stock Ubuntu 24.04 installation.
- What a FortiGate does with an expired session; Lintun then asks you to sign in again.
- IPsec on a computer where NetworkManager changes the routes of the normal connection while
  the VPN is up.
- **Cisco AnyConnect: nothing has been tested with a real Cisco ASA or FTD yet.** Password
  sign-in (groups, second password, challenge codes, client-certificate groups) was checked
  with the real openconnect 9.12 against a small fake gateway; single sign-on (embedded and
  external-browser mode) was tested only against that fake gateway; the tunnel itself only
  with a fake openconnect. Unknown so far: the exact wording real gateways use for second
  factors and Duo, whether gateways accept the generic HostScan report, load-balanced
  clusters, gateways that only accept certain client versions, and client-certificate
  groups whose key has a passphrase (the tunnel itself then starts without the certificate,
  which a gateway may refuse).

If you use Lintun with any of these, a short report (works / doesn't work, plus the log from
**Configuration → Log** with addresses and names removed) helps a lot:
vlad@minimax-converter.com.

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

The tests use a fake `pkexec`, a fake `openvpn` that speaks the management protocol, and
fake `openconnect`, `openfortivpn` and `charon-cmd` programs that print what the real ones
print (`tests/fakebin/`), plus a small fake Cisco gateway on 127.0.0.1 (`tests/fakeasa.py`).
They exercise the whole connection life-cycle without root or a network. A few Cisco tests
also drive the real `openconnect --authenticate` against the fake gateway; they are skipped
when openconnect is not installed.

Screenshots of any view on demo data (nothing is connected, your profiles are not touched):

```sh
QT_QPA_PLATFORM=offscreen bin/lintun --shot=/tmp/x.png \
    --view=connected|connecting|failed|disconnected|empty|log|settings|login|remove|add|about|licenses [--light]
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
