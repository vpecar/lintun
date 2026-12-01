"""Screenshot mode for docs and visual checks (``--shot=PNG --view=NAME [--light]``).

Builds the real window on demo data in a throw-away config directory; nothing
is connected and the user's own profiles are never touched.
"""

from __future__ import annotations

import os
import shutil
import tempfile
import time

VIEWS = ('connected', 'connecting', 'failed', 'disconnected', 'empty', 'log', 'settings', 'login',
         'remove', 'add', 'about', 'licenses')


def take(app, path: str, view: str, dark: bool = True) -> int:
    if view not in VIEWS:
        print(f'unknown view {view!r}; choose from: {", ".join(VIEWS)}')
        return 2
    tmp = tempfile.mkdtemp(prefix='ovg-shot-')
    os.environ['XDG_CONFIG_HOME'] = os.path.join(tmp, 'cfg')
    os.environ['XDG_RUNTIME_DIR'] = os.path.join(tmp, 'run')
    os.makedirs(os.environ['XDG_RUNTIME_DIR'], mode=0o700)
    try:
        return _take(app, path, view, dark, tmp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _take(app, path, view, dark, tmp):
    from PySide6.QtCore import QTimer

    from . import connection as cm
    from .mainwindow import MainWindow
    from .profiles import ProfileStore

    store = ProfileStore()
    store.settings['dark'] = dark
    store.settings['tray_hint_shown'] = True
    if view != 'empty':
        for name, remote in (('Office', 'vpn.example.com'), ('Home lab', 'home.example.net'),
                             ('Proton NL-12', 'nl-12.example.org')):
            f = os.path.join(tmp, f'{name}.ovpn')
            with open(f, 'w') as fh:
                fh.write(f'client\ndev tun\nremote {remote} 1194\nauth-user-pass\n')
            prof, _ = store.import_file(f, name=name)
            prof.username = 'alice'
    # Show installed paths, not the developer's checkout, in published screenshots.
    from . import mainwindow as mw
    mw.find_openvpn = lambda: '/usr/sbin/openvpn'
    mw.find_pkexec = lambda: '/usr/bin/pkexec'
    mw.find_dns_script = lambda: '/usr/lib/lintun/lintun/dns-resolved.sh'
    win = MainWindow(store)
    win.resize(1100, 720)
    if win.tray:
        win.tray.hide()
    win.env_bar.hide()

    conns = list(win.connections.values())
    if conns:
        c = conns[0]
        now = time.time()
        demo_log = [
            '2026-12-01 09:41:02 OpenVPN 2.6.19 x86_64-pc-linux-gnu [SSL (OpenSSL)] [LZO] [LZ4] [EPOLL]',
            '2026-12-01 09:41:02 TCP/UDP: Preparing socket to [AF_INET]203.0.113.5:1194',
            '2026-12-01 09:41:02 UDPv4 link remote: [AF_INET]203.0.113.5:1194',
            '2026-12-01 09:41:03 [vpn.example.com] Peer Connection Initiated with [AF_INET]203.0.113.5:1194',
            '2026-12-01 09:41:04 TUN/TAP device tun0 opened',
            '2026-12-01 09:41:04 net_addr_v4_add: 10.8.0.6/24 dev tun0',
            '2026-12-01 09:41:04 Initialization Sequence Completed',
        ]
        if view in ('connected', 'log', 'settings', 'remove', 'add', 'about', 'licenses'):
            c.local_ip, c.local_ipv6 = '10.8.0.6', 'fd00:8::6'
            c.remote_ip, c.remote_port = '203.0.113.5', '1194'
            c.bytes_in, c.bytes_out = 734_003_200, 48_234_496
            c.connected_since = now - 4925
            c.log[:] = demo_log
            c._set_state(cm.CONNECTED, 'Connected')
            conns[2]._set_state(cm.DISCONNECTED, '')
        elif view == 'connecting':
            c.remote_ip, c.remote_port = '203.0.113.5', '1194'
            c.log[:] = demo_log[:3]
            c._set_state(cm.CONNECTING, 'Waiting for server reply…')
        elif view == 'failed':
            c.log[:] = demo_log[:3] + ['2026-12-01 09:41:09 AUTH: Received control message: AUTH_FAILED']
            win._errors[c.profile.id] = 'Authentication failed. Check your username and password.'
            c._set_state(cm.DISCONNECTED, 'Authentication failed.')
        win._refresh_rows()
        win._on_selection()
    from .mainwindow import PAGE_ABOUT, PAGE_ADD, PAGE_CONNECTIONS, PAGE_LICENSES, PAGE_LOG, PAGE_SETTINGS
    page = {'add': PAGE_ADD, 'log': PAGE_LOG, 'settings': PAGE_SETTINGS, 'about': PAGE_ABOUT, 'licenses': PAGE_LICENSES}.get(view, PAGE_CONNECTIONS)
    win.show_page(page)
    win.show()

    result = {'rc': 0}

    def shoot():
        target = win
        if view == 'login' and conns:
            from .dialogs import CredentialsDialog
            from .management import PasswordRequest
            dlg = CredentialsDialog(conns[0].profile, PasswordRequest('Auth', True), parent=win)
            dlg.show()
            app.processEvents()
            target = dlg
        elif view == 'remove' and conns:
            from .widgets import MessageDialog
            dlg = MessageDialog(win, 'Remove profile', f'Remove “{conns[1].profile.name}”?',
                                'The profile and the certificate files imported with it are deleted.',
                                icon_name='alert', icon_key='danger',
                                buttons=(('Cancel', 'plain', False), ('Remove', 'primary', True)))
            dlg.show()
            app.processEvents()
            target = dlg
        if not target.grab().save(path):
            result['rc'] = 1
        for conn in conns:
            conn._watch_timer.stop()
        win._quitting = True
        app.quit()

    QTimer.singleShot(400, shoot)
    app.exec()
    return result['rc']
