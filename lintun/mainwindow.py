"""Main window: sidebar navigation, Connections / Log / Settings pages, tray icon."""

from __future__ import annotations

import html
import os
import re
import shutil
import subprocess
import sys
import time
import unicodedata
from pathlib import Path

from PySide6.QtCore import QProcess, QSize, Qt, QTimer, QUrl
from PySide6.QtGui import QDesktopServices, QIntValidator, QKeySequence, QShortcut, QTextCursor
from PySide6.QtWidgets import (QApplication, QComboBox, QFileDialog, QFrame, QGridLayout, QHBoxLayout,
                               QLabel, QLineEdit, QListWidget, QListWidgetItem, QMenu, QPlainTextEdit, QPushButton,
                               QScrollArea, QSizePolicy, QStackedWidget, QSystemTrayIcon, QVBoxLayout,
                               QWidget)

from . import APP_NAME, APP_TAGLINE, __version__, paths, theme, tunnelcfg
from . import connection as cm
from .connection import (CONNECTED, CONNECTING, DISCONNECTED, DISCONNECTING, RECONNECTING, STARTING,
                         Connection, format_bytes, format_duration)
from .dialogs import (ESP_PROPOSAL_HINT, ESP_PROPOSAL_LABEL, IKE_PROPOSAL_HINT, IKE_PROPOSAL_LABEL,
                      IPSEC_DNS_NOTE, PROPOSAL_PLACEHOLDER, TRAFFIC_HINT, TRAFFIC_OPTIONS, AuthFormDialog,
                      CertTrustDialog, CredentialsDialog, LicenseDialog, ProfileSettingsDialog,
                      TextPromptDialog, clean_proposal)
from .paths import (find_dns_script, find_openvpn, find_pkexec, helper_installed,
                    helper_setup_script, profiles_dir)
from .profiles import ProfileStore, build_config, config_has_directive, read_pem, referenced_files
from .theme import T
from .widgets import (Dot, ElideLabel, FileField, MessageDialog, NetworksEdit, ProfileRow, Segmented, StatTile,
                      StatusOrb, SwitchRow, Toast, ask, button, card, restyle_button)

STATE_LABELS = {
    DISCONNECTED: "Disconnected",
    STARTING: "Starting",
    CONNECTING: "Connecting",
    RECONNECTING: "Reconnecting",
    DISCONNECTING: "Disconnecting",
    CONNECTED: "Connected",
}
# Logical pages. The sidebar has three entries; Configuration (Settings, VPN, Log) and
# About (About, Licenses) are split into tabs.
# Interfaces that belong to a VPN or tunnel (used to tell "another VPN" from "no VPN").
VPN_DEVICE_RE = re.compile(r'(tun|tap|wg|ppp|ipsec|vti|tailscale|zt|nordlynx|proton|mullvad|utun)', re.I)

DEGRADED = 'degraded'     # up, but needs attention (amber)
FAILED = 'failed'         # last attempt failed (red dot in the list)

PAGE_CONNECTIONS, PAGE_ADD, PAGE_LOG, PAGE_SETTINGS, PAGE_ABOUT, PAGE_LICENSES = range(6)
_TABS = {
    1: ((PAGE_SETTINGS, 'Settings', 'sliders'), (PAGE_ADD, 'VPN', 'plus'), (PAGE_LOG, 'Log', 'log')),
    2: ((PAGE_ABOUT, 'About', 'info'), (PAGE_LICENSES, 'Licenses', 'file_text')),
}
_ROUTES = {PAGE_CONNECTIONS: (0, None)}
_ROUTES.update({page: (top, n) for top, tabs in _TABS.items() for n, (page, _, _) in enumerate(tabs)})
LICENSE_DIR = Path(__file__).resolve().parent / 'licenses'

# VPN types offered on Configuration -> VPN (key, label on the Type selector).
# 'fortigate' is a group: its tabs (FORTIGATE_TABS) choose SSL VPN or IPsec.
VPN_TYPES = (('openvpn', 'OpenVPN'), ('fortigate', 'FortiGate'), ('f5', 'F5 BIG-IP'),
             ('cisco', 'Cisco'))
FORTIGATE_TABS = (('fortinet', 'SSL VPN'), ('fortinet-ipsec', 'IPsec'))
# Which rows of the manual form each non-OpenVPN type shows (see _sync_tunnel_form).
_TUNNEL_ROWS = {
    'fortinet': {'name', 'server', 'auth', 'username', 'otp', 'realm', 'cert', 'key', 'engine', 'traffic',
                 'networks', 'dns'},
    'f5': {'name', 'server', 'auth', 'username', 'cert', 'key', 'traffic', 'networks', 'dns'},
    'cisco': {'name', 'server', 'auth', 'username', 'authgroup', 'usergroup', 'cert', 'key', 'csd',
              'useragent', 'traffic', 'networks', 'dns'},
    'fortinet-ipsec': {'name', 'server', 'ike', 'username', 'psk', 'localid', 'otp_ipsec', 'traffic',
                       'networks', 'ikeprop', 'espprop', 'dnsnote'},
}
IPSEC_PROFILES = {'ikev1': 'ikev1-xauth-psk-am', 'ikev2': 'ikev2-eap'}

CONTACT_EMAIL = 'vlad@minimax-converter.com'
DONATE_PAYPAL = 'https://paypal.me/mtstech'
DONATE_CRYPTO = (
    ('Bitcoin (BTC)', '1P7drxDQALyJDm8rCVSuhEXkiS5LnYFpRr'),
    ('Ethereum (ETH)', '0x21E4cC6BEf890000B1cD52e23F426382d5651B92'),
)


def kind_of(profile) -> str:
    return getattr(profile, 'kind', None) or 'openvpn'


def kind_label(kind: str) -> str:
    return tunnelcfg.KIND_LABELS.get(kind, kind)


def tunnel_config(data: dict):
    """A validated tunnelcfg.TunnelConfig from its tunnel.json form (a dict);
    ValueError with a readable message."""
    return tunnelcfg.TunnelConfig.from_json(data)


def _tool(finder: str) -> str | None:
    """Path of a VPN program via paths.<finder>(), None if missing."""
    return getattr(paths, finder)()


def _page() -> QWidget:
    w = QWidget()
    w.setObjectName('page')
    w.setAttribute(Qt.WA_StyledBackground, True)
    return w


def _header(title: str, subtitle: str):
    box = QVBoxLayout()
    box.setSpacing(4)
    t = QLabel(title)
    t.setObjectName('title')
    s = QLabel(subtitle)
    s.setObjectName('muted')
    s.setWordWrap(True)
    box.addWidget(t)
    box.addWidget(s)
    return box, t, s



def notify_text(text: str) -> str:
    """Text for a desktop notification: notification servers may render markup in the
    body (links, images), and error text can come from the gateway, so drop control and
    format characters (e.g. bidi overrides) and escape the markup characters."""
    text = "".join(c for c in str(text) if c in "\n\t" or unicodedata.category(c) not in
                   ("Cc", "Cf", "Zl", "Zp", "Cs", "Co", "Cn"))
    return html.escape(text[:1000], quote=False)

class MainWindow(QWidget):
    def __init__(self, store: ProfileStore):
        super().__init__()
        self.store = store
        self.connections: dict[str, Connection] = {}
        self._auth_retry: dict[str, bool] = {}
        self._quitting = False
        self._dialogs: dict[str, list] = {}       # pid -> open prompt dialogs
        self._was_up: set[str] = set()            # pids that reached CONNECTED
        self._errors: dict[str, str] = {}         # pid -> last failure shown in the card
        self._route_warned: dict[str, tuple] = {} # pid -> (kind, detail): full tunnel not carrying traffic
        self._notified: dict[str, set] = {}       # pid -> problems already notified this session
        self._overlaps: dict[str, str] = {}       # pid -> name of the VPN whose network overlaps
        self._reconnect: set[str] = set()         # pids to connect again once disconnected
        self._ticks = 0
        self.tray = None
        self._tray_tries = 0
        self._icon_labels: list[QLabel] = []
        self._page = PAGE_CONNECTIONS
        self._last_tab = {top: tabs[0][0] for top, tabs in _TABS.items()}   # tab shown per sidebar entry
        self._tabsets: dict[int, tuple] = {}

        self.setWindowTitle(APP_NAME)
        self.setWindowIcon(theme.app_icon())
        self.resize(1100, 720)
        self.setMinimumSize(1100, 700)
        self.setAcceptDrops(True)

        theme.set_dark(self.store.settings.get('dark', True))
        self._build()
        self.toast = Toast(self)

        for prof in self.store.profiles:
            self._ensure_connection(prof.id)
        self._refresh_list()
        self._build_tray()
        for conn in self.connections.values():
            conn.try_reattach()

        self._tick = QTimer(self)
        self._tick.setInterval(1000)
        self._tick.timeout.connect(self._on_tick)
        self._tick.start()

        QShortcut(QKeySequence('Ctrl+O'), self, activated=self.import_profiles)
        QShortcut(QKeySequence('Ctrl+N'), self, activated=lambda: self.show_page(PAGE_ADD))
        QShortcut(QKeySequence('Ctrl+Q'), self, activated=self.quit)
        QShortcut(QKeySequence('Ctrl+L'), self, activated=lambda: self.show_page(PAGE_LOG))

        self.restyle()
        self.show_page(PAGE_CONNECTIONS)
        self._check_environment()

    # ================================================================ layout
    def _build(self):
        root = QHBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)
        root.addWidget(self._build_sidebar())
        self.pages = QStackedWidget()
        self.pages.setObjectName('page')
        self.pages.addWidget(self._build_connections())
        self.pages.addWidget(self._tabbed_page(1, 'Configuration',
                                               (self._build_settings(), self._build_add(), self._build_log())))
        self.pages.addWidget(self._tabbed_page(2, 'About', (self._build_about(), self._build_licenses())))
        root.addWidget(self.pages, 1)

    def _build_sidebar(self):
        side = QFrame()
        side.setObjectName('side')
        side.setFixedWidth(240)
        sl = QVBoxLayout(side)
        sl.setContentsMargins(18, 20, 18, 18)
        sl.setSpacing(4)
        brand = QHBoxLayout()
        brand.setSpacing(10)
        logo = QLabel()
        logo.setPixmap(theme.app_icon().pixmap(36, 36))
        name = QLabel(APP_NAME)
        name.setObjectName('brand')
        brand.addWidget(logo)
        brand.addWidget(name, 1)
        sl.addLayout(brand)
        sl.addSpacing(18)
        self.nav = []
        for i, (text, ic) in enumerate((('Connections', 'shield'), ('Configuration', 'cog'), ('About', 'info'))):
            b = QPushButton('  ' + text)
            b.setCursor(Qt.PointingHandCursor)
            b.setIconSize(QSize(18, 18))
            b._nav_icon = ic
            b.clicked.connect(lambda _=False, i=i: self.show_page(
                self._last_tab.get(i, PAGE_CONNECTIONS)))
            sl.addWidget(b)
            self.nav.append(b)
        sl.addStretch(1)

        cap = QLabel('VPN STATUS')
        cap.setObjectName('cap')
        sl.addWidget(cap)
        row = QHBoxLayout()
        row.setSpacing(8)
        self.side_dot = Dot(10)
        dot_box = QVBoxLayout()
        dot_box.setContentsMargins(0, 5, 0, 0)
        dot_box.addWidget(self.side_dot)
        dot_box.addStretch(1)
        self.side_status = ElideLabel('Not connected')
        row.addLayout(dot_box)
        row.addWidget(self.side_status, 1)
        sl.addLayout(row)
        self.side_ip = QLabel('')
        self.side_ip.setObjectName('muted')
        self.side_ip.setTextInteractionFlags(Qt.TextSelectableByMouse)
        sl.addWidget(self.side_ip)
        sl.addSpacing(14)
        ver = QLabel(f'Version {__version__} · GPL-3.0')
        ver.setObjectName('muted')
        ver.setStyleSheet('font-size:11px;')
        sl.addWidget(ver)
        return side

    def _build_connections(self):
        pg = _page()
        lay = QVBoxLayout(pg)
        lay.setContentsMargins(34, 26, 34, 28)
        lay.setSpacing(18)
        top = QHBoxLayout()
        hdr, _, _ = _header('Connections', 'Pick a profile and connect. Right-click a profile for more options.')
        top.addLayout(hdr, 1)
        imp = button('Add VPN', 'primary', 'plus')
        imp.clicked.connect(lambda: self.show_page(PAGE_ADD))
        top.addWidget(imp, 0, Qt.AlignTop)
        lay.addLayout(top)

        self.env_bar = QFrame()
        self.env_bar.setObjectName('warnbar')
        eb = QHBoxLayout(self.env_bar)
        eb.setContentsMargins(14, 10, 14, 10)
        self.env_text = QLabel()
        self.env_text.setWordWrap(True)
        self.env_text.setTextFormat(Qt.PlainText)
        self.env_text.setTextInteractionFlags(Qt.TextSelectableByMouse)
        eb.addWidget(self.env_text, 1)
        self.env_bar.hide()
        lay.addWidget(self.env_bar)

        self.conn_stack = QStackedWidget()
        lay.addWidget(self.conn_stack, 1)

        # --- empty state
        empty, el = card()
        el.setContentsMargins(40, 40, 40, 40)
        el.addStretch(1)
        self.empty_icon = QLabel()
        self.empty_icon.setAlignment(Qt.AlignCenter)
        el.addWidget(self.empty_icon)
        t = QLabel('No VPN profiles yet')
        t.setObjectName('emptytitle')
        t.setAlignment(Qt.AlignCenter)
        el.addWidget(t)
        s = QLabel('Import the .ovpn file you got from your VPN provider or company,\n'
                   'or simply drop it onto this window.\n'
                   'For FortiGate, F5 BIG-IP or Cisco AnyConnect, set it up manually.')
        s.setObjectName('muted')
        s.setAlignment(Qt.AlignCenter)
        el.addWidget(s)
        el.addSpacing(10)
        b = button('Import .ovpn file', 'primary', 'upload')
        b.clicked.connect(self.import_profiles)
        b2 = button('Set up manually', 'plain', 'file_plus')
        b2.clicked.connect(lambda: self.show_page(PAGE_ADD))
        brow = QHBoxLayout()
        brow.setSpacing(10)
        brow.addStretch(1)
        brow.addWidget(b)
        brow.addWidget(b2)
        brow.addStretch(1)
        el.addLayout(brow)
        el.addStretch(2)
        self.conn_stack.addWidget(empty)

        # --- profiles + detail
        body = QWidget()
        bl = QHBoxLayout(body)
        bl.setContentsMargins(0, 0, 0, 0)
        bl.setSpacing(18)
        left, ll = card()
        left.setFixedWidth(232)
        ll.setContentsMargins(12, 14, 12, 12)
        ll.setSpacing(6)
        cap = QLabel('PROFILES')
        cap.setObjectName('cap')
        cap.setContentsMargins(8, 0, 0, 4)
        ll.addWidget(cap)
        self.list = QListWidget()
        self.list.setObjectName('profiles')
        self.list.setContextMenuPolicy(Qt.CustomContextMenu)
        self.list.customContextMenuRequested.connect(self._list_menu)
        self.list.currentItemChanged.connect(lambda *_: self._on_selection())
        self.list.itemDoubleClicked.connect(lambda *_: self.toggle_current())
        self.list.setVerticalScrollMode(QListWidget.ScrollPerPixel)
        self.list.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.list.setResizeMode(QListWidget.Adjust)      # re-lay out rows when the list resizes
        self.list.setUniformItemSizes(True)
        ll.addWidget(self.list, 1)
        bl.addWidget(left)

        detail, dl = card()
        dl.setContentsMargins(28, 24, 28, 22)
        dl.setSpacing(10)
        self.orb = StatusOrb(132)
        dl.addWidget(self.orb, 0, Qt.AlignHCenter)
        self.prof_name = ElideLabel()
        self.prof_name.setObjectName('profname')
        self.prof_name.setAlignment(Qt.AlignCenter)
        dl.addWidget(self.prof_name)
        self.prof_kind = QLabel()
        self.prof_kind.setObjectName('muted')
        self.prof_kind.setAlignment(Qt.AlignCenter)
        self.prof_kind.hide()
        dl.addWidget(self.prof_kind)
        self.state_text = QLabel()
        self.state_text.setObjectName('statetext')
        self.state_text.setAlignment(Qt.AlignCenter)
        dl.addWidget(self.state_text)
        self.detail_text = QLabel()
        self.detail_text.setObjectName('muted')
        self.detail_text.setAlignment(Qt.AlignCenter)
        self.detail_text.setTextFormat(Qt.PlainText)
        self.detail_text.setWordWrap(True)
        dl.addWidget(self.detail_text)

        self.err_bar = QFrame()
        self.err_bar.setObjectName('errbar')
        erl = QHBoxLayout(self.err_bar)
        erl.setContentsMargins(14, 10, 10, 10)
        self.err_text = QLabel()
        self.err_text.setWordWrap(True)
        self.err_text.setTextFormat(Qt.PlainText)
        self.err_text.setTextInteractionFlags(Qt.TextSelectableByMouse)
        erl.addWidget(self.err_text, 1)
        self.err_log = button('Show log', 'dangerghost')
        self.err_log.clicked.connect(lambda: self.show_page(PAGE_LOG))
        erl.addWidget(self.err_log, 0, Qt.AlignVCenter)
        self.err_bar.hide()
        dl.addWidget(self.err_bar)

        self.warn_bar = QFrame()
        self.warn_bar.setObjectName('warnbar')
        wl = QHBoxLayout(self.warn_bar)
        wl.setContentsMargins(14, 10, 10, 10)
        self.warn_text = QLabel()
        self.warn_text.setWordWrap(True)
        self.warn_text.setTextFormat(Qt.PlainText)
        wl.addWidget(self.warn_text, 1)
        self.warn_btn = button('Reconnect', 'plain')
        self.warn_btn.clicked.connect(lambda: self.reconnect_profile(self.current_pid()))
        wl.addWidget(self.warn_btn, 0, Qt.AlignVCenter)
        self.warn_bar.hide()
        dl.addWidget(self.warn_bar)

        dl.addSpacing(6)
        self.btn = QPushButton('Connect')
        self.btn.setCursor(Qt.PointingHandCursor)
        self.btn.setFixedHeight(52)
        self.btn.setMinimumWidth(230)
        self.btn.clicked.connect(self.toggle_current)
        dl.addWidget(self.btn, 0, Qt.AlignHCenter)
        dl.addSpacing(10)

        tiles = QGridLayout()
        tiles.setHorizontalSpacing(10)
        tiles.setVerticalSpacing(10)
        self.t_ip = StatTile('globe', 'Address')
        self.t_server = StatTile('server', 'Server')
        self.t_time = StatTile('clock', 'Uptime')
        self.t_down = StatTile('down', 'Down')
        self.t_up = StatTile('up', 'Up')
        self.t_dns = StatTile('shield', 'DNS')
        self.tiles = (self.t_ip, self.t_server, self.t_time, self.t_down, self.t_up, self.t_dns)
        for i, t in enumerate(self.tiles):
            t.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
            tiles.addWidget(t, i // 3, i % 3)
        for col in range(3):
            tiles.setColumnStretch(col, 1)
        self.tiles_box = QWidget()
        self.tiles_box.setLayout(tiles)
        tiles.setContentsMargins(0, 0, 0, 0)
        dl.addWidget(self.tiles_box)
        dl.addStretch(1)

        bl.addWidget(detail, 1)
        self.conn_stack.addWidget(body)
        return pg

    def _tabbed_page(self, top: int, title: str, bodies):
        """A page with a title, a tab bar and one body per tab (see _TABS)."""
        pg = _page()
        lay = QVBoxLayout(pg)
        lay.setContentsMargins(34, 26, 20, 0)
        lay.setSpacing(0)
        t = QLabel(title)
        t.setObjectName('title')
        lay.addWidget(t)
        lay.addSpacing(12)
        bar = QFrame()
        bar.setObjectName('tabbar')
        bl = QHBoxLayout(bar)
        bl.setContentsMargins(0, 0, 0, 0)
        tabs = Segmented([(str(page), text, ic) for page, text, ic in _TABS[top]], kind='tab')
        tabs.changed.connect(lambda k: self.show_page(int(k)))
        bl.addWidget(tabs)
        bar_row = QHBoxLayout()
        bar_row.addWidget(bar)
        bar_row.addSpacing(14)          # line up with the cards (room for the scrollbar)
        lay.addLayout(bar_row)
        lay.addSpacing(18)
        stack = QStackedWidget()
        for b in bodies:
            stack.addWidget(b)
        lay.addWidget(stack, 1)
        self._tabsets[top] = (tabs, stack)
        return pg

    def _build_log(self):
        pg = _page()
        lay = QVBoxLayout(pg)
        lay.setContentsMargins(0, 0, 14, 28)
        c, cl = card()
        cl.setContentsMargins(18, 16, 18, 16)
        row = QHBoxLayout()
        row.setSpacing(8)
        self.log_combo = QComboBox()
        self.log_combo.setObjectName('field')
        from PySide6.QtWidgets import QListView
        self.log_combo.setView(QListView())
        self.log_combo.setMinimumWidth(220)
        self.log_combo.activated.connect(lambda _i: self._show_profile(self.log_combo.currentData(),
                                                                       page=PAGE_LOG, show=False))
        row.addWidget(self.log_combo)
        row.addStretch(1)
        cp = button('Copy', 'plain', 'copy')
        cp.clicked.connect(self._copy_log)
        clr = button('Clear', 'plain', 'eraser')
        clr.clicked.connect(self._clear_log)
        row.addWidget(cp)
        row.addWidget(clr)
        cl.addLayout(row)
        self.logview = QPlainTextEdit()
        self.logview.setObjectName('log')
        self.logview.setReadOnly(True)
        self.logview.setMaximumBlockCount(5000)
        self.logview.setLineWrapMode(QPlainTextEdit.NoWrap)
        self.logview.setPlaceholderText('No log yet. Connect to see what the VPN is doing.')
        cl.addWidget(self.logview, 1)
        lay.addWidget(c, 1)
        return pg

    def _build_settings(self):
        pg = _page()
        outer = QVBoxLayout(pg)
        outer.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        inner = QWidget()
        inner.setObjectName('page')
        inner.setAttribute(Qt.WA_StyledBackground, True)
        il = QVBoxLayout(inner)
        il.setContentsMargins(0, 0, 14, 28)
        il.setSpacing(16)
        s = self.store.settings

        c, cl = card('Appearance')
        self.sw_dark = SwitchRow('Dark mode')
        self.sw_dark.setChecked(s.get('dark', True))
        self.sw_dark.toggled.connect(self.set_dark)
        cl.addWidget(self.sw_dark)
        il.addWidget(c)

        c, cl = card('Behaviour')
        self.sw_tray = SwitchRow('Keep running in the tray when the window is closed',
                                 'VPN connections stay up and stay reachable from the tray icon.')
        self.sw_tray.setChecked(s.get('minimize_to_tray', True))
        self.sw_tray.toggled.connect(lambda on: self._set('minimize_to_tray', on))
        self.sw_notify = SwitchRow('Desktop notifications', 'When a VPN connects, drops or fails.')
        self.sw_notify.setChecked(s.get('notifications', True))
        self.sw_notify.toggled.connect(lambda on: self._set('notifications', on))
        self.sw_autostart = SwitchRow('Start at login', 'Starts hidden in the tray.')
        self.sw_autostart.setChecked(autostart_enabled())
        self.sw_autostart.toggled.connect(self._set_autostart)
        for w in (self.sw_tray, self.sw_notify, self.sw_autostart):
            cl.addWidget(w)
        il.addWidget(c)

        c, cl = card('Administrator password')
        self.sw_nopass = SwitchRow('Connect without an administrator password',
                                   'For everyone signed in at this computer. Turning it on or off asks for '
                                   'the administrator password once. Profiles then run with scripts and '
                                   'other risky options removed.')
        self.sw_nopass.setChecked(helper_installed())
        self.sw_nopass.toggled.connect(self._set_no_password)
        cl.addWidget(self.sw_nopass)
        il.addWidget(c)

        c, cl = card('System')
        self.sys_rows = QVBoxLayout()
        self.sys_rows.setSpacing(8)
        cl.addLayout(self.sys_rows)
        il.addWidget(c)
        il.addStretch(1)
        scroll.setWidget(inner)
        outer.addWidget(scroll, 1)
        return pg


    def _scroll_page(self, title: str | None = None, subtitle: str = ''):
        """A scrolling page, with a header unless it is a tab; returns (page, body layout)."""
        pg = _page()
        outer = QVBoxLayout(pg)
        outer.setContentsMargins(0, 0, 0, 0)
        if title:
            outer.setContentsMargins(34, 26, 20, 0)
            outer.setSpacing(18)
            hdr, _, _ = _header(title, subtitle)
            outer.addLayout(hdr)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        inner = QWidget()
        inner.setObjectName('page')
        inner.setAttribute(Qt.WA_StyledBackground, True)
        il = QVBoxLayout(inner)
        il.setContentsMargins(0, 0, 14, 28)
        il.setSpacing(16)
        scroll.setWidget(inner)
        outer.addWidget(scroll, 1)
        return pg, il

    def _themed_icon(self, name: str, key: str, size: int) -> QLabel:
        lbl = QLabel()
        lbl._themed = (name, key, size)
        self._icon_labels.append(lbl)
        return lbl

    def _restyle_icons(self):
        for lbl in self._icon_labels:
            name, key, size = lbl._themed
            lbl.setPixmap(theme.pixmap(name, T[key], size, stroke=1.8 if size > 30 else 2.0))

    # ---------------------------------------------------------------- Add VPN
    def _build_add(self):
        pg, il = self._scroll_page()
        # --- type of VPN: decides which cards and fields are shown
        tc, tcl = card()
        tcl.setContentsMargins(22, 14, 22, 14)
        tr = QGridLayout()
        tr.setHorizontalSpacing(18)
        tr.setVerticalSpacing(4)
        tl = QLabel('Type of VPN')
        tl.setObjectName('cardtitle')
        self.f_type = Segmented(list(VPN_TYPES))
        self.f_type.changed.connect(self._kind_changed)
        tr.addWidget(tl, 0, 0)
        tr.addWidget(self.f_type, 0, 1)
        tr.setColumnStretch(1, 1)
        # FortiGate: SSL VPN | IPsec tabs, under the type buttons.
        self.f_forti = Segmented(list(FORTIGATE_TABS), kind='tab')
        self.f_forti.changed.connect(self._kind_changed)
        self.f_forti_row = self.f_forti
        self.f_forti.hide()
        tr.addWidget(self.f_forti, 1, 1)
        tcl.addLayout(tr)
        il.addWidget(tc)

        row = QHBoxLayout()
        row.setSpacing(18)

        # --- import
        c, cl = card('Import a file')
        c.setFixedWidth(290)
        t = QLabel('Most providers and companies hand out a .ovpn file. '
                   'Certificates it refers to are copied in automatically.')
        t.setObjectName('muted')
        t.setWordWrap(True)
        cl.addWidget(t)
        drop = QFrame()
        drop.setObjectName('dropzone')
        drop.setCursor(Qt.PointingHandCursor)
        drop.setMinimumHeight(190)
        drop.setToolTip('Choose .ovpn or .conf files')
        drop.mousePressEvent = lambda _e: self.import_profiles()
        dl = QVBoxLayout(drop)
        dl.setSpacing(6)
        dl.addStretch(1)
        ic = self._themed_icon('upload', 'accent', 40)
        ic.setAlignment(Qt.AlignCenter)
        dl.addWidget(ic)
        dt = QLabel('Drop .ovpn files here')
        dt.setObjectName('cardtitle')
        dt.setAlignment(Qt.AlignCenter)
        dl.addWidget(dt)
        ds = QLabel('or click to choose files')
        ds.setObjectName('muted')
        ds.setAlignment(Qt.AlignCenter)
        dl.addWidget(ds)
        dl.addStretch(1)
        cl.addWidget(drop)
        paste = button('Paste from clipboard', 'plain', 'clipboard')
        paste.setToolTip('Create a profile from configuration text you copied')
        paste.clicked.connect(self.paste_config)
        cl.addWidget(paste)
        cl.addStretch(1)
        row.addWidget(c, 0)
        self.import_card = c

        # --- manual
        c, cl = card('Set up manually')
        self.ovpn_form = QWidget()
        g = QGridLayout(self.ovpn_form)
        g.setContentsMargins(0, 0, 0, 0)
        g.setHorizontalSpacing(14)
        g.setVerticalSpacing(8)
        g.setColumnStretch(1, 1)
        self._label_col = []            # first-column labels of both forms share one width

        def add(label, widget, hint=''):
            r = g.rowCount()
            lbl = QLabel(label)
            lbl.setObjectName('muted')
            self._label_col.append(lbl)
            g.addWidget(lbl, r, 0)
            g.addWidget(widget, r, 1)
            if hint:
                widget.setToolTip(hint)

        def field(placeholder=''):
            e = QLineEdit()
            e.setObjectName('field')
            e.setPlaceholderText(placeholder)
            return e

        pem = 'Certificates and keys (*.crt *.cer *.pem *.key);;All files (*)'
        self.f_name = field('e.g. Office')
        add('Name', self.f_name)
        srv = QWidget()
        sl = QHBoxLayout(srv)
        sl.setContentsMargins(0, 0, 0, 0)
        sl.setSpacing(8)
        self.f_server = field('vpn.example.com')
        self.f_port = field('1194')
        self.f_port.setText('1194')
        self.f_port.setFixedWidth(84)
        self.f_port.setValidator(QIntValidator(1, 65535, self.f_port))
        sl.addWidget(self.f_server, 1)
        colon = QLabel('Port')
        colon.setObjectName('muted')
        sl.addWidget(colon)
        sl.addWidget(self.f_port)
        add('Server', srv, 'Host name or IP address of the OpenVPN server')
        self.f_proto = Segmented([('udp', 'UDP'), ('tcp', 'TCP')])
        add('Protocol', self.f_proto, 'UDP is the OpenVPN default; use TCP if your server says so')
        self.f_ca = FileField('Choose the CA certificate', 'ca.crt (required)', pem)
        add('CA certificate', self.f_ca, 'The certificate authority that signed the server certificate')
        self.f_auth = SwitchRow('Sign in with username and password')
        self.f_auth.setToolTip('You are asked for them when you connect')
        self.f_auth.setChecked(True)
        g.addWidget(self.f_auth, g.rowCount(), 0, 1, 2)
        self.f_cert = FileField('Choose your client certificate', 'client.crt (optional)', pem)
        add('Client certificate', self.f_cert)
        self.f_key = FileField('Choose your private key', 'client.key (optional)', pem)
        add('Private key', self.f_key)
        self.f_tls = FileField('Choose the TLS key', 'ta.key (optional)', 'Keys (*.key *.pem);;All files (*)')
        add('TLS key', self.f_tls, 'Extra shared key some servers use (tls-crypt or tls-auth)')
        self.f_tls_mode = Segmented([('tls-crypt', 'tls-crypt'), ('tls-auth', 'tls-auth')])
        self.f_tls_mode.setEnabled(False)
        self.f_tls.changed.connect(lambda t: self.f_tls_mode.setEnabled(bool(t.strip())))
        add('TLS key type', self.f_tls_mode, 'Use what the server config says (tls-crypt or tls-auth)')
        cl.addWidget(self.ovpn_form)
        self.tun_form = self._build_tunnel_form(field, pem)
        self.tun_form.hide()
        cl.addWidget(self.tun_form)
        width = max(lbl.sizeHint().width() for lbl in self._label_col)
        for lbl in self._label_col:
            lbl.setMinimumWidth(width)

        self.f_err = QFrame()
        self.f_err.setObjectName('formerr')
        el = QHBoxLayout(self.f_err)
        el.setContentsMargins(14, 10, 14, 10)
        self.f_err_text = QLabel()
        self.f_err_text.setWordWrap(True)
        self.f_err_text.setTextFormat(Qt.PlainText)
        el.addWidget(self.f_err_text, 1)
        self.f_err.hide()
        cl.addWidget(self.f_err)

        br = QHBoxLayout()
        br.addStretch(1)
        clr = button('Clear', 'plain', 'eraser')
        clr.clicked.connect(self._clear_form)
        mk = button('Create profile', 'primary', 'check')
        mk.clicked.connect(self._create_clicked)
        br.addWidget(clr)
        br.addWidget(mk)
        cl.addSpacing(4)
        cl.addLayout(br)
        row.addWidget(c, 1)
        row.setAlignment(Qt.AlignTop)
        il.addLayout(row)
        il.addStretch(1)
        return pg

    def _build_tunnel_form(self, field, pem) -> QWidget:
        """Fields for the FortiGate / F5 / IPsec types; rows are shown per type."""
        w = QWidget()
        g = QGridLayout(w)
        g.setContentsMargins(0, 0, 0, 0)
        g.setHorizontalSpacing(14)
        g.setVerticalSpacing(8)
        g.setColumnStretch(1, 1)
        self._trows: dict[str, tuple] = {}       # row key -> widgets to show/hide

        def add(key, label, widget, hint='', top=False):
            r = g.rowCount()
            lbl = QLabel(label)
            lbl.setObjectName('muted')
            self._label_col.append(lbl)
            if top:                                   # next to a tall widget: line up with its first line
                lbl.setContentsMargins(0, 8, 0, 0)
                g.addWidget(lbl, r, 0, Qt.AlignTop)
            else:
                g.addWidget(lbl, r, 0)
            g.addWidget(widget, r, 1)
            if hint:
                widget.setToolTip(hint)
            self._trows[key] = (lbl, widget)
            return lbl

        def add_wide(key, widget):
            g.addWidget(widget, g.rowCount(), 0, 1, 2)
            self._trows[key] = (widget,)

        self.n_name = field('e.g. Office')
        add('name', 'Name', self.n_name)
        srv = QWidget()
        sl = QHBoxLayout(srv)
        sl.setContentsMargins(0, 0, 0, 0)
        sl.setSpacing(8)
        self.n_server = field('vpn.example.com')
        self.n_server.editingFinished.connect(self._split_server_path)
        self.n_port = field('443')
        self.n_port.setText('443')
        self.n_port.setFixedWidth(84)
        self.n_port.setValidator(QIntValidator(1, 65535, self.n_port))
        self.n_port_label = QLabel('Port')
        self.n_port_label.setObjectName('muted')
        sl.addWidget(self.n_server, 1)
        sl.addWidget(self.n_port_label)
        sl.addWidget(self.n_port)
        add('server', 'Server', srv, 'Host name or IP address of the VPN gateway')
        self.n_auth = Segmented([('password', 'Password'), ('saml', 'Single sign-on (SAML)'),
                                 ('cert', 'Certificate')])
        self.n_auth.changed.connect(lambda _k: self._sync_tunnel_form())
        add('auth', 'Sign-in', self.n_auth, 'How you sign in to this VPN')
        self.n_ike = Segmented([('ikev1', 'IKEv1 (FortiClient default)'), ('ikev2', 'IKEv2')])
        self.n_ike.changed.connect(lambda _k: self._sync_tunnel_form())
        add('ike', 'IKE', self.n_ike, 'Use what the FortiGate dial-up tunnel is set to')
        self.n_user = field('asked when connecting')
        add('username', 'Username', self.n_user)
        psk = QWidget()
        pl = QHBoxLayout(psk)
        pl.setContentsMargins(0, 0, 0, 0)
        pl.setSpacing(12)
        self.n_psk = field('asked when connecting')
        self.n_psk.setEchoMode(QLineEdit.Password)
        self.n_psk_remember = SwitchRow('Remember')
        self.n_psk_remember.setChecked(True)
        self.n_psk_remember.toggled.connect(self._sync_tunnel_form)
        pl.addWidget(self.n_psk, 1)
        pl.addWidget(self.n_psk_remember)
        add('psk', 'Pre-shared key', psk, 'The shared secret of the FortiGate dial-up tunnel; '
                                          'kept in a private file when remembered')
        self.n_localid = field('optional')
        add('localid', 'Local ID', self.n_localid, 'The “peer ID” the FortiGate expects (empty: your user name)')
        self.n_realm = field('optional')
        add('realm', 'Realm', self.n_realm, 'Only if your FortiGate uses realms (the part after the '
                                            'address in the web portal link)')
        self.n_group = field('server’s default if empty')
        add('authgroup', 'Group', self.n_group, 'The group (connection profile) as the server lists it, '
                                                'e.g. Employees. Empty: the server’s default group; if it '
                                                'has none that signs in this way, you choose one when '
                                                'connecting, and Lintun remembers your choice.')
        self.n_usergroup = field('optional')
        add('usergroup', 'Group URL path', self.n_usergroup,
            'Only if your address has a path, e.g. vpn.example.com/employees → employees')
        self.n_cert = FileField('Choose your client certificate', 'client.crt', pem)
        add('cert', 'Client certificate', self.n_cert)
        self.n_key = FileField('Choose your private key', 'client.key', pem)
        add('key', 'Private key', self.n_key)
        eng = QWidget()
        el = QHBoxLayout(eng)
        el.setContentsMargins(0, 0, 0, 0)
        el.setSpacing(12)
        self.n_engine = Segmented([('openconnect', 'openconnect'), ('openfortivpn', 'openfortivpn')])
        self.n_engine.changed.connect(lambda _k: self._sync_tunnel_form())
        adv = QLabel('Advanced: change only if the default does not work.')
        adv.setObjectName('muted')
        adv.setStyleSheet('font-size:11px;')
        el.addWidget(self.n_engine, 0)
        el.addWidget(adv, 1)
        add('engine', 'Client program', eng, 'The program that makes the connection. openconnect is '
                                             'recommended; openfortivpn is an alternative.')
        self.n_otp = SwitchRow('Ask for a FortiToken code',
                               'You are asked for the one-time code each time you connect.')
        add_wide('otp', self.n_otp)
        self.n_otp_ipsec = SwitchRow('Ask for a FortiToken code',
                                     'The code is sent together with your password, as FortiGate expects. '
                                     'Not yet tested with every FortiGate setup.')
        add_wide('otp_ipsec', self.n_otp_ipsec)
        self.n_csd = SwitchRow('Send HostScan report',
                               'Only if the server requires a HostScan (posture) check. openconnect’s '
                               'csd-post.sh sends a generic report (to port 443 only); it does not '
                               'scan this computer.')
        add_wide('csd', self.n_csd)
        self.n_useragent = field('advanced, optional – openconnect’s own by default')
        add('useragent', 'User agent', self.n_useragent,
            'Advanced: only if the server refuses openconnect. Sent as the client’s name '
            '(plain ASCII, at most 128 characters).')
        self.n_traffic = Segmented(list(TRAFFIC_OPTIONS))
        self.n_traffic.changed.connect(lambda _k: self._sync_tunnel_form())
        add('traffic', 'Traffic', self.n_traffic, 'Which of your traffic goes through this VPN')
        nets = QWidget()
        nl = QVBoxLayout(nets)
        nl.setContentsMargins(0, 0, 0, 0)
        nl.setSpacing(4)
        self.n_networks = NetworksEdit()
        self.n_networks.setToolTip('One per line or separated by commas, e.g. 10.20.0.0/16')
        hint = QLabel(TRAFFIC_HINT)
        hint.setObjectName('muted')
        hint.setWordWrap(True)
        nl.addWidget(self.n_networks)
        nl.addWidget(hint)
        add('networks', 'Networks', nets, top=True)
        self.n_ike_proposal = field(PROPOSAL_PLACEHOLDER)
        add('ikeprop', IKE_PROPOSAL_LABEL, self.n_ike_proposal, IKE_PROPOSAL_HINT)
        self.n_esp_proposal = field(PROPOSAL_PLACEHOLDER)
        add('espprop', ESP_PROPOSAL_LABEL, self.n_esp_proposal, ESP_PROPOSAL_HINT)
        self.n_dns = SwitchRow('Use the VPN’s DNS servers',
                               'Names in the VPN’s domains are looked up through the VPN.')
        self.n_dns.setChecked(True)
        add_wide('dns', self.n_dns)
        note = QLabel(IPSEC_DNS_NOTE)
        note.setObjectName('muted')
        note.setWordWrap(True)
        add_wide('dnsnote', note)
        return w

    def form_kind(self) -> str:
        """The profile kind the VPN page is set to (FortiGate: the chosen tab)."""
        kind = self.f_type.value()
        return self.f_forti.value() if kind == 'fortigate' else kind

    def set_form_kind(self, kind: str):
        """Select a profile kind on the VPN page (FortiGate kinds select the matching tab)."""
        if kind in dict(FORTIGATE_TABS):
            self.f_forti.set_value(kind)
            self.f_type.set_value('fortigate')
        else:
            self.f_type.set_value(kind)
        self._kind_changed()

    def _kind_changed(self, *_):
        self.f_forti_row.setVisible(self.f_type.value() == 'fortigate')
        self._type_changed(self.form_kind())

    def _type_changed(self, kind: str):
        openvpn = kind == 'openvpn'
        # Carry the name and server over, so switching type does not lose typing.
        for tunnel_field, ovpn_field in ((self.n_name, self.f_name), (self.n_server, self.f_server)):
            src, dst = (tunnel_field, ovpn_field) if openvpn else (ovpn_field, tunnel_field)
            if src.text() and not dst.text():
                dst.setText(src.text())
        self.ovpn_form.setVisible(openvpn)
        self.tun_form.setVisible(not openvpn)
        self.import_card.setVisible(openvpn)       # importing files is for OpenVPN only
        self._form_error('')
        if not openvpn:
            self._sync_tunnel_form()

    def _sync_tunnel_form(self, *_):
        """Show the rows that apply to the chosen type and options."""
        kind = self.form_kind()
        if kind == 'openvpn':
            return
        rows = set(_TUNNEL_ROWS[kind])
        auth = self.n_auth.value()
        if kind == 'fortinet-ipsec':
            if self.n_traffic.value() == 'server':        # IPsec: only these networks | everything
                self.n_traffic.set_value('split')
            if self.n_ike.value() != 'ikev1':
                rows.discard('psk')
            self.n_user.setPlaceholderText('required')
        else:
            if auth != 'cert':
                rows -= {'cert', 'key'}
            if auth == 'saml':
                rows.discard('username')
            # openconnect asks for a token code itself when the gateway wants one.
            if kind == 'fortinet' and self.n_engine.value() != 'openfortivpn':
                rows.discard('otp')
            if auth == 'saml':
                rows.discard('csd')          # the single sign-on window cannot send one
            self.n_user.setPlaceholderText('optional, asked when connecting')
        if self.n_traffic.value() != 'split':
            rows.discard('networks')
        self.n_traffic.set_option_visible('server', kind != 'fortinet-ipsec')
        self.n_port.setVisible(kind != 'fortinet-ipsec')
        self.n_port_label.setVisible(kind != 'fortinet-ipsec')
        self.n_psk.setEnabled(self.n_psk_remember.isChecked())
        self.n_psk.setPlaceholderText('' if self.n_psk_remember.isChecked() else 'asked when connecting')
        for key, widgets in self._trows.items():
            for wdg in widgets:
                wdg.setVisible(key in rows)

    @staticmethod
    def _server_and_path(text: str) -> tuple[str, str, str]:
        """“https://vpn.example.com:8443/employees” → (“vpn.example.com”, “8443”, “employees”);
        the port is '' when the address has none. [IPv6] brackets are removed."""
        text = text.strip()
        m = re.match(r'(?i)https?://', text)
        if m:
            text = text[m.end():]
        hostport, _, path = text.partition('/')
        host, port = hostport, ''
        m = re.fullmatch(r'\[([0-9A-Fa-f:.]+)\](?::([0-9]{1,5}))?', hostport)
        if m:
            host, port = m.group(1), m.group(2) or ''
        elif hostport.count(':') == 1:
            h, _, p = hostport.partition(':')
            if p.isdigit() and len(p) <= 5:
                host, port = h, p
        return host, port, path.strip('/')

    def _split_server_path(self):
        """Cisco: a pasted address (https://host[:port]/group-path) goes into its fields.
        A path that differs from the Group URL path already typed is left in Server (the
        form then asks which one is meant)."""
        if self.form_kind() != 'cisco':
            return
        text = self.n_server.text().strip()
        host, port, path = self._server_and_path(text)
        if not host or '/' in path:
            return
        if path:
            current = self.n_usergroup.text().strip().strip('/')
            if current and current != path:
                return
            self.n_usergroup.setText(path)
        if port:
            self.n_port.setText(port)
        if host != text:
            self.n_server.setText(host)

    def _create_clicked(self):
        if self.form_kind() == 'openvpn':
            self.create_profile()
        else:
            self.create_tunnel_profile()

    def tunnel_form_data(self) -> tuple[dict, str, str, str | None]:
        """The manual form as (tunnel.json dict, cert path, key path, psk or None).
        Raises ValueError with a message for the form's error bar."""
        kind = self.form_kind()
        ipsec = kind == 'fortinet-ipsec'
        if not self.n_name.text().strip():
            raise ValueError('Give the profile a name, e.g. “Office”.')
        if kind == 'cisco':
            self._split_server_path()
            _h, _p, path = self._server_and_path(self.n_server.text())
            current = self.n_usergroup.text().strip().strip('/')
            if path and '/' not in path and current and current != path:
                raise ValueError(f'The server address has the group path “{path}”, but Group URL path '
                                 f'says “{current}”. Keep one of them.')
        host = self.n_server.text().strip()
        if not host:
            raise ValueError('Enter the server address, e.g. vpn.example.com.')
        port = self.n_port.text().strip() or '443'
        if not ipsec and not port.isdigit():
            raise ValueError('The port must be a number (usually 443).')
        mode = self.n_traffic.value()
        text = self.n_networks.text()
        try:
            networks = tunnelcfg.parse_networks(text)
        except ValueError:
            if mode == 'split':
                raise
            networks = []                # not used in this mode
        if mode == 'split' and not networks:
            raise ValueError('Enter the networks that should use the VPN, e.g. 10.20.0.0/16, '
                             'or choose another Traffic option.')
        auth = 'password' if ipsec else self.n_auth.value()
        cert = key = ''
        if auth == 'cert':
            cert, key = self.n_cert.path(), self.n_key.path()
            if not cert or not key:
                raise ValueError('Choose your client certificate and its private key, '
                                 'or choose another sign-in method.')
            for path, what in ((cert, 'client certificate'), (key, 'private key')):
                read_pem(path, what)          # readable PEM? (raises ValueError)
        user = self.n_user.text().strip() if auth != 'saml' else ''
        if ipsec and not user:
            raise ValueError('Enter your username for this IPsec VPN.')
        engine = ('charon-cmd' if ipsec else
                  self.n_engine.value() if kind == 'fortinet' else 'openconnect')
        data = {
            'version': 1, 'kind': kind, 'host': host, 'port': 500 if ipsec else int(port),
            'engine': engine, 'auth': auth,
            'otp': (self.n_otp_ipsec.isChecked() if ipsec else
                    self.n_otp.isChecked() and engine == 'openfortivpn'),
            'username': user, 'realm': self.n_realm.text().strip() if kind == 'fortinet' else '',
            'servercert': '', 'trusted_cert': '',
            'client_cert': 'client-cert.pem' if cert else '', 'client_key': 'client-key.pem' if key else '',
            'routing': {'mode': mode, 'networks': networks},
            'dns': self.n_dns.isChecked() and not ipsec,
        }
        if kind == 'cisco':
            data.update(authgroup=self.n_group.text().strip(),
                        usergroup=self.n_usergroup.text().strip().strip('/'),
                        useragent=self.n_useragent.text().strip(),
                        csd=self.n_csd.isChecked() and auth != 'saml')
        psk = None
        if ipsec:
            ike = self.n_ike.value()
            data['ipsec'] = {'profile': IPSEC_PROFILES[ike], 'identity': self.n_localid.text().strip(),
                             'remote_identity': '',
                             'ike_proposal': clean_proposal(self.n_ike_proposal.text(), 'IKE proposal'),
                             'esp_proposal': clean_proposal(self.n_esp_proposal.text(), 'ESP proposal')}
            if ike == 'ikev1' and self.n_psk_remember.isChecked() and self.n_psk.text():
                psk = self.n_psk.text()
        return data, cert, key, psk

    def create_tunnel_profile(self):
        try:
            data, cert, key, psk = self.tunnel_form_data()
            cfg = tunnel_config(data)
            prof = self.store.create_tunnel(self.n_name.text().strip(), cfg, cert_path=cert, key_path=key,
                                            psk=psk)
        except (OSError, ValueError) as e:
            self._form_error(str(e))
            return
        self._clear_form()
        self._ensure_connection(prof.id)
        self._refresh_list()
        self._check_environment()
        self._show_profile(prof.id)
        self.toast.show_text(f'Created “{prof.name}”', 'ok')

    def _form_error(self, text: str):
        self.f_err_text.setText(text)
        self.f_err.setVisible(bool(text))

    def _clear_form(self):
        for e in (self.f_name, self.f_server, self.n_name, self.n_server, self.n_user, self.n_psk,
                  self.n_localid, self.n_realm, self.n_ike_proposal, self.n_esp_proposal, self.n_group,
                  self.n_usergroup, self.n_useragent):
            e.clear()
        self.n_port.setText('443')
        self.n_networks.clear()
        for f in (self.n_cert, self.n_key):
            f.clear()
        self.n_auth.set_value('password')
        self.n_ike.set_value('ikev1')
        self.n_engine.set_value('openconnect')
        self.n_traffic.set_value('split')
        self.n_otp.setChecked(False)
        self.n_otp_ipsec.setChecked(False)
        self.n_csd.setChecked(False)
        self.n_dns.setChecked(True)
        self.n_psk_remember.setChecked(True)
        self._sync_tunnel_form()
        self.f_port.setText('1194')
        self.f_proto.set_value('udp')
        for f in (self.f_ca, self.f_cert, self.f_key, self.f_tls):
            f.clear()
        self.f_tls_mode.set_value('tls-crypt')
        self.f_auth.setChecked(True)
        self._form_error('')

    def create_profile(self):
        try:
            name = self.f_name.text().strip()
            if not name:
                raise ValueError('Give the profile a name, e.g. “Office”.')
            if not self.f_server.text().strip():
                raise ValueError('Enter the server address, e.g. vpn.example.com.')
            port = self.f_port.text().strip()
            if not port.isdigit():
                raise ValueError('The port must be a number (usually 1194).')
            pem = {}
            for key, fld, what in (('ca', self.f_ca, 'CA certificate'), ('cert', self.f_cert, 'client certificate'),
                                   ('key', self.f_key, 'private key'), ('tls_key', self.f_tls, 'TLS key')):
                pem[key] = read_pem(fld.path(), what) if fld.path() else ''
            text = build_config(self.f_server.text(), int(port), self.f_proto.value(),
                                password_auth=self.f_auth.isChecked(), tls_mode=self.f_tls_mode.value(), **pem)
            prof = self.store.create(name, text)
        except (OSError, ValueError) as e:
            self._form_error(str(e))
            return
        self._clear_form()
        self._ensure_connection(prof.id)
        self._refresh_list()
        self._show_profile(prof.id)
        self.toast.show_text(f'Created “{prof.name}”', 'ok')

    def paste_config(self):
        text = QApplication.clipboard().text()
        if not text.strip():
            self.toast.show_text('The clipboard is empty', 'error')
            return
        if len(text) > 1024 * 1024 or not config_has_directive(text, 'client', 'remote', 'tls-client', 'pull'):
            self.toast.show_text('The clipboard does not contain an OpenVPN configuration', 'error')
            return
        try:
            prof = self.store.create('Pasted profile', text)
        except (OSError, ValueError) as e:
            self.toast.show_text(f'Could not create the profile: {e}', 'error')
            return
        self._ensure_connection(prof.id)
        self._refresh_list()
        self._show_profile(prof.id)
        refs = referenced_files(text)
        if refs:
            MessageDialog(self, 'Profile created', 'Some files need to be added',
                          'The pasted configuration refers to files that were not part of the text:\n  '
                          + '\n  '.join(refs)
                          + '\n\nUse “Edit config” to paste them in as <ca>…</ca> style blocks, or import '
                            'the .ovpn file together with its files instead.',
                          icon_name='alert', icon_key='warn').exec()
        else:
            self.toast.show_text(f'Created “{prof.name}”. Rename it under Settings.', 'ok')

    # ---------------------------------------------------------------- About
    def _build_about(self):
        pg, il = self._scroll_page()

        c, cl = card()
        h = QHBoxLayout()
        h.setSpacing(18)
        logo = QLabel()
        logo.setPixmap(theme.app_icon().pixmap(72, 72))
        h.addWidget(logo, 0, Qt.AlignTop)
        col = QVBoxLayout()
        col.setSpacing(4)
        t = QLabel(APP_NAME)
        t.setObjectName('hero')
        col.addWidget(t)
        v = QLabel(f'{APP_TAGLINE} · Version {__version__}')
        v.setObjectName('muted')
        col.addWidget(v)
        col.addSpacing(6)
        d = QLabel('A free and open-source graphical front end for VPN connections on Linux: OpenVPN, '
                   'FortiGate SSL VPN, FortiGate IPsec, F5 BIG-IP and Cisco AnyConnect. '
                   'Licensed under the GNU General Public License v3.0 or later.')
        d.setWordWrap(True)
        col.addWidget(d)
        h.addLayout(col, 1)
        cl.addLayout(h)
        il.addWidget(c)

        c, cl = card('Contact')
        t = QLabel('Questions, bug reports or ideas? Get in touch.')
        t.setObjectName('muted')
        cl.addWidget(t)
        r = QHBoxLayout()
        r.setSpacing(10)
        r.addWidget(self._themed_icon('mail', 'accent', 20))
        mail = QLabel(CONTACT_EMAIL)
        mail.setObjectName('cardtitle')
        mail.setTextInteractionFlags(Qt.TextSelectableByMouse)
        r.addWidget(mail)
        r.addStretch(1)
        cp = button('Copy', 'plain', 'copy')
        cp.clicked.connect(lambda: self._copy_text(CONTACT_EMAIL, 'Email address'))
        wr = button('Write an email', 'ghost', 'mail')
        wr.clicked.connect(lambda: QDesktopServices.openUrl(QUrl('mailto:' + CONTACT_EMAIL)))
        r.addWidget(cp)
        r.addWidget(wr)
        cl.addLayout(r)
        il.addWidget(c)

        c, cl = card('Support the project')
        t = QLabel(f'{APP_NAME} is free, with no ads and no tracking. If it is useful to you, '
                   'a donation helps keep it maintained. Thank you!')
        t.setObjectName('muted')
        t.setWordWrap(True)
        cl.addWidget(t)
        r = QHBoxLayout()
        r.setSpacing(12)
        pp = button('Donate with PayPal', 'primary', 'heart')
        pp.setToolTip(DONATE_PAYPAL)
        pp.clicked.connect(lambda: QDesktopServices.openUrl(QUrl(DONATE_PAYPAL)))
        r.addWidget(pp)
        link = QLabel(DONATE_PAYPAL.split('://', 1)[1])
        link.setObjectName('muted')
        link.setTextInteractionFlags(Qt.TextSelectableByMouse)
        r.addWidget(link)
        r.addStretch(1)
        cl.addLayout(r)
        for label, addr in DONATE_CRYPTO:
            cl.addSpacing(4)
            cap = QLabel(label.upper())
            cap.setObjectName('cap')
            cl.addWidget(cap)
            r = QHBoxLayout()
            r.setSpacing(10)
            a = QLabel(addr)
            a.setObjectName('mono')
            a.setTextInteractionFlags(Qt.TextSelectableByMouse)
            r.addWidget(a, 1)
            b = button('Copy', 'plain', 'copy')
            b.clicked.connect(lambda _=False, addr=addr, label=label: self._copy_text(addr, f'{label} address'))
            r.addWidget(b)
            cl.addLayout(r)
        il.addWidget(c)

        il.addStretch(1)
        return pg

    # ---------------------------------------------------------------- Licenses
    def _build_licenses(self):
        pg, il = self._scroll_page()
        try:
            import PySide6
            pyside = PySide6.__version__
        except (ImportError, AttributeError):
            pyside = ''
        from PySide6.QtCore import qVersion
        items = (
            (APP_NAME, __version__, 'GPL-3.0-or-later', 'GPL-3.0.txt',
             'This application. You may use, study, share and change it under the terms of the '
             'GNU General Public License, version 3 or later.', None),
            ('Qt and Qt for Python (PySide6)', f'Qt {qVersion()}' + (f' · PySide6 {pyside}' if pyside else ''),
             'LGPL-3.0', 'LGPL-3.0.txt',
             'The user interface toolkit. © The Qt Company Ltd. and other contributors. '
             'Used as a separate, replaceable library under the GNU Lesser General Public License v3.',
             'https://www.qt.io/licensing/open-source-lgpl-obligations'),
            ('Lucide icons', '', 'ISC', 'Lucide-ISC.txt',
             'The line icons are adapted from Lucide. © Lucide Contributors; '
             'portions © Cole Bemis (Feather, MIT).', 'https://lucide.dev'),
            ('OpenVPN', '', 'GPL-2.0', None,
             'Not included. The openvpn program installed on your system creates the tunnel; this app '
             'controls it. OpenVPN is a registered trademark of OpenVPN Inc. This project is not '
             'affiliated with OpenVPN Inc.', 'https://openvpn.net/community/'),
            ('openconnect', '', 'LGPL-2.1', None,
             'Not included. Used for FortiGate SSL VPN, F5 BIG-IP and Cisco AnyConnect connections '
             'when installed.',
             'https://www.infradead.org/openconnect/'),
            ('openfortivpn', '', 'GPL-3.0', None,
             'Not included. Optional program for FortiGate SSL VPN connections.',
             'https://github.com/adrienverge/openfortivpn'),
            ('strongSwan (charon-cmd)', '', 'GPL-2.0', None,
             'Not included. Used for FortiGate IPsec connections when installed.', 'https://strongswan.org'),
            ('Trademarks', '', 'Notice', None,
             'Fortinet, FortiGate and FortiToken are trademarks of Fortinet, Inc. F5 and BIG-IP are trademarks '
             'of F5, Inc. Cisco, AnyConnect and Cisco Secure Client are trademarks of Cisco Systems, Inc. '
             'OpenVPN is a registered trademark of OpenVPN Inc. All trademarks belong to their '
             'owners. This project is not affiliated with or endorsed by any of them.', None),
        )
        for name, version, lic, fname, text, url in items:
            c, cl = card()
            top = QHBoxLayout()
            top.setSpacing(10)
            n = QLabel(name)
            n.setObjectName('cardtitle')
            top.addWidget(n)
            badge = QLabel(lic)
            badge.setObjectName('licbadge')
            top.addWidget(badge, 0, Qt.AlignVCenter)
            top.addStretch(1)
            if version:
                v = QLabel(version)
                v.setObjectName('muted')
                top.addWidget(v)
            cl.addLayout(top)
            d = QLabel(text)
            d.setObjectName('muted')
            d.setWordWrap(True)
            cl.addWidget(d)
            row = QHBoxLayout()
            row.setSpacing(8)
            if fname:
                b = button('View licence', 'plain', 'file_text')
                b.clicked.connect(lambda _=False, f=fname, t=f'{name} – {lic}': self._show_license(t, f))
                row.addWidget(b)
            if url:
                w = button('Website', 'plain', 'link')
                w.setToolTip(url)
                w.clicked.connect(lambda _=False, u=url: QDesktopServices.openUrl(QUrl(u)))
                row.addWidget(w)
            row.addStretch(1)
            cl.addLayout(row)
            il.addWidget(c)
        il.addStretch(1)
        return pg

    def _show_license(self, title: str, fname: str):
        try:
            text = (LICENSE_DIR / fname).read_text()
        except OSError as e:
            self.toast.show_text(f'Licence text not found: {e.strerror}', 'error')
            return
        LicenseDialog(title, text, self).exec()

    def _copy_text(self, text: str, what: str):
        QApplication.clipboard().setText(text)
        self.toast.show_text(f'{what} copied', 'ok')

    def _fill_system_rows(self):
        while self.sys_rows.count():
            it = self.sys_rows.takeAt(0)
            w = it.widget()
            if w:
                w.deleteLater()
        ovpn, pk, dns = find_openvpn(), find_pkexec(), find_dns_script()
        rows = [
            (bool(ovpn), 'OpenVPN', ovpn or 'not installed – sudo apt install openvpn'),
            (bool(pk), 'polkit (pkexec)', pk or 'not found – needed to start VPN connections as root'),
            (bool(dns), 'DNS helper', dns or 'none – pushed DNS servers are not applied'),
        ]
        # The other VPN programs: listed when installed or when a profile needs them.
        used = self._engines_in_use()
        for finder, name, what, install in (
                ('find_openconnect', 'openconnect', 'FortiGate SSL VPN, F5 BIG-IP and Cisco AnyConnect',
                 'sudo apt install openconnect vpnc-scripts'),
                ('find_openfortivpn', 'openfortivpn', 'FortiGate SSL VPN (alternative program)',
                 'sudo apt install openfortivpn ppp'),
                ('find_charon_cmd', 'charon-cmd', 'FortiGate IPsec',
                 'sudo apt install charon-cmd libcharon-extra-plugins libcharon-extauth-plugins')):
            path = _tool(finder)
            if path or name in used:
                rows.append((bool(path), name, path or f'not installed – needed for {what}: {install}'))
        for ok, name, value in rows:
            w = QWidget()
            h = QHBoxLayout(w)
            h.setContentsMargins(0, 0, 0, 0)
            h.setSpacing(10)
            ic = QLabel()
            ic.setPixmap(theme.pixmap('check' if ok else 'alert', T['ok'] if ok else T['warn'], 16))
            n = QLabel(name)
            n.setMinimumWidth(130)
            v = QLabel(value)
            v.setObjectName('muted')
            v.setTextFormat(Qt.PlainText)
            v.setTextInteractionFlags(Qt.TextSelectableByMouse)
            v.setWordWrap(True)
            h.addWidget(ic)
            h.addWidget(n)
            h.addWidget(v, 1)
            self.sys_rows.addWidget(w)

    # ================================================================ tray
    def _build_tray(self):
        if self.tray:
            return
        if not QSystemTrayIcon.isSystemTrayAvailable():
            # At login the panel may start after us: keep trying for a while.
            if self._tray_tries < 30:
                self._tray_tries += 1
                QTimer.singleShot(1000, self._build_tray)
            elif not self.isVisible():
                self.show_window()     # never leave the app invisible
            return
        self.tray = QSystemTrayIcon(theme.app_icon(), self)
        self.tray_menu = QMenu()
        self.tray_menu.aboutToShow.connect(self._fill_tray_menu)
        self.tray.setContextMenu(self.tray_menu)
        self.tray.activated.connect(self._tray_activated)
        self._update_tray()
        self.tray.show()

    @property
    def tray_pending(self) -> bool:
        return self.tray is None and self._tray_tries < 30

    def _fill_tray_menu(self):
        if not self.tray:
            return
        m = self.tray_menu
        for sub in m.findChildren(QMenu, options=Qt.FindDirectChildrenOnly):
            sub.deleteLater()
        m.clear()
        for prof in self.store.profiles:
            conn = self.connections.get(prof.id)
            if conn is None:
                continue
            dot = theme.state_colour(conn.state)
            sub = m.addMenu(theme.app_icon(dot), f'{prof.name} – {STATE_LABELS[conn.state]}')
            if conn.state == DISCONNECTED:
                sub.addAction(theme.icon('power', T['ok'], 16), 'Connect',
                              lambda pid=prof.id: self.connect_profile(pid))
            else:
                sub.addAction(theme.icon('power', T['danger'], 16), 'Disconnect',
                              lambda pid=prof.id: self.connections[pid].disconnect_vpn())
            sub.addAction('Show', lambda pid=prof.id: self._show_profile(pid))
        if self.store.profiles:
            m.addSeparator()
        m.addAction(theme.icon('upload', T['text'], 16), 'Import profile…',
                    lambda: (self.show_window(), self.import_profiles()))
        if self.isVisible() and not self.isMinimized():
            m.addAction('Hide window', self.hide)
        else:
            m.addAction('Show window', self.show_window)
        m.addSeparator()
        m.addAction('Quit', self.quit)

    def _tray_activated(self, reason):
        if reason == QSystemTrayIcon.Trigger:
            self._toggle_window()

    def _toggle_window(self):
        if self.isVisible() and not self.isMinimized() and self.isActiveWindow():
            self.hide()
        else:
            self.show_window()

    def show_window(self):
        if self.isMinimized():
            self.setWindowState(self.windowState() & ~Qt.WindowMinimized)
        self.show()
        self.raise_()
        self.activateWindow()
        # Sign-in prompts opened while the window was hidden have no parent: attach
        # them to the window now and bring them to the front, so none hides behind it.
        for dialogs in self._dialogs.values():
            for d in dialogs:
                if d.parent() is None:
                    d.setParent(self, d.windowFlags())
                d.show()
                d.raise_()
                d.activateWindow()

    def showEvent(self, e):
        super().showEvent(e)
        if self.tray and not self.tray_menu.isVisible():
            self._fill_tray_menu()

    def hideEvent(self, e):
        super().hideEvent(e)
        if self.tray and not self.tray_menu.isVisible():
            self._fill_tray_menu()

    def _aggregate(self):
        """Overall state for the tray and sidebar. 'degraded' (amber) when some VPNs
        are up and others are not, or a VPN is up but not working as intended."""
        live = [c for c in self.connections.values() if c.state != DISCONNECTED]
        if not live:
            return DISCONNECTED
        up = [c for c in live if c.state == CONNECTED]
        if not up:
            return CONNECTING
        if len(up) < len(live) or any(c.profile.id in self._route_warned or c.profile.id in self._overlaps
                                      for c in up):
            return DEGRADED
        return CONNECTED

    def _update_tray(self):
        agg = self._aggregate()
        live = [c for c in self.connections.values() if c.state != DISCONNECTED]
        # sidebar status
        self.side_dot.set_colour(theme.state_colour(agg))
        up = [c for c in live if c.state == CONNECTED]
        if not live:
            self.side_status.setText('Not connected')
            self.side_ip.setText('')
        elif len(live) == 1:
            c = live[0]
            self.side_status.setText(f'{STATE_LABELS[c.state]} · {c.profile.name}')
            self.side_ip.setText(c.local_ip if c.state == CONNECTED else '')
        else:
            self.side_status.setText(f'{len(up)} VPNs connected' if len(up) == len(live)
                                     else f'{len(up)} of {len(live)} VPNs connected')
            fm = self.side_ip.fontMetrics()
            lines = [fm.elidedText(f'{c.profile.name}: {c.local_ip or STATE_LABELS[c.state]}', Qt.ElideMiddle, 196)
                     for c in live[:4]]
            if len(live) > 4:
                lines.append(f'and {len(live) - 4} more')
            self.side_ip.setText('\n'.join(lines))
        if not self.tray:
            return
        self.tray.setIcon(theme.app_icon(theme.state_colour(agg) if agg != DISCONNECTED else None))
        lines_hint = 'Some VPNs need attention' if agg == DEGRADED else ''
        lines = [APP_NAME] + ([lines_hint] if lines_hint else [])
        for c in live:
            lines.append(f'{c.profile.name}: {self._row_text(c)[1]}')
        if len(lines) == 1:
            lines.append('Not connected')
        self.tray.setToolTip('\n'.join(lines))
        if not self.tray_menu.isVisible():
            self._fill_tray_menu()

    # ================================================================ pages
    def show_page(self, i: int):
        self._page = i
        top, tab = _ROUTES[i]
        self.pages.setCurrentIndex(top)
        if tab is not None:
            self._last_tab[top] = i
            tabs, stack = self._tabsets[top]
            stack.setCurrentIndex(tab)
            tabs.set_value(str(i))
        for j, b in enumerate(self.nav):
            b.setObjectName('navon' if top == j else 'nav')
            b.style().unpolish(b)
            b.style().polish(b)
        self._nav_icons()
        if i == PAGE_LOG:
            self._sync_log_combo()
            self.logview.moveCursor(QTextCursor.End)
        elif i == PAGE_SETTINGS:
            self._fill_system_rows()
            self.sw_autostart.setChecked(autostart_enabled())
            if self.sw_nopass.isEnabled():          # not while a change is running
                self.sw_nopass.setChecked(helper_installed())

    def _nav_icons(self):
        for b in self.nav:
            on = b.objectName() == 'navon'
            b.setIcon(theme.icon(b._nav_icon, T['accent_text'] if on else T['text'], 18))

    def _set(self, key, value):
        self.store.settings[key] = value
        self.store.save()

    def set_dark(self, on: bool):
        self._set('dark', on)
        theme.set_dark(on)
        self.restyle()

    def restyle(self):
        app = QApplication.instance()
        theme.apply_palette(app)
        app.setStyleSheet(theme.qss())
        self._nav_icons()
        for b in self.findChildren(QPushButton):
            restyle_button(b)
        for t in self.tiles:
            t.restyle()
        self.empty_icon.setPixmap(theme.pixmap('shield', T['accent'], 72, stroke=1.6))
        self._restyle_icons()
        self._refresh_rows()
        self._update_details()
        self._update_tray()
        for tabs, _ in self._tabsets.values():
            tabs.restyle()
        for box in self.findChildren(NetworksEdit):
            box.restyle()
        if self._page == PAGE_SETTINGS:
            self._fill_system_rows()
        self.orb.update()
        if self.toast.isVisible():
            self.toast.restyle()

    def _set_autostart(self, on: bool):
        try:
            set_autostart(on)
        except OSError as e:
            self.toast.show_text(f'Could not change autostart: {e}', 'error')
            self.sw_autostart.setChecked(autostart_enabled())
            return
        self.toast.show_text('Starts at login' if on else 'Will not start at login', 'ok')

    def _set_no_password(self, on: bool):
        if on == helper_installed():
            return
        pk = find_pkexec()
        if not pk:
            self.toast.show_text('pkexec (polkit) is not installed', 'error')
            self.sw_nopass.setChecked(helper_installed())
            return
        self.sw_nopass.setEnabled(False)
        proc = QProcess(self)            # direct child, so polkit can authenticate us
        proc.setProgram(pk)
        proc.setArguments(['/bin/sh', str(helper_setup_script()), 'install' if on else 'uninstall'])
        proc.finished.connect(lambda code, _status: self._helper_done(on, code, proc))
        proc.errorOccurred.connect(lambda _e: self._helper_done(on, -1, proc))
        proc.start()

    def _helper_done(self, on: bool, code: int, proc):
        if proc.property('done'):          # finished and errorOccurred can both fire
            return
        proc.setProperty('done', True)
        proc.deleteLater()
        self.sw_nopass.setEnabled(True)
        ok = helper_installed() == on
        self.sw_nopass.setChecked(helper_installed())
        self._fill_system_rows()
        if ok:
            self.toast.show_text('VPNs connect without a password now' if on else
                                 'VPNs ask for the administrator password again', 'ok')
        elif code == 126:
            self.toast.show_text('Cancelled', 'info')
        else:
            self.toast.show_text('Could not change the setting (not authorised?)', 'error')

    def _engines_in_use(self) -> set[str]:
        """Programs the profiles need: 'openvpn', 'openconnect', 'openfortivpn', 'charon-cmd'."""
        used = set()
        for prof in self.store.profiles:
            kind = kind_of(prof)
            if kind == 'openvpn':
                used.add('openvpn')
            elif kind == 'fortinet-ipsec':
                used.add('charon-cmd')
            elif kind in ('f5', 'cisco'):
                used.add('openconnect')
            else:
                conn = self.connections.get(prof.id)
                engine = self._tunnel_json(conn).get('engine') if conn else None
                if engine is None:
                    try:
                        engine = tunnelcfg.TunnelConfig.load(prof.config).engine
                    except (OSError, ValueError, AttributeError):
                        engine = None
                used.add(engine or 'openconnect')
        return used

    def _check_environment(self):
        """Warn about missing programs, but only for the kinds of VPN in use
        (OpenVPN also when there are no profiles yet)."""
        used = self._engines_in_use()
        problems = []
        if (not self.store.profiles or 'openvpn' in used) and not find_openvpn():
            problems.append('OpenVPN is not installed. Install it with:  sudo apt install openvpn')
        if 'openconnect' in used and not _tool('find_openconnect'):
            problems.append('openconnect is not installed. It is needed for FortiGate SSL VPN, F5 BIG-IP and '
                            'Cisco AnyConnect profiles. Install it with:  sudo apt install openconnect '
                            'vpnc-scripts')
        if 'openfortivpn' in used and not _tool('find_openfortivpn'):
            problems.append('openfortivpn is not installed. Install it with:  sudo apt install openfortivpn ppp')
        if 'charon-cmd' in used and not _tool('find_charon_cmd'):
            problems.append('charon-cmd (strongSwan) is not installed. It is needed for FortiGate IPsec profiles. '
                            'Install it with:  sudo apt install charon-cmd libcharon-extra-plugins '
                            'libcharon-extauth-plugins libstrongswan-standard-plugins')
        if not find_pkexec():
            problems.append('pkexec (polkit) was not found. It is needed to start VPN connections as root.')
        self.env_text.setText('\n'.join(problems))
        self.env_bar.setVisible(bool(problems))

    # ================================================================ profiles
    def _ensure_connection(self, pid) -> Connection:
        if pid in self.connections:
            return self.connections[pid]
        conn = cm.make_connection(self.store.get(pid), self)    # OpenVPN or the other kinds
        Q = Qt.QueuedConnection
        conn.stateChanged.connect(lambda s, d, pid=pid: self._on_state(pid, s, d))
        conn.logLine.connect(lambda line, pid=pid: self._on_log(pid, line))
        conn.bytesChanged.connect(lambda *_, pid=pid: pid == self.current_pid() and self._update_details())
        conn.passwordRequested.connect(lambda req, pid=pid: self._on_password(pid, req), Q)
        conn.authFailed.connect(lambda kind, pid=pid: self._auth_retry.__setitem__(pid, True))
        conn.confirmRequested.connect(lambda n, msg, pid=pid: self._on_confirm(pid, n, msg), Q)
        conn.inputRequested.connect(lambda n, msg, pid=pid: self._on_input(pid, n, msg), Q)
        conn.challengeRequested.connect(lambda e, t, pid=pid: self._on_challenge(pid, e, t), Q)
        conn.openUrlRequested.connect(lambda url, pid=pid: self._on_open_url(pid, url), Q)
        conn.errorOccurred.connect(lambda msg, pid=pid: self._on_error(pid, msg), Q)
        if hasattr(conn, 'formRequested'):            # FortiGate / F5 / Cisco / IPsec connections
            conn.formRequested.connect(lambda form, pid=pid: self._on_form(pid, form), Q)
            conn.certRequested.connect(lambda info, pid=pid: self._on_cert(pid, info), Q)
        if hasattr(conn, 'groupChosen'):
            conn.groupChosen.connect(lambda group, pid=pid: self._save_group(pid, group), Q)
        self.connections[pid] = conn
        return conn

    def current_pid(self) -> str | None:
        it = self.list.currentItem()
        return it.data(Qt.UserRole) if it else None

    def _refresh_list(self):
        current = self.current_pid()
        self.list.blockSignals(True)
        self.list.clear()
        self._rows: dict[str, ProfileRow] = {}
        mixed = self._show_kinds()
        for prof in self.store.profiles:
            it = QListWidgetItem()
            it.setData(Qt.UserRole, prof.id)
            row = ProfileRow(prof.name, kind_label(kind_of(prof)) if mixed else '')
            it.setSizeHint(QSize(0, 72 if mixed else 56))
            self.list.addItem(it)
            self.list.setItemWidget(it, row)
            self._rows[prof.id] = row
            if prof.id == current:
                self.list.setCurrentItem(it)
        self.list.blockSignals(False)
        has = bool(self.store.profiles)
        self.conn_stack.setCurrentIndex(1 if has else 0)
        if has and self.list.currentRow() < 0:
            self.list.setCurrentRow(0)
        self._refresh_rows()
        self._on_selection()
        self._sync_log_combo()
        self._update_tray()

    def _show_kinds(self) -> bool:
        """Show the VPN type under profile names: only once there is a non-OpenVPN
        profile (an OpenVPN-only list looks as before)."""
        return any(kind_of(p) != 'openvpn' for p in self.store.profiles)

    def _refresh_rows(self):
        for pid, row in getattr(self, '_rows', {}).items():
            conn = self.connections.get(pid)
            if not conn:
                continue
            row.set_state(*self._row_text(conn))

    def _row_text(self, conn):
        """(state for the dot colour, text) for a profile row."""
        pid = conn.profile.id
        if conn.state == CONNECTED and pid in self._route_warned:
            return DEGRADED, 'Connected · not carrying traffic'
        if conn.state == CONNECTED and pid in self._overlaps:
            return DEGRADED, 'Connected · network overlaps'
        if conn.state == DISCONNECTED and pid in self._errors:
            return FAILED, 'Connection failed'
        text = STATE_LABELS[conn.state]
        if conn.state == CONNECTED and conn.local_ip:
            text += f' · {conn.local_ip}'
        return conn.state, text

    def _sync_log_combo(self):
        self.log_combo.blockSignals(True)
        self.log_combo.clear()
        for prof in self.store.profiles:
            self.log_combo.addItem(prof.name, prof.id)
        i = self.log_combo.findData(self.current_pid())
        self.log_combo.setCurrentIndex(max(0, i))
        self.log_combo.setEnabled(bool(self.store.profiles))
        self.log_combo.blockSignals(False)

    def _show_profile(self, pid, page=PAGE_CONNECTIONS, show=True):
        if not pid:
            return
        if show:
            self.show_window()
        for i in range(self.list.count()):
            if self.list.item(i).data(Qt.UserRole) == pid:
                self.list.setCurrentRow(i)
        self.show_page(page)

    def _on_selection(self):
        pid = self.current_pid()
        self.logview.clear()
        if pid:
            conn = self.connections[pid]
            self.logview.setPlainText('\n'.join(conn.log))
            self.logview.moveCursor(QTextCursor.End)
            i = self.log_combo.findData(pid)
            if i >= 0:
                self.log_combo.setCurrentIndex(i)
        self._update_details()

    def _update_details(self):
        pid = self.current_pid()
        if not pid:
            return
        c = self.connections[pid]
        colour = theme.state_colour(c.state)
        self.orb.set_state(c.state)
        if self.prof_name.full_text() != c.profile.name:
            self.prof_name.setText(c.profile.name)
        kind = kind_of(c.profile)
        self.prof_kind.setText(kind_label(kind))
        self.prof_kind.setVisible(kind != 'openvpn' or self._show_kinds())
        attention = c.state == CONNECTED and (pid in self._route_warned or pid in self._overlaps)
        self.state_text.setText('Connected – needs attention' if attention else STATE_LABELS[c.state])
        self.state_text.setStyleSheet(f'color:{T["warn"] if attention else colour};')
        detail = c.detail if c.detail and c.detail != STATE_LABELS[c.state] else ''
        if c.state == DISCONNECTED and pid in self._errors:
            detail = ''
        self.detail_text.setText(detail)
        self.detail_text.setVisible(bool(detail))
        err = self._errors.get(pid) if c.state == DISCONNECTED else None
        self.err_text.setText(err or '')
        self.err_bar.setVisible(bool(err))
        warn = self._card_warning(c) if c.state == CONNECTED else ''
        if self.warn_text.text() != warn:
            self.warn_text.setText(warn)
        self.warn_btn.setVisible(self._route_warned.get(pid, (None,))[0] == 'direct')
        self.warn_bar.setVisible(bool(warn))

        live = c.state != DISCONNECTED
        self.tiles_box.setVisible(live)
        both = '\n'.join(x for x in (c.local_ip, c.local_ipv6) if x)
        self.t_ip.set((c.local_ip or c.local_ipv6) if live else '', tooltip=both if live else '')
        if live and c.remote_ip:
            host = f'[{c.remote_ip}]' if ':' in c.remote_ip else c.remote_ip
            self.t_server.set(f'{host}:{c.remote_port}' if c.remote_port else host)
        else:
            self.t_server.set('')
        self.t_time.set(format_duration(time.time() - c.connected_since)
                        if c.state == CONNECTED and c.connected_since else '')
        self.t_down.set(format_bytes(c.bytes_in) if live else '')
        self.t_up.set(format_bytes(c.bytes_out) if live else '')
        if kind != 'openvpn':
            # IPsec does not apply VPN DNS servers (yet); the others follow the profile setting.
            cfg = self._tunnel_json(c)
            self.t_dns.set('VPN' if kind != 'fortinet-ipsec' and cfg.get('dns') else 'System')
        elif not c.profile.apply_dns:
            self.t_dns.set('System')
        else:
            self.t_dns.set('VPN' if find_dns_script() else 'System')

        kind, text, enabled = {
            DISCONNECTED: ('connect', 'Connect', True),
            STARTING: ('busy', 'Cancel', True),
            DISCONNECTING: ('busy', 'Disconnecting…', False),
        }.get(c.state, ('disconnect', 'Disconnect', True))
        if self.btn.objectName() != kind:
            self.btn.setObjectName(kind)
            self.btn.style().unpolish(self.btn)
            self.btn.style().polish(self.btn)
        self.btn.setText(text)
        self.btn.setEnabled(enabled)
        self.btn.setIcon(theme.icon('power', '#ffffff' if kind != 'busy' else T['text'], 20))
        self.btn.setIconSize(QSize(20, 20))

    @staticmethod
    def _tunnel_json(conn) -> dict:
        """The connection's tunnel settings as a tunnel.json dict ({} if unknown)."""
        cfg = getattr(conn, 'config', None)
        if cfg is None:
            return {}
        try:
            return cfg.to_json()
        except Exception:          # never let a display detail break the window
            return {}

    def _card_warning(self, c) -> str:
        pid, name = c.profile.id, c.profile.name
        kind, detail = self._route_warned.get(pid, (None, ''))
        if kind == 'other':
            return (f'Your internet traffic is not going through this VPN: {detail} already carries it. '
                    f'Only one VPN can carry all traffic. Disconnect {detail}, then reconnect {name}.')
        if kind == 'foreign':
            return (f'Your internet traffic is not going through this VPN: another VPN that Lintun does not '
                    f'manage ({detail}) carries it. Only one VPN can carry all traffic.')
        if kind == 'direct':
            return ('Your internet traffic is not going through this VPN: it goes out directly, '
                    'unprotected. Reconnect to fix it.')
        if pid in self._overlaps:
            return (f'This VPN\'s network ({c.local_net}) overlaps with {self._overlaps[pid]}. '
                    'Addresses in that range reach only one of the two VPNs.')
        return ''

    # ================================================================ routing checks
    def _on_tick(self):
        self._update_details()
        self._ticks += 1
        if self._ticks % 5 == 0:
            self._check_routes()

    def _check_routes(self):
        """Full-tunnel VPNs that do not carry traffic, and overlapping VPN networks."""
        conns = list(self.connections.values())
        full = [c for c in conns if c.state == CONNECTED and c.full_tunnel]
        devices = None
        if full:
            devices = cm.route_devices({c.remote_ip for c in conns if c.remote_ip})
        owners = {c.tun_dev: c for c in conns if c.state != DISCONNECTED and c.tun_dev}
        changed = False
        for c in conns:                       # pass 1: fresh facts for every connection
            before = c.routing_ok
            c.check_routing(devices)
            changed |= before != c.routing_ok
            if c.state == CONNECTED and c.saw_push and c.profile.extra.get('full_tunnel') != c.full_tunnel:
                c.profile.extra['full_tunnel'] = c.full_tunnel     # remembered for next time
                self.store.save()
        for c in conns:                       # pass 2: what is wrong, and with whom
            pid = c.profile.id
            if c not in full:
                if pid in self._route_warned and c.state == CONNECTED:
                    del self._route_warned[pid]
                    changed = True
                continue
            if c.routing_ok is None or devices is None:   # unknown right now (network flapping): keep as is
                continue
            reason = None
            if c.routing_ok is False:
                dev = next((d for d in devices if d != c.tun_dev), devices[0])
                other = owners.get(dev)
                if other and other is not c:
                    reason = ('other', other.profile.name)
                elif VPN_DEVICE_RE.match(dev):
                    reason = ('foreign', dev)
                else:
                    reason = ('direct', dev)
            if reason != self._route_warned.get(pid):
                changed = True
                if reason:
                    self._route_warned[pid] = reason
                    self._warn_once(c, reason[0], f'{c.profile.name}: traffic is not going through this VPN')
                else:
                    self._route_warned.pop(pid, None)
        overlaps = self._find_overlaps()
        for pid, other in overlaps.items():
            if self._overlaps.get(pid) != other:
                self._overlaps[pid] = other
                changed = True
                c = self.connections[pid]
                self._warn_once(c, 'overlap:' + other, f'{c.profile.name}: network overlaps {other}')
        for pid in set(self._overlaps) - set(overlaps):
            if self.connections[pid].state == CONNECTED:
                del self._overlaps[pid]
                changed = True
        if changed:
            self._refresh_rows()
            self._update_tray()
            self._update_details()

    def _find_overlaps(self) -> dict[str, str]:
        """pid -> name of an earlier-connected VPN whose network overlaps this one's."""
        up = sorted((c for c in self.connections.values() if c.state == CONNECTED and c.local_net),
                    key=lambda c: c.first_up or 0)
        res = {}
        for i, c in enumerate(up):
            for o in up[:i]:
                if c.local_net.overlaps(o.local_net):
                    res[c.profile.id] = o.profile.name
                    break
        return res

    def _warn_once(self, c, key: str, title: str):
        """Notify about a problem once per connection session."""
        seen = self._notified.setdefault(c.profile.id, set())
        if key in seen or c.replaying:
            return
        seen.add(key)
        self._warn(title, self._card_warning(c))

    def _warn(self, title: str, message: str):
        self._notify(title, message, warn=True)
        if self.isVisible():
            self.toast.show_text(title, 'error', 5000)

    # ================================================================ connection events
    def _on_state(self, pid, state, detail):
        conn = self.connections.get(pid)
        if not conn:
            return
        if state != DISCONNECTED:
            self._errors.pop(pid, None)
        if state == DISCONNECTED:
            self._route_warned.pop(pid, None)
            self._overlaps.pop(pid, None)
            self._notified.pop(pid, None)
        self._refresh_rows()
        self._update_tray()
        if pid == self.current_pid():
            self._update_details()
        if state == CONNECTED:
            self._auth_retry.pop(pid, None)
            first = pid not in self._was_up
            self._was_up.add(pid)
            if first and not conn.replaying:
                self._notify(f'{conn.profile.name} connected',
                             f'VPN address: {conn.local_ip}' if conn.local_ip else 'Connected')
                if self.isVisible():
                    self.toast.show_text(f'Connected to {conn.profile.name}', 'ok')
        # Routes appear/disappear around state changes; look again shortly.
        QTimer.singleShot(1500, self._check_routes)
        if state == DISCONNECTED and pid in self._reconnect:
            self._reconnect.discard(pid)
            if not self._quitting:
                QTimer.singleShot(300, lambda pid=pid: self.connect_profile(pid))
        if state == DISCONNECTED:
            self._close_dialogs(pid)
            was_up = pid in self._was_up
            self._was_up.discard(pid)
            # Errors are reported by _on_error; only announce drops of live tunnels.
            if was_up and not self._quitting and not conn.last_error:
                self._notify(f'{conn.profile.name} disconnected', detail)

    def _on_log(self, pid, line):
        if pid == self.current_pid():
            sb = self.logview.verticalScrollBar()
            at_bottom = sb.value() >= sb.maximum() - 4
            self.logview.appendPlainText(line)
            if at_bottom:
                sb.setValue(sb.maximum())

    def _on_error(self, pid, message):
        if self._quitting:
            return
        conn = self.connections.get(pid)
        if not conn:
            return
        self._errors[pid] = message
        if pid == self.current_pid():
            self._update_details()
        if self.isVisible() and self.isActiveWindow():
            self.toast.show_text(f'{conn.profile.name}: connection failed', 'error')
        else:
            self._notify(f'{conn.profile.name}: connection failed', message, warn=True)

    def _notify(self, title, message, warn=False):
        if self.tray and self.store.settings.get('notifications', True):
            icon = QSystemTrayIcon.Warning if warn else QSystemTrayIcon.Information
            self.tray.showMessage(notify_text(title), notify_text(message), icon, 4000)

    # --- prompts (run from queued signals, never inside the socket handler)
    def _dialog_parent(self):
        return self if self.isVisible() else None

    def _track(self, pid, dlg):
        self._dialogs.setdefault(pid, []).append(dlg)

    def _untrack(self, pid, dlg):
        lst = self._dialogs.get(pid, [])
        if dlg in lst:
            lst.remove(dlg)

    def _close_dialogs(self, pid):
        for dlg in list(self._dialogs.get(pid, [])):
            dlg.reject()

    def _run_prompt(self, pid, dlg, on_done):
        """Show a prompt for a connection without blocking: each VPN's dialog is
        answered on its own, in any order. on_done(accepted) runs only if the
        connection's session is still the one that asked."""
        conn = self.connections.get(pid)
        if not conn or not conn.busy:
            dlg.deleteLater()
            return
        session = conn.session
        self._track(pid, dlg)

        def finished(code):
            self._untrack(pid, dlg)
            c = self.connections.get(pid)
            try:
                if c and c.session == session and c.busy:
                    on_done(code == 1)
            finally:
                dlg.deleteLater()

        dlg.finished.connect(finished)
        dlg.setWindowModality(Qt.NonModal)
        dlg.show()
        dlg.raise_()
        dlg.activateWindow()

    def _on_password(self, pid, req):
        conn = self.connections.get(pid)
        if not conn or not conn.busy:
            return
        for d in list(self._dialogs.get(pid, [])):
            if isinstance(d, CredentialsDialog):
                d.superseded = True
                d.reject()
        retry = self._auth_retry.pop(pid, False)
        dlg = CredentialsDialog(conn.profile, req, retry=retry, parent=self._dialog_parent())

        def done(ok):
            if dlg.superseded:
                return
            if not ok:
                conn.cancel_credentials()
                return
            user, pw, resp = dlg.values()
            if req.need_username and req.crv1_state is None and req.kind == 'Auth':
                prof = conn.profile
                prof.remember_username = dlg.remember.isChecked()
                prof.username = user if prof.remember_username else ''
                self.store.save()
            conn.send_credentials(req, user, pw, resp)

        self._run_prompt(pid, dlg, done)

    def _on_confirm(self, pid, name, message):
        conn = self.connections.get(pid)
        if not conn:
            return
        dlg = MessageDialog(self._dialog_parent(), conn.profile.name, message, icon_name='key',
                            buttons=(('Cancel', 'plain', False), ('OK', 'primary', True)))
        self._run_prompt(pid, dlg, lambda ok: conn.answer_confirm(name, ok and dlg.choice == 'OK'))

    def _on_input(self, pid, name, message):
        conn = self.connections.get(pid)
        if not conn:
            return
        dlg = TextPromptDialog(conn.profile.name, message, parent=self._dialog_parent())
        self._run_prompt(pid, dlg, lambda ok: conn.answer_input(name, dlg.value() if ok else None))

    def _on_challenge(self, pid, echo, text):
        conn = self.connections.get(pid)
        if not conn:
            return
        dlg = TextPromptDialog(conn.profile.name, text, echo=echo, parent=self._dialog_parent())
        self._run_prompt(pid, dlg, lambda ok: conn.answer_challenge(dlg.value()) if ok else conn.disconnect_vpn())

    def _on_form(self, pid, form):
        """A sign-in form from a FortiGate / F5 / IPsec connection."""
        conn = self.connections.get(pid)
        if not conn or not conn.busy:
            return
        for d in list(self._dialogs.get(pid, [])):        # a newer form replaces an open one
            if isinstance(d, AuthFormDialog):
                d.superseded = True
                d.reject()
        dlg = AuthFormDialog(conn.profile, form, parent=self._dialog_parent())

        def done(ok):
            if dlg.superseded:
                return
            if not ok:
                conn.answer_form(form, None)
                return
            values = dlg.values()
            prof = conn.profile
            if dlg.remember is not None and dlg.username_field:
                prof.remember_username = dlg.remember.isChecked()
                prof.username = values.get(dlg.username_field, '').strip() if prof.remember_username else ''
                self.store.save()
            if 'psk' in dlg.remembered() and values.get('psk'):
                self._save_psk(pid, values['psk'])
            conn.answer_form(form, values)

        self._run_prompt(pid, dlg, done)

    def _save_group(self, pid, group: str):
        """Cisco: keep the group chosen while signing in, so it is not asked again. Only
        when the profile has none (read from disk now: the settings may have changed)."""
        prof, conn = self.store.get(pid), self.connections.get(pid)
        if prof is None or not group:
            return
        try:
            cfg = tunnelcfg.TunnelConfig.load(prof.config)
            if cfg.kind != 'cisco' or cfg.authgroup:
                return
            cfg.authgroup = group
            self.store.update_tunnel(pid, cfg)
        except (OSError, ValueError, AttributeError) as e:
            line = f'[gui] Could not save the group in the profile: {e}'
        else:
            line = f'[gui] Saved group “{group}” in the profile'
        if conn is not None and hasattr(conn, 'add_log'):
            conn.add_log(line)
        else:
            self._on_log(pid, line)

    def _save_psk(self, pid, psk: str):
        try:
            cfg = tunnelcfg.TunnelConfig.load(self.store.get(pid).config)
            self.store.update_tunnel(pid, cfg, psk=psk)
        except (OSError, ValueError, AttributeError) as e:
            self._on_log(pid, f'[gui] Could not save the pre-shared key: {e}')

    def _on_cert(self, pid, info):
        """The gateway's certificate is not trusted: ask before pinning it."""
        conn = self.connections.get(pid)
        if not conn or not conn.busy:
            return
        for d in list(self._dialogs.get(pid, [])):
            if isinstance(d, CertTrustDialog):
                d.superseded = True
                d.reject()
        dlg = CertTrustDialog(conn.profile, info, parent=self._dialog_parent())

        def done(ok):
            if not dlg.superseded:
                conn.answer_cert(info, ok)

        self._run_prompt(pid, dlg, done)

    def _on_open_url(self, pid, url):
        q = QUrl(url)
        if q.scheme() not in ('https', 'http'):
            self._on_log(pid, f'[gui] Refusing to open non-web URL: {url}')
            return
        conn = self.connections[pid]
        self._notify(conn.profile.name, 'Complete the sign-in in your web browser.')
        if self.isVisible():
            self.toast.show_text('Complete the sign-in in your web browser', 'info', 6000)
        QDesktopServices.openUrl(q)

    # ================================================================ actions
    def toggle_current(self):
        pid = self.current_pid()
        if not pid:
            return
        conn = self.connections[pid]
        if conn.state == DISCONNECTED:
            self.connect_profile(pid)
        elif conn.state != DISCONNECTING:
            conn.disconnect_vpn()

    def reconnect_profile(self, pid):
        conn = self.connections.get(pid)
        if not conn or conn.state in (DISCONNECTED, DISCONNECTING):
            return
        self._reconnect.add(pid)
        self._notified.pop(pid, None)
        conn.disconnect_vpn()

    def connect_profile(self, pid):
        conn = self.connections[pid]
        if conn.state != DISCONNECTED or self._quitting:
            return
        if kind_of(conn.profile) != 'openvpn' and hasattr(conn, 'config'):
            conn.config = None           # judge by tunnel.json as saved now, not a copy from earlier
        if conn.expects_full_tunnel:
            others = [o.profile.name for o in self.connections.values() if o is not conn and (
                (o.state == CONNECTED and o.full_tunnel and o.routing_ok is not False)
                or (o.state not in (DISCONNECTED, CONNECTED) and o.expects_full_tunnel))]
            if others and not ask(
                    self._dialog_parent(), 'Another VPN carries all traffic',
                    f'{others[0]} is set to send all your internet traffic through its VPN.',
                    f'{conn.profile.name} wants to do the same, and only one VPN can. If you connect, '
                    f'{conn.profile.name} will not carry your traffic, and when {others[0]} disconnects '
                    'your traffic goes out directly.\n\nDisconnect the other VPN first, or connect anyway.',
                    yes='Connect anyway'):
                return
        self._errors.pop(pid, None)
        if pid == self.current_pid():
            self.logview.clear()
        conn.log.clear()
        self._auth_retry.pop(pid, None)
        conn.connect_vpn()

    def import_profiles(self):
        files, _ = QFileDialog.getOpenFileNames(
            self, 'Import OpenVPN configuration', os.path.expanduser('~'),
            'OpenVPN configs (*.ovpn *.conf);;All files (*)')
        self.import_files(files)

    def import_files(self, files):
        last = None
        own = profiles_dir().resolve()
        failed, warned = [], []
        imported = 0
        for f in files:
            path = Path(f).expanduser().resolve()
            if own in path.parents:
                existing = next((p for p in self.store.profiles
                                 if Path(p.config).resolve() == path), None)
                if existing:
                    last = existing.id
                continue
            try:
                prof, warnings = self.store.import_file(f)
            except (OSError, ValueError) as e:
                failed.append(f'{Path(f).name}: {e}')
                continue
            self._ensure_connection(prof.id)
            imported += 1
            last = prof.id
            if warnings:
                warned.append(f'{prof.name}:\n  ' + '\n  '.join(warnings))
        if last:
            self._refresh_list()
            self._show_profile(last)
            if imported and not failed and not warned:
                self.toast.show_text(f'Imported {imported} profile{"s" if imported != 1 else ""}', 'ok')
        if failed:
            MessageDialog(self, 'Import failed', 'Some files could not be imported',
                          '\n\n'.join(failed), icon_name='alert', icon_key='danger').exec()
        if warned:
            MessageDialog(self, 'Imported with warnings', 'Imported, but some files are missing',
                          '\n\n'.join(warned) + '\n\nYou can fix this with “Edit config”.',
                          icon_name='alert', icon_key='warn').exec()

    def edit_profile(self):
        pid = self.current_pid()
        if not pid:
            return
        prof = self.store.get(pid)
        if kind_of(prof) != 'openvpn':
            self._edit_tunnel_profile(prof)
            return
        dlg = ProfileSettingsDialog(prof, find_dns_script() is not None, self)
        if dlg.exec():
            name = dlg.name.text().strip()
            if name and name != prof.name:
                self.store.rename(pid, name)
            prof.remember_username = dlg.remember.isChecked()
            prof.username = dlg.username.text().strip() if prof.remember_username else ''
            if dlg.dns.isEnabled():
                prof.apply_dns = dlg.dns.isChecked()
            self.store.save()
            self._refresh_list()

    def _edit_tunnel_profile(self, prof):
        pid = prof.id
        try:
            data = tunnelcfg.TunnelConfig.load(prof.config).to_json()
        except (OSError, ValueError, AttributeError) as e:
            MessageDialog(self, 'Profile settings', 'The profile’s settings could not be read',
                          str(e), icon_name='alert', icon_key='danger').exec()
            return
        has_psk = (prof.directory / tunnelcfg.PSK_FILE).is_file()
        dlg = ProfileSettingsDialog(prof, True, self, tunnel=data, has_psk=has_psk,
                                    parse_networks=tunnelcfg.parse_networks)
        while dlg.exec():
            forget_psk = dlg.forget_psk is not None and dlg.forget_psk.isChecked()
            try:
                # Read tunnel.json again: a connection in progress may have saved it while the
                # dialog was open (a trusted certificate, the username). Change only what the
                # dialog edits, so that is not undone.
                new = tunnelcfg.TunnelConfig.load(prof.config).to_json()
                remember, user = self._settings_username(prof, dlg, new)
                if dlg.dns.isEnabled():
                    new['dns'] = dlg.dns.isChecked()
                if new.get('auth') != 'saml':
                    new['username'] = user
                if dlg.forget_cert is not None and dlg.forget_cert.isChecked():
                    new['servercert'] = new['trusted_cert'] = ''
                new.update(dlg.cisco_values())
                if new.get('kind') == 'fortinet-ipsec':
                    ike, esp = dlg.proposals()
                    new['ipsec'] = dict(new.get('ipsec') or {}, ike_proposal=ike, esp_proposal=esp)
                cfg = self._config_with_routing(new, dlg)
                self.store.update_tunnel(pid, cfg, forget_psk=forget_psk)
            except (OSError, ValueError, AttributeError) as e:
                dlg.error_text.setText(str(e))       # keep the dialog open with what was typed
                dlg.error_bar.show()
                continue
            name = dlg.name.text().strip()
            if name and name != prof.name:
                self.store.rename(pid, name)
            prof.remember_username = remember
            prof.username = user if remember else ''
            self.store.save()
            conn = self.connections.get(pid)
            if conn is not None and conn.state == DISCONNECTED and hasattr(conn, 'config'):
                conn.config = cfg                     # the tiles show the new settings now
            # A connection in progress keeps the settings it started with; it reads
            # tunnel.json again when it connects next time.
            self._refresh_list()
            if conn is not None and conn.state != DISCONNECTED:
                self.toast.show_text('Saved. The changes apply the next time you connect.', 'info')
            break

    @staticmethod
    def _settings_username(prof, dlg, saved: dict) -> tuple[bool, str]:
        """(remember username, username for tunnel.json) from the settings dialog.
        ``saved`` is tunnel.json as it is on disk now."""
        typed = dlg.username.text().strip()
        if saved.get('kind') != 'fortinet-ipsec':
            remember = dlg.remember.isChecked()
            return remember, typed if remember else ''
        # IPsec: the helper reads the username from tunnel.json. Without "Remember username"
        # it is removed there after each connect and the sign-in form asks for it, so an
        # empty field keeps what is stored, and only typing a username remembers it.
        if not typed:
            return prof.remember_username, '' if prof.remember_username else saved.get('username', '')
        return prof.remember_username or dlg.username_changed(), typed

    @staticmethod
    def _config_with_routing(data: dict, dlg):
        """A validated config with the dialog's traffic mode and networks. The Networks box
        is hidden unless the mode is “Only these networks”: then its text must not stop the
        save, so the stored networks (or none) are used when it does not fit."""
        mode = dlg.traffic.value()
        typed = dlg.network_list()                   # raises only for “Only these networks”
        candidates = [typed]
        if mode != 'split':
            candidates += [list((data.get('routing') or {}).get('networks') or []), []]
        for i, nets in enumerate(candidates):
            try:
                return tunnel_config(dict(data, routing={'mode': mode, 'networks': nets}))
            except ValueError:
                if i == len(candidates) - 1:
                    raise

    def open_config(self):
        pid = self.current_pid()
        if not pid:
            return
        if kind_of(self.store.get(pid)) != 'openvpn':
            self.edit_profile()          # no text file to edit: the settings are the config
            return
        path = self.store.get(pid).config
        if not _open_in_text_editor(path):
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(Path(path).parent)))

    def remove_profile(self):
        pid = self.current_pid()
        if not pid:
            return
        conn = self.connections[pid]
        if conn.state != DISCONNECTED:
            self.toast.show_text('Disconnect this profile before removing it', 'error')
            return
        if not ask(self, 'Remove profile', f'Remove “{conn.profile.name}”?',
                   'The profile and the certificate files imported with it are deleted.',
                   yes='Remove', danger=True):
            return
        conn = self.connections.get(pid)
        if conn is None or conn.state != DISCONNECTED:
            self.toast.show_text('Disconnect this profile before removing it', 'error')
            return
        self._close_dialogs(pid)
        self._was_up.discard(pid)
        self._auth_retry.pop(pid, None)
        self._dialogs.pop(pid, None)
        self.store.remove(pid)
        conn.deleteLater()
        del self.connections[pid]
        self._errors.pop(pid, None)
        self._refresh_list()
        self._check_environment()
        self.toast.show_text('Profile removed', 'info')

    def _list_menu(self, pos):
        item = self.list.itemAt(pos)
        m = QMenu(self)
        if item:
            self.list.setCurrentItem(item)
            pid = item.data(Qt.UserRole)
            conn = self.connections[pid]
            if conn.state == DISCONNECTED:
                m.addAction(theme.icon('power', T['ok'], 16), 'Connect', lambda: self.connect_profile(pid))
            else:
                m.addAction(theme.icon('power', T['danger'], 16), 'Disconnect', conn.disconnect_vpn)
            m.addSeparator()
            m.addAction(theme.icon('sliders', T['text'], 16), 'Profile settings…', self.edit_profile)
            m.addAction(theme.icon('edit', T['text'], 16), 'Edit config', self.open_config)
            m.addAction(theme.icon('log', T['text'], 16), 'Show log', lambda: self.show_page(PAGE_LOG))
            a = m.addAction(theme.icon('trash', T['danger'], 16), 'Remove', self.remove_profile)
            a.setEnabled(conn.state == DISCONNECTED)
            m.addSeparator()
        m.addAction(theme.icon('upload', T['text'], 16), 'Import profile…', self.import_profiles)
        m.exec(self.list.viewport().mapToGlobal(pos))

    def _copy_log(self):
        QApplication.clipboard().setText(self.logview.toPlainText())
        self.toast.show_text('Log copied to the clipboard', 'ok')

    def _clear_log(self):
        pid = self.current_pid()
        if pid:
            self.connections[pid].log.clear()
        self.logview.clear()

    # ================================================================ drag & drop
    def dragEnterEvent(self, e):
        if any(u.isLocalFile() for u in e.mimeData().urls()):
            e.acceptProposedAction()

    def dropEvent(self, e):
        files = [u.toLocalFile() for u in e.mimeData().urls() if u.isLocalFile()]
        if files:
            self.show_page(PAGE_CONNECTIONS)
            self.import_files(files)

    def resizeEvent(self, e):
        super().resizeEvent(e)
        if self.toast.isVisible():
            self.toast.restyle()

    # ================================================================ lifecycle
    def closeEvent(self, ev):
        if not ev.spontaneous() and not self._quitting:
            # Programmatic close (QApplication.quit, session logout): never block
            # on a dialog; leave tunnels running so they can be re-attached.
            self._quitting = True
            self._reconnect.clear()
            for c in self.connections.values():
                c.shutdown_detach()
            ev.accept()
            return
        if not self._quitting and self.tray and self.store.settings.get('minimize_to_tray', True):
            ev.ignore()
            self.hide()
            if not self.store.settings.get('tray_hint_shown'):
                self._set('tray_hint_shown', True)
                self._notify(APP_NAME, 'Still running in the system tray.')
            return
        if not self._quitting:
            ev.ignore()
            self.quit()
            return
        ev.accept()

    def quit(self):
        active = [c for c in self.connections.values() if c.state != DISCONNECTED]
        if active:
            names = ', '.join(c.profile.name for c in active)
            dlg = MessageDialog(
                self._dialog_parent(), APP_NAME, f'Still connected: {names}',
                'Disconnect before quitting?\n\nIf you keep the VPN running it stays up and is picked '
                'up again the next time you open the app. While the app is closed the VPN cannot ask '
                'for your password again, so it stops if the server wants you to sign in again.',
                icon_name='power', icon_key='warn',
                buttons=(('Cancel', 'plain', False), ('Keep running', 'ghost', False),
                         ('Disconnect & quit', 'primary', True)))
            if dlg.exec() != 1 or dlg.choice == 'Cancel':
                return
            if dlg.choice == 'Disconnect & quit':
                self._quitting = True
                self._reconnect.clear()
                for c in active:
                    c.disconnect_vpn()
                self._wait_then_exit(active, deadline=time.monotonic() + 12)
                return
        self._quitting = True
        self._reconnect.clear()
        for c in self.connections.values():
            c.shutdown_detach()
        if self.tray:
            self.tray.hide()
        QApplication.quit()

    def _wait_then_exit(self, conns, deadline):
        if all(c.state == DISCONNECTED for c in conns) or time.monotonic() > deadline:
            for c in self.connections.values():
                c.shutdown_detach()
            if self.tray:
                self.tray.hide()
            QApplication.quit()
            return
        QTimer.singleShot(200, lambda: self._wait_then_exit(conns, deadline))


# ==================================================================== helpers
def _autostart_file() -> Path:
    base = os.environ.get('XDG_CONFIG_HOME') or os.path.expanduser('~/.config')
    return Path(base) / 'autostart' / 'lintun.desktop'


def autostart_enabled() -> bool:
    return _autostart_file().is_file()


def migrate_legacy_autostart():
    """Replace the previous version's autostart entry (openvpn-gui.desktop)."""
    old = _autostart_file().with_name('openvpn-gui.desktop')
    if old.is_file():
        try:
            old.unlink()
            set_autostart(True)
        except OSError:
            pass


def _desktop_quote(arg: str) -> str:
    """Quote one argument for an Exec= key (Desktop Entry spec)."""
    q = '"' + re.sub(r'(["`$\\])', r'\\\1', arg) + '"'
    # key-file level: backslashes are escaped again, '%' starts a field code
    return q.replace('\\', '\\\\').replace('%', '%%')


def _launch_command() -> str:
    exe = shutil.which('lintun')
    if exe:
        return _desktop_quote(os.path.abspath(exe))
    launcher = Path(__file__).resolve().parent.parent / 'bin' / 'lintun'
    if launcher.is_file():
        return _desktop_quote(str(launcher))
    return f'{_desktop_quote(sys.executable)} -m lintun'


def set_autostart(on: bool):
    f = _autostart_file()
    if not on:
        if f.exists():
            f.unlink()
        return
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text('[Desktop Entry]\nType=Application\nName=Lintun\n'
                 f'Exec={_launch_command()} --hidden\nIcon=lintun\nTerminal=false\n'
                 'X-GNOME-Autostart-enabled=true\nX-GNOME-Autostart-Delay=5\n')


def _open_in_text_editor(path: str) -> bool:
    """Open a file with the default *text* editor (the .ovpn type opens this app)."""
    try:
        desktop = subprocess.run(['xdg-mime', 'query', 'default', 'text/plain'],
                                 capture_output=True, text=True, timeout=3).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        desktop = ''
    if desktop and not desktop.startswith('lintun') and shutil.which('gio'):
        dirs = [os.environ.get('XDG_DATA_HOME') or os.path.expanduser('~/.local/share')]
        dirs += (os.environ.get('XDG_DATA_DIRS') or '/usr/local/share:/usr/share').split(':')
        for d in dirs:
            cand = os.path.join(d, 'applications', desktop)
            if os.path.isfile(cand):
                try:
                    subprocess.Popen(['gio', 'launch', cand, path], start_new_session=True,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    return True
                except OSError:
                    break
    for editor in ('xed', 'gnome-text-editor', 'gedit', 'kate', 'kwrite', 'mousepad', 'pluma',
                   'featherpad'):
        exe = shutil.which(editor)
        if exe:
            try:
                subprocess.Popen([exe, path], start_new_session=True,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                return True
            except OSError:
                pass
    return False
