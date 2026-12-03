"""Dialogs: credentials, sign-in forms, certificate trust, challenges and profile settings."""

from __future__ import annotations

import re

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QComboBox, QDialog, QFrame, QGridLayout, QHBoxLayout, QLabel, QLineEdit,
                               QListView, QPlainTextEdit, QVBoxLayout, QWidget)

from . import theme
from .management import PasswordRequest
from .profiles import Profile
from .theme import T
from .widgets import NetworksEdit, Segmented, SwitchRow, button

# Names a sign-in form uses for its username field (openconnect: "username"/"Username",
# F5 forms: "username", helper prompts: "user").
USERNAME_FIELDS = {'username', 'user', 'login', 'user_name'}
TRAFFIC_OPTIONS = (('split', 'Only these networks'), ('server', 'What the server sends'), ('full', 'Everything'))
TRAFFIC_HINT = 'Everything else uses your normal connection, so other VPNs keep working.'
IPSEC_DNS_NOTE = 'VPN DNS servers are not applied for IPsec yet; they are shown in the log.'
# FortiGate IPsec: optional encryption proposals (tunnel.json ipsec.ike_proposal / esp_proposal).
IKE_PROPOSAL_LABEL = 'IKE proposal (advanced)'
ESP_PROPOSAL_LABEL = 'ESP proposal (advanced)'
PROPOSAL_PLACEHOLDER = 'default'
IKE_PROPOSAL_HINT = ('Phase 1 algorithms in strongSwan notation, e.g. aes256-sha256-modp2048. '
                     'Leave empty for the default; change only if the FortiGate needs something else.')
ESP_PROPOSAL_HINT = ('Phase 2 algorithms in strongSwan notation, e.g. aes256-sha256-modp2048 when the '
                     'FortiGate uses PFS with DH group 14. Leave empty for the default.')
_PROPOSAL_RE = re.compile(r'[a-z0-9_-]{1,200}')


def clean_proposal(text: str, what: str) -> str:
    """An encryption proposal as typed -> its tunnel.json form ('' = the default).
    Raises ValueError with a message for the form."""
    value = (text or '').strip().lower()
    if value and (not _PROPOSAL_RE.fullmatch(value) or value.startswith('-')):
        raise ValueError(f'The {what} may contain only a-z, 0-9, - and _, '
                         f'e.g. aes256-sha256-modp2048. Leave it empty for the default.')
    return value


def proposal_field(value: str, hint: str) -> QLineEdit:
    e = _field(value)
    e.setPlaceholderText(PROPOSAL_PLACEHOLDER)
    e.setToolTip(hint)
    return e


class _Base(QDialog):
    """Dialog with an icon + title header and a button row."""

    def __init__(self, parent, window_title: str, icon_name: str, heading: str, text: str = ''):
        super().__init__(parent)
        self.setWindowTitle(window_title)
        self.setMinimumWidth(440)
        self.lay = QVBoxLayout(self)
        self.lay.setContentsMargins(26, 24, 26, 22)
        self.lay.setSpacing(14)
        head = QHBoxLayout()
        head.setSpacing(14)
        ic = QLabel()
        ic.setFixedSize(44, 44)
        ic.setAlignment(Qt.AlignCenter)
        ic.setStyleSheet('background:%s;border-radius:12px;' % T['accent_soft'])
        ic.setPixmap(theme.pixmap(icon_name, T['accent_text'], 22))
        head.addWidget(ic, 0, Qt.AlignTop)
        col = QVBoxLayout()
        col.setSpacing(4)
        h = QLabel(heading)
        h.setObjectName('cardtitle')
        h.setWordWrap(True)
        h.setTextFormat(Qt.PlainText)
        col.addWidget(h)
        # Text may come from the VPN server: always plain text.
        self.text = QLabel(text)
        self.text.setObjectName('muted')
        self.text.setWordWrap(True)
        self.text.setTextFormat(Qt.PlainText)
        self.text.setVisible(bool(text))
        col.addWidget(self.text)
        col.addStretch(1)
        head.addLayout(col, 1)
        self.lay.addLayout(head)
        self.form = QGridLayout()
        self.form.setHorizontalSpacing(14)
        self.form.setVerticalSpacing(10)
        self.form.setColumnStretch(1, 1)
        self.lay.addLayout(self.form)

    def add_field(self, label: str, widget):
        r = self.form.rowCount()
        lbl = QLabel(label)
        lbl.setObjectName('muted')
        self.form.addWidget(lbl, r, 0)
        self.form.addWidget(widget, r, 1)

    def add_buttons(self, ok_text: str = 'OK', cancel_text: str = 'Cancel'):
        row = QHBoxLayout()
        row.addStretch(1)
        cancel = button(cancel_text, 'plain')
        cancel.clicked.connect(self.reject)
        ok = button(ok_text, 'primary')
        ok.setDefault(True)
        ok.clicked.connect(self.accept)
        row.addWidget(cancel)
        row.addWidget(ok)
        self.lay.addSpacing(4)
        self.lay.addLayout(row)
        self.ok_button = ok
        self.reserve_room()

    def reserve_room(self):
        """Make the window at least as large as its content needs. The minimum width set
        above would hide the layout's own (long values, wide option rows), and a window does
        not grow for wrapped text by itself, so without this labels are cut off."""
        self.ensurePolished()                 # style sheet paddings and fonts count
        self.lay.activate()
        self.setMinimumWidth(max(440, self.lay.minimumSize().width()))
        h = self.lay.totalHeightForWidth(self.minimumWidth())
        if h > 0:
            self.setMinimumHeight(h)


def _field(text: str = '', password: bool = False) -> QLineEdit:
    e = QLineEdit(text)
    e.setObjectName('field')
    if password:
        e.setEchoMode(QLineEdit.Password)
    return e


class CredentialsDialog(_Base):
    """Asks for username/password, private-key passphrase or challenge answers."""

    def __init__(self, profile: Profile, req: PasswordRequest, retry: bool = False, parent=None):
        if req.crv1_state is not None:
            icon_name, heading = 'key', 'Additional verification'
            text = req.crv1_text or 'The server requires an additional response.'
        elif req.kind == 'Private Key':
            icon_name, heading = 'key', 'Private key passphrase'
            text = f'Enter the passphrase for the private key of “{profile.name}”.'
        elif req.kind == 'HTTP Proxy':
            icon_name, heading = 'server', 'Proxy sign-in'
            text = 'The HTTP proxy requires authentication.'
        else:
            icon_name, heading = 'lock', f'Sign in to {profile.name}'
            text = 'Enter your VPN username and password.'
        super().__init__(parent, profile.name, icon_name, heading, text)
        self.req = req
        self.superseded = False     # set when a newer request replaced this dialog

        if retry and req.crv1_state is None:
            bar = QLabel('Authentication failed – please try again.')
            bar.setStyleSheet('background:%s;color:%s;border-radius:10px;padding:8px 12px;font-weight:600;'
                              % (T['danger_soft'], T['danger']))
            self.lay.insertWidget(1, bar)

        saved = profile.username if (profile.remember_username and req.kind == 'Auth') else ''
        self.user = _field(saved)
        self.password = _field(password=True)
        self.response = _field()
        self.remember = SwitchRow('Remember username')
        self.remember.setChecked(profile.remember_username)

        if req.crv1_state is not None:
            if not req.crv1_echo:
                self.response.setEchoMode(QLineEdit.Password)
            self.add_field('Response', self.response)
        else:
            if req.need_username:
                self.add_field('Username', self.user)
            self.add_field('Passphrase' if req.kind == 'Private Key' else 'Password', self.password)
            if req.static_challenge is not None:
                if not req.challenge_echo:
                    self.response.setEchoMode(QLineEdit.Password)
                sc = QLabel(req.static_challenge)
                sc.setTextFormat(Qt.PlainText)
                sc.setWordWrap(True)
                self.form.addWidget(sc, self.form.rowCount(), 0, 1, 2)
                self.add_field('Response', self.response)
        if req.need_username and req.crv1_state is None and req.kind == 'Auth':
            self.lay.addWidget(self.remember)
        self.add_buttons('Connect')

        if req.crv1_state is not None:
            self.response.setFocus()
        elif req.need_username and not self.user.text():
            self.user.setFocus()
        else:
            self.password.setFocus()

    def values(self) -> tuple[str, str, str]:
        return self.user.text(), self.password.text(), self.response.text()


class TextPromptDialog(_Base):
    def __init__(self, title: str, message: str, echo: bool = True, parent=None):
        super().__init__(parent, title, 'key', title, message)
        self.edit = _field(password=not echo)
        self.lay.addWidget(self.edit)
        self.add_buttons('Send')
        self.edit.setFocus()

    def value(self) -> str:
        return self.edit.text()


def _error_bar(text: str = '') -> tuple[QFrame, QLabel]:
    """The red inline error box used by the forms (hidden while empty)."""
    bar = QFrame()
    bar.setObjectName('formerr')
    lay = QHBoxLayout(bar)
    lay.setContentsMargins(14, 10, 14, 10)
    lbl = QLabel(text)
    lbl.setWordWrap(True)
    lbl.setTextFormat(Qt.PlainText)        # may contain text from the VPN server
    lay.addWidget(lbl, 1)
    bar.setVisible(bool(text))
    return bar, lbl


def format_fingerprint(sha256: str) -> str:
    """'4a51…' -> '4A:51:…' in two lines of 16 byte pairs (easy to compare by eye)."""
    h = re.sub(r'[^0-9a-fA-F]', '', sha256 or '').upper()
    pairs = [h[i:i + 2] for i in range(0, len(h), 2)]
    return '\n'.join(':'.join(pairs[i:i + 16]) for i in range(0, len(pairs), 16))


def format_pin(pin: str) -> str:
    """'pin-sha256:<44 base64 characters>' -> two lines, so the key pin fits next to the
    fingerprint. Base64 has no place where a label could wrap it by itself."""
    pin = (pin or '').strip()
    prefix = 'pin-sha256:'
    body = pin[len(prefix):] if pin.startswith(prefix) else pin
    head = prefix if pin.startswith(prefix) else ''
    if len(body) <= 24:
        return head + body
    half = (len(body) + 1) // 2
    return head + body[:half] + '\n' + body[half:]


class ProfileSettingsDialog(_Base):
    """Profile settings. For OpenVPN profiles: name, saved username and DNS. For the
    other kinds (``tunnel`` is the profile's tunnel.json as a dict) also the traffic
    mode and networks, DNS, and forgetting a trusted certificate or saved key."""

    def __init__(self, profile: Profile, dns_available: bool, parent=None, tunnel: dict | None = None,
                 has_psk: bool = False, parse_networks=None):
        super().__init__(parent, f'Settings – {profile.name}', 'sliders', 'Profile settings')
        self.tunnel = tunnel
        self._parse_networks = parse_networks
        ipsec = bool(tunnel) and tunnel.get('kind') == 'fortinet-ipsec'
        self._ipsec = ipsec
        self._remember_username = profile.remember_username
        self.name = _field(profile.name)
        self.add_field('Name', self.name)
        self.username = _field(profile.username)
        self.username.setPlaceholderText('asked when connecting')
        if ipsec:
            # The IPsec client needs the username before it starts: it is part of the profile.
            # Without "Remember username" it is removed after each connect and asked then.
            self.username.setText(tunnel.get('username', ''))
            self.username.setPlaceholderText('' if profile.remember_username else 'asked when connecting')
            self.add_field('Username', self.username)
        else:
            self.add_field('Saved username', self.username)
        self.username_initial = self.username.text()
        self.remember = SwitchRow('Remember username')
        self.remember.setChecked(profile.remember_username or ipsec)
        if tunnel is not None and not ipsec:     # keep it next to the username
            self.form.addWidget(self.remember, self.form.rowCount(), 1)
        path = QLabel(profile.config)
        path.setObjectName('muted')
        path.setTextFormat(Qt.PlainText)
        path.setTextInteractionFlags(Qt.TextSelectableByMouse)
        path.setWordWrap(True)
        self.add_field('Config file', path)
        if not ipsec:
            self.username.setEnabled(profile.remember_username)
            self.remember.toggled.connect(self.username.setEnabled)
            if tunnel is None:
                self.lay.addWidget(self.remember)

        self.traffic = self.networks = self.forget_cert = self.forget_psk = None
        self.ike_proposal = self.esp_proposal = None
        self.group = self.usergroup = self.useragent = self.csd = None
        if tunnel is not None and tunnel.get('kind') == 'cisco':
            self.group = _field(tunnel.get('authgroup', ''))
            self.group.setPlaceholderText('server’s default if empty')
            self.group.setToolTip('The group as the server lists it. Empty: the server’s default group; '
                                  'if it has none that signs in this way, you choose one when connecting.')
            self.add_field('Group', self.group)
            self.usergroup = _field(tunnel.get('usergroup', ''))
            self.usergroup.setPlaceholderText('optional')
            self.usergroup.setToolTip('Only if your address has a path, e.g. vpn.example.com/employees '
                                      '→ employees')
            self.add_field('Group URL path', self.usergroup)
            self.useragent = _field(tunnel.get('useragent', ''))
            self.useragent.setPlaceholderText('optional')
            self.useragent.setToolTip('Advanced: only if the server refuses openconnect.')
            self.add_field('User agent', self.useragent)
        self.error_bar = self.error_text = None
        if tunnel is None:
            hint = ('Routes all name lookups through the VPN while connected.' if dns_available else
                    'No DNS helper found. Install “openvpn-systemd-resolved” or “resolvconf”.')
            self.dns = SwitchRow('Use the VPN’s DNS servers', hint)
            self.dns.setChecked(profile.apply_dns and dns_available)
            self.dns.setEnabled(dns_available)
            self.lay.addWidget(self.dns)
        else:
            routing = tunnel.get('routing') or {}
            options = [o for o in TRAFFIC_OPTIONS if not (ipsec and o[0] == 'server')]
            self.traffic = Segmented(options, routing.get('mode') or 'split')
            self.add_field('Traffic', self.traffic)
            self._nets_box = QWidget()
            nl = QVBoxLayout(self._nets_box)
            nl.setContentsMargins(0, 0, 0, 0)
            nl.setSpacing(4)
            self.networks = NetworksEdit()
            self.networks.setText('\n'.join(routing.get('networks') or []))
            hint = QLabel(TRAFFIC_HINT)
            hint.setObjectName('muted')
            hint.setWordWrap(True)
            nl.addWidget(self.networks)
            nl.addWidget(hint)
            r = self.form.rowCount()
            self._net_label = QLabel('Networks')
            self._net_label.setObjectName('muted')
            self._net_label.setContentsMargins(0, 8, 0, 0)
            self.form.addWidget(self._net_label, r, 0, Qt.AlignTop)
            self.form.addWidget(self._nets_box, r, 1)
            self.traffic.changed.connect(self._traffic_changed)
            self._traffic_changed(self.traffic.value())
            self._stored_networks = list(routing.get('networks') or [])
            if ipsec:
                sec = tunnel.get('ipsec') or {}
                self.ike_proposal = proposal_field(sec.get('ike_proposal', ''), IKE_PROPOSAL_HINT)
                self.add_field(IKE_PROPOSAL_LABEL, self.ike_proposal)
                self.esp_proposal = proposal_field(sec.get('esp_proposal', ''), ESP_PROPOSAL_HINT)
                self.add_field(ESP_PROPOSAL_LABEL, self.esp_proposal)
            if ipsec:
                self.dns = SwitchRow('Use the VPN’s DNS servers', IPSEC_DNS_NOTE)
                self.dns.setChecked(False)
                self.dns.setEnabled(False)
            else:
                self.dns = SwitchRow('Use the VPN’s DNS servers',
                                     'Names in the VPN’s domains are looked up through the VPN.')
                self.dns.setChecked(bool(tunnel.get('dns', True)))
            self.lay.addWidget(self.dns)
            if self.group is not None and tunnel.get('auth') != 'saml':
                self.csd = SwitchRow('Send HostScan report',
                                     'Only if the server requires a HostScan (posture) check. '
                                     'openconnect’s csd-post.sh sends a generic report, to port 443 '
                                     'only.')
                self.csd.setChecked(bool(tunnel.get('csd')))
                self.lay.addWidget(self.csd)
            if tunnel.get('servercert') or tunnel.get('trusted_cert'):
                self.forget_cert = SwitchRow('Forget the trusted server certificate',
                                             'You are asked to check the certificate again on the next connect.')
                self.lay.addWidget(self.forget_cert)
            if has_psk:
                self.forget_psk = SwitchRow('Forget the saved pre-shared key',
                                            'You are asked for it on the next connect.')
                self.lay.addWidget(self.forget_psk)
            self.error_bar, self.error_text = _error_bar()
            self.lay.addWidget(self.error_bar)
        self._cisco_initial = self._cisco_now()
        self.add_buttons('Save')

    def _traffic_changed(self, mode: str):
        split = mode == 'split'
        self._nets_box.setVisible(split)
        self._net_label.setVisible(split)

    def network_list(self) -> list[str]:
        """The networks as typed, parsed. With “Only these networks” a bad entry raises
        ValueError naming it; in the other modes the box is hidden and not used, so text
        that does not parse keeps the networks stored before."""
        text = self.networks.text() if self.networks else ''
        try:
            if self._parse_networks is None:
                return [x for x in re.split(r'[\s,]+', text) if x]
            return self._parse_networks(text)
        except ValueError:
            if self.traffic is not None and self.traffic.value() == 'split':
                raise
            return list(getattr(self, '_stored_networks', []))

    def proposals(self) -> tuple[str, str]:
        """IPsec (IKE, ESP) proposals as tunnel.json values ('' = default); ValueError if invalid."""
        if self.ike_proposal is None:
            return '', ''
        return (clean_proposal(self.ike_proposal.text(), 'IKE proposal'),
                clean_proposal(self.esp_proposal.text(), 'ESP proposal'))

    def _cisco_now(self) -> dict:
        if getattr(self, 'group', None) is None:
            return {}
        out = {'authgroup': self.group.text().strip(), 'usergroup': self.usergroup.text().strip().strip('/'),
               'useragent': self.useragent.text().strip()}
        if self.csd is not None:
            out['csd'] = self.csd.isChecked()
        return out

    def cisco_values(self) -> dict:
        """The Cisco settings changed in this dialog, as tunnel.json values ({} for the
        other kinds)."""
        out = self._cisco_now()
        # Only what the user changed here: a connection may have saved a value (e.g. the
        # group chosen while signing in) while the dialog was open.
        return {k: v for k, v in out.items() if v != self._cisco_initial.get(k)}

    def username_changed(self) -> bool:
        return self.username.text().strip() != self.username_initial.strip()

    def accept(self):
        if self.tunnel is not None:
            try:
                nets = self.network_list()
                if self.traffic.value() == 'split' and not nets:
                    raise ValueError('Enter at least one network for “Only these networks”, '
                                     'e.g. 10.20.0.0/16.')
                # Without "Remember username" the sign-in form asks for it: may be empty.
                if self._ipsec and self._remember_username and not self.username.text().strip():
                    raise ValueError('Enter the username for this IPsec VPN.')
                self.proposals()
            except ValueError as e:
                self.error_text.setText(str(e))
                self.error_bar.show()
                return
        super().accept()


class AuthFormDialog(_Base):
    """A sign-in form for the non-OpenVPN kinds (tunnel.AuthForm): any number of
    text, password and choice fields. Texts come from the VPN server: plain text."""

    def __init__(self, profile: Profile, form, parent=None):
        heading = form.title or f'Sign in to {profile.name}'
        icon_name = 'lock' if any(f.kind == 'password' for f in form.fields) else 'key'
        super().__init__(parent, profile.name, icon_name, heading, form.message or '')
        self.form_spec = form
        self.superseded = False     # set when a newer request replaced this dialog
        if form.error:
            bar, _ = _error_bar(form.error)
            self.lay.insertWidget(1, bar)
        self._inputs: dict[str, object] = {}
        self._remember_fields: dict[str, SwitchRow] = {}
        self.remember = None
        user_field = None
        for f in form.fields:
            if f.kind == 'select':
                w = QComboBox()
                w.setObjectName('field')
                w.setView(QListView())
                for opt in f.options or []:
                    value, label = (opt[0], opt[1]) if isinstance(opt, (tuple, list)) else (opt, opt)
                    w.addItem(str(label), str(value))
                i = w.findData(f.value)
                if i >= 0:
                    w.setCurrentIndex(i)
            else:
                value = f.value
                if (not value and f.kind == 'text' and f.name.lower() in USERNAME_FIELDS
                        and form.remember_username and profile.remember_username):
                    value = profile.username
                w = _field(value, password=f.kind == 'password')
                if f.kind == 'text' and f.name.lower() in USERNAME_FIELDS and user_field is None:
                    user_field = f.name
            self.add_field(f.label or f.name, w)
            self._inputs[f.name] = w
            if f.remember and f.kind != 'select' and f.name.lower() not in USERNAME_FIELDS:
                sw = SwitchRow(f'Remember {(f.label or f.name).rstrip(":").lower()}')
                sw.setChecked(True)
                self.form.addWidget(sw, self.form.rowCount(), 1)
                self._remember_fields[f.name] = sw
        self.username_field = user_field
        if user_field and form.remember_username:
            self.remember = SwitchRow('Remember username')
            self.remember.setChecked(profile.remember_username)
            self.lay.addWidget(self.remember)
        self.add_buttons(form.submit or 'Connect')
        first_empty = next((w for w in self._inputs.values()
                            if isinstance(w, QLineEdit) and not w.text()), None)
        (first_empty or next(iter(self._inputs.values()), self.ok_button)).setFocus()

    def values(self) -> dict:
        out = {}
        for name, w in self._inputs.items():
            out[name] = w.currentData() if isinstance(w, QComboBox) else w.text()
        return out

    def remembered(self) -> list[str]:
        """Names of fields (other than the username) the user asked to remember."""
        return [n for n, sw in self._remember_fields.items() if sw.isChecked()]


class CertTrustDialog(_Base):
    """Asks whether to trust a gateway certificate that the system does not trust
    (tunnel.CertInfo). Trusting pins exactly this certificate for the profile."""

    def __init__(self, profile: Profile, info, parent=None):
        super().__init__(parent, profile.name, 'alert', 'Check the server’s certificate',
                         f'The certificate of {info.host} is not trusted by this computer.')
        self.info = info
        self.superseded = False     # set when a newer request replaced this dialog
        if info.reason:
            self.add_field('Reason', self._plain(info.reason))
        self.add_field('Server', self._plain(info.host))
        if info.sha256:
            fp = self._plain(format_fingerprint(info.sha256))
            fp.setObjectName('mono')
            self.add_field('SHA-256', fp)
        if info.pin:
            pin = self._plain(format_pin(info.pin))
            pin.setObjectName('mono')
            self.add_field('Key pin', pin)
        warn = QLabel('Only continue if you expected this, for example because the VPN uses its own '
                      'certificate and your administrator gave you this fingerprint. Otherwise someone may '
                      'be intercepting the connection. Lintun remembers this certificate for this profile '
                      'and warns you if it changes.')
        warn.setWordWrap(True)
        warn.setStyleSheet('background:%s;color:%s;border-radius:10px;padding:8px 12px;'
                           % (T['warn_soft'], T['warn']))
        self.lay.addWidget(warn)
        self.add_buttons('Trust and connect')
        # Trusting must be a deliberate choice, never what Enter does.
        self.ok_button.setDefault(False)
        self.ok_button.setAutoDefault(False)

    @staticmethod
    def _plain(text: str) -> QLabel:
        lbl = QLabel(text)
        lbl.setTextFormat(Qt.PlainText)
        lbl.setWordWrap(True)
        lbl.setTextInteractionFlags(Qt.TextSelectableByMouse)
        return lbl


class LicenseDialog(QDialog):
    """Shows a licence text."""

    def __init__(self, title: str, text: str, parent=None):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.resize(760, 600)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(22, 20, 22, 18)
        lay.setSpacing(14)
        h = QLabel(title)
        h.setObjectName('cardtitle')
        h.setTextFormat(Qt.PlainText)
        lay.addWidget(h)
        view = QPlainTextEdit()
        view.setObjectName('log')
        view.setReadOnly(True)
        view.setPlainText(text)
        lay.addWidget(view, 1)
        row = QHBoxLayout()
        row.addStretch(1)
        close = button('Close', 'primary')
        close.setDefault(True)
        close.clicked.connect(self.accept)
        row.addWidget(close)
        lay.addLayout(row)
