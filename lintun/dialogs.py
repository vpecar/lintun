"""Dialogs: credentials, challenges and profile settings."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QDialog, QGridLayout, QHBoxLayout, QLabel, QLineEdit, QPlainTextEdit,
                               QVBoxLayout)

from . import theme
from .management import PasswordRequest
from .profiles import Profile
from .theme import T
from .widgets import SwitchRow, button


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


class ProfileSettingsDialog(_Base):
    def __init__(self, profile: Profile, dns_available: bool, parent=None):
        super().__init__(parent, f'Settings – {profile.name}', 'sliders', 'Profile settings')
        self.name = _field(profile.name)
        self.add_field('Name', self.name)
        self.username = _field(profile.username)
        self.username.setPlaceholderText('asked when connecting')
        self.add_field('Saved username', self.username)
        path = QLabel(profile.config)
        path.setObjectName('muted')
        path.setTextFormat(Qt.PlainText)
        path.setTextInteractionFlags(Qt.TextSelectableByMouse)
        path.setWordWrap(True)
        self.add_field('Config file', path)
        self.remember = SwitchRow('Remember username')
        self.remember.setChecked(profile.remember_username)
        self.username.setEnabled(profile.remember_username)
        self.remember.toggled.connect(self.username.setEnabled)
        self.lay.addWidget(self.remember)
        hint = ('Routes all name lookups through the VPN while connected.' if dns_available else
                'No DNS helper found. Install “openvpn-systemd-resolved” or “resolvconf”.')
        self.dns = SwitchRow('Use the VPN’s DNS servers', hint)
        self.dns.setChecked(profile.apply_dns and dns_available)
        self.dns.setEnabled(dns_available)
        self.lay.addWidget(self.dns)
        self.add_buttons('Save')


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
