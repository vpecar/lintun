"""Reusable widgets in the app's style."""

from __future__ import annotations

import os

from PySide6.QtCore import (Property, QEasingCurve, QPropertyAnimation, QRectF, QSize, Qt, QTimer,
                            Signal)
from PySide6.QtGui import QColor, QPainter, QPen, QRadialGradient
from PySide6.QtWidgets import (QAbstractButton, QDialog, QFileDialog, QFrame, QGridLayout, QHBoxLayout, QLabel,
                               QLineEdit, QPlainTextEdit, QPushButton, QSizePolicy, QVBoxLayout, QWidget)

from . import theme
from .theme import T


class Switch(QAbstractButton):
    """An animated on/off slider."""

    def __init__(self, parent=None, on_colour='accent'):
        super().__init__(parent)
        self.on_colour = on_colour
        self.setCheckable(True)
        self.setCursor(Qt.PointingHandCursor)
        self.setFixedSize(44, 24)
        self._pos = 0.0
        self._anim = QPropertyAnimation(self, b'knob', self)
        self._anim.setDuration(140)
        self._anim.setEasingCurve(QEasingCurve.OutCubic)
        self.toggled.connect(self._animate)

    def _animate(self, on):
        self._anim.stop()
        self._anim.setEndValue(1.0 if on else 0.0)
        self._anim.start()

    def _get_knob(self):
        return self._pos

    def _set_knob(self, v):
        self._pos = v
        self.update()

    knob = Property(float, _get_knob, _set_knob)

    def setChecked(self, on):
        super().setChecked(on)
        self._anim.stop()
        self._pos = 1.0 if on else 0.0
        self.update()

    def sizeHint(self):
        return QSize(44, 24)

    def paintEvent(self, _e):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        p.setPen(Qt.NoPen)
        on, off = QColor(T[self.on_colour]), QColor(T['border'])
        k = self._pos
        p.setBrush(QColor(int(off.red() + (on.red() - off.red()) * k),
                          int(off.green() + (on.green() - off.green()) * k),
                          int(off.blue() + (on.blue() - off.blue()) * k)))
        if not self.isEnabled():
            p.setOpacity(0.5)
        p.drawRoundedRect(QRectF(0, 0, self.width(), self.height()), 12, 12)
        p.setBrush(QColor('#ffffff'))
        p.drawEllipse(QRectF(3 + (self.width() - 24) * k, 3, 18, 18))


class SwitchRow(QWidget):
    """A label (with optional hint underneath) and a switch on the right."""
    toggled = Signal(bool)

    def __init__(self, text, hint='', on_colour='accent'):
        super().__init__()
        lay = QHBoxLayout(self)
        lay.setContentsMargins(0, 2, 0, 2)
        lay.setSpacing(12)
        col = QVBoxLayout()
        col.setSpacing(2)
        self.label = QLabel(text)
        self.label.setObjectName('switchlbl')
        col.addWidget(self.label)
        if hint:
            h = QLabel(hint)
            h.setObjectName('muted')
            h.setWordWrap(True)
            col.addWidget(h)
        lay.addLayout(col, 1)
        self.switch = Switch(on_colour=on_colour)
        lay.addWidget(self.switch, 0, Qt.AlignVCenter)
        self.switch.toggled.connect(self.toggled.emit)
        self.label.setCursor(Qt.PointingHandCursor)
        self.label.mousePressEvent = lambda _e: self.switch.isEnabled() and self.switch.toggle()

    def isChecked(self):
        return self.switch.isChecked()

    def setChecked(self, on):
        self.switch.blockSignals(True)
        self.switch.setChecked(on)
        self.switch.blockSignals(False)

    def setEnabled(self, on):
        super().setEnabled(on)
        self.switch.setEnabled(on)


def card(title: str = ''):
    """A rounded card; returns (frame, vertical layout)."""
    f = QFrame()
    f.setObjectName('card')
    lay = QVBoxLayout(f)
    lay.setContentsMargins(22, 18, 22, 20)
    lay.setSpacing(12)
    if title:
        h = QLabel(title)
        h.setObjectName('cardtitle')
        lay.addWidget(h)
    return f, lay


def button(text: str, kind: str = 'ghost', icon_name: str | None = None, icon_key: str | None = None):
    b = QPushButton(text)
    b.setObjectName(kind)
    b.setCursor(Qt.PointingHandCursor)
    b._icon_name = icon_name
    b._icon_key = icon_key
    restyle_button(b)
    return b


def restyle_button(b: QPushButton):
    name = getattr(b, '_icon_name', None)
    if not name:
        return
    key = b._icon_key or {'primary': None, 'connect': None, 'disconnect': None,
                          'ghost': 'accent_text', 'dangerghost': 'danger'}.get(b.objectName(), 'text')
    colour = '#ffffff' if key is None else T[key]
    b.setIcon(theme.icon(name, colour, 18))
    b.setIconSize(QSize(18, 18))


class StatTile(QFrame):
    """Small tile: icon + caption on top, value underneath."""

    def __init__(self, icon_name: str, caption: str):
        super().__init__()
        self.setObjectName('tile')
        self._icon_name = icon_name
        lay = QVBoxLayout(self)
        lay.setContentsMargins(14, 12, 14, 12)
        lay.setSpacing(4)
        top = QHBoxLayout()
        top.setSpacing(6)
        self.ic = QLabel()
        self.ic.setFixedSize(14, 14)
        cap = QLabel(caption.upper())
        cap.setObjectName('tilecap')
        top.addWidget(self.ic)
        top.addWidget(cap, 1)
        lay.addLayout(top)
        self.value = QLabel('–')
        self.value.setObjectName('tileval')
        self.value.setTextFormat(Qt.PlainText)
        self.value.setWordWrap(True)
        self.value.setTextInteractionFlags(Qt.TextSelectableByMouse)
        lay.addWidget(self.value)
        lay.addStretch(1)
        self.restyle()

    def set(self, text: str, tooltip: str = ''):
        text = text or '–'
        # allow long (IPv6) addresses to wrap inside the tile
        self.value.setText(text.replace(':', ':\u200b'))
        self.value.setToolTip(tooltip or (text if text != '–' else ''))

    def restyle(self):
        self.ic.setPixmap(theme.pixmap(self._icon_name, T['muted'], 14))


class StatusOrb(QWidget):
    """Large round status indicator with a shield; glows when connected and
    pulses while connecting."""

    def __init__(self, size=132):
        super().__init__()
        self.setFixedSize(size, size)
        self.state = 'disconnected'
        self._phase = 0.0
        self._timer = QTimer(self)
        self._timer.setInterval(40)
        self._timer.timeout.connect(self._tick)

    def set_state(self, state: str):
        self.state = state
        busy = state not in ('connected', 'disconnected')
        if busy and not self._timer.isActive():
            self._timer.start()
        elif not busy:
            self._timer.stop()
            self._phase = 0.0
        self.update()

    def _tick(self):
        self._phase = (self._phase + 0.04) % 1.0
        self.update()

    def paintEvent(self, _e):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        w = self.width()
        c = QColor(theme.state_colour(self.state))
        centre = w / 2
        # outer glow
        glow = QRadialGradient(centre, centre, centre)
        g0 = QColor(c)
        g0.setAlpha(90 if self.state == 'connected' else 40)
        g1 = QColor(c)
        g1.setAlpha(0)
        glow.setColorAt(0.55, g0)
        glow.setColorAt(1.0, g1)
        p.setPen(Qt.NoPen)
        p.setBrush(glow)
        p.drawEllipse(QRectF(0, 0, w, w))
        # pulsing ring while busy
        if self.state not in ('connected', 'disconnected'):
            r = w * (0.30 + 0.20 * self._phase)
            ring = QColor(c)
            ring.setAlphaF(max(0.0, 0.8 * (1 - self._phase)))
            p.setPen(QPen(ring, 3))
            p.setBrush(Qt.NoBrush)
            p.drawEllipse(QRectF(centre - r, centre - r, 2 * r, 2 * r))
        # disc
        d = w * 0.58
        soft = QColor(T['card'])
        p.setPen(QPen(c, 3))
        p.setBrush(soft)
        p.drawEllipse(QRectF(centre - d / 2, centre - d / 2, d, d))
        # icon
        name = {'connected': 'shield_check', 'disconnected': 'shield_off'}.get(self.state, 'shield_dots')
        s = int(d * 0.48)
        pm = theme.pixmap(name, c.name(), s, stroke=2.0)
        p.drawPixmap(int(centre - s / 2), int(centre - s / 2), pm)


class ElideLabel(QLabel):
    """Single-line plain-text label that ends with '…' when there is not enough room
    (the full text is available as a tooltip)."""

    def __init__(self, text: str = ''):
        super().__init__()
        self._full = ''
        self.setTextFormat(Qt.PlainText)
        self.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
        self.setText(text)

    def setText(self, text: str):
        self._full = text or ''
        super().setText(self._full)
        self._elide()

    def full_text(self) -> str:
        return self._full

    def resizeEvent(self, e):
        super().resizeEvent(e)
        self._elide()

    def _elide(self):
        w = self.width() - self.contentsMargins().left() - self.contentsMargins().right()
        shown = self.fontMetrics().elidedText(self._full, Qt.ElideRight, max(10, w))
        if shown != self.text():
            QLabel.setText(self, shown)
        self.setToolTip(self._full if shown != self._full else '')


class Dot(QWidget):
    def __init__(self, size=10):
        super().__init__()
        self.setFixedSize(size, size)
        self.colour = T['idle']

    def set_colour(self, c: str):
        self.colour = c
        self.update()

    def paintEvent(self, _e):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        p.setPen(Qt.NoPen)
        p.setBrush(QColor(self.colour))
        p.drawEllipse(QRectF(0, 0, self.width(), self.height()))


class ProfileRow(QWidget):
    """Row inside the profile list: status dot, name, VPN type (optional) and state."""

    def __init__(self, name: str, kind_label: str = ''):
        super().__init__()
        lay = QHBoxLayout(self)
        lay.setContentsMargins(12, 9, 20, 9)     # room for the list's scrollbar
        lay.setSpacing(10)
        self.dot = Dot(10)
        lay.addWidget(self.dot, 0, Qt.AlignVCenter)
        col = QVBoxLayout()
        col.setSpacing(1)
        self.setToolTip(f'{name}\n{kind_label}' if kind_label else name)
        self.name = ElideLabel(name)
        self.name.setObjectName('rowname')
        col.addWidget(self.name)
        self.kind = None
        if kind_label:
            self.kind = ElideLabel(kind_label)
            self.kind.setObjectName('muted')
            self.kind.setStyleSheet('font-size:11px;')
            col.addWidget(self.kind)
        self.sub = ElideLabel('Disconnected')
        self.sub.setObjectName('rowsub')
        col.addWidget(self.sub)
        lay.addLayout(col, 1)

    def set_state(self, state: str, text: str):
        self.dot.set_colour(theme.state_colour(state))
        self.sub.setText(text)


class Toast(QLabel):
    """A short message that fades away by itself."""

    def __init__(self, parent):
        super().__init__(parent)
        self.hide()
        self.setAlignment(Qt.AlignCenter)
        self._t = QTimer(self)
        self._t.setSingleShot(True)
        self._t.timeout.connect(self._next)
        self._queue: list[tuple[str, str, int]] = []

    COLOURS = {'info': ('accent_soft', 'accent_text'), 'ok': ('ok_soft', 'ok'),
               'error': ('danger_soft', 'danger')}

    def show_text(self, text: str, kind: str = 'info', ms: int = 3500):
        """Show a message. If one is already showing (e.g. two VPNs fail at once),
        it is cut short and the new one follows, so none is lost."""
        if self.isVisible() and self._t.isActive():
            if text == self.text() or any(q[0] == text for q in self._queue):
                return
            self._queue.append((text, kind, ms))
            del self._queue[:-4]
            self._t.start(min(self._t.remainingTime(), 1500))
            return
        self._show(text, kind, ms)

    def _next(self):
        if self._queue:
            self._show(*self._queue.pop(0))
        else:
            self.hide()

    def _show(self, text: str, kind: str, ms: int):
        self.kind = kind
        self.setTextFormat(Qt.PlainText)
        self.setWordWrap(True)
        self.setText(text)
        self.restyle()
        self.raise_()
        self.show()
        self._t.start(ms)

    def restyle(self):
        bg, fg = self.COLOURS.get(getattr(self, 'kind', 'info'), self.COLOURS['info'])
        self.setStyleSheet('QLabel{background:%s;color:%s;border-radius:10px;padding:8px 16px;'
                           'font-weight:600;}' % (T[bg], T[fg]))
        par = self.parentWidget()
        self.setMaximumWidth(max(200, par.width() - 120))
        self.adjustSize()
        self.move((par.width() - self.width()) // 2, par.height() - self.height() - 24)


class MessageDialog(QDialog):
    """Styled replacement for QMessageBox. Server-provided text is shown as plain text."""

    def __init__(self, parent, title: str, text: str, detail: str = '', icon_name: str = 'info',
                 icon_key: str = 'accent', buttons=(('OK', 'primary', True),)):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setMinimumWidth(420)
        self.choice = None
        lay = QVBoxLayout(self)
        lay.setContentsMargins(24, 22, 24, 20)
        lay.setSpacing(14)
        top = QHBoxLayout()
        top.setSpacing(14)
        ic = QLabel()
        ic.setPixmap(theme.pixmap(icon_name, T[icon_key], 30))
        ic.setFixedSize(34, 34)
        top.addWidget(ic, 0, Qt.AlignTop)
        col = QVBoxLayout()
        col.setSpacing(6)
        head = QLabel(text)
        head.setObjectName('cardtitle')
        head.setWordWrap(True)
        head.setTextFormat(Qt.PlainText)
        col.addWidget(head)
        if detail:
            d = QLabel(detail)
            d.setObjectName('muted')
            d.setWordWrap(True)
            d.setTextFormat(Qt.PlainText)
            d.setTextInteractionFlags(Qt.TextSelectableByMouse)
            col.addWidget(d)
        col.addStretch(1)
        top.addLayout(col, 1)
        lay.addLayout(top)
        row = QHBoxLayout()
        row.addStretch(1)
        for label, kind, default in buttons:
            b = button(label.replace('&', '&&'), kind)
            b.clicked.connect(lambda _=False, l=label: self._pick(l))
            if default:
                b.setDefault(True)
                b.setFocus()
            row.addWidget(b)
        lay.addLayout(row)

    def _pick(self, label):
        self.choice = label
        self.accept()


def ask(parent, title, text, detail='', yes='OK', no='Cancel', danger=False) -> bool:
    dlg = MessageDialog(parent, title, text, detail, icon_name='alert' if danger else 'info',
                        icon_key='danger' if danger else 'accent',
                        buttons=((no, 'plain', False), (yes, 'disconnect' if danger else 'primary', True)))
    if danger:
        for b in dlg.findChildren(QPushButton):
            if b.objectName() == 'disconnect':
                b.setStyleSheet('border-radius:12px;padding:10px 20px;font-size:14px;')
    return dlg.exec() == QDialog.Accepted and dlg.choice == yes


def inform(parent, title, text, detail='', error=False):
    dlg = MessageDialog(parent, title, text, detail, icon_name='alert' if error else 'info',
                        icon_key='danger' if error else 'accent')
    return dlg


def grid() -> QGridLayout:
    g = QGridLayout()
    g.setHorizontalSpacing(12)
    g.setVerticalSpacing(12)
    return g


class Segmented(QWidget):
    """A row of mutually exclusive buttons: pills (``seg``) or underlined tabs (``tab``).

    Options are (key, text) or (key, text, icon name)."""
    changed = Signal(str)

    def __init__(self, options: list[tuple], value: str | None = None, kind: str = 'seg'):
        super().__init__()
        self._kind = kind
        lay = QHBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(6 if kind == 'seg' else 2)
        self._buttons: dict[str, QPushButton] = {}
        for key, text, *ic in options:
            b = QPushButton((' ' + text) if ic else text)
            b._seg_icon = ic[0] if ic else None
            b.setIconSize(QSize(17, 17))
            b.setCursor(Qt.PointingHandCursor)
            b.clicked.connect(lambda _=False, k=key: self.set_value(k, emit=True))
            lay.addWidget(b)
            self._buttons[key] = b
        lay.addStretch(1)
        self._value = ''
        self.set_value(value or options[0][0])

    def value(self) -> str:
        return self._value

    def restyle(self):
        self.set_value(self._value)

    def set_value(self, key: str, emit: bool = False):
        self._value = key
        for k, b in self._buttons.items():
            on = k == key
            b.setObjectName(self._kind + ('on' if on else ''))
            b.style().unpolish(b)
            b.style().polish(b)
            if b._seg_icon:
                b.setIcon(theme.icon(b._seg_icon, T['accent_text'] if on else T['muted'], 17))
        if emit:
            self.changed.emit(key)

    def setEnabled(self, on):
        super().setEnabled(on)
        for b in self._buttons.values():
            b.setEnabled(on)

    def set_option_visible(self, key: str, on: bool):
        """Show or hide one option (the caller keeps the value valid)."""
        self._buttons[key].setVisible(on)


class FileField(QWidget):
    """A path field with a Browse… button."""
    changed = Signal(str)

    def __init__(self, caption: str, placeholder: str = '', filters: str = 'All files (*)'):
        super().__init__()
        self._caption, self._filters = caption, filters
        lay = QHBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(8)
        self.edit = QLineEdit()
        self.edit.setObjectName('field')
        self.edit.setPlaceholderText(placeholder)
        self.edit.setClearButtonEnabled(True)
        self.edit.textChanged.connect(self.changed.emit)
        lay.addWidget(self.edit, 1)
        b = button('Browse…', 'plain', 'folder')
        b.clicked.connect(self._browse)
        lay.addWidget(b)

    def _browse(self):
        start = os.path.dirname(self.path()) if self.path() else os.path.expanduser('~')
        f, _ = QFileDialog.getOpenFileName(self, self._caption, start, self._filters)
        if f:
            self.edit.setText(f)

    def path(self) -> str:
        return self.edit.text().strip()

    def clear(self):
        self.edit.clear()


class NetworksEdit(QPlainTextEdit):
    """A small multi-line box for network ranges (one per line or comma separated),
    styled like the single-line fields."""

    def __init__(self, placeholder: str = '10.20.0.0/16\n192.168.50.0/24', lines: int = 3):
        super().__init__()
        self.setObjectName('netfield')
        self.setPlaceholderText(placeholder)
        self.setTabChangesFocus(True)
        self.setLineWrapMode(QPlainTextEdit.NoWrap)
        fm = self.fontMetrics()
        self.setFixedHeight(fm.lineSpacing() * lines + 30)
        self.restyle()

    def text(self) -> str:
        return self.toPlainText()

    def setText(self, text: str):
        self.setPlainText(text)

    def restyle(self):
        # The global style sheet only covers QLineEdit#field; mirror it here.
        self.setStyleSheet('QPlainTextEdit#netfield{background:%(bg)s;border:1px solid %(border)s;'
                           'border-radius:12px;padding:5px 8px;color:%(text)s;}'
                           'QPlainTextEdit#netfield:focus{border:1px solid %(accent)s;}'
                           'QPlainTextEdit#netfield:disabled{color:%(muted)s;}' % T)
