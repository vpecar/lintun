"""Look and feel: palette, style sheet and line icons.

The palette, card style and widgets follow the Kompare Phone design. Icons are
small inline SVGs drawn in the current colour; most outlines follow Lucide
(https://lucide.dev, ISC licence).
"""

from __future__ import annotations

import os

from PySide6.QtCore import QByteArray, QRectF, Qt
from PySide6.QtGui import QColor, QIcon, QPainter, QPalette, QPixmap
from PySide6.QtSvg import QSvgRenderer
from PySide6.QtWidgets import QGraphicsDropShadowEffect

LIGHT = dict(bg='#f6f5fb', side='#ffffff', card='#ffffff', border='#e4e1ee', text='#1f2328', muted='#6b7280',
             accent='#7c3aed', accent_soft='#f1eaff', accent_text='#5b21b6', accent_hover='#5b21b6', hover='#f3f0fb',
             ok='#16a34a', ok_hover='#15803d', ok_soft='#dcfce7', danger='#dc2626', danger_hover='#b91c1c',
             danger_soft='#fee2e2', warn='#d97706', warn_soft='#fef3c7', key='#f6f5fb', key_hover='#ece8f7',
             idle='#9ca3af', log_bg='#fbfaff', shadow=QColor(60, 40, 120, 38))
DARK = dict(bg='#14131a', side='#1b1a22', card='#1f1e27', border='#2e2c3a', text='#ecebf2', muted='#9a98a8',
            accent='#a78bfa', accent_soft='#2b2540', accent_text='#d6c8ff', accent_hover='#8b5cf6', hover='#262431',
            ok='#22c55e', ok_hover='#16a34a', ok_soft='#123222', danger='#ef4444', danger_hover='#dc2626',
            danger_soft='#3a1717', warn='#f59e0b', warn_soft='#3a2a0c', key='#262431', key_hover='#302d3d',
            idle='#6b6980', log_bg='#18171f', shadow=QColor(0, 0, 0, 120))
T = dict(DARK)


def set_dark(on: bool):
    T.clear()
    T.update(DARK if on else LIGHT)


def is_dark() -> bool:
    return T['bg'] == DARK['bg']


def state_colour(state: str) -> str:
    return {'connected': T['ok'], 'disconnected': T['idle'], 'failed': T['danger']}.get(state, T['warn'])


def apply_palette(app):
    """Give the whole app our colours. On Cinnamon Qt otherwise takes the palette
    from the GTK theme, and every part the style sheet does not reach (dropdown
    pop-ups, native dialogs, menus) would be drawn in the wrong colours."""
    p = QPalette()
    roles = ((QPalette.Window, 'bg'), (QPalette.WindowText, 'text'), (QPalette.Base, 'card'),
             (QPalette.AlternateBase, 'hover'), (QPalette.Text, 'text'), (QPalette.Button, 'card'),
             (QPalette.ButtonText, 'text'), (QPalette.ToolTipBase, 'text'), (QPalette.ToolTipText, 'card'),
             (QPalette.PlaceholderText, 'muted'), (QPalette.Highlight, 'accent_soft'),
             (QPalette.HighlightedText, 'accent_text'), (QPalette.Light, 'border'),
             (QPalette.Midlight, 'border'), (QPalette.Mid, 'border'), (QPalette.Dark, 'bg'),
             (QPalette.Shadow, 'bg'), (QPalette.Link, 'accent'))
    for role, key in roles:
        p.setColor(role, QColor(T[key]))
    for role, key in ((QPalette.WindowText, 'muted'), (QPalette.Text, 'muted'),
                      (QPalette.ButtonText, 'muted')):
        p.setColor(QPalette.Disabled, role, QColor(T[key]))
    app.setPalette(p)


def card_shadow(w, blur=28, dy=6):
    eff = QGraphicsDropShadowEffect(w)
    eff.setBlurRadius(blur)
    eff.setOffset(0, dy)
    eff.setColor(T['shadow'])
    w.setGraphicsEffect(eff)


_SHIELD = 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z'

ICONS = {
    'shield':       '<path d="%s"/>' % _SHIELD,
    'shield_check': '<path d="%s"/><polyline points="9 12 11 14 15 10"/>' % _SHIELD,
    'shield_off':   '<path d="M19.7 14a6.9 6.9 0 0 0 .3-2V5l-8-3-3.2 1.2"/><path d="M4.7 4.7L4 5v7c0 6 8 10 8 10'
                    'a20.3 20.3 0 0 0 5.62-4.38"/><line x1="2" y1="2" x2="22" y2="22"/>',
    'shield_dots':  '<path d="%s"/><circle cx="8.5" cy="12" r=".9"/><circle cx="12" cy="12" r=".9"/>'
                    '<circle cx="15.5" cy="12" r=".9"/>' % _SHIELD,
    'plus':         '<line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/>',
    'upload':       '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/>'
                    '<line x1="12" y1="3" x2="12" y2="15"/>',
    'trash':        '<polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/>'
                    '<path d="M10 11v6"/><path d="M14 11v6"/><path d="M9 6V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2"/>',
    'edit':         '<path d="M12 20h9"/><path d="M16.5 3.5a2.12 2.12 0 0 1 3 3L7 19l-4 1 1-4z"/>',
    'sliders':      '<line x1="4" y1="21" x2="4" y2="14"/><line x1="4" y1="10" x2="4" y2="3"/>'
                    '<line x1="12" y1="21" x2="12" y2="12"/><line x1="12" y1="8" x2="12" y2="3"/>'
                    '<line x1="20" y1="21" x2="20" y2="16"/><line x1="20" y1="12" x2="20" y2="3"/>'
                    '<line x1="1" y1="14" x2="7" y2="14"/><line x1="9" y1="8" x2="15" y2="8"/>'
                    '<line x1="17" y1="16" x2="23" y2="16"/>',
    'cog':          '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83'
                    ' 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65'
                    ' 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06A1.65 1.65 0 0 0 4.68'
                    ' 15a1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82'
                    'l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06A1.65 1.65 0 0 0 9 4.68a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4'
                    ' 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06A1.65'
                    ' 1.65 0 0 0 19.4 9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/>',
    'log':          '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/>'
                    '<polyline points="14 2 14 8 20 8"/><line x1="8" y1="13" x2="16" y2="13"/>'
                    '<line x1="8" y1="17" x2="14" y2="17"/>',
    'list':         '<rect x="3" y="4" width="18" height="6" rx="2"/><rect x="3" y="14" width="18" height="6" rx="2"/>'
                    '<line x1="7" y1="7" x2="7.01" y2="7"/><line x1="7" y1="17" x2="7.01" y2="17"/>',
    'power':        '<path d="M18.36 6.64a9 9 0 1 1-12.73 0"/><line x1="12" y1="2" x2="12" y2="12"/>',
    'down':         '<line x1="12" y1="5" x2="12" y2="19"/><polyline points="19 12 12 19 5 12"/>',
    'up':           '<line x1="12" y1="19" x2="12" y2="5"/><polyline points="5 12 12 5 19 12"/>',
    'clock':        '<circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/>',
    'globe':        '<circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/>'
                    '<path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/>',
    'server':       '<rect x="2" y="2" width="20" height="8" rx="2"/><rect x="2" y="14" width="20" height="8" rx="2"/>'
                    '<line x1="6" y1="6" x2="6.01" y2="6"/><line x1="6" y1="18" x2="6.01" y2="18"/>',
    'copy':         '<rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9'
                    'a2 2 0 0 1 2 2v1"/>',
    'eraser':       '<path d="M20 20H7L3 16a1 1 0 0 1 0-1.4l10-10a1 1 0 0 1 1.4 0l6 6a1 1 0 0 1 0 1.4L13 19"/>'
                    '<line x1="9" y1="9" x2="15" y2="15"/>',
    'info':         '<circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/>'
                    '<line x1="12" y1="8" x2="12.01" y2="8"/>',
    'moon':         '<path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/>',
    'lock':         '<rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>',
    'key':          '<circle cx="7.5" cy="15.5" r="5.5"/><path d="M21 2l-9.6 9.6"/><path d="M15.5 7.5l3 3L22 7l-3-3"/>',
    'user':         '<circle cx="12" cy="8" r="4"/><path d="M4 21v-1a6 6 0 0 1 6-6h4a6 6 0 0 1 6 6v1"/>',
    'alert':        '<path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/>'
                    '<line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/>',
    'folder':       '<path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/>',
    'x':            '<line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/>',
    'check':        '<polyline points="20 6 9 17 4 12"/>',
    'mail':         '<rect x="2" y="4" width="20" height="16" rx="2"/><polyline points="22 7 12 13 2 7"/>',
    'heart':        '<path d="M20.8 4.6a5.5 5.5 0 0 0-7.8 0L12 5.7l-1-1.1a5.5 5.5 0 0 0-7.8 7.8l1 1.1L12 21l7.8-7.5'
                    ' 1-1.1a5.5 5.5 0 0 0 0-7.8z"/>',
    'clipboard':    '<rect x="8" y="2" width="8" height="4" rx="1"/><path d="M16 4h2a2 2 0 0 1 2 2v14a2 2'
                    ' 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h2"/>',
    'file_plus':    '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8'
                    ' 20 8"/><line x1="12" y1="18" x2="12" y2="12"/><line x1="9" y1="15" x2="15" y2="15"/>',
    'file_text':    '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8'
                    ' 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/>',
    'link':         '<path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/><polyline points="15 3 21 3'
                    ' 21 9"/><line x1="10" y1="14" x2="21" y2="3"/>',
    'web':          '<rect x="2" y="3" width="20" height="14" rx="2"/><line x1="8" y1="21" x2="16" y2="21"/>'
                    '<line x1="12" y1="17" x2="12" y2="21"/>',
}


def svg(name: str, colour: str, stroke: float = 2.0) -> str:
    return ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="%s" '
            'stroke-width="%s" stroke-linecap="round" stroke-linejoin="round">%s</svg>'
            % (colour, stroke, ICONS[name]))


_cache: dict = {}


def pixmap(name: str, colour: str, size: int = 20, dpr: float = 2.0, stroke: float = 2.0) -> QPixmap:
    key = (name, colour, size, dpr, stroke)
    pm = _cache.get(key)
    if pm is None:
        r = QSvgRenderer(QByteArray(svg(name, colour, stroke).encode()))
        pm = QPixmap(int(size * dpr), int(size * dpr))
        pm.fill(Qt.transparent)
        p = QPainter(pm)
        r.render(p, QRectF(0, 0, size * dpr, size * dpr))
        p.end()
        pm.setDevicePixelRatio(dpr)
        _cache[key] = pm
    return pm


def icon(name: str, colour: str, size: int = 20) -> QIcon:
    return QIcon(pixmap(name, colour, size))


APP_SVG = ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">'
           '<defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1">'
           '<stop offset="0" stop-color="#8b5cf6"/><stop offset="1" stop-color="#6d28d9"/></linearGradient></defs>'
           '<rect x="2" y="2" width="60" height="60" rx="16" fill="url(#g)"/>'
           '<g transform="translate(14 13) scale(1.5)" fill="none" stroke="#ffffff" stroke-width="2.2" '
           'stroke-linecap="round" stroke-linejoin="round"><path d="%s"/>'
           '<rect x="8.6" y="10.5" width="6.8" height="5.2" rx="1" fill="#ffffff" stroke="none"/>'
           '<path d="M9.8 10.5V9a2.2 2.2 0 0 1 4.4 0v1.5" stroke-width="1.6"/></g></svg>' % _SHIELD)


def _render_app(s: int, dot: str | None) -> QPixmap:
    pm = QPixmap(s, s)
    pm.fill(Qt.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.Antialiasing)
    QSvgRenderer(QByteArray(APP_SVG.encode())).render(p, QRectF(0, 0, s, s))
    if dot:
        d = s * 0.42
        p.setPen(Qt.NoPen)
        p.setBrush(QColor('#ffffff'))
        p.drawEllipse(QRectF(s - d - 0.5, s - d - 0.5, d, d))
        p.setBrush(QColor(dot))
        inset = max(1.0, s * 0.05)
        p.drawEllipse(QRectF(s - d - 0.5 + inset, s - d - 0.5 + inset, d - 2 * inset, d - 2 * inset))
    p.end()
    return pm


def app_icon(dot: str | None = None) -> QIcon:
    """The app icon; with `dot` a status dot is drawn in the bottom-right corner (tray)."""
    ic = QIcon()
    for s in (16, 22, 24, 32, 48, 64, 128, 256):
        ic.addPixmap(_render_app(s, dot))
    return ic


def save_app_svg(path: str):
    with open(path, 'w') as f:
        f.write(APP_SVG)


def arrow_file(colour: str) -> str:
    """A chevron SVG file for QComboBox::down-arrow (style sheets need a file path).
    Written to our private runtime folder; a planted symlink is replaced, never followed."""
    from .paths import runtime_dir
    try:
        folder = runtime_dir()
    except OSError:
        return ''
    path = os.path.join(str(folder), 'chevron-%s.svg' % colour.lstrip('#'))
    try:
        if os.path.isfile(path) and not os.path.islink(path):
            return path
        tmp = '%s.%d.tmp' % (path, os.getpid())
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'w') as f:
            f.write('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="%s" '
                    'stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round">'
                    '<polyline points="6 9 12 15 18 9"/></svg>' % colour)
        os.replace(tmp, path)
    except OSError:
        return ''
    return path


def qss() -> str:
    T['arrow'] = arrow_file(T['muted'])
    return '''
        QWidget{color:%(text)s;font-size:14px;}
        QWidget#page{background:%(bg)s;}
        QFrame#side{background:%(side)s;border-right:1px solid %(border)s;}
        QLabel#brand{font-size:16px;font-weight:700;}
        QLabel#title{font-size:26px;font-weight:700;}
        QLabel#muted{color:%(muted)s;}
        QLabel#cap{color:%(muted)s;font-size:11px;font-weight:600;letter-spacing:1px;}
        QPushButton#nav,QPushButton#navon{text-align:left;border:none;border-radius:10px;padding:9px 12px;
                                          background:transparent;}
        QPushButton#nav:hover{background:%(hover)s;}
        QPushButton#navon{background:%(accent_soft)s;color:%(accent_text)s;font-weight:600;}
        QFrame#card{background:%(card)s;border:1px solid %(border)s;border-radius:18px;}
        QFrame#tile{background:%(key)s;border:none;border-radius:14px;}
        QLabel#tilecap{color:%(muted)s;font-size:11px;font-weight:600;letter-spacing:1px;}
        QLabel#tileval{font-size:15px;font-weight:600;}
        QLabel#cardtitle{font-size:16px;font-weight:700;}
        QLabel#profname{font-size:24px;font-weight:700;}
        QLabel#statetext{font-size:15px;font-weight:600;}
        QLabel#emptytitle{font-size:20px;font-weight:700;}
        QLineEdit#field{background:%(bg)s;border:1px solid %(border)s;border-radius:12px;padding:9px 12px;
                        font-size:15px;selection-background-color:%(accent_soft)s;selection-color:%(accent_text)s;}
        QLineEdit#field:focus{border:1px solid %(accent)s;}
        QLineEdit#field:disabled{color:%(muted)s;}
        QComboBox#field{background:%(bg)s;border:1px solid %(border)s;border-radius:12px;padding:8px 36px 8px 12px;
                        font-size:14px;}
        QComboBox#field:hover,QComboBox#field:on{border:1px solid %(accent)s;}
        QComboBox#field::drop-down{subcontrol-origin:padding;subcontrol-position:center right;width:32px;
                                   border:none;background:transparent;}
        QComboBox#field::down-arrow{image:url(%(arrow)s);width:16px;height:16px;}
        QComboBox#field:disabled{color:%(muted)s;}
        QComboBox{combobox-popup:0;}
        QComboBox QAbstractItemView{background:%(card)s;color:%(text)s;border:1px solid %(border)s;outline:none;
                                    padding:4px;selection-background-color:%(accent_soft)s;
                                    selection-color:%(accent_text)s;}
        QLabel#switchlbl{font-size:14px;}
        QPushButton#primary{background:%(accent)s;color:white;border:none;border-radius:12px;padding:10px 20px;
                            font-weight:600;}
        QPushButton#primary:hover{background:%(accent_hover)s;}
        QPushButton#primary:disabled{background:%(border)s;color:%(muted)s;}
        QPushButton#ghost{background:%(accent_soft)s;color:%(accent_text)s;border:none;border-radius:12px;
                          padding:9px 16px;}
        QPushButton#ghost:hover{background:%(hover)s;}
        QPushButton#ghost:disabled{color:%(muted)s;background:%(hover)s;}
        QPushButton#plain{background:transparent;color:%(text)s;border:1px solid %(border)s;border-radius:12px;
                          padding:9px 16px;}
        QPushButton#plain:hover{background:%(hover)s;}
        QPushButton#plain:disabled{color:%(muted)s;}
        QPushButton#dangerghost{background:transparent;color:%(danger)s;border:1px solid %(border)s;
                                border-radius:12px;padding:9px 16px;}
        QPushButton#dangerghost:hover{background:%(danger_soft)s;}
        QPushButton#dangerghost:disabled{color:%(muted)s;}
        QPushButton#connect{background:%(ok)s;color:white;border:none;border-radius:26px;padding:0 34px;
                            font-size:16px;font-weight:700;}
        QPushButton#connect:hover{background:%(ok_hover)s;}
        QPushButton#disconnect{background:%(danger)s;color:white;border:none;border-radius:26px;padding:0 34px;
                               font-size:16px;font-weight:700;}
        QPushButton#disconnect:hover{background:%(danger_hover)s;}
        QPushButton#busy{background:%(key)s;color:%(text)s;border:none;border-radius:26px;padding:0 34px;
                         font-size:16px;font-weight:700;}
        QPushButton#busy:hover{background:%(key_hover)s;}
        QPushButton#busy:disabled{color:%(muted)s;}
        QPushButton#seg,QPushButton#segon{border:1px solid %(border)s;border-radius:16px;padding:6px 14px;
                                          background:%(card)s;}
        QPushButton#seg:hover{background:%(hover)s;}
        QPushButton#segon{background:%(accent)s;border-color:%(accent)s;color:white;font-weight:600;}
        QLabel#licbadge{background:%(accent_soft)s;color:%(accent_text)s;border-radius:8px;padding:2px 8px;
                        font-size:12px;font-weight:600;}
        QFrame#tabbar{border:none;border-bottom:1px solid %(border)s;}
        QPushButton#tab,QPushButton#tabon{background:transparent;border:none;border-bottom:2px solid transparent;
                                          border-radius:0;padding:9px 16px 10px 12px;color:%(muted)s;font-weight:600;}
        QPushButton#tab:hover{color:%(text)s;}
        QPushButton#tabon{border-bottom:2px solid %(accent)s;color:%(accent_text)s;}
        QPushButton#seg:disabled{color:%(muted)s;}
        QPushButton#segon:disabled{background:%(key)s;border-color:%(border)s;color:%(muted)s;}
        QLabel#badge{background:%(ok)s;color:white;border-radius:9px;padding:0 6px;font-size:11px;font-weight:700;}
        QFrame#dropzone{background:%(bg)s;border:2px dashed %(border)s;border-radius:16px;}
        QFrame#dropzone:hover{border-color:%(accent)s;background:%(hover)s;}
        QLabel#mono{font-family:monospace;font-size:13px;background:%(key)s;border-radius:10px;padding:8px 12px;}
        QLabel#hero{font-size:22px;font-weight:700;}
        QFrame#formerr{background:%(danger_soft)s;border-radius:12px;}
        QFrame#formerr QLabel{color:%(danger)s;}
        QFrame#warnbar{background:%(warn_soft)s;border-radius:12px;}
        QFrame#warnbar QLabel{color:%(warn)s;}
        QFrame#errbar{background:%(danger_soft)s;border-radius:12px;}
        QFrame#errbar QLabel{color:%(danger)s;}
        QLabel#toast_info,QLabel#toast_ok,QLabel#toast_error{border-radius:10px;padding:8px 14px;font-weight:600;}
        QLabel#toast_info{background:%(accent_soft)s;color:%(accent_text)s;}
        QLabel#toast_ok{background:%(ok_soft)s;color:%(ok)s;}
        QLabel#toast_error{background:%(danger_soft)s;color:%(danger)s;}
        QListWidget#profiles{background:transparent;border:none;outline:none;}
        QListWidget#profiles::item{border-radius:12px;margin:2px 0;}
        QListWidget#profiles::item:hover{background:%(hover)s;}
        QListWidget#profiles::item:selected{background:%(accent_soft)s;}
        QLabel#rowname{font-size:14px;font-weight:600;}
        QLabel#rowsub{font-size:12px;color:%(muted)s;}
        QPlainTextEdit#log{background:%(log_bg)s;border:1px solid %(border)s;border-radius:12px;padding:8px;
                           font-family:monospace;font-size:12px;selection-background-color:%(accent_soft)s;
                           selection-color:%(accent_text)s;}
        QScrollBar:vertical{width:10px;background:transparent;margin:6px 2px;}
        QScrollBar::handle:vertical{background:%(border)s;border-radius:4px;min-height:30px;}
        QScrollBar:horizontal{height:10px;background:transparent;margin:2px 6px;}
        QScrollBar::handle:horizontal{background:%(border)s;border-radius:4px;min-width:30px;}
        QScrollBar::add-line,QScrollBar::sub-line{height:0;width:0;}
        QScrollBar::add-page,QScrollBar::sub-page{background:transparent;}
        QScrollArea{background:transparent;border:none;}
        QToolTip{background:%(text)s;color:%(card)s;border:none;padding:5px 8px;border-radius:6px;}
        QDialog{background:%(bg)s;}
        QMenu{background:%(card)s;border:1px solid %(border)s;padding:6px;}
        QMenu::item{padding:7px 18px 7px 12px;border-radius:7px;}
        QMenu::item:selected{background:%(accent_soft)s;color:%(accent_text)s;}
        QMenu::item:disabled{color:%(muted)s;}
        QMenu::separator{height:1px;background:%(border)s;margin:5px 8px;}
        QMenu::icon{padding-left:6px;}
    ''' % T
