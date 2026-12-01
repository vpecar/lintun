"""Entry point: python3 -m lintun"""

import argparse
import os
import signal
import sys

from PySide6.QtNetwork import QLocalServer, QLocalSocket
from PySide6.QtWidgets import QApplication

from . import APP_ID, APP_NAME, __version__
from .paths import runtime_dir


def main(argv=None):
    ap = argparse.ArgumentParser(prog="lintun", description=APP_NAME)
    ap.add_argument("--hidden", action="store_true", help="start minimised to the tray")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    ap.add_argument("--shot", metavar="PNG", help=argparse.SUPPRESS)
    ap.add_argument("--view", default="connected", help=argparse.SUPPRESS)
    ap.add_argument("--light", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("files", nargs="*", help=".ovpn files to import")
    args = ap.parse_args(argv)

    app = QApplication(sys.argv[:1])
    app.setApplicationName(APP_ID)
    app.setApplicationDisplayName(APP_NAME)
    app.setApplicationVersion(__version__)
    app.setDesktopFileName(APP_ID)
    app.setQuitOnLastWindowClosed(False)
    signal.signal(signal.SIGINT, signal.SIG_DFL)

    if args.shot:
        from .shots import take
        return take(app, args.shot, args.view, dark=not args.light)

    files = [os.path.abspath(f) for f in args.files]

    # Single instance: forward a "show" request to an already running instance.
    server_name = str(runtime_dir() / "instance")
    probe = QLocalSocket()
    probe.connectToServer(server_name)
    if probe.waitForConnected(500):
        probe.write(("\n".join(["show"] + [f"import:{f}" for f in files]) + "\n").encode())
        probe.waitForBytesWritten(1000)
        probe.disconnectFromServer()
        return 0
    QLocalServer.removeServer(server_name)

    from .mainwindow import MainWindow, migrate_legacy_autostart
    from .paths import migrate_legacy_config
    from .profiles import ProfileStore

    try:
        migrate_legacy_config()          # profiles from the app's previous name
    except OSError as e:
        print(f"Could not copy settings from ~/.config/openvpn-gui: {e}", file=sys.stderr)
    migrate_legacy_autostart()
    store = ProfileStore()
    win = MainWindow(store)

    server = QLocalServer()
    server.setSocketOptions(QLocalServer.UserAccessOption)
    server.listen(server_name)

    def on_client():
        sock = server.nextPendingConnection()
        if not sock:
            return
        buf = bytearray()

        def handle():
            buf.extend(bytes(sock.readAll()))

        def done():
            files = []
            for line in bytes(buf).decode(errors="replace").splitlines():
                if line.startswith("import:"):
                    files.append(line[7:])
            win.show_window()
            if files:
                win.import_files(files)
            sock.deleteLater()

        sock.readyRead.connect(handle)
        sock.disconnected.connect(done)

    server.newConnection.connect(on_client)

    if files:
        win.import_files(files)
    hidden = args.hidden or store.settings.get("start_hidden")
    if not hidden or not (win.tray or win.tray_pending):
        win.show()
    rc = app.exec()
    server.close()
    return rc


if __name__ == "__main__":
    sys.exit(main())
