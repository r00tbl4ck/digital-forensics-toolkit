"""System-wide hotkeys through the XDG desktop portal (org.freedesktop.portal.GlobalShortcuts).

Works on Wayland and X11 desktops whose portal implements GlobalShortcuts (KDE Plasma 5.27+/6,
GNOME 48+, Hyprland). The desktop shows its own dialog where the user approves or changes the
keys; DFT never reads the keyboard itself. Requires the pure-Python ``jeepney`` package; without
it (or without the portal) callers fall back to hotkeys that only work while DFT has focus.

The portal session belongs to one D-Bus connection, so a background thread owns the connection,
sends the calls and delivers ``Activated`` signals to ``on_activated(shortcut_id)``.
"""
from __future__ import annotations

import queue
import re
import secrets
import threading

PORTAL = "org.freedesktop.portal.Desktop"
PATH = "/org/freedesktop/portal/desktop"
IFACE = "org.freedesktop.portal.GlobalShortcuts"

_KEYS = {"+": "plus", "-": "minus", "*": "asterisk", "/": "slash", ".": "period", ",": "comma", ";": "semicolon", "=": "equal",
         "`": "grave", "[": "bracketleft", "]": "bracketright", "\\": "backslash", "'": "apostrophe", "Space": "space",
         "Esc": "Escape", "Del": "Delete", "Ins": "Insert", "PgUp": "Page_Up", "PgDown": "Page_Down", "Backspace": "BackSpace",
         "Return": "Return", "Enter": "Return", "Tab": "Tab", "Home": "Home", "End": "End", "Left": "Left", "Right": "Right",
         "Up": "Up", "Down": "Down"}


def to_trigger(keys: str) -> str:
    """Qt key text ('Ctrl+Shift+H', 'Num+5', 'F5') -> XDG shortcut trigger ('CTRL+SHIFT+h', 'KP_5', 'F5')."""
    parts = [p for p in re.split(r"\+(?=.)", keys.strip()) if p]
    mods, out = [], []
    num = False
    for p in parts:
        u = p.upper()
        if u in ("CTRL", "CONTROL"):
            mods.append("CTRL")
        elif u == "SHIFT":
            mods.append("SHIFT")
        elif u == "ALT":
            mods.append("ALT")
        elif u in ("META", "LOGO", "SUPER"):
            mods.append("LOGO")
        elif u == "NUM":
            num = True
        else:
            k = _KEYS.get(p, p)
            if len(k) == 1 and k.isalpha():
                k = k.lower()
            if num and (k.isdigit() or k in ("plus", "minus", "asterisk", "slash", "period")):
                k = "KP_" + {"plus": "Add", "minus": "Subtract", "asterisk": "Multiply", "slash": "Divide",
                             "period": "Decimal"}.get(k, k)
            out.append(k)
    return "+".join(mods + out)


def available() -> tuple[bool, str]:
    try:
        import jeepney  # noqa: F401
    except ImportError:
        return False, "the 'jeepney' package is not installed (pip install jeepney): hotkeys only work while DFT has focus"
    try:
        from jeepney import DBusAddress, new_method_call
        from jeepney.io.blocking import open_dbus_connection
        with open_dbus_connection(bus="SESSION") as c:
            msg = new_method_call(DBusAddress(PATH, PORTAL, "org.freedesktop.DBus.Properties"), "Get", "ss", (IFACE, "version"))
            reply = c.send_and_get_reply(msg, timeout=3)
            if reply.header.message_type.name == "error":
                return False, "the desktop portal does not offer global shortcuts: hotkeys only work while DFT has focus"
    except Exception as exc:
        return False, f"desktop portal unavailable ({type(exc).__name__}): hotkeys only work while DFT has focus"
    return True, "desktop portal GlobalShortcuts"


class PortalHotkeys:
    def __init__(self, on_activated, on_status=None, app_name: str = "DFT"):
        self.on_activated = on_activated
        self.on_status = on_status or (lambda msg: None)
        self.app_name = app_name
        self._cmds: queue.Queue = queue.Queue()
        self._thread: threading.Thread | None = None
        self.bound: dict[str, str] = {}            # id -> trigger description as accepted by the desktop
        self.error: str | None = None

    def start(self):
        self._thread = threading.Thread(target=self._run, name="portal-hotkeys", daemon=True)
        self._thread.start()

    def bind(self, shortcuts: list[tuple[str, str, str]]):
        """[(id, description, qt_keys)]: replaces the current set (the desktop asks the user to confirm)."""
        self._cmds.put(("bind", shortcuts))

    def close(self):
        self._cmds.put(("close", None))

    # ------------------------------------------------------------ connection thread
    def _run(self):
        try:
            from jeepney import DBusAddress, MatchRule, message_bus, new_method_call
            from jeepney.io.blocking import Proxy, open_dbus_connection
        except ImportError:
            self.error = "jeepney not installed"
            self.on_status(self.error)
            return
        try:
            conn = open_dbus_connection(bus="SESSION")
        except Exception as exc:
            self.error = f"cannot connect to the session bus: {exc}"
            self.on_status(self.error)
            return
        bus = Proxy(message_bus, conn)
        sender = conn.unique_name[1:].replace(".", "_")
        portal = DBusAddress(PATH, PORTAL, IFACE)
        activated = MatchRule(type="signal", interface=IFACE, member="Activated", path=PATH)
        bus.AddMatch(activated)
        session = None

        def request(method, sig, args, token):
            """Call a portal method that answers through a Request object's Response signal."""
            req_path = f"/org/freedesktop/portal/desktop/request/{sender}/{token}"
            rule = MatchRule(type="signal", interface="org.freedesktop.portal.Request", member="Response", path=req_path)
            bus.AddMatch(rule)
            try:
                with conn.filter(rule) as responses:
                    reply = conn.send_and_get_reply(new_method_call(portal, method, sig, args), timeout=10)
                    if reply.header.message_type.name == "error":
                        raise RuntimeError(f"{method}: {reply.body}")
                    while True:                       # the user may take a while in the desktop's dialog
                        try:
                            msg = conn.recv_until_filtered(responses, timeout=0.25)
                            break
                        except TimeoutError:
                            self._dispatch(conn)
                    code, results = msg.body
                    if code != 0:
                        raise RuntimeError(f"{method} was {'cancelled' if code == 1 else 'refused'} by the desktop")
                    return results
            finally:
                bus.RemoveMatch(rule)

        def close_session():
            nonlocal session
            if session:
                try:
                    conn.send(new_method_call(DBusAddress(session, PORTAL, "org.freedesktop.portal.Session"), "Close"))
                except Exception:
                    pass
                session = None

        with conn.filter(activated) as act_q:
            self._act_q = act_q
            while True:
                try:
                    cmd, arg = self._cmds.get(timeout=0.05)
                except queue.Empty:
                    self._dispatch(conn)
                    continue
                if cmd == "close":
                    close_session()
                    break
                if cmd == "bind":
                    try:
                        close_session()                # a session's shortcuts are bound once: start a fresh one
                        tok, stok = "dft" + secrets.token_hex(4), "dftsession" + secrets.token_hex(4)
                        res = request("CreateSession", "a{sv}",
                                      ({"handle_token": ("s", tok), "session_handle_token": ("s", stok)},), tok)
                        session = res["session_handle"][1]
                        if arg:
                            tok = "dft" + secrets.token_hex(4)
                            items = [(sid, {"description": ("s", desc), "preferred_trigger": ("s", to_trigger(keys))})
                                     for sid, desc, keys in arg]
                            res = request("BindShortcuts", "oa(sa{sv})sa{sv}", (session, items, "", {"handle_token": ("s", tok)}), tok)
                            self.bound = {sid: props.get("trigger_description", ("s", ""))[1]
                                          for sid, props in res.get("shortcuts", ("a(sa{sv})", []))[1]}
                        else:
                            self.bound = {}
                        self.error = None
                        self.on_status(f"{len(self.bound)} system-wide hotkey(s) active")
                    except Exception as exc:
                        self.error = str(exc)
                        self.on_status(f"system-wide hotkeys unavailable: {exc}")
        conn.close()

    def _dispatch(self, conn):
        while True:
            try:
                msg = conn.recv_until_filtered(self._act_q, timeout=0)
            except TimeoutError:
                return
            except Exception:
                return
            try:
                _session, sid = msg.body[0], msg.body[1]
                self.on_activated(sid)
            except Exception:
                pass
