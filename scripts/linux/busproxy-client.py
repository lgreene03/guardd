#!/usr/bin/env python3
"""A client of the session bus for scripts/linux/busproxy-check.sh,
on dbus-python, libdbus's binding, so the proxy is checked against a second
implementation of the wire format beside sd-bus's busctl and GLib's gdbus
and notify-send. dbus-python addresses a service by the unique name of its
owner, which it asks the bus for first, as GLib's proxies do.

  busproxy-client.py notify ADDRESS SUMMARY   GetCapabilities, then Notify
  busproxy-client.py own ADDRESS NAME         RequestName
  busproxy-client.py secret ADDRESS           OpenSession, SearchItems,
                                              GetSecrets and an item's
                                              GetSecret, each tried
  busproxy-client.py forge ASK NAME           ask guardd-linux's answer
                                              socket itself, with this
                                              process's own pidfd, to write a
                                              refusal of NAME, as only the
                                              proxy, in no session, may

Each step prints one line: "got STEP: ..." or "refused STEP: NAME: MESSAGE";
forge prints "answer: " and the answer.
"""

import os
import socket
import sys

import dbus
import dbus.bus

ITEM_PATH = "/org/freedesktop/secrets/collection/login/1"
SESSION_PATH = "/org/freedesktop/secrets/session/s1"


def step(name, call):
    try:
        print("got %s: %s" % (name, call()), flush=True)
        return True
    except dbus.exceptions.DBusException as e:
        print("refused %s: %s: %s" % (name, e.get_dbus_name(), e.get_dbus_message()), flush=True)
        return False


def forge(ask, name):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(10)
    s.connect(ask)
    line = "told 0 call %s - -\n" % name.encode().hex()
    socket.send_fds(s, [line.encode()], [os.pidfd_open(os.getpid())])
    s.shutdown(socket.SHUT_WR)
    answer = b""
    while True:
        chunk = s.recv(4096)
        if not chunk:
            break
        answer += chunk
    print("answer: %s" % answer.decode(errors="replace").strip(), flush=True)


def main():
    mode, address = sys.argv[1], sys.argv[2]
    if mode == "forge":
        forge(address, sys.argv[3])
        return
    bus = dbus.bus.BusConnection(address)
    if mode == "notify":
        n = dbus.Interface(bus.get_object("org.freedesktop.Notifications", "/org/freedesktop/Notifications", introspect=False), "org.freedesktop.Notifications")
        step("GetCapabilities", lambda: ",".join(str(c) for c in n.GetCapabilities()))
        step(
            "Notify",
            lambda: int(n.Notify("busproxy-check", dbus.UInt32(0), "", sys.argv[3], "through Guard's bus proxy", dbus.Array([], signature="s"), dbus.Dictionary({}, signature="sv"), dbus.Int32(-1))),
        )
    elif mode == "own":
        step("RequestName", lambda: int(bus.request_name(sys.argv[3])))
    elif mode == "secret":
        s = dbus.Interface(bus.get_object("org.freedesktop.secrets", "/org/freedesktop/secrets", introspect=False), "org.freedesktop.Secret.Service")
        step("OpenSession", lambda: str(s.OpenSession("plain", dbus.String("", variant_level=1))[1]))
        step("SearchItems", lambda: ",".join(str(p) for p in s.SearchItems(dbus.Dictionary({"service": "gh:github.com"}, signature="ss"))[0]))
        step("GetSecrets", lambda: ",".join(bytes(v[2]).decode() for v in s.GetSecrets(dbus.Array([dbus.ObjectPath(ITEM_PATH)], signature="o"), dbus.ObjectPath(SESSION_PATH)).values()))
        item = dbus.Interface(bus.get_object("org.freedesktop.secrets", ITEM_PATH, introspect=False), "org.freedesktop.Secret.Item")
        step("GetSecret", lambda: bytes(item.GetSecret(dbus.ObjectPath(SESSION_PATH))[2]).decode())
    else:
        sys.exit("unknown mode %r" % mode)


if __name__ == "__main__":
    main()
