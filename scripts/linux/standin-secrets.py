#!/usr/bin/env python3
"""A stand-in Secret Service for scripts/linux/busproxy-check.sh.

It owns org.freedesktop.secrets on the bus whose address is its first
argument, as GNOME Keyring does, with one collection and one item whose
lookup attribute is service=gh:github.com and whose secret is a stand-in
decoy, never a real credential. It answers what a client of the Secret
Service API reads an item with (the Secret Service API, "Sessions",
"Lookup Attributes", org.freedesktop.Secret.Service and
org.freedesktop.Secret.Item): OpenSession with the plain algorithm,
SearchItems, GetSecrets, an item's GetSecret and its Attributes property.
It writes each call it is given, as JSON, a line each, to the file its
second argument names, so the check sees which calls reached it. It uses
dbus-python and GLib, which Ubuntu ships.
"""

import json
import sys

import dbus
import dbus.bus
import dbus.mainloop.glib
import dbus.service
from gi.repository import GLib

SERVICE = "org.freedesktop.Secret.Service"
ITEM = "org.freedesktop.Secret.Item"
PROPERTIES = "org.freedesktop.DBus.Properties"
ITEM_PATH = "/org/freedesktop/secrets/collection/login/1"
SESSION_PATH = "/org/freedesktop/secrets/session/s1"
DECOY = b"guard-busproxy-check-stand-in-decoy"
ATTRIBUTES = {"service": "gh:github.com", "username": "stand-in"}


def record(path, member, sender):
    with open(sys.argv[2], "a", encoding="utf-8") as f:
        f.write(json.dumps({"path": path, "member": member, "sender": str(sender)}) + "\n")


def secret():
    return dbus.Struct((dbus.ObjectPath(SESSION_PATH), dbus.ByteArray(b""), dbus.ByteArray(DECOY), dbus.String("text/plain")), signature="oayays")


class Service(dbus.service.Object):
    def __init__(self, bus):
        super().__init__(dbus.service.BusName("org.freedesktop.secrets", bus), "/org/freedesktop/secrets")

    @dbus.service.method(SERVICE, in_signature="sv", out_signature="vo", sender_keyword="sender")
    def OpenSession(self, algorithm, value, sender=None):
        record("/org/freedesktop/secrets", "OpenSession", sender)
        return (dbus.String("", variant_level=1), dbus.ObjectPath(SESSION_PATH))

    @dbus.service.method(SERVICE, in_signature="a{ss}", out_signature="aoao", sender_keyword="sender")
    def SearchItems(self, attributes, sender=None):
        record("/org/freedesktop/secrets", "SearchItems", sender)
        found = all(ATTRIBUTES.get(k) == v for k, v in attributes.items())
        return (dbus.Array([dbus.ObjectPath(ITEM_PATH)] if found else [], signature="o"), dbus.Array([], signature="o"))

    @dbus.service.method(SERVICE, in_signature="aoo", out_signature="a{o(oayays)}", sender_keyword="sender")
    def GetSecrets(self, items, session, sender=None):
        record("/org/freedesktop/secrets", "GetSecrets", sender)
        return dbus.Dictionary({dbus.ObjectPath(i): secret() for i in items if i == ITEM_PATH}, signature="o(oayays)")


class Item(dbus.service.Object):
    def __init__(self, bus):
        super().__init__(bus, ITEM_PATH)

    @dbus.service.method(ITEM, in_signature="o", out_signature="(oayays)", sender_keyword="sender")
    def GetSecret(self, session, sender=None):
        record(ITEM_PATH, "GetSecret", sender)
        return secret()

    @dbus.service.method(PROPERTIES, in_signature="ss", out_signature="v", sender_keyword="sender")
    def Get(self, interface, prop, sender=None):
        record(ITEM_PATH, "Get " + str(prop), sender)
        if interface == ITEM and prop == "Attributes":
            return dbus.Dictionary(ATTRIBUTES, signature="ss")
        raise dbus.exceptions.DBusException("no such property", name="org.freedesktop.DBus.Error.UnknownProperty")


def main():
    dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
    bus = dbus.bus.BusConnection(sys.argv[1])
    keep = (Service(bus), Item(bus))
    print("stand-in secret service ready", flush=True)
    GLib.MainLoop().run()
    return keep


if __name__ == "__main__":
    main()
