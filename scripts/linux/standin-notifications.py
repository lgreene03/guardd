#!/usr/bin/env python3
"""A stand-in desktop notification service for scripts/linux/cli-check.sh.

It owns org.freedesktop.Notifications on the bus whose address is its first
argument, as a desktop's notification service does, answers GetCapabilities
and Notify (the Desktop Notifications Specification, "D-Bus Protocol"), and
writes each notification it is sent, as JSON, a line each, to the file its
second argument names. It shows nothing. It uses dbus-python and GLib, the
D-Bus libraries Ubuntu ships, so the notifier's own client is checked
against another implementation of the wire format.
"""

import json
import sys

import dbus
import dbus.bus
import dbus.mainloop.glib
import dbus.service
from gi.repository import GLib

INTERFACE = "org.freedesktop.Notifications"


class Notifications(dbus.service.Object):
    def __init__(self, bus, record):
        super().__init__(dbus.service.BusName(INTERFACE, bus), "/org/freedesktop/Notifications")
        self.record = record
        self.count = 0

    @dbus.service.method(INTERFACE, in_signature="", out_signature="as")
    def GetCapabilities(self):
        return ["body", "body-markup"]

    @dbus.service.method(INTERFACE, in_signature="susssasa{sv}i", out_signature="u")
    def Notify(self, app_name, replaces_id, app_icon, summary, body, actions, hints, expire_timeout):
        self.count += 1
        line = {
            "app_name": str(app_name),
            "replaces_id": int(replaces_id),
            "app_icon": str(app_icon),
            "summary": str(summary),
            "body": str(body),
            "actions": [str(a) for a in actions],
            "hints": sorted(str(k) for k in hints),
            "expire_timeout": int(expire_timeout),
        }
        with open(self.record, "a", encoding="utf-8") as f:
            f.write(json.dumps(line, ensure_ascii=False) + "\n")
        return dbus.UInt32(self.count)

    @dbus.service.method(INTERFACE, in_signature="", out_signature="ssss")
    def GetServerInformation(self):
        return ("guard-cli-check stand-in", "Guard", "0", "1.3")


def main():
    dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
    bus = dbus.bus.BusConnection(sys.argv[1])
    Notifications(bus, sys.argv[2])
    print("stand-in notifications service ready", flush=True)
    GLib.MainLoop().run()


if __name__ == "__main__":
    main()
