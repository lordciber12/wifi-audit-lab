"""Shared test helpers: path setup, fixtures, fake subprocess, CLI runner."""
import contextlib
import io
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from wifi_audit_lab import cli, system  # noqa: E402
from wifi_audit_lab.models import AP  # noqa: E402

FIX = Path(__file__).resolve().parent / "fixtures"


def fixture(name):
    return (FIX / name).read_text(encoding="utf-8")


def make_ap(**kw):
    base = dict(ssid="Test-Net", bssid="AA:BB:CC:11:22:33", freq=2437, band="2.4", channel=6, signal_dbm=-50.0,
                width=20, kind="wpa2", ciphers=["CCMP"], akm=["PSK"], pmf="capable", wps=False)
    base.update(kw)
    return AP(**base).finish()


class FakeSystem:
    """Replacement for subprocess.run that serves fixtures by command shape."""

    def __init__(self, iw_scan="iw_scan_mixed.txt", nmcli_list="nmcli_wifi_list.txt", iw_fails=False,
                 nmcli_fails=False, iwlist_fails=False, ping_out=None):
        self.calls = []
        self.iw_scan, self.nmcli_list = iw_scan, nmcli_list
        self.iw_fails, self.nmcli_fails, self.iwlist_fails = iw_fails, nmcli_fails, iwlist_fails
        self.ping_out = ping_out

    def __call__(self, argv, **kw):
        self.calls.append(list(argv))
        exe, args = os.path.basename(argv[0]), argv[1:]
        out, rc = "", 0
        if exe == "iw" and args[2] == "scan":
            out, rc = (fixture(self.iw_scan), 0) if not self.iw_fails else ("", 240)
        elif exe == "iw" and args[2] == "link":
            out = fixture("iw_link.txt")
        elif exe == "nmcli" and "wifi" in args:
            out, rc = (fixture(self.nmcli_list), 0) if not self.nmcli_fails else ("", 8)
        elif exe == "nmcli" and "show" in args:
            out = "GENERAL.DEVICE:wlan0\nGENERAL.CONNECTION:HomeNet-Demo\nIP4.GATEWAY:192.168.1.1\nIP4.DNS[1]:192.168.1.1\n"
        elif exe == "nmcli":
            out = "wlan0:wifi\nlo:loopback\n"
        elif exe == "ip":
            out = fixture("ip_route.txt")
        elif exe == "ping":
            out = self.ping_out or ("3 packets transmitted, 3 received, 0% packet loss, time 2003ms\n"
                                    "rtt min/avg/max/mdev = 1.0/2.5/4.0/0.5 ms\n")
        elif exe == "iwlist":
            out, rc = (fixture("iwlist_scan.txt"), 0) if not self.iwlist_fails else ("", 1)
        return subprocess.CompletedProcess(argv, rc, out, "")


class BaseCase(unittest.TestCase):
    """Isolated config home plus fixture-based /proc and resolv.conf."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        patcher = mock.patch.dict(os.environ, {"WIFI_AUDIT_LAB_HOME": self.tmp, "NO_COLOR": "1"})
        patcher.start()
        self.addCleanup(patcher.stop)
        proc, resolv = str(FIX / "proc_net_wireless.txt"), str(FIX / "resolv.conf")
        for obj, attr, val in ((system, "PROC_WIRELESS", proc), (system, "RESOLV_CONF", resolv)):
            p = mock.patch.object(obj, attr, val)
            p.start()
            self.addCleanup(p.stop)
        # default arguments were bound at definition time, so patch them too
        for fn in (system.wifi_interface, system.scan, system.link_info):
            d = tuple(proc if x == "/proc/net/wireless" else resolv if x == "/etc/resolv.conf" else x
                      for x in fn.__defaults__)
            p = mock.patch.object(fn, "__defaults__", d)
            p.start()
            self.addCleanup(p.stop)

    def add_scope(self, *ssids):
        for s in ssids:
            self.assertEqual(run_cli(["scope", "add", "--ssid", s, "--attest"])[0], 0)


def run_cli(argv, fake=None, inputs=None):
    out, err = io.StringIO(), io.StringIO()
    fake = fake if fake is not None else FakeSystem()
    with contextlib.ExitStack() as stack:
        stack.enter_context(mock.patch("subprocess.run", fake))
        if inputs is not None:
            stack.enter_context(mock.patch("builtins.input", side_effect=inputs))
        stack.enter_context(contextlib.redirect_stdout(out))
        stack.enter_context(contextlib.redirect_stderr(err))
        rc = cli.main(argv)
    return rc, out.getvalue(), err.getvalue()


@contextlib.contextmanager
def no_network():
    def boom(*a, **k):
        raise AssertionError("network access attempted")
    with mock.patch.object(socket, "socket", boom), mock.patch.object(socket, "create_connection", boom), \
            mock.patch.object(socket, "getaddrinfo", boom):
        yield
