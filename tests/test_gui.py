"""Tests for the GUI option parsing and the cancellable pinger."""

from __future__ import annotations

import queue
import unittest

from irs_netscan import gui
from irs_netscan.scanner import Host, NetworkDetectionError, NetworkScopeError


class OptionTests(unittest.TestCase):
    def setUp(self) -> None:
        app = gui.NetscanApp.__new__(gui.NetscanApp)
        import tkinter as tk

        self.app = app
        self.root = tk.Tk()
        self.root.withdraw()
        app.cidr_var = tk.StringVar(value="")
        app.timeout_var = tk.StringVar(value="1000")
        app.workers_var = tk.StringVar(value="64")
        app.watch_var = tk.StringVar(value="")
        app.resolve_var = tk.BooleanVar(value=True)
        app.netbios_var = tk.BooleanVar(value=False)

    def tearDown(self) -> None:
        self.root.destroy()

    def _error(self) -> str:
        with self.assertRaises(ValueError) as caught:
            self.app._read_options()
        return str(caught.exception)

    def test_defaults(self) -> None:
        self.assertEqual(
            self.app._read_options(),
            {"cidr": None, "timeout_ms": 1000, "workers": 64, "resolve": True, "netbios": False, "watch": 0.0},
        )

    def test_custom(self) -> None:
        self.app.cidr_var.set(" 10.0.0.0/24 ")
        self.app.watch_var.set("30")
        self.app.netbios_var.set(True)
        self.assertEqual(self.app._read_options(), {
            "cidr": "10.0.0.0/24", "timeout_ms": 1000, "workers": 64,
            "resolve": True, "netbios": True, "watch": 30.0,
        })

    def test_rejections(self) -> None:
        self.app.cidr_var.set("192.168.1.0")
        self.assertIn("prefix length", self._error())
        self.app.cidr_var.set("")
        self.app.timeout_var.set("10")
        self.assertIn("timeout", self._error())
        self.app.timeout_var.set("1000")
        self.app.workers_var.set("many")
        self.assertIn("numbers", self._error())
        self.app.workers_var.set("64")
        self.app.watch_var.set("-1")
        self.assertIn("rescan", self._error())


class ScanErrorTests(unittest.TestCase):
    def test_worker_reports_invalid_cidr_as_error(self) -> None:
        app = gui.NetscanApp.__new__(gui.NetscanApp)
        app._queue = queue.Queue()
        options = {"cidr": "192.168.1.0", "timeout_ms": 1000, "workers": 1, "resolve": False, "netbios": False}
        pinger = gui._CancellablePinger(1000)
        app._scan_worker(options, pinger)
        kind, message = app._queue.get_nowait()
        self.assertEqual(kind, "error")
        self.assertIn("prefix length", message)
        self.assertTrue(app._queue.empty())

    def test_formatting(self) -> None:
        self.assertEqual(gui._format_rtt(None), "-")
        self.assertEqual(gui._format_rtt(0.4), "<1 ms")
        self.assertEqual(gui._format_rtt(12.34), "12.3 ms")
        self.assertEqual(gui._state_label("arp-only"), "ARP only")
        app = gui.NetscanApp.__new__(gui.NetscanApp)
        self.assertEqual(app._cells(Host(ip="192.168.1.1", gateway=True))[0], "192.168.1.1 *")
        self.assertEqual(app._cells(Host(ip="192.168.1.2"))[1], "-")


if __name__ == "__main__":
    unittest.main()
