"""Tests for the GUI option parsing and the cancellable pinger."""

from __future__ import annotations

import queue
import unittest
import unittest.mock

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


class ViewHelperTests(unittest.TestCase):
    def test_grid_shape_is_near_square(self) -> None:
        self.assertEqual(gui._grid_shape(24), (16, 16))
        self.assertEqual(gui._grid_shape(25), (16, 8))
        self.assertEqual(gui._grid_shape(20), (64, 64))
        self.assertEqual(gui._grid_shape(16), (256, 256))
        for prefix in range(16, 33):
            columns, rows = gui._grid_shape(prefix)
            self.assertEqual(columns * rows, 2 ** (32 - prefix))

    def test_ring_counts_fill_rings_of_six(self) -> None:
        self.assertEqual(gui._ring_counts(0), [])
        self.assertEqual(gui._ring_counts(5), [5])
        self.assertEqual(gui._ring_counts(20), [6, 12, 2])
        self.assertEqual(gui._ring_counts(100), [6, 12, 18, 24, 30, 10])

    def test_show_hosts_without_new_ips_keeps_previous_state(self) -> None:
        """A plain refresh (sorting) must not wipe the NEW highlights."""

        class Harness:
            pass

        app = Harness()
        app._new_ips = {"10.0.0.5"}
        recorded = []
        app._sorted_rows = lambda hosts: hosts
        app._cells = lambda host: ()
        table = unittest.mock.Mock()
        table.get_children.return_value = ()
        table.exists.return_value = True
        app.table = table
        app.summary_var = unittest.mock.Mock()
        app.detail_var = unittest.mock.Mock()
        app._redraw_views = lambda: None
        app._show_hosts = gui.NetscanApp._show_hosts.__get__(app)

        def capture(parent, index, iid=None, tags=None, **kwargs):
            recorded.append((iid, tags))

        table.insert.side_effect = capture
        hosts = [Host(ip="10.0.0.5"), Host(ip="10.0.0.6")]
        app._show_hosts(hosts, final=True)
        self.assertEqual(app._new_ips, {"10.0.0.5"})
        self.assertIn("new", recorded[0][1])
        self.assertNotIn("new", recorded[1][1])
        app._show_hosts(hosts, final=True, new_ips=set())
        self.assertEqual(app._new_ips, set())
        self.assertNotIn("new", recorded[2][1])


if __name__ == "__main__":
    unittest.main()
