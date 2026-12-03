"""Windows GUI for netscan, built on the standard-library tkinter toolkit.

The window drives the same :class:`~irs_netscan.scanner.Scanner` as the CLI
and only replaces the terminal display. Scans run on a worker thread; the
thread hands progress and results to the UI through a queue that the Tk event
loop polls, so the window never blocks on a ping.
"""

from __future__ import annotations

import ipaddress
import queue
import sys
import threading
import tkinter as tk
from tkinter import filedialog, ttk
from typing import Any

from . import cli
from .icmp import IcmpPinger, PingResult
from .scanner import (
    Host,
    NetworkDetectionError,
    NetworkInfo,
    NetworkScopeError,
    ScanError,
    ScanProgress,
    ScanResult,
    Scanner,
    detect_network,
)

APP_NAME = "netscan"
_POLL_MS = 100
_COLUMNS = (
    ("ip", "IP", 120, "w"),
    ("mac", "MAC", 135, "w"),
    ("vendor", "Vendor", 170, "w"),
    ("hostname", "Hostname", 150, "w"),
    ("netbios", "NetBIOS", 110, "w"),
    ("rtt", "RTT", 70, "e"),
    ("state", "State", 80, "w"),
)
_NEW_TAG = "new"
_STATE_TAGS = {"self": "self", "up": "up", "arp-only": "arp-only"}

def _format_rtt(rtt_ms: float | None) -> str:
    if rtt_ms is None:
        return "-"
    return f"{rtt_ms:.1f} ms" if rtt_ms >= 1 else "<1 ms"

def _state_label(state: str) -> str:
    return "ARP only" if state == "arp-only" else state

class _CancellablePinger(IcmpPinger):
    """Pinger that reports every remaining host as unreachable once cancelled.

    ``Scanner`` submits one probe per address up front, so a cancelled sweep
    would otherwise keep pinging the rest of the subnet. After ``cancel()``
    queued probes return immediately; the one in flight finishes within its
    timeout.
    """

    def __init__(self, timeout_ms: int = 1000) -> None:
        super().__init__(timeout_ms)
        self._cancelled = threading.Event()

    def cancel(self) -> None:
        self._cancelled.set()

    def ping(self, ip: str) -> PingResult:
        if self._cancelled.is_set():
            return PingResult(ip, False, detail="scan cancelled")
        return super().ping(ip)

class NetscanApp:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self._queue: queue.Queue[tuple[str, Any]] = queue.Queue()
        self._pinger: _CancellablePinger | None = None
        self._worker: threading.Thread | None = None
        self._last_result: ScanResult | None = None
        self._previous_ips: set[str] | set() = set()
        self._hosts: dict[str, Host] = {}
        self._scanning = False
        self._sort_state: tuple[str, bool] = ("ip", False)
        root.title("netscan")
        root.minsize(760, 460)
        self._set_icon()
        self._build_style()
        self._build_widgets()
        root.protocol("WM_DELETE_WINDOW", self._on_close)
        root.after(_POLL_MS, self._poll)
        self._set_status("Authorized use only: scan networks you own or have permission to audit.")
        self._set_busy(False)

    # ------------------------------------------------------------------ UI

    def _set_icon(self) -> None:
        """Use the icon of the running interpreter, so the taskbar groups with Python."""
        try:
            exe = sys.executable
            root = self.root
            root.iconbitmap(exe)
            root.iconbitmap(bitmap=exe)
        except (tk.TclError, OSError):
            pass

    def _build_style(self) -> None:
        style = ttk.Style(self.root)
        if "vista" in style.theme_names():
            style.theme_use("vista")
        style.configure("TButton", padding=(10, 4))
        style.configure("Scan.TButton", font=("Segoe UI", 10, "bold"))
        style.configure("Status.TLabel", padding=(4, 2))
        style.configure("Treeview", rowheight=22)
        style.configure("Treeview.Heading", font=("Segoe UI", 9, "bold"))

    def _build_widgets(self) -> None:
        outer = ttk.Frame(self.root, padding=10)
        outer.pack(fill="both", expand=True)

        self._build_options(outer)
        self._build_toolbar(outer)
        self._build_table(outer)
        self._build_status(outer)

    def _build_options(self, parent: ttk.Frame) -> None:
        box = ttk.LabelFrame(parent, text="Scan settings", padding=(10, 6))
        box.pack(fill="x")
        box.columnconfigure(1, weight=1)
        box.columnconfigure(3, weight=1)

        ttk.Label(box, text="Subnet").grid(row=0, column=0, sticky="w", padx=(0, 4))
        self.cidr_var = tk.StringVar()
        self.cidr_entry = ttk.Entry(box, textvariable=self.cidr_var)
        self.cidr_entry.grid(row=0, column=1, sticky="ew", padx=(0, 16))
        self.cidr_entry.insert(0, "")
        ttk.Label(
            box, text="e.g. 192.168.1.0/24 (blank = auto-detect a /24)"
        ).grid(row=0, column=2, columnspan=2, sticky="w")

        ttk.Label(box, text="Timeout (ms)").grid(row=1, column=0, sticky="w", padx=(0, 4), pady=(6, 0))
        self.timeout_var = tk.StringVar(value="1000")
        ttk.Spinbox(
            box, from_=50, to=10_000, increment=50, width=8, textvariable=self.timeout_var
        ).grid(row=1, column=1, sticky="w", padx=(0, 16), pady=(6, 0))

        ttk.Label(box, text="Workers").grid(row=1, column=2, sticky="w", padx=(0, 4), pady=(6, 0))
        self.workers_var = tk.StringVar(value="64")
        ttk.Spinbox(
            box, from_=1, to=512, width=6, textvariable=self.workers_var
        ).grid(row=1, column=3, sticky="w", pady=(6, 0))

        ttk.Label(box, text="Rescan every (s)").grid(row=2, column=0, sticky="w", padx=(0, 4), pady=(6, 0))
        self.watch_var = tk.StringVar(value="")
        watch = ttk.Spinbox(
            box, from_=1, to=86_400, width=8, textvariable=self.watch_var
        )
        watch.grid(row=2, column=1, sticky="w", padx=(0, 16), pady=(6, 0))
        ttk.Label(box, text="0 or blank = single scan").grid(row=2, column=2, columnspan=2, sticky="w", pady=(6, 0))

        checks = ttk.Frame(box)
        checks.grid(row=3, column=0, columnspan=4, sticky="w", pady=(8, 0))
        self.resolve_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(checks, text="Resolve hostnames (DNS)", variable=self.resolve_var).pack(side="left", padx=(0, 18))
        self.netbios_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(checks, text="NetBIOS names (nbtstat)", variable=self.netbios_var).pack(side="left")

    def _build_toolbar(self, parent: ttk.Frame) -> None:
        bar = ttk.Frame(parent)
        bar.pack(fill="x", pady=(10, 8))
        self.scan_button = ttk.Button(bar, text="Scan", style="Scan.TButton", command=self.start_scan)
        self.scan_button.pack(side="left")
        self.stop_button = ttk.Button(bar, text="Stop", command=self.stop_scan)
        self.stop_button.pack(side="left", padx=(6, 18))
        self.csv_button = ttk.Button(bar, text="Export CSV…", command=lambda: self._export("csv"))
        self.csv_button.pack(side="left")
        self.json_button = ttk.Button(bar, text="Export JSON…", command=lambda: self._export("json"))
        self.json_button.pack(side="left", padx=(6, 18))
        self.copy_button = ttk.Button(bar, text="Copy rows", command=self._copy_rows)
        self.copy_button.pack(side="left")
        self.progress = ttk.Progressbar(bar, mode="determinate", length=220)
        self.progress.pack(side="right")
        self.summary_var = tk.StringVar(value="")
        ttk.Label(bar, textvariable=self.summary_var).pack(side="right", padx=(0, 12))

    def _build_table(self, parent: ttk.Frame) -> None:
        frame = ttk.Frame(parent)
        frame.pack(fill="both", expand=True)
        columns = [key for key, *_ in _COLUMNS]
        self.table = ttk.Treeview(frame, columns=columns, show="headings", selectmode="extended")
        for key, title, width, anchor in _COLUMNS:
            self.table.heading(key, text=title, command=lambda k=key: self._sort_by(k))
            self.table.column(key, width=width, anchor=anchor, stretch=(key in {"vendor", "hostname"}))
        self.table.tag_configure(_NEW_TAG, background="#dff4d8")
        self.table.tag_configure("self", foreground="#0067b8")
        self.table.tag_configure("arp-only", foreground="#9c6500")
        self.table.tag_configure("up", foreground="#1a7f37")
        self.table.tag_configure("odd", background="#f5f6f7")

        vsb = ttk.Scrollbar(frame, orient="vertical", command=self.table.yview)
        hsb = ttk.Scrollbar(frame, orient="horizontal", command=self.table.xview)
        self.table.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
        self.table.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")
        hsb.grid(row=1, column=0, sticky="ew")
        frame.rowconfigure(0, weight=1)
        frame.columnconfigure(0, weight=1)

        self.table.bind("<Control-c>", lambda _event: self._copy_rows())
        self.table.bind("<Control-s>", lambda _event: self._export("csv"))

    def _build_status(self, parent: ttk.Frame) -> None:
        self.status_var = tk.StringVar()
        ttk.Label(parent, textvariable=self.status_var, style="Status.TLabel").pack(fill="x", pady=(6, 0))

    # ------------------------------------------------------------- scanning

    def _read_options(self) -> dict[str, Any]:
        cidr = self.cidr_var.get().strip()
        if cidr and "/" not in cidr:
            raise ValueError("the subnet needs a prefix length, e.g. 192.168.1.0/24")
        try:
            timeout = int(self.timeout_var.get())
            workers = int(self.workers_var.get())
            watch = float(self.watch_var.get() or 0)
        except ValueError:
            raise ValueError("timeout, workers and the rescan interval must be numbers.") from None
        if not 50 <= timeout <= 10_000:
            raise ValueError("timeout must be between 50 and 10000 ms.")
        if not 1 <= workers <= 512:
            raise ValueError("workers must be between 1 and 512.")
        if not 0 <= watch <= 86_400:
            raise ValueError("the rescan interval must be between 0 and 86400 seconds.")
        return {
            "cidr": cidr or None,
            "timeout_ms": timeout,
            "workers": workers,
            "resolve": self.resolve_var.get(),
            "netbios": self.netbios_var.get(),
            "watch": watch,
        }

    def start_scan(self) -> None:
        if self._worker is not None:
            return
        try:
            options = self._read_options()
        except ValueError as exc:
            self._set_status(f"Check settings: {exc}")
            return
        # Nothing counts as "new" before a scan has completed successfully.
        self._previous_ips = set(self._hosts) if self._last_result else set()
        self._last_result = None
        self._clear_table()
        self._set_busy(True, scanning=True)
        self._set_status("Detecting network…")
        self._spawn(options)

    def _spawn(self, options: dict[str, Any]) -> None:
        self._pinger = _CancellablePinger(options["timeout_ms"])
        worker = threading.Thread(
            target=self._scan_worker, args=(options, self._pinger), name="netscan-gui", daemon=True
        )
        self._worker = worker
        worker.start()

    def _scan_worker(self, options: dict[str, Any], pinger: _CancellablePinger) -> None:
        put = self._queue.put
        try:
            network = detect_network(options["cidr"])
            put(("network", network))
            scanner = Scanner(
                network,
                timeout_ms=options["timeout_ms"],
                workers=options["workers"],
                resolve_names_flag=options["resolve"],
                netbios=options["netbios"],
                pinger=pinger,
            )
            result = scanner.scan(on_progress=lambda p: put(("progress", p)))
            put(("result", result))
        except (ScanError, NetworkScopeError, OSError) as exc:
            put(("error", str(exc)))
        except Exception as exc: # the worker has no UI to raise into
            put(("error", f"{type(exc).__name__}: {exc}"))
        finally:
            try:
                pinger.close()
            except Exception:
                pass

    def stop_scan(self) -> None:
        if self._pinger is not None:
            self._pinger.cancel()
            self._set_status("Stopping…")

    def _schedule_rescan(self, seconds: float) -> None:
        self._set_busy(False)
        self._set_status(f"Next scan in {seconds:g} s — press Scan to run it now.")

        ticks_left = [round(seconds * 1000 / _POLL_MS)]

        def tick() -> None:
            if self._scanning:
                return
            ticks_left[0] -= 1
            if ticks_left[0] <= 0:
                self._rescan()
            else:
                self.root.after(_POLL_MS, tick)

        self.root.after(_POLL_MS, tick)

    def _rescan(self) -> None:
        try:
            options = self._read_options()
        except ValueError:
            return
        self._previous_ips = set(self._hosts)
        self._clear_table()
        self._set_busy(True, scanning=True)
        self._spawn(options)

    # ------------------------------------------------------------ event loop

    def _poll(self) -> None:
        try:
            while True:
                kind, payload = self._queue.get_nowait()
                handler = {
                    "network": self._on_network,
                    "progress": self._on_progress,
                    "result": self._on_result,
                    "error": self._on_error,
                }[kind]
                handler(payload)
        except queue.Empty:
            pass
        if self._worker is not None and not self._worker.is_alive():
            self._worker = None
        self.root.after(_POLL_MS, self._poll)

    def _on_network(self, network: NetworkInfo) -> None:
        local = network.local_ip or "?"
        self._set_status(f"Scanning {network.ip_network} via {network.interface or local} (this PC: {local})")

    def _on_progress(self, progress: ScanProgress) -> None:
        total = max(1, progress.total)
        fraction = progress.scanned / total
        self.progress["value"] = fraction * 100
        phase = "resolving names" if progress.phase == "resolving" else "scanning"
        self._set_status(
            f"{phase.capitalize()}… {progress.scanned}/{progress.total} addresses, "
            f"{len(progress.hosts)} found, {progress.elapsed_seconds:.1f} s"
        )
        self._show_hosts(progress.hosts, final=False)

    def _on_result(self, result: ScanResult) -> None:
        self._last_result = result
        new = {host.ip for host in result.hosts} - self._previous_ips
        gone = self._previous_ips - {host.ip for host in result.hosts}
        self._show_hosts(result.hosts, final=True, new_ips=new)
        count = len(result.hosts)
        text = (
            f"{count} active: {result.icmp_count} responding, {result.arp_only_count} ARP only"
        )
        if result.timed_out:
            text += " (partial, time budget reached)"
        self._set_status(f"{text} — {result.duration_seconds:.1f} s. " + self._network_summary(result))
        if new:
            self._set_status(
                f"NEW device(s): {', '.join(sorted(new, key=ipaddress.IPv4Address))}. Verify they are authorized. "
                + self.status_var.get()
            )
        if gone:
            self._set_status(
                f"GONE: {', '.join(sorted(gone, key=ipaddress.IPv4Address))}. " + self.status_var.get()
            )
        self._set_busy(False)
        watch = float(self.watch_var.get() or 0)
        if watch > 0:
            self._schedule_rescan(watch)

    def _on_error(self, message: str) -> None:
        self._set_busy(False)
        self.progress["value"] = 0
        prefix = "Stopped" if self._pinger is not None and self._pinger._cancelled.is_set() else "Scan failed"
        self._set_status(f"{prefix}: {message}")

    @staticmethod
    def _network_summary(result: ScanResult) -> str:
        network = result.network
        parts = [f"local {network.local_ip}/{network.prefix_length} on {network.interface}"]
        if network.gateway:
            parts.append(f"gateway {network.gateway}")
        parts.append(f"ping: {result.ping_method}, arp: {result.arp_method}")
        return " | ".join(parts)

    def _set_busy(self, busy: bool, *, scanning: bool = False) -> None:
        self._scanning = scanning
        self.scan_button.configure(state="disabled" if busy else "normal")
        self.stop_button.configure(state="normal" if busy else "disabled")
        for widget in (self.cidr_entry,):
            widget.configure(state="disabled" if busy else "normal")
        if not scanning:
            self.progress["value"] = 0

    def _set_status(self, text: str) -> str:
        self.status_var.set(text)
        return text

    # ---------------------------------------------------------------- table

    def _clear_table(self) -> None:
        self.table.delete(*self.table.get_children())
        self._hosts = {}
        self.summary_var.set("")

    def _show_hosts(self, hosts: list[Host], *, final: bool, new_ips: set[str] = frozenset()) -> None:
        rows = self._sorted_rows(hosts)
        self._hosts = {host.ip: host for host in hosts}
        table = self.table
        table.delete(*table.get_children())
        for index, host in enumerate(rows):
            tags = [_STATE_TAGS.get(host.state, "up")]
            if host.ip in new_ips:
                tags.insert(0, _NEW_TAG)
            elif index % 2:
                tags.append("odd")
            table.insert(
                "",
                "end",
                iid=host.ip,
                values=(self._cells(host)),
                tags=tags,
            )
        self.summary_var.set(f"{len(hosts)} hosts" + ("" if final else " (so far)"))

    def _cells(self, host: Host) -> tuple[str, ...]:
        ip = host.ip + (" *" if host.gateway else "")
        return (
            ip,
            host.mac or "-",
            host.vendor or "-",
            host.hostname or "-",
            host.netbios or "-",
            _format_rtt(host.rtt_ms),
            _state_label(host.state),
        )

    def _sort_key(self, key: str):
        if key == "ip":
            return lambda host: ipaddress.IPv4Address(host.ip)
        if key == "rtt":
            return lambda host: host.rtt_ms if host.rtt_ms is not None else float("inf")
        return lambda host: (getattr(host, key) or "").lower()

    def _sorted_rows(self, hosts: list[Host]) -> list[Host]:
        column, descending = self._sort_state
        return sorted(hosts, key=self._sort_key(column), reverse=descending)

    def _sort_by(self, key: str) -> None:
        titles = dict((k, t) for k, t, *_ in _COLUMNS)
        column, descending = self._sort_state
        self._sort_state = (key, not descending) if column == key else (key, False)
        for column_key, title in titles.items():
            marker = (" ▼" if self._sort_state[1] else " ▲") if column_key == key else ""
            self.table.heading(column_key, text=title + marker)
        self._show_hosts(list(self._hosts.values()), final=self._last_result is not None)

    def _copy_rows(self) -> None:
        hosts = [self._hosts[item] for item in self.table.selection()] or list(self._hosts.values())
        if not hosts:
            return
        lines = ["\t".join(title for _k, title, *_ in _COLUMNS)]
        lines.extend("\t".join(self._cells(host)) for host in self._sorted_rows(hosts))
        self.root.clipboard_clear()
        self.root.clipboard_append("\n".join(lines))

    def _export(self, kind: str) -> None:
        if self._last_result is None:
            self._set_status("Run a scan before exporting.")
            return
        result = self._last_result
        filetypes = [("CSV file", "*.csv")] if kind == "csv" else [("JSON file", "*.json")]
        path = filedialog.asksaveasfilename(
            parent=self.root,
            title="Export inventory",
            defaultextension=f".{kind}",
            filetypes=filetypes,
            initialfile=f"netscan-inventory.{kind}",
        )
        if not path:
            return
        try:
            text = cli._csv_text(result) if kind == "csv" else cli._json_text(result)
            cli._write_atomic(path, text)
        except OSError as exc:
            self._set_status(f"Export failed: {exc}")
            return
        self._set_status(f"Wrote {path} ({len(result.hosts)} hosts)")

    def _on_close(self) -> None:
        if self._worker is not None:
            if self._pinger is not None:
                self._pinger.cancel()
        self.root.destroy()

def main() -> int:
    """Entry point for ``python -m irs_netscan.gui``."""
    if sys.platform != "win32":
        print(f"{APP_NAME}: the GUI requires Windows.", file=sys.stderr)
        return 1
    root = tk.Tk()
    NetscanApp(root)
    root.mainloop()
    return 0

if __name__ == "__main__":
    raise SystemExit(main())