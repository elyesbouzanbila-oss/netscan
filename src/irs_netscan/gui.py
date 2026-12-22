"""Windows GUI for netscan, built on the standard-library tkinter toolkit.

The window drives the same :class:`~irs_netscan.scanner.Scanner` as the CLI
and only replaces the terminal display. Scans run on a worker thread; the
thread hands progress and results to the UI through a queue that the Tk event
loop polls, so the window never blocks on a ping.

Besides the table, two canvas views visualise the inventory: a **Map** with one
cell per address of the scanned subnet, and a **Topology** with this PC at the
centre and every discovered device around it.
"""

from __future__ import annotations

import ipaddress
import math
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
_MAP_MARGIN_X = 84  # room for the row address labels
_MAP_MARGIN_Y = 22  # room for the column labels
_TOPOLOGY_RING_SLOTS = 6  # ring k around this PC holds 6*k devices
_COLORS = {
    "empty": "#e9ebee",
    "grid": "#ffffff",
    "reserved": "#cfd3d8",
    "up": "#2da44e",
    "arp-only": "#d4a72c",
    "self": "#0969da",
    "new": "#cf222e",
    "gateway": "#1f2328",
    "select": "#000000",
    "text": "#57606a",
    "edge": "#c3c7cf",
}


def _grid_shape(prefix_length: int) -> tuple[int, int]:
    """Return ``(columns, rows)`` of a near-square grid with one cell per address."""
    bits = 32 - prefix_length
    return 1 << ((bits + 1) // 2), 1 << (bits // 2)


def _ring_counts(count: int) -> list[int]:
    """Devices per ring around this PC: ring 1 holds 6, ring 2 holds 12, and so on."""
    rings = []
    while count > 0:
        slots = _TOPOLOGY_RING_SLOTS * (len(rings) + 1)
        rings.append(min(slots, count))
        count -= slots
    return rings


class _Tooltip:
    """Small borderless label that follows the cursor over a canvas."""

    def __init__(self, widget: tk.Canvas) -> None:
        self._widget = widget
        self._window: tk.Toplevel | None = None
        self._label: tk.Label | None = None

    def show(self, x: int, y: int, text: str) -> None:
        if self._window is None:
            self._window = tk.Toplevel(self._widget)
            self._window.wm_overrideredirect(True)
            self._window.wm_attributes("-topmost", True)
            self._label = tk.Label(
                self._window,
                text=text,
                justify="left",
                relief="solid",
                borderwidth=1,
                padx=6,
                pady=3,
                background="#fbfbf9",
                foreground="#24292f",
                font=("Segoe UI", 9),
            )
            self._label.pack()
        else:
            self._label.configure(text=text)
        self._window.wm_geometry(f"+{x}+{y}")

    def hide(self) -> None:
        if self._window is not None:
            self._window.destroy()
            self._window = None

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
        self._network: NetworkInfo | None = None
        self._new_ips: set[str] = set()
        self._selected_ip: str | None = None
        self._redraw_id: str | None = None
        self._map_geometry: tuple[int, int, int] = (1, 1, 1)
        self._font = ("Segoe UI", 9)
        self._small_font = ("Segoe UI", 8)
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
        self._build_views(outer)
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

        self.table.bind("<<TreeviewSelect>>", self._on_table_select)
        self.table.bind("<Control-c>", lambda _event: self._copy_rows())
        self.table.bind("<Control-s>", lambda _event: self._export("csv"))

    # ---------------------------------------------------------------- views

    def _build_views(self, parent: ttk.Frame) -> None:
        self.views = ttk.Notebook(parent)
        self.views.pack(fill="both", expand=True)
        self.map_canvas = self._canvas_tab("Map", scrollable=True)
        self.topology_canvas = self._canvas_tab("Topology")
        self.table_frame = ttk.Frame(self.views, padding=(0, 4, 0, 0))
        self.views.add(self.table_frame, text="Table")
        self._build_table(self.table_frame)
        self.views.bind("<<NotebookTabChanged>>", lambda _event: self._redraw_views())
        self.map_tooltip = _Tooltip(self.map_canvas)
        self.topology_tooltip = _Tooltip(self.topology_canvas)
        for canvas, tooltip in (
            (self.map_canvas, self.map_tooltip),
            (self.topology_canvas, self.topology_tooltip),
        ):
            canvas.bind("<Configure>", lambda _event: self._redraw_views())
            canvas.bind("<Motion>", lambda e, c=canvas, t=tooltip: self._on_canvas_motion(c, t, e))
            canvas.bind("<Leave>", lambda _event, t=tooltip: t.hide())
            canvas.bind("<Button-1>", self._on_canvas_click)
            canvas.bind("<Double-Button-1>", lambda _event: self.views.select(self.table_frame))
        self.detail_var = tk.StringVar()
        ttk.Label(parent, textvariable=self.detail_var, style="Status.TLabel").pack(
            fill="x", pady=(6, 0)
        )

    def _canvas_tab(self, title: str, *, scrollable: bool = False) -> tk.Canvas:
        frame = ttk.Frame(self.views)
        self.views.add(frame, text=title)
        canvas = tk.Canvas(frame, background="#ffffff", highlightthickness=0)
        canvas.grid(row=0, column=0, sticky="nsew")
        if scrollable:
            vsb = ttk.Scrollbar(frame, orient="vertical", command=canvas.yview)
            hsb = ttk.Scrollbar(frame, orient="horizontal", command=canvas.xview)
            canvas.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
            vsb.grid(row=0, column=1, sticky="ns")
            hsb.grid(row=1, column=0, sticky="ew")
        frame.rowconfigure(0, weight=1)
        frame.columnconfigure(0, weight=1)
        return canvas

    def _redraw_views(self) -> None:
        """Coalesce the many resize/progress notifications into one redraw."""
        if self._redraw_id is not None:
            self.root.after_cancel(self._redraw_id)
        self._redraw_id = self.root.after(20, self._redraw_now)

    def _redraw_now(self) -> None:
        self._redraw_id = None
        for canvas, draw in (
            (self.map_canvas, self._draw_map),
            (self.topology_canvas, self._draw_topology),
        ):
            if canvas.winfo_ismapped() and canvas.winfo_width() > 1:
                draw()

    def _draw_placeholder(self, canvas: tk.Canvas, text: str) -> None:
        canvas.configure(scrollregion="")
        canvas.create_text(
            16, 16, anchor="nw", text=text, fill=_COLORS["text"], font=self._font
        )

    def _draw_map(self) -> None:
        """One cell per address of the subnet; the row and column labels give its IP."""
        canvas = self.map_canvas
        canvas.delete("all")
        network = self._network
        if network is None:
            self._draw_placeholder(canvas, "Run a scan to map the subnet.")
            return
        colors = _COLORS
        net = network.ip_network
        columns, rows = _grid_shape(net.prefixlen)
        total = net.num_addresses
        left, top = _MAP_MARGIN_X, _MAP_MARGIN_Y
        width = max(60, canvas.winfo_width() - left - 12)
        height = max(60, canvas.winfo_height() - top - 40)
        cell = max(3, min(width // columns, height // rows, 28))
        grid_width, grid_height = columns * cell, rows * cell
        self._map_geometry = (cell, columns, rows)

        def box(index: int) -> tuple[float, float, float, float]:
            row, column = divmod(index, columns)
            x, y = left + column * cell, top + row * cell
            return x, y, x + cell, y + cell

        canvas.create_rectangle(
            left, top, left + grid_width, top + grid_height, fill=colors["empty"], outline=colors["grid"]
        )
        if cell >= 7:
            for column in range(1, columns):
                x = left + column * cell
                canvas.create_line(x, top, x, top + grid_height, fill=colors["grid"])
            for row in range(1, rows):
                y = top + row * cell
                canvas.create_line(left, y, left + grid_width, y, fill=colors["grid"])
        base = int(net.network_address)
        if total > 2:
            outline = colors["grid"] if cell >= 7 else colors["reserved"]
            for index in (0, total - 1):
                canvas.create_rectangle(*box(index), fill=colors["reserved"], outline=outline)

        for host in self._hosts.values():
            index = int(ipaddress.IPv4Address(host.ip)) - base
            if not 0 <= index < total:
                continue
            is_new = host.ip in self._new_ips
            fill = colors[host.state] if host.state in ("self", "arp-only") else colors["up"]
            canvas.create_rectangle(
                *box(index),
                fill=fill,
                outline=colors["new"] if is_new else colors["grid"],
                width=2 if is_new else 1,
                tags=("host", host.ip),
            )
            if host.gateway and cell >= 9:
                x0, y0, x1, y1 = box(index)
                canvas.create_oval(
                    x0 + 3, y0 + 3, x1 - 3, y1 - 3,
                    fill="#ffffff", outline="", tags=("host", host.ip),
                )
        if self._selected_ip in self._hosts:
            index = int(ipaddress.IPv4Address(self._selected_ip)) - base
            canvas.create_rectangle(
                *box(index), outline=colors["select"], width=2, dash=(2, 2), tags=("host", self._selected_ip)
            )

        step = max(1, rows // 16, (14 + cell - 1) // cell)
        for row in range(0, rows, step):
            address = net.network_address + row * columns
            canvas.create_text(
                left - 6, top + row * cell + 1, anchor="ne", text=str(address),
                fill=colors["text"], font=self._small_font,
            )
        if columns <= 16:
            for column in range(columns):
                octet = int(net.network_address + column) & 255
                canvas.create_text(
                    left + column * cell + cell / 2, top - 4, anchor="s", text=str(octet),
                    fill=colors["text"], font=self._small_font,
                )

        legend = (
            ("This PC", "self", False),
            ("Responding", "up", False),
            ("ARP only", "arp-only", False),
            ("New since last scan", "new", False),
            ("Gateway (white dot)", "up", True),
            ("Network / broadcast", "reserved", False),
            ("Unused", "empty", False),
        )
        x, y = left, top + grid_height + 14
        for text, key, dot in legend:
            canvas.create_rectangle(x, y, x + 10, y + 10, fill=colors[key], outline=colors[key])
            if dot:
                canvas.create_oval(x + 3, y + 3, x + 7, y + 7, fill="#ffffff", outline="")
            canvas.create_text(
                x + 14, y + 5, anchor="w", text=text, fill=colors["text"], font=self._small_font
            )
            x += 30 + 6.2 * len(text)
        canvas.configure(scrollregion=(0, 0, left + grid_width + 12, y + 24))

    def _draw_topology(self) -> None:
        """This PC at the centre; every other device on a ring around it."""
        canvas = self.topology_canvas
        canvas.delete("all")
        network = self._network
        if network is None:
            self._draw_placeholder(canvas, "Run a scan to draw the devices around this PC.")
            return
        colors = _COLORS
        hosts = [host for host in self._hosts.values() if host.state != "self"]
        hosts.sort(key=lambda host: (not host.gateway, ipaddress.IPv4Address(host.ip)))
        count = len(hosts)
        width, height = canvas.winfo_width(), canvas.winfo_height()
        cx, cy = width / 2, height / 2
        radius = 6 if count <= 600 else 3
        rings = _ring_counts(count)
        available = max(30.0, min(width, height) / 2 - 44)
        gap = 84.0 if count <= 40 else 2 * radius + 8.0
        if rings:
            gap = min(gap, max(2.0, (available - radius) / len(rings)))
            labeled = count <= 40 and gap >= 40
            if gap < 2 * radius + 2:
                radius = max(1.5, (gap - 2) / 2)
        else:
            labeled = False
        positions = []
        for ring, slots in enumerate(rings, start=1):
            r = ring * gap
            for i in range(slots):
                angle = 2 * math.pi * i / slots + ring * 0.37
                positions.append((cx + r * math.cos(angle), cy + r * math.sin(angle)))
        if count <= 1500:
            for x, y in positions:
                canvas.create_line(cx, cy, x, y, fill=colors["edge"])

        for host, (x, y) in zip(hosts, positions):
            r = radius + 3 if host.gateway else radius
            is_new = host.ip in self._new_ips
            fill = colors["arp-only"] if host.state == "arp-only" else colors["up"]
            outline = colors["new"] if is_new else colors["gateway"] if host.gateway else fill
            canvas.create_oval(
                x - r, y - r, x + r, y + r,
                fill=fill, outline=outline, width=2 if is_new or host.gateway else 1,
                tags=("host", host.ip),
            )
            if labeled or host.gateway:
                name = host.hostname or host.netbios or host.ip
                text = f"{name} (gateway)" if host.gateway else name
                canvas.create_text(
                    x, y + r + 3, anchor="n", text=text[:20], fill="#24292f",
                    font=self._small_font, tags=("host", host.ip),
                )
        if self._selected_ip in {host.ip for host in hosts}:
            index = next(i for i, host in enumerate(hosts) if host.ip == self._selected_ip)
            x, y = positions[index]
            r = radius + 6
            canvas.create_oval(
                x - r, y - r, x + r, y + r, outline=colors["select"], width=2, dash=(2, 2)
            )

        r = 13 if radius >= 6 else radius + 4
        local_tags = ("host", network.local_ip) if network.local_ip else ()
        canvas.create_oval(
            cx - r, cy - r, cx + r, cy + r,
            fill=colors["self"], outline="#ffffff", width=2, tags=local_tags,
        )
        caption = "This PC" + (f"\n{network.local_ip}" if network.local_ip else "")
        canvas.create_text(
            cx, cy + r + 4, anchor="n", text=caption, fill="#24292f", font=self._font, tags=local_tags
        )
        canvas.create_text(
            10, height - 10, anchor="sw",
            text=(
                f"Devices reachable from this PC on {network.interface or 'the LAN'}. "
                "Lines show reachability, not physical wiring."
            ),
            fill=colors["text"], font=self._small_font,
        )

    def _describe(self, host: Host) -> str:
        lines = [host.ip + ("   gateway" if host.gateway else "")]
        name = host.hostname or host.netbios
        if name:
            lines.append(name)
        hardware = host.mac or "MAC unknown"
        if host.vendor:
            hardware += f"   {host.vendor}"
        lines.append(hardware)
        lines.append(f"{_state_label(host.state)}   RTT {_format_rtt(host.rtt_ms)}")
        if host.ip in self._new_ips:
            lines.append("New since the previous scan")
        return "\n".join(lines)

    def _canvas_host(self, canvas: tk.Canvas, x: float, y: float) -> Host | None:
        """Host drawn at canvas coordinates ``(x, y)``, if any."""
        if canvas is self.map_canvas:
            if self._network is None:
                return None
            cell, columns, rows = self._map_geometry
            column, row = int((x - _MAP_MARGIN_X) // cell), int((y - _MAP_MARGIN_Y) // cell)
            if not (0 <= column < columns and 0 <= row < rows):
                return None
            address = self._network.ip_network.network_address + (row * columns + column)
            return self._hosts.get(str(address))
        # Topmost item first; labels are tagged with their host as well.
        for item in reversed(canvas.find_overlapping(x - 1, y - 1, x + 1, y + 1)):
            for tag in canvas.gettags(item):
                if tag in self._hosts:
                    return self._hosts[tag]
        return None

    def _on_canvas_motion(
        self, canvas: tk.Canvas, tooltip: _Tooltip, event: tk.Event
    ) -> None:
        host = self._canvas_host(canvas, canvas.canvasx(event.x), canvas.canvasy(event.y))
        if host is None:
            tooltip.hide()
            canvas.configure(cursor="")
            self._show_detail(self._hosts.get(self._selected_ip))
            return
        canvas.configure(cursor="hand2")
        tooltip.show(event.x_root + 14, event.y_root + 18, self._describe(host))
        self._show_detail(host)

    def _on_canvas_click(self, event: tk.Event) -> None:
        canvas = event.widget
        host = self._canvas_host(canvas, canvas.canvasx(event.x), canvas.canvasy(event.y))
        if host is not None:
            self._select_ip(host.ip)

    def _select_ip(self, ip: str) -> None:
        if self.table.exists(ip):
            self.table.selection_set(ip)
            self.table.focus(ip)
            self.table.see(ip)
            self._on_table_select()

    def _on_table_select(self, _event: tk.Event | None = None) -> None:
        selection = self.table.selection()
        self._selected_ip = selection[0] if selection else None
        self._show_detail(self._hosts.get(self._selected_ip))
        self._redraw_views()

    def _show_detail(self, host: Host | None) -> None:
        self.detail_var.set(" · ".join(self._describe(host).splitlines()) if host else "")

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
        if self._scanning:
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
        self._network = network
        self._redraw_views()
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
        self._network = None
        self._new_ips = set()
        self._selected_ip = None
        self.summary_var.set("")
        self.detail_var.set("")
        self._redraw_views()

    def _show_hosts(
        self, hosts: list[Host], *, final: bool, new_ips: set[str] | None = None
    ) -> None:
        if new_ips is not None:
            self._new_ips = set(new_ips)
        rows = self._sorted_rows(hosts)
        self._hosts = {host.ip: host for host in hosts}
        table = self.table
        table.delete(*table.get_children())
        for index, host in enumerate(rows):
            tags = [_STATE_TAGS.get(host.state, "up")]
            if host.ip in self._new_ips:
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
        self._redraw_views()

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
    root.geometry("980x640")
    NetscanApp(root)
    root.mainloop()
    return 0

if __name__ == "__main__":
    raise SystemExit(main())