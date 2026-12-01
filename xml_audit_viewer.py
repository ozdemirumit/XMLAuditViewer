#!/usr/bin/env python3
"""
XML Audit Viewer
========================

A GUI viewer for NetApp ONTAP and Huawei OceanStor (e.g. 5510) CIFS Security
Audit XML log files. Parses events,
auto-loads new lines as they arrive (like `tail -f`), and supports filtering
by EventID, Result, User, IP, time range, and free-text search across all fields.

Handles both logon events (4624/4625/4634) and file-operation events
(4656/4663/4670/4907) by unifying their User/IP/Object/Action fields.

- Single file, uses only Python standard library (tkinter).
- Compatible with Python 3.10+ (including 3.13/3.14).
- Assumes one <Event>...</Event> block per line (NetApp default).

Usage:
    python xml_audit_viewer.py
    python xml_audit_viewer.py audit_log.xml
    python xml_audit_viewer.py audit_log.xml --tail
    python xml_audit_viewer.py audit_log.xml --filter-ip 10.0.0.5 --only-failures
"""

import argparse
import csv
import os
import queue
import re
import sys
import threading
import time
import tkinter as tk
import xml.etree.ElementTree as ET
from collections import Counter
from datetime import datetime
from tkinter import filedialog, messagebox, ttk

__version__ = "1.2.0"   # keep in sync with pyproject.toml

# ---------------------------------------------------------------------------
# Configuration constants
# ---------------------------------------------------------------------------

POLL_INTERVAL = 1.0          # Tail polling interval (seconds)
MAX_DISPLAY_ROWS = 10000     # Maximum rows shown in Treeview at one time
EVENT_RE = re.compile(rb"<Event\b.*?</Event>", re.DOTALL)


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------

PARSE_STATS = {"failed": 0, "repaired": 0}
_BAD_AMP = re.compile(r"&(?!(?:amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);)")
_BAD_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")


def _parse_lenient(xml_bytes: bytes):
    """Retry parsing events that strict XML rejects: bare '&' in file names,
    control characters, or non-UTF-8 bytes (e.g. legacy Turkish code pages)."""
    for enc in ("utf-8", "cp1254", "latin-1"):
        try:
            text = xml_bytes.decode(enc)
            break
        except UnicodeDecodeError:
            continue
    text = _BAD_CTRL.sub("", _BAD_AMP.sub("&amp;", text))
    text = re.sub(r"^\s*<\?xml[^>]*\?>", "", text)
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return None
    PARSE_STATS["repaired"] += 1
    return root


def parse_event(xml_bytes: bytes) -> dict | None:
    """Parse a single <Event>...</Event> block and return as dict."""
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError:
        root = _parse_lenient(xml_bytes)
        if root is None:
            PARSE_STATS["failed"] += 1
            return None

    # Huawei events carry an xmlns on <Event>; strip namespaces so the same
    # find() calls work for every vendor.
    ns = ""
    if root.tag.startswith("{"):
        ns = root.tag[1:].split("}", 1)[0]
    for el in root.iter():
        if isinstance(el.tag, str) and "}" in el.tag:
            el.tag = el.tag.split("}", 1)[1]

    rec = {
        "EventID": "",
        "EventName": "",
        "Source": "",
        "Result": "",
        "Time": "",
        "Computer": "",
        "Channel": "",
        "Vendor": "NetApp",
        "VendorDetected": "NetApp",
        "Share": "",
        "Path": "",
        "AccessText": "",
        # Logon events use these
        "IpAddress": "",
        "IpPort": "",
        "TargetUserName": "",
        "TargetDomainName": "",
        "TargetUserSid": "",
        "TargetUserIsLocal": "",
        "Status": "",
        "FailureReason": "",
        "FailureReasonString": "",
        "AuthenticationPackageName": "",
        "LogonType": "",
        # File-operation events use these
        "SubjectIP": "",
        "SubjectUserName": "",
        "SubjectDomainName": "",
        "SubjectUserSid": "",
        "SubjectUserIsLocal": "",
        "ObjectServer": "",
        "ObjectType": "",
        "ObjectName": "",
        "HandleID": "",
        "AccessList": "",
        "AccessMask": "",
        "DesiredAccess": "",
        "InformationRequested": "",
        "Attributes": "",
        "OldSD": "",
        "NewSD": "",
        # Unified columns - filled from either logon or file-op fields
        "User": "",
        "Domain": "",
        "IP": "",
        "Object": "",
        "Action": "",
        "_extra": {},
    }

    sysn = root.find("System")
    if sysn is not None:
        for k in ("EventID", "EventName", "Version", "Source",
                  "Level", "Opcode", "Computer", "Channel"):
            el = sysn.find(k)
            if el is not None and el.text:
                if k in rec:
                    rec[k] = el.text.strip()
                else:
                    rec["_extra"][k] = el.text.strip()
        prov = sysn.find("Provider")
        if "huawei" in (ns + (prov.attrib.get("Name", "") if prov is not None
                              else "")).lower():
            rec["Vendor"] = rec["VendorDetected"] = "Huawei"
        known = {"EventID", "EventName", "Version", "Source", "Level", "Opcode",
                 "Computer", "Channel", "Result", "TimeCreated", "Provider"}
        for child in sysn:
            if child.tag not in known and child.text and child.text.strip():
                rec["_extra"][child.tag] = child.text.strip()
        r = sysn.find("Result")
        if r is not None and r.text:
            rec["Result"] = r.text.strip()
        t = sysn.find("TimeCreated")
        if t is not None:
            rec["Time"] = t.attrib.get("SystemTime", "")

    ed = root.find("EventData")
    if ed is not None:
        for d in ed.findall("Data"):
            name = d.attrib.get("Name", "")
            value = (d.text or "").strip()
            if not name:
                continue
            if name in rec:
                rec[name] = value
            else:
                rec["_extra"][name] = value
            # Keep informative attributes (e.g. Huawei SubjectUnix Uid/Gid)
            if not value:
                attrs = {k: v for k, v in d.attrib.items() if k != "Name"}
                if attrs and name not in rec:
                    rec["_extra"][name] = ", ".join(
                        f"{k}={v}" for k, v in attrs.items())

    # Unified columns: prefer Subject* (file ops) when present, else Target* (logon)
    rec["User"]   = rec["SubjectUserName"]   or rec["TargetUserName"]
    rec["Domain"] = rec["SubjectDomainName"] or rec["TargetDomainName"]
    rec["IP"]     = rec["SubjectIP"]         or rec["IpAddress"]
    rec["Object"] = rec["ObjectName"]
    # ObjectName looks like "(ShareName);/dir/file"
    m = re.match(r"\(([^)]*)\);\s*(.*)$", rec["ObjectName"], re.DOTALL)
    if m:
        rec["Share"], rec["Path"] = m.group(1), m.group(2).strip()
    else:
        rec["Path"] = rec["ObjectName"]
    rec["AccessText"] = decode_access_list(rec["AccessList"])
    # "Action" summary: depends on event type
    eid = rec["EventID"]
    if eid in ("4656", "4663"):
        rec["Action"] = (rec["DesiredAccess"]
                         or rec["InformationRequested"]
                         or rec["AccessText"]
                         or rec["AccessList"])
    elif eid == "4660":
        rec["Action"] = "Object deleted"
    elif eid == "4658":
        rec["Action"] = "Handle closed"
    elif eid == "4670":
        rec["Action"] = "Permissions changed"
    elif eid == "4907":
        rec["Action"] = "Audit settings changed"
    elif eid in ("4624", "4625", "4634"):
        rec["Action"] = rec["FailureReasonString"]   # only failures populate
        if not rec["Action"] and rec["LogonType"]:
            rec["Action"] = f"LogonType {rec['LogonType']}"
    if not rec["EventName"]:
        rec["EventName"] = EVENT_NAMES.get(eid, "")

    rec["TimeDisplay"] = _format_time(rec["Time"])
    return rec


EVENT_NAMES = {
    "4624": "Logon Attempt", "4625": "Logon Failure", "4634": "Logoff",
    "4656": "Open Object", "4658": "Close Handle", "4660": "Delete Object",
    "4663": "Get Object Attributes", "4670": "Permissions Changed",
    "4907": "Auditing Settings Changed",
}

# Windows-style access-right message codes used in AccessList (%%NNNN)
ACCESS_CODES = {
    "1537": "DELETE", "1538": "READ_CONTROL", "1539": "WRITE_DAC",
    "1540": "WRITE_OWNER", "1541": "SYNCHRONIZE",
    "4416": "ReadData/ListDirectory", "4417": "WriteData/AddFile",
    "4418": "AppendData/AddSubdirectory", "4419": "ReadEA", "4420": "WriteEA",
    "4421": "Execute/Traverse", "4422": "DeleteChild",
    "4423": "ReadAttributes", "4424": "WriteAttributes",
}


def decode_access_list(access_list: str) -> str:
    """'%%4416 %%4423' -> 'ReadData/ListDirectory; ReadAttributes'"""
    if not access_list:
        return ""
    names = [ACCESS_CODES.get(c, f"%%{c}")
             for c in re.findall(r"%%(\d+)", access_list)]
    return "; ".join(names)


def _format_time(iso: str) -> str:
    """ '2026-04-03T13:15:25.954874000Z' -> '2026-04-03 13:15:25' """
    if not iso:
        return ""
    try:
        clean = iso.rstrip("Z")
        if "." in clean:
            head, frac = clean.split(".", 1)
            clean = f"{head}.{frac[:6]}"   # truncate to microseconds
        return datetime.fromisoformat(clean).strftime("%Y-%m-%d %H:%M:%S")
    except (ValueError, TypeError):
        return iso


# ---------------------------------------------------------------------------
# Tail thread
# ---------------------------------------------------------------------------

class TailReader(threading.Thread):
    """Watch file in background, push parsed events to queue."""

    def __init__(self, path: str, out_queue: queue.Queue,
                 stop_event: threading.Event, poll: float = POLL_INTERVAL,
                 start_at_end: bool = False, follow: bool = True,
                 start_pos: int | None = None, tag=None):
        super().__init__(daemon=True)
        self.tag = tag                  # identifies the owning tab (GUI)
        self.path = path
        self.q = out_queue
        self.stop_event = stop_event
        self.poll = poll
        self.start_at_end = start_at_end
        self.follow = follow            # False: read once and stop (Open File)
        self.start_pos = start_pos      # resume tailing from this offset
        self._buf = b""
        self._pos = 0

    def _emit(self, kind: str, payload):
        if self.tag is None:
            self.q.put((kind, payload))
        else:
            self.q.put((kind, payload, self.tag))

    def _read_chunk(self, start: int) -> tuple[bytes, int]:
        with open(self.path, "rb") as f:
            f.seek(start)
            chunk = f.read()
            new_pos = f.tell()
        return chunk, new_pos

    def _consume(self, data: bytes) -> list[dict]:
        """Append data to buffer and extract complete <Event>...</Event> blocks."""
        self._buf += data
        events = []
        last = 0
        for m in EVENT_RE.finditer(self._buf):
            ev = parse_event(m.group(0))
            if ev:
                events.append(ev)
            last = m.end()
        # Keep trailing fragment (might be a partial event) in buffer
        self._buf = self._buf[last:]
        return events

    def _stat_signature(self):
        """Return a tuple that changes when the file is rotated/recreated.
        On POSIX this is (st_ino, st_dev). On Windows st_ino is also populated
        and changes when a file is deleted+recreated or moved-aside+new.
        Returns None if the file can't be stat'ed (deleted)."""
        try:
            st = os.stat(self.path)
        except OSError:
            return None
        return (st.st_ino, st.st_dev)

    def _head_signature(self):
        """Read up to 4 KB from the start of the file. This is used as a
        fingerprint: if the file is truncated and rewritten in place (same
        inode), the head content almost certainly differs (different timestamps,
        provider IDs, etc.). 4 KB is chosen to span several events worth of
        data so accidental-collision is vanishingly unlikely on audit logs
        that include high-resolution timestamps.
        Returns None on error."""
        try:
            with open(self.path, "rb") as f:
                return f.read(4096)
        except OSError:
            return None

    def run(self):
        self._file_sig = self._stat_signature()
        self._head_sig = self._head_signature()
        if self.start_pos is not None:
            # Resume right after what "Open File" already loaded
            try:
                self._pos = min(self.start_pos, os.path.getsize(self.path))
            except OSError as e:
                self._emit("error", f"Cannot open file: {e}")
                return
            self._emit("initial", [])
        elif self.start_at_end:
            # Only watch the end of the file, do not re-read existing content
            try:
                self._pos = os.path.getsize(self.path)
            except OSError as e:
                self._emit("error", f"Cannot open file: {e}")
                return
            self._emit("initial", [])
        else:
            try:
                chunk, self._pos = self._read_chunk(0)
            except OSError as e:
                self._emit("error", f"Cannot open file: {e}")
                return
            initial = self._consume(chunk)
            if self.stop_event.is_set():
                return
            self._emit("initial", initial)
            if not self.follow:
                self._emit("loaded", self._pos)
                return

        missing_since = None

        while not self.stop_event.is_set():
            try:
                st = os.stat(self.path)
                size = st.st_size
                current_sig = (st.st_ino, st.st_dev)
            except OSError:
                if missing_since is None:
                    missing_since = time.time()
                self.stop_event.wait(self.poll)
                continue

            rotated = False

            # File reappeared after being missing -> treat as rotation
            if missing_since is not None:
                missing_since = None
                rotated = True

            # Inode/device changed -> file was rotated (renamed + new created)
            elif self._file_sig is not None and current_sig != self._file_sig:
                rotated = True

            # In-place truncation detectable by size
            elif size < self._pos:
                rotated = True

            # In-place truncation where the rewrite already grew past our
            # previous position: check if the file head content changed in
            # a way that cannot be explained by normal growth.
            # Normal growth: new head starts with old head (old is a prefix).
            # Rotation: new head differs in the overlapping region.
            elif self._head_sig is not None:
                new_head = self._head_signature()
                if new_head is not None:
                    old = self._head_sig
                    overlap = min(len(old), len(new_head))
                    if overlap > 0 and old[:overlap] != new_head[:overlap]:
                        rotated = True

            if rotated:
                self._pos = 0
                self._buf = b""
                self._file_sig = current_sig
                self._head_sig = self._head_signature()
                self._emit("rotated", None)
                # Re-stat in case head-read changed nothing else; fall through
                # to read the new content below.
                try:
                    size = os.path.getsize(self.path)
                except OSError:
                    self.stop_event.wait(self.poll)
                    continue

            if size > self._pos:
                try:
                    chunk, new_pos = self._read_chunk(self._pos)
                except OSError:
                    self.stop_event.wait(self.poll)
                    continue
                self._pos = new_pos
                # Refresh head signature periodically (after meaningful growth)
                if self._head_sig is None or len(self._head_sig) < 4096:
                    self._head_sig = self._head_signature()
                new_events = self._consume(chunk)
                if new_events:
                    self._emit("new", new_events)

            self.stop_event.wait(self.poll)


# ---------------------------------------------------------------------------
# GUI
# ---------------------------------------------------------------------------

DETAIL_ORDER = [
    "Time", "Vendor", "EventID", "EventName", "Source", "Result",
    "Computer", "Channel",
    "User", "Domain", "IP", "IpPort",
    "IpAddress", "TargetUserName", "TargetDomainName", "TargetUserSid",
    "TargetUserIsLocal", "Status", "FailureReason", "FailureReasonString",
    "AuthenticationPackageName", "LogonType",
    "SubjectIP", "SubjectUserName", "SubjectDomainName", "SubjectUserSid",
    "SubjectUserIsLocal",
    "ObjectServer", "ObjectType", "Share", "Path", "ObjectName", "HandleID",
    "AccessText", "AccessList", "AccessMask", "DesiredAccess",
    "InformationRequested", "Attributes", "OldSD", "NewSD",
]


class FileTab:
    """State of one opened audit file (one notebook tab)."""

    def __init__(self, tid: int, path: str, title: str, frame, tree):
        self.tid = tid
        self.path = path
        self.title = title
        self.folder = ""               # set for "Folder (rotated)" tabs
        self.frame = frame
        self.tree = tree
        self.events: list[dict] = []
        self.filtered_indices: list[int] = []
        self.stop: threading.Event | None = None
        self.tailing = False
        self.loaded_path = ""          # file loaded by "Open File"
        self.loaded_pos: int | None = None
        self.gen = 0                   # bumped on reset; drops stale messages
        self.dirty = False             # tree needs re-rendering
        self.sort_reverse: dict[str, bool] = {}


class AuditViewer(tk.Tk):

    COLUMNS = [
        ("TimeDisplay", "Time",     150),
        ("EventID",     "ID",       60),
        ("EventName",   "Event",    160),
        ("Result",      "Result",   100),
        ("IP",          "IP",       125),
        ("User",        "User",     130),
        ("Domain",      "Domain",   100),
        ("Share",       "Share",    110),
        ("Path",        "Object",   320),
        ("Action",      "Action / Reason", 260),
    ]

    def __init__(self):
        super().__init__()
        self.title(f"XML Audit Viewer  v{__version__}")
        self.geometry("1340x800")
        self.minsize(900, 500)

        # One FileTab per opened file; all share the filters below.
        self.tabs: dict[int, FileTab] = {}
        self._next_tid = 1
        self.queue: queue.Queue = queue.Queue()
        self._known_event_ids: set[str] = set()
        self._known_event_names: set[str] = set()
        self._known_actions: set[str] = set()

        # Filter variables (shared by every tab)
        self.path_var       = tk.StringVar()
        self.filter_eventid = tk.StringVar(value="All")
        self.filter_result  = tk.StringVar(value="All")
        self.vendor_mode    = tk.StringVar(value="Auto")
        self.filter_event   = tk.StringVar()
        self.filter_action  = tk.StringVar()
        self.filter_user    = tk.StringVar()
        self.filter_ip      = tk.StringVar()
        self.filter_search  = tk.StringVar()
        self.filter_from    = tk.StringVar()
        self.filter_to      = tk.StringVar()
        self.autoscroll     = tk.BooleanVar(value=True)
        self.live_filter    = tk.BooleanVar(value=True)
        self.scope_all      = tk.BooleanVar(value=False)

        self._build_ui()
        self.after(150, self._drain_queue)
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    # ---------------------------------------------------- current-tab helpers

    @property
    def cur(self) -> "FileTab | None":
        try:
            sel = self.notebook.select()
        except tk.TclError:
            return None
        if not sel:
            return None
        for t in self.tabs.values():
            if str(t.frame) == str(sel):
                return t
        return None

    # ------------------------------------------------------------------ UI

    def _build_ui(self):
        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure("Treeview", rowheight=22, font=("Segoe UI", 9))
        style.configure("Treeview.Heading", font=("Segoe UI", 9, "bold"))

        # ---- Top bar, row 1: file selection and tail control ----
        top = ttk.Frame(self, padding=(10, 8, 10, 0))
        top.pack(fill="x")
        ttk.Label(top, text="File:").pack(side="left")
        ttk.Entry(top, textvariable=self.path_var).pack(
            side="left", fill="x", expand=True, padx=6)
        ttk.Button(top, text="Browse...", command=self._browse).pack(side="left")
        ttk.Button(top, text="Open File", command=self._open_file).pack(
            side="left", padx=(6, 0))
        self.tail_btn = ttk.Button(top, text="Start Tail",
                                   command=self._toggle_tail)
        self.tail_btn.pack(side="left", padx=(6, 0))
        ttk.Button(top, text="Open All in Folder...",
                   command=self._open_all_in_folder).pack(side="left", padx=(6, 0))
        ttk.Button(top, text="Folder (rotated)...",
                   command=self._open_directory).pack(side="left", padx=(6, 0))
        ttk.Button(top, text="Close Tab", command=self._close_tab).pack(
            side="left", padx=(6, 0))
        ttk.Button(top, text="Close All", command=self._close_all_tabs).pack(
            side="left", padx=(6, 0))

        # ---- Top bar, row 2: vendor, reload, statistics, export ----
        top2 = ttk.Frame(self, padding=(10, 4, 10, 4))
        top2.pack(fill="x")
        ttk.Label(top2, text="Vendor:").pack(side="left", padx=(0, 2))
        vcombo = ttk.Combobox(top2, textvariable=self.vendor_mode, width=8,
                              values=["Auto", "NetApp", "Huawei"],
                              state="readonly")
        vcombo.pack(side="left")
        vcombo.bind("<<ComboboxSelected>>", lambda _e: self._on_vendor_changed())
        ttk.Button(top2, text="Reload", command=self._reload).pack(
            side="left", padx=(10, 0))
        ttk.Button(top2, text="Statistics...", command=self._show_stats).pack(
            side="left", padx=(6, 0))
        ttk.Button(top2, text="Export CSV...", command=self._export_csv).pack(
            side="left", padx=(6, 0))
        ttk.Checkbutton(top2, text="Statistics / CSV for all tabs",
                        variable=self.scope_all).pack(side="left", padx=(10, 0))

        # ---- Filter panel ----
        flt = ttk.LabelFrame(self, text="Filters (apply to all tabs)",
                             padding=(10, 6))
        flt.pack(fill="x", padx=10, pady=(0, 4))

        ttk.Label(flt, text="Event ID:").grid(row=0, column=0, sticky="w")
        self.eventid_combo = ttk.Combobox(
            flt, textvariable=self.filter_eventid,
            values=["All"], width=10, state="readonly")
        self.eventid_combo.grid(row=0, column=1, padx=(4, 12))

        ttk.Label(flt, text="Result:").grid(row=0, column=2, sticky="w")
        self.result_combo = ttk.Combobox(
            flt, textvariable=self.filter_result,
            values=["All", "Audit Success", "Audit Failure"],
            width=15, state="readonly")
        self.result_combo.grid(row=0, column=3, padx=(4, 12))

        ttk.Label(flt, text="User contains:").grid(row=0, column=4, sticky="w")
        e_user = ttk.Entry(flt, textvariable=self.filter_user, width=18)
        e_user.grid(row=0, column=5, padx=(4, 12))

        ttk.Label(flt, text="IP contains:").grid(row=0, column=6, sticky="w")
        e_ip = ttk.Entry(flt, textvariable=self.filter_ip, width=18)
        e_ip.grid(row=0, column=7, padx=(4, 12))

        # --- Event name / action (row 1) ---
        ttk.Label(flt, text="Event contains:").grid(
            row=1, column=0, sticky="w", pady=(6, 0))
        self.event_combo = ttk.Combobox(flt, textvariable=self.filter_event,
                                        values=[], width=26)
        self.event_combo.grid(row=1, column=1, columnspan=3, sticky="we",
                              padx=(4, 12), pady=(6, 0))
        ttk.Label(flt, text="Action / Reason contains:").grid(
            row=1, column=4, sticky="w", pady=(6, 0))
        self.action_combo = ttk.Combobox(flt, textvariable=self.filter_action,
                                         values=[], width=40)
        self.action_combo.grid(row=1, column=5, columnspan=3, sticky="we",
                               padx=(4, 12), pady=(6, 0))

        # --- Time range (row 2) ---
        ttk.Label(flt, text="From (YYYY-MM-DD HH:MM):").grid(
            row=2, column=0, sticky="w", pady=(6, 0))
        e_from = ttk.Entry(flt, textvariable=self.filter_from, width=20)
        e_from.grid(row=2, column=1, columnspan=2, sticky="w",
                    padx=(4, 12), pady=(6, 0))
        ttk.Label(flt, text="To (YYYY-MM-DD HH:MM):").grid(
            row=2, column=3, sticky="w", pady=(6, 0))
        e_to = ttk.Entry(flt, textvariable=self.filter_to, width=20)
        e_to.grid(row=2, column=4, columnspan=2, sticky="w",
                  padx=(4, 12), pady=(6, 0))
        ttk.Button(flt, text="Last 1 hour",
                   command=lambda: self._set_relative_range(60)).grid(
            row=2, column=6, padx=(0, 4), pady=(6, 0))
        ttk.Button(flt, text="Last 24 hours",
                   command=lambda: self._set_relative_range(60 * 24)).grid(
            row=2, column=7, padx=(0, 4), pady=(6, 0))

        # --- Search + buttons (row 3) ---
        ttk.Label(flt, text="Search (all fields):").grid(
            row=3, column=0, sticky="w", pady=(6, 0))
        e_search = ttk.Entry(flt, textvariable=self.filter_search, width=40)
        e_search.grid(row=3, column=1, columnspan=3, sticky="we",
                      padx=(4, 12), pady=(6, 0))

        ttk.Button(flt, text="Apply", command=self._apply_filters).grid(
            row=3, column=4, padx=(0, 6), pady=(6, 0))
        ttk.Button(flt, text="Reset", command=self._reset_filters).grid(
            row=3, column=5, padx=(0, 6), pady=(6, 0))
        ttk.Checkbutton(flt, text="Auto-scroll",
                        variable=self.autoscroll).grid(
            row=3, column=6, sticky="w", pady=(6, 0))
        ttk.Checkbutton(flt, text="Filter as you type",
                        variable=self.live_filter).grid(
            row=3, column=7, sticky="w", pady=(6, 0))

        # Press Enter to apply filter
        for w in (e_user, e_ip, e_search, e_from, e_to,
                  self.event_combo, self.action_combo):
            w.bind("<Return>", lambda _e: self._apply_filters())
        # Live filtering (debounced)
        for var in (self.filter_user, self.filter_ip, self.filter_search,
                    self.filter_from, self.filter_to, self.filter_event,
                    self.filter_action):
            var.trace_add("write", self._on_filter_typed)
        self.eventid_combo.bind("<<ComboboxSelected>>",
                                lambda _e: self._apply_filters())
        self.result_combo.bind("<<ComboboxSelected>>",
                               lambda _e: self._apply_filters())
        for cb in (self.event_combo, self.action_combo):
            cb.bind("<<ComboboxSelected>>", lambda _e: self._apply_filters())

        # ---- Main panel: file tabs + event details ----
        paned = ttk.PanedWindow(self, orient="vertical")
        paned.pack(fill="both", expand=True, padx=10, pady=(0, 4))

        self.notebook = ttk.Notebook(paned)
        paned.add(self.notebook, weight=3)
        self.notebook.bind("<<NotebookTabChanged>>", self._on_tab_changed)
        # middle-click a tab header to close it; right-click for a menu
        self.notebook.bind("<Button-2>", self._on_tab_middle_click)
        self.notebook.bind("<Button-3>", self._on_tab_right_click)
        self.bind_all("<Control-w>", lambda _e: self._close_tab())
        self.bind_all("<Control-W>", lambda _e: self._close_all_tabs())
        self._tab_menu = tk.Menu(self, tearoff=0)

        # Right-click context menu (shared)
        self._ctx_menu = tk.Menu(self, tearoff=0)

        detail_frame = ttk.LabelFrame(paned, text="Event details")
        paned.add(detail_frame, weight=1)
        self.detail = tk.Text(detail_frame, wrap="word", height=10,
                              font=("Consolas", 9))
        self.detail.pack(fill="both", expand=True, padx=4, pady=4)
        self.detail.configure(state="disabled")

        self.status_var = tk.StringVar(value="Ready. Select an XML file.")
        bar = ttk.Frame(self, relief="sunken")
        bar.pack(fill="x", side="bottom")
        ttk.Label(bar, text=f"v{__version__}", anchor="e",
                  padding=(8, 4)).pack(side="right")
        ttk.Label(bar, textvariable=self.status_var, anchor="w",
                  padding=(8, 4)).pack(side="left", fill="x", expand=True)

    # ------------------------------------------------------------- Tab mgmt

    def _add_tab(self, path: str, title: str | None = None) -> FileTab:
        tid = self._next_tid
        self._next_tid += 1
        frame = ttk.Frame(self.notebook)
        cols = [c[0] for c in self.COLUMNS]
        tree = ttk.Treeview(frame, columns=cols, show="headings",
                            selectmode="browse")
        tab = FileTab(tid, path, title or os.path.basename(path), frame, tree)
        for key, label, width in self.COLUMNS:
            tree.heading(key, text=label,
                         command=lambda k=key, t=tab: self._sort_by(t, k))
            tree.column(key, width=width, anchor="w", stretch=True)
        tree.tag_configure("failure", background="#fde2e2")
        tree.tag_configure("success", background="#e7f4ea")

        vsb = ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
        hsb = ttk.Scrollbar(frame, orient="horizontal", command=tree.xview)
        tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
        tree.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")
        hsb.grid(row=1, column=0, sticky="we")
        frame.rowconfigure(0, weight=1)
        frame.columnconfigure(0, weight=1)

        tree.bind("<<TreeviewSelect>>", lambda e, t=tab: self._on_select(e, t))
        for seq in ("<Button-3>", "<Button-2>", "<Control-Button-1>"):
            tree.bind(seq, lambda e, t=tab: self._show_context_menu(e, t))

        self.tabs[tid] = tab
        self.notebook.add(frame, text=self._tab_label(tab))
        self.notebook.select(frame)
        return tab

    @staticmethod
    def _tab_label(tab: FileTab) -> str:
        mark = "● " if tab.tailing else ""
        return (f"{mark}{tab.title} "
                f"({len(tab.filtered_indices):,}/{len(tab.events):,})")

    def _update_tab_title(self, tab: FileTab):
        try:
            self.notebook.tab(tab.frame, text=self._tab_label(tab))
        except tk.TclError:
            pass

    def _find_tab(self, path: str) -> "FileTab | None":
        norm = os.path.normcase(os.path.abspath(path))
        for t in self.tabs.values():
            if not t.folder and os.path.normcase(t.path) == norm:
                return t
        return None

    def _close_tab(self, tab: "FileTab | None" = None):
        tab = tab or self.cur
        if tab is None:
            return
        self._stop_tail(tab)
        tab.gen += 1
        self.tabs.pop(tab.tid, None)
        try:
            self.notebook.forget(tab.frame)
        except tk.TclError:
            pass
        tab.frame.destroy()
        self._set_detail("")
        self._on_tab_changed()

    def _tab_at(self, event) -> "FileTab | None":
        """The tab whose header is under the mouse pointer, if any."""
        try:
            idx = self.notebook.index(f"@{event.x},{event.y}")
        except tk.TclError:
            return None
        frames = self.notebook.tabs()
        if 0 <= idx < len(frames):
            for t in self.tabs.values():
                if str(t.frame) == str(frames[idx]):
                    return t
        return None

    def _on_tab_middle_click(self, event):
        tab = self._tab_at(event)
        if tab:
            self._close_tab(tab)

    def _on_tab_right_click(self, event):
        tab = self._tab_at(event)
        if tab is None:
            return
        self.notebook.select(tab.frame)
        m = self._tab_menu
        m.delete(0, "end")
        m.add_command(label="Close this tab",
                      command=lambda t=tab: self._close_tab(t))
        m.add_command(label="Close other tabs",
                      state="normal" if len(self.tabs) > 1 else "disabled",
                      command=lambda t=tab: self._close_all_tabs(keep=t))
        m.add_command(label="Close all tabs",
                      command=self._close_all_tabs)
        try:
            m.tk_popup(event.x_root, event.y_root)
        finally:
            m.grab_release()

    def _close_all_tabs(self, keep: "FileTab | None" = None):
        """Close every tab (or every tab except `keep`)."""
        for t in list(self.tabs.values()):
            if t is not keep:
                self._close_tab(t)

    def _on_tab_changed(self, _event=None):
        tab = self.cur
        self._set_detail("")
        if tab is None:
            self.tail_btn.configure(text="Start Tail")
            self.path_var.set("")
            self._update_status()
            return
        self.path_var.set(tab.folder or tab.path)
        self.tail_btn.configure(
            text="Stop Tail" if tab.tailing else "Start Tail")
        if tab.dirty:
            self._render_tab(tab)
        self._update_status()

    # ----------------------------------------------------------- Open / tail

    def _browse(self):
        paths = filedialog.askopenfilenames(
            title="Select one or more audit XML files",
            filetypes=[("XML files", "*.xml"), ("All files", "*.*")])
        for p in self.tk.splitlist(paths):
            self._open_path(p)

    def _open_file(self):
        """Open the file named in the File box in a new tab (or reload its tab)."""
        path = self.path_var.get().strip()
        if not path or not os.path.isfile(path):
            messagebox.showerror("Error", "Please select a valid XML file.")
            return
        self._open_path(path)

    def _open_path(self, path: str, tail: bool = False) -> "FileTab | None":
        """Load a file into its own tab (reusing the tab if already open)."""
        path = os.path.abspath(path)
        if not os.path.isfile(path):
            messagebox.showerror("Error", f"Not a file:\n{path}")
            return None
        tab = self._find_tab(path)
        if tab is None:
            tab = self._add_tab(path)
        else:
            self.notebook.select(tab.frame)
        if tail:
            self._start_tail(tab)
        else:
            self._load_tab(tab)
        return tab

    def _reset_tab(self, tab: FileTab):
        tab.events.clear()
        tab.filtered_indices.clear()
        tab.loaded_pos = None
        tab.gen += 1
        self._clear_tree(tab)
        tab.dirty = False
        if tab is self.cur:
            self._set_detail("")
        self._update_tab_title(tab)

    def _load_tab(self, tab: FileTab):
        """Load the whole file once. No live following."""
        self._stop_tail(tab)
        self._reset_tab(tab)
        tab.loaded_path = tab.path
        tab.stop = threading.Event()
        TailReader(tab.path, self.queue, tab.stop, follow=False,
                   tag=(tab.tid, tab.gen)).start()
        self.status_var.set(f"Loading: {tab.path}")

    def _start_tail(self, tab: "FileTab | None" = None):
        """Follow the file for new events. If it was already opened with
        "Open File", continue from where that load ended; otherwise read the
        file from the start and then follow it."""
        tab = tab or self.cur
        if tab is None:
            return
        if tab.folder:
            if not tab.tailing:
                self._tail_folder_latest(tab)
            return
        if not os.path.isfile(tab.path):
            messagebox.showerror("Error", f"File not found:\n{tab.path}")
            return
        resume = (tab.loaded_pos if tab.loaded_path == tab.path
                  and tab.events else None)
        self._stop_tail(tab)
        if resume is None:
            self._reset_tab(tab)
            tab.loaded_path = ""
        tab.stop = threading.Event()
        TailReader(tab.path, self.queue, tab.stop, start_pos=resume,
                   tag=(tab.tid, tab.gen)).start()
        tab.tailing = True
        self._after_tail_state_change(tab)
        self.status_var.set(f"Tailing: {tab.path}")

    def _tail_folder_latest(self, tab: FileTab):
        """Follow only the end of the newest file of a folder tab."""
        if not os.path.isfile(tab.path):
            return
        tab.stop = threading.Event()
        TailReader(tab.path, self.queue, tab.stop, start_at_end=True,
                   tag=(tab.tid, tab.gen)).start()
        tab.tailing = True
        self._after_tail_state_change(tab)

    def _stop_tail(self, tab: "FileTab | None" = None):
        tab = tab or self.cur
        if tab is None:
            return
        if tab.stop is not None:
            tab.stop.set()
        tab.stop = None
        tab.tailing = False
        self._after_tail_state_change(tab)

    def _after_tail_state_change(self, tab: FileTab):
        self._update_tab_title(tab)
        if tab is self.cur:
            self.tail_btn.configure(
                text="Stop Tail" if tab.tailing else "Start Tail")

    def _toggle_tail(self):
        tab = self.cur
        if tab is None:
            path = self.path_var.get().strip()
            if path and os.path.isfile(path):
                self._open_path(path, tail=True)
            else:
                messagebox.showerror("Error", "Please select a valid XML file.")
            return
        if tab.tailing:
            self._stop_tail(tab)
            self.status_var.set("Tail stopped.")
        else:
            self._start_tail(tab)

    def _reload(self):
        """Re-read the current tab from scratch, keeping tail on if it was on."""
        tab = self.cur
        if tab is None:
            return
        if tab.folder:
            self._load_folder(tab.folder, tab)
            return
        was_tailing = tab.tailing
        tab.loaded_path = ""
        if was_tailing:
            self._start_tail(tab)
        else:
            self._load_tab(tab)

    def _open_directory(self):
        """Pick a folder; load every audit XML in it (rotated files included)
        oldest -> newest into ONE tab, then tail the newest file."""
        d = filedialog.askdirectory(
            title="Select audit XML folder (including rotated files)")
        if d:
            self._load_folder(d)

    @staticmethod
    def _list_audit_files(d: str) -> "list[tuple[float, str]] | None":
        """(mtime, path) of the audit XML files in a folder, oldest first;
        None if the folder cannot be read."""
        try:
            entries = os.listdir(d)
        except OSError as e:
            messagebox.showerror("Error", f"Cannot read folder: {e}")
            return None
        # .xml and variants such as .xml-1, .xml.0
        pattern = re.compile(r"\.xml(?:[._-]\d+)?$", re.IGNORECASE)
        files = []
        for name in entries:
            full = os.path.join(d, name)
            if not os.path.isfile(full) or not pattern.search(name):
                continue
            try:
                files.append((os.path.getmtime(full), full))
            except OSError:
                continue
        files.sort(key=lambda x: x[0])          # oldest -> newest
        return files

    def _open_all_in_folder(self):
        d = filedialog.askdirectory(
            title="Select a folder - every audit XML file in it opens in its own tab")
        if d:
            self._open_all_in_dir(d)

    def _open_all_in_dir(self, d: str, confirm: bool = True) -> int:
        """Open every audit XML file of a folder, one tab per file (oldest
        first). Returns the number of files opened."""
        files = self._list_audit_files(d)
        if files is None:
            return 0
        if not files:
            messagebox.showinfo(
                "Folder", "No audit XML files found in the folder.\n"
                "(.xml, .xml-1, .xml.0 ...)")
            return 0
        if confirm and len(files) > 20 and not messagebox.askyesno(
                "Open all files",
                f"The folder has {len(files)} audit files.\n"
                "Open every one in its own tab?"):
            return 0
        for _, fp in files:
            self._open_path(fp)
        self.status_var.set(f"Opened {len(files)} files from {d}")
        return len(files)

    def _load_folder(self, d: str, tab: "FileTab | None" = None):
        files = self._list_audit_files(d)
        if files is None:
            return
        if not files:
            messagebox.showinfo(
                "Folder", "No audit XML files found in the folder.\n"
                "(.xml, .xml-1, .xml.0 ...)")
            return

        latest = files[-1][1]
        title = f"{os.path.basename(os.path.normpath(d)) or d} ({len(files)} files)"

        if tab is None:
            for t in self.tabs.values():
                if t.folder == d:
                    tab = t
                    break
        if tab is None:
            tab = self._add_tab(latest, title)
        else:
            self.notebook.select(tab.frame)
        self._stop_tail(tab)
        self._reset_tab(tab)
        tab.folder = d
        tab.path = latest
        tab.title = title
        tab.loaded_path = ""

        total = 0
        errors = []
        for _, fp in files:
            try:
                with open(fp, "rb") as f:
                    data = f.read()
            except OSError as e:
                errors.append(f"{os.path.basename(fp)}: {e}")
                continue
            for m in EVENT_RE.finditer(data):
                ev = parse_event(m.group(0))
                if ev:
                    tab.events.append(ev)
                    total += 1

        self._relabel_vendor(tab.events)
        self._note_event_ids(tab.events)
        self.path_var.set(d)
        self._refilter_tab(tab)
        self._render_tab(tab)
        self._tail_folder_latest(tab)

        msg = (f"{len(files)} files, {total:,} events loaded. "
               f"Tail: {os.path.basename(latest)}")
        if errors:
            msg += f"  ({len(errors)} files unreadable)"
        self.status_var.set(msg)

    # ----------------------------------------------------------- Queue draining

    def _drain_queue(self):
        changed = set()
        try:
            while True:
                item = self.queue.get_nowait()
                if len(item) != 3:
                    continue
                kind, payload, tag = item
                tid, gen = tag
                tab = self.tabs.get(tid)
                if tab is None or tab.gen != gen:
                    continue                     # closed / reset meanwhile
                if kind == "error":
                    messagebox.showerror("Error", payload)
                    self._stop_tail(tab)
                elif kind == "initial":
                    self._relabel_vendor(payload)
                    tab.events.extend(payload)
                    self._note_event_ids(payload)
                    self._refilter_tab(tab)
                    if tab is self.cur:
                        self._render_tab(tab)
                    else:
                        tab.dirty = True
                    changed.add(tab)
                elif kind == "loaded":
                    tab.loaded_pos = payload
                    changed.add(tab)
                elif kind == "new":
                    self._relabel_vendor(payload)
                    start = len(tab.events)
                    tab.events.extend(payload)
                    self._note_event_ids(payload)
                    self._append_filtered_from(tab, start)
                    changed.add(tab)
                elif kind == "rotated":
                    tab.events.clear()
                    tab.filtered_indices.clear()
                    self._clear_tree(tab)
                    changed.add(tab)
                    self.status_var.set(
                        f"{tab.title}: file rotated - re-reading from start.")
        except queue.Empty:
            pass
        for tab in changed:
            self._update_tab_title(tab)
        if self.cur in changed:
            self._update_status()
        self.after(150, self._drain_queue)

    def _relabel_vendor(self, events: list[dict]):
        """Apply the Vendor selector: Auto keeps the detected vendor, otherwise
        the chosen vendor overrides the label."""
        mode = self.vendor_mode.get()
        for ev in events:
            ev["Vendor"] = (ev.get("VendorDetected", "NetApp")
                            if mode == "Auto" else mode)

    def _on_vendor_changed(self):
        for t in self.tabs.values():
            self._relabel_vendor(t.events)
        self._apply_filters()

    def _note_event_ids(self, events: list[dict]):
        """Remember the Event IDs, event names and actions seen so far; they
        fill the drop-down lists of the filters."""
        new = {e["EventID"] for e in events if e["EventID"]} \
            - self._known_event_ids
        if new:
            self._known_event_ids |= new
            self.eventid_combo["values"] = (
                ["All"] + sorted(self._known_event_ids))
        new = {e.get("EventName", "") for e in events} \
            - self._known_event_names - {""}
        if new:
            self._known_event_names |= new
            self.event_combo["values"] = sorted(self._known_event_names)
        if len(self._known_actions) < 300:     # long free-text; keep list sane
            new = {e.get("Action", "") for e in events} \
                - self._known_actions - {""}
            if new:
                self._known_actions |= new
                self.action_combo["values"] = sorted(self._known_actions)[:300]

    # ----------------------------------------------------------- Filtering

    def _make_filter(self):
        """Snapshot the filter widgets once; returns a fast predicate."""
        f_id = self.filter_eventid.get()
        f_res = self.filter_result.get()
        f_event = self.filter_event.get().strip().lower()
        f_action = self.filter_action.get().strip().lower()
        f_user = self.filter_user.get().strip().lower()
        f_ip = self.filter_ip.get().strip().lower()
        f_from = self.filter_from.get().strip()
        f_to = self.filter_to.get().strip()
        f_search = self.filter_search.get().strip().lower()

        def passes(ev: dict) -> bool:
            if f_id != "All" and ev.get("EventID") != f_id:
                return False
            if f_res != "All" and ev.get("Result") != f_res:
                return False
            if f_event and f_event not in ev.get("EventName", "").lower():
                return False
            if f_action and f_action not in ev.get("Action", "").lower():
                return False
            if f_user and f_user not in ev.get("User", "").lower():
                return False
            if f_ip and f_ip not in ev.get("IP", "").lower():
                return False
            # TimeDisplay = "YYYY-MM-DD HH:MM:SS" (string-comparable)
            td = ev.get("TimeDisplay", "")
            if f_from and td and td < f_from:
                return False
            if f_to and td and td > f_to:
                return False
            if f_search:
                parts = [str(v) for v in ev.values() if isinstance(v, str)]
                parts.extend(ev.get("_extra", {}).values())
                if f_search not in " ".join(parts).lower():
                    return False
            return True

        return passes

    def _passes(self, ev: dict) -> bool:
        return self._make_filter()(ev)

    def _set_relative_range(self, minutes: int):
        """Set filter to 'last N minutes' — uses the most recent event time
        across all open tabs as the reference (for live tail this means
        'last N min from now')."""
        if not any(t.events for t in self.tabs.values()):
            messagebox.showinfo("Time", "Open a file first.")
            return
        last_ts = ""
        for t in self.tabs.values():
            for ev in reversed(t.events):
                if ev.get("TimeDisplay"):
                    last_ts = max(last_ts, ev["TimeDisplay"])
                    break
        if not last_ts:
            return
        try:
            end = datetime.strptime(last_ts, "%Y-%m-%d %H:%M:%S")
        except ValueError:
            return
        from datetime import timedelta
        start = end - timedelta(minutes=minutes)
        self.filter_from.set(start.strftime("%Y-%m-%d %H:%M:%S"))
        self.filter_to.set(end.strftime("%Y-%m-%d %H:%M:%S"))
        self._apply_filters()

    _filter_after_id = None

    def _on_filter_typed(self, *_args):
        if not self.live_filter.get():
            return
        if self._filter_after_id is not None:
            self.after_cancel(self._filter_after_id)
        # wait 250 ms, then apply (debounce)
        self._filter_after_id = self.after(250, self._apply_filters)

    def _refilter_tab(self, tab: FileTab):
        passes = self._make_filter()
        tab.filtered_indices = [i for i, e in enumerate(tab.events)
                                if passes(e)]
        tab.dirty = True
        self._update_tab_title(tab)

    def _apply_filters(self):
        """Apply the shared filters to EVERY tab; only the visible tab is
        rendered now, the others on demand when selected."""
        self._filter_after_id = None
        passes = self._make_filter()
        for tab in self.tabs.values():
            tab.filtered_indices = [i for i, e in enumerate(tab.events)
                                    if passes(e)]
            tab.dirty = True
            self._update_tab_title(tab)
        cur = self.cur
        if cur:
            self._render_tab(cur)
        self._update_status()

    def _render_tab(self, tab: FileTab):
        self._clear_tree(tab)
        for idx in tab.filtered_indices[-MAX_DISPLAY_ROWS:]:
            self._insert_row(tab, idx, tab.events[idx])
        tab.dirty = False
        if self.autoscroll.get():
            self._scroll_to_bottom(tab)

    def _append_filtered_from(self, tab: FileTab, start_index: int):
        passes = self._make_filter()
        visible = tab is self.cur and not tab.dirty
        added = 0
        for i in range(start_index, len(tab.events)):
            ev = tab.events[i]
            if passes(ev):
                tab.filtered_indices.append(i)
                added += 1
                if visible:
                    self._insert_row(tab, i, ev)
        if not visible:
            tab.dirty = tab.dirty or added > 0
            return
        children = tab.tree.get_children()
        excess = len(children) - MAX_DISPLAY_ROWS
        if excess > 0:
            for iid in children[:excess]:
                tab.tree.delete(iid)
        if added and self.autoscroll.get():
            self._scroll_to_bottom(tab)

    def _insert_row(self, tab: FileTab, idx: int, ev: dict):
        values = [ev.get(c[0], "") for c in self.COLUMNS]
        result = ev.get("Result", "")
        tag = ()
        if "Failure" in result:
            tag = ("failure",)
        elif "Success" in result:
            tag = ("success",)
        tab.tree.insert("", "end", iid=str(idx), values=values, tags=tag)

    def _reset_filters(self):
        self.filter_eventid.set("All")
        self.filter_result.set("All")
        self.filter_event.set("")
        self.filter_action.set("")
        self.filter_user.set("")
        self.filter_ip.set("")
        self.filter_search.set("")
        self.filter_from.set("")
        self.filter_to.set("")
        self._apply_filters()

    def _scroll_to_bottom(self, tab: FileTab):
        children = tab.tree.get_children()
        if children:
            tab.tree.see(children[-1])

    def _clear_tree(self, tab: FileTab):
        # Bulk delete is faster than item-by-item
        children = tab.tree.get_children()
        if children:
            tab.tree.delete(*children)

    # ----------------------------------------------------------- Sort

    def _sort_by(self, tab: FileTab, col_key: str):
        if not tab.filtered_indices:
            return
        reverse = tab.sort_reverse.get(col_key, False)
        tab.filtered_indices.sort(
            key=lambda i: tab.events[i].get(col_key, ""), reverse=reverse)
        tab.sort_reverse[col_key] = not reverse
        self._render_tab(tab)

    # ----------------------------------------------------------- Context menu

    def _show_context_menu(self, event, tab: FileTab):
        """Right-click on a row: quick filter / action menu."""
        iid = tab.tree.identify_row(event.y)
        if not iid:
            return
        tab.tree.selection_set(iid)
        try:
            idx = int(iid)
        except ValueError:
            return
        if not (0 <= idx < len(tab.events)):
            return
        ev = tab.events[idx]

        ip   = ev.get("IP", "")
        user = ev.get("User", "")
        eid  = ev.get("EventID", "")
        dom  = ev.get("Domain", "")
        reason = ev.get("FailureReasonString", "")
        ename = ev.get("EventName", "")
        action = ev.get("Action", "")

        m = self._ctx_menu
        m.delete(0, "end")

        if ip:
            m.add_command(label=f"Filter by IP:  {ip}",
                          command=lambda v=ip: self._set_and_apply("ip", v))
        if user:
            m.add_command(label=f"Filter by user:  {user}",
                          command=lambda v=user: self._set_and_apply("user", v))
        if eid:
            m.add_command(label=f"Filter by Event ID:  {eid}",
                          command=lambda v=eid: self._set_and_apply("eid", v))
        if ename:
            m.add_command(label=f"Filter by event:  {ename}",
                          command=lambda v=ename: self._set_and_apply("event", v))
        if action:
            short = action[:40] + ("..." if len(action) > 40 else "")
            m.add_command(label=f"Filter by action / reason:  {short}",
                          command=lambda v=action: self._set_and_apply("action", v))
        if dom:
            m.add_command(
                label=f"Filter by domain (search):  {dom}",
                command=lambda v=dom: self._set_and_apply("search", v))
        if reason:
            short = reason[:40] + ("..." if len(reason) > 40 else "")
            m.add_command(
                label=f"Filter by failure reason:  {short}",
                command=lambda v=reason: self._set_and_apply("search", v))
        m.add_separator()

        if ip and user:
            m.add_command(
                label="This IP + this user (failure analysis)",
                command=lambda i=ip, u=user: self._set_and_apply_combo(
                    ip=i, user=u, only_failures=True))
        if ip:
            m.add_command(
                label="Only failures from this IP",
                command=lambda i=ip: self._set_and_apply_combo(
                    ip=i, only_failures=True))
        if user:
            m.add_command(
                label="Only failures from this user",
                command=lambda u=user: self._set_and_apply_combo(
                    user=u, only_failures=True))
        m.add_separator()

        if ip:
            m.add_command(label="Copy IP to clipboard",
                          command=lambda v=ip: self._to_clipboard(v))
        if user:
            m.add_command(label="Copy user to clipboard",
                          command=lambda v=user: self._to_clipboard(v))
        m.add_command(label="Copy full details to clipboard",
                      command=lambda t=tab, i=idx: self._copy_event_details(t, i))
        m.add_separator()

        m.add_command(label="Reset all filters",
                      command=self._reset_filters)
        m.add_command(label="Close this tab",
                      command=lambda t=tab: self._close_tab(t))
        m.add_command(label="Close all tabs", command=self._close_all_tabs)

        try:
            m.tk_popup(event.x_root, event.y_root)
        finally:
            m.grab_release()

    def _set_and_apply(self, kind: str, value: str):
        if kind == "ip":
            self.filter_ip.set(value)
        elif kind == "user":
            self.filter_user.set(value)
        elif kind == "eid":
            self.filter_eventid.set(value)
        elif kind == "event":
            self.filter_event.set(value)
        elif kind == "action":
            self.filter_action.set(value)
        elif kind == "search":
            self.filter_search.set(value)
        self._apply_filters()

    def _set_and_apply_combo(self, ip="", user="", only_failures=False):
        """Apply several filters at once (drill-in)."""
        if ip:
            self.filter_ip.set(ip)
        if user:
            self.filter_user.set(user)
        if only_failures:
            self.filter_result.set("Audit Failure")
        self._apply_filters()

    def _to_clipboard(self, text: str):
        try:
            self.clipboard_clear()
            self.clipboard_append(text)
            self.update()  # needed on macOS
            self.status_var.set(f"Copied to clipboard: {text}")
        except tk.TclError:
            pass

    def _copy_event_details(self, tab: FileTab, idx: int):
        if not (0 <= idx < len(tab.events)):
            return
        ev = tab.events[idx]
        lines = [f"{k}\t{ev[k]}" for k in DETAIL_ORDER if ev.get(k)]
        for k, v in ev.get("_extra", {}).items():
            lines.append(f"{k}\t{v}")
        self._to_clipboard("\n".join(lines))

    # ----------------------------------------------------------- Detail pane

    def _on_select(self, _event, tab: FileTab):
        sel = tab.tree.selection()
        if not sel:
            return
        try:
            idx = int(sel[0])
        except ValueError:
            return
        if not (0 <= idx < len(tab.events)):
            return
        ev = tab.events[idx]

        lines = [f"{k:<28} {ev[k]}" for k in DETAIL_ORDER if ev.get(k)]
        for k, v in ev.get("_extra", {}).items():
            lines.append(f"{k:<28} {v}")
        lines.append(f"{'SourceFile':<28} {tab.title}")
        self._set_detail("\n".join(lines))

    def _set_detail(self, text: str):
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        if text:
            self.detail.insert("1.0", text)
        self.detail.configure(state="disabled")

    # ----------------------------------------------------------- Status

    def _update_status(self):
        tab = self.cur
        if tab is None:
            self.status_var.set("Ready. Select an XML file.")
            return
        total = len(tab.events)
        shown = len(tab.filtered_indices)
        rendered = len(tab.tree.get_children())
        state = "Tail active" if tab.tailing else "Stopped"
        prefix = ""
        if len(self.tabs) > 1:
            prefix = f"Tabs: {len(self.tabs)}  |  "
        if tab.events:
            mode = self.vendor_mode.get()
            prefix += (f"Vendor: {tab.events[-1].get('Vendor', '')}"
                       f"{' (auto-detected)' if mode == 'Auto' else ' (manual)'}"
                       "  |  ")
        if PARSE_STATS["failed"] or PARSE_STATS["repaired"]:
            prefix += (f"Unparsable: {PARSE_STATS['failed']:,} / "
                       f"repaired: {PARSE_STATS['repaired']:,}  |  ")
        msg = (f"{prefix}{state}  |  Total: {total:,}  |  "
               f"Filtered: {shown:,}  |  Shown: {rendered:,}")
        if rendered < shown:
            msg += f"  (last {MAX_DISPLAY_ROWS:,} rows)"
        self.status_var.set(msg)

    # ------------------------------------------------------------ Scope

    def _scope_pairs(self) -> list[tuple[FileTab, dict]]:
        """(tab, event) of every FILTERED event in scope: the current tab, or
        all tabs when "All tabs" is ticked."""
        if self.scope_all.get():
            tabs = list(self.tabs.values())
        else:
            cur = self.cur
            tabs = [cur] if cur else []
        return [(t, t.events[i]) for t in tabs for i in t.filtered_indices]

    # ----------------------------------------------------------- Statistics

    def _show_stats(self):
        """Open a summary statistics window for the filtered events of the
        current tab (or of all tabs when "All tabs" is ticked)."""
        if not any(t.events for t in self.tabs.values()):
            messagebox.showinfo("Statistics", "Open a file first.")
            return
        pairs = self._scope_pairs()
        if not pairs:
            messagebox.showinfo("Statistics",
                                "No events match the current filters.")
            return
        events = [ev for _, ev in pairs]
        scope = ("All tabs" if self.scope_all.get()
                 else (self.cur.title if self.cur else ""))

        # Counts
        total = len(events)
        results_c   = Counter(e.get("Result", "") or "(yok)" for e in events)
        eid_c       = Counter(e.get("EventID", "") or "(yok)" for e in events)
        evname_c    = Counter(e.get("EventName", "") or "(yok)" for e in events)
        ip_c        = Counter(e.get("IP", "") for e in events
                              if e.get("IP"))
        user_c      = Counter(e.get("User", "") for e in events
                              if e.get("User"))
        domain_c    = Counter(e.get("Domain", "") for e in events
                              if e.get("Domain"))
        share_c     = Counter(e.get("Share", "") for e in events
                              if e.get("Share"))
        object_c    = Counter(e.get("ObjectName", "") for e in events
                              if e.get("ObjectName"))
        action_c    = Counter(e.get("Action", "") for e in events
                              if e.get("Action")
                              and e.get("EventID") in ("4656", "4663",
                                                       "4660", "4670", "4907"))
        file_user_c = Counter(e.get("User", "") for e in events
                              if e.get("User") and e.get("ObjectName"))
        vendor_c    = Counter(e.get("Vendor", "") for e in events)
        reason_c    = Counter(e.get("FailureReasonString", "") for e in events
                              if e.get("FailureReasonString"))
        # Failure-only IP/User (for attack candidates)
        fail_ip_c   = Counter(e.get("IP", "") for e in events
                              if e.get("IP")
                              and "Failure" in e.get("Result", ""))
        fail_user_c = Counter(e.get("User", "") for e in events
                              if e.get("User")
                              and "Failure" in e.get("Result", ""))
        # Hourly distribution
        hours_c = Counter()
        for e in events:
            td = e.get("TimeDisplay", "")
            if len(td) >= 13:
                hours_c[td[:13]] += 1   # YYYY-MM-DD HH

        win = tk.Toplevel(self)
        win.title(f"Statistics Summary - {scope}")
        win.geometry("1100x720")
        win.transient(self)

        # Ust ozet
        head = ttk.Frame(win, padding=(10, 8))
        head.pack(fill="x")
        succ = sum(v for k, v in results_c.items() if "Success" in k)
        fail = sum(v for k, v in results_c.items() if "Failure" in k)
        unique_ips = len(ip_c)
        unique_users = len(user_c)
        rng = "-"
        if events:
            times = [e["TimeDisplay"] for e in events if e.get("TimeDisplay")]
            if times:
                rng = f"{min(times)}  →  {max(times)}"
        summary = (
            f"Total: {total:,}    "
            f"Success: {succ:,}    Failure: {fail:,}    "
            f"Unique IPs: {unique_ips:,}    Unique users: {unique_users:,}\n"
            f"Time range: {rng}    "
            f"Vendors: " + ", ".join(f"{k} {v:,}" for k, v in vendor_c.items())
        )
        ttk.Label(head, text=summary, font=("Segoe UI", 10, "bold"),
                  justify="left").pack(anchor="w")

        # Notebook (sekmeler)
        nb = ttk.Notebook(win)
        nb.pack(fill="both", expand=True, padx=10, pady=(0, 10))

        def make_table(parent, columns, rows):
            frm = ttk.Frame(parent)
            tv = ttk.Treeview(frm, columns=[c for c, _w in columns],
                              show="headings", selectmode="browse")
            for c, w in columns:
                tv.heading(c, text=c)
                tv.column(c, width=w, anchor="w")
            vsb = ttk.Scrollbar(frm, orient="vertical", command=tv.yview)
            tv.configure(yscrollcommand=vsb.set)
            tv.grid(row=0, column=0, sticky="nsew")
            vsb.grid(row=0, column=1, sticky="ns")
            frm.rowconfigure(0, weight=1)
            frm.columnconfigure(0, weight=1)
            for r in rows:
                tv.insert("", "end", values=r)
            return frm, tv

        def topk(counter: Counter, k: int = 50):
            tot = sum(counter.values()) or 1
            return [(name, cnt, f"{cnt * 100 / tot:.1f}%")
                    for name, cnt in counter.most_common(k)]

        # Tab: Event ID + EventName
        tab1, _ = make_table(
            nb, [("EventID", 100), ("Event", 220), ("Count", 100), ("%", 80)],
            [(eid, evname_c.most_common(1)[0][0] if not eid else
              next((n for n, _ in evname_c.most_common()
                    if any(e.get("EventID") == eid and e.get("EventName") == n
                           for e in events)), ""),
              cnt, f"{cnt * 100 / max(total, 1):.1f}%")
             for eid, cnt in eid_c.most_common()]
        )
        nb.add(tab1, text=f"Event types ({len(eid_c)})")

        # Tab: Top failure IP'ler  
        tab2, tv2 = make_table(
            nb, [("IP", 180), ("Failure count", 120), ("%", 80)],
            topk(fail_ip_c, 100))
        nb.add(tab2, text=f"Failure IPs ({len(fail_ip_c)})")
        tv2.bind("<Double-1>", lambda _e: self._stats_filter(
            tv2, "IP", win))

        # Tab: Top failure users
        tab3, tv3 = make_table(
            nb, [("User", 180), ("Failure count", 120), ("%", 80)],
            topk(fail_user_c, 100))
        nb.add(tab3, text=f"Failure users ({len(fail_user_c)})")
        tv3.bind("<Double-1>", lambda _e: self._stats_filter(
            tv3, "User", win))

        # Tab: All IPs
        tab4, _ = make_table(
            nb, [("IP", 180), ("Total", 120), ("%", 80)],
            topk(ip_c, 200))
        nb.add(tab4, text=f"All IPs ({len(ip_c)})")

        # Tab: Domain
        tab5, _ = make_table(
            nb, [("Domain", 180), ("Count", 120), ("%", 80)],
            topk(domain_c, 100))
        nb.add(tab5, text=f"Domains ({len(domain_c)})")

        # Tab: Failure reasons
        tab6, _ = make_table(
            nb, [("Error sebebi", 480), ("Count", 100), ("%", 80)],
            topk(reason_c, 100))
        nb.add(tab6, text=f"Failure reasons ({len(reason_c)})")

        # Tabs for file-access (CIFS object) analysis
        tab8, _ = make_table(
            nb, [("Share", 220), ("Count", 100), ("%", 80)], topk(share_c, 100))
        nb.add(tab8, text=f"Shares ({len(share_c)})")

        tab9, _ = make_table(
            nb, [("Object", 560), ("Count", 100), ("%", 80)],
            topk(object_c, 200))
        nb.add(tab9, text=f"Top objects ({len(object_c)})")

        tab10, tv10 = make_table(
            nb, [("User", 180), ("File events", 120), ("%", 80)],
            topk(file_user_c, 100))
        nb.add(tab10, text=f"File access users ({len(file_user_c)})")
        tv10.bind("<Double-1>", lambda _e: self._stats_filter(
            tv10, "User", win))

        tab11, _ = make_table(
            nb, [("Access", 480), ("Count", 100), ("%", 80)],
            topk(action_c, 100))
        nb.add(tab11, text=f"Access types ({len(action_c)})")

        # Tab: Hourly distribution (simple ASCII bar chart)
        tab7 = ttk.Frame(nb)
        nb.add(tab7, text=f"Hourly distribution ({len(hours_c)} saat)")
        txt = tk.Text(tab7, font=("Consolas", 10), wrap="none")
        txt.pack(fill="both", expand=True, padx=4, pady=4)
        if hours_c:
            mx = max(hours_c.values())
            lines = []
            for h in sorted(hours_c):
                cnt = hours_c[h]
                bar = "█" * int(cnt * 50 / mx)
                lines.append(f"{h}  {cnt:>6,}  {bar}")
            txt.insert("1.0", "\n".join(lines))
        txt.configure(state="disabled")

        # Bottom button bar
        btns = ttk.Frame(win, padding=(10, 4, 10, 10))
        btns.pack(fill="x")
        ttk.Label(btns, text="(Double-click a row in IP/User tabs to filter "
                             "on the main screen)",
                  foreground="#555").pack(side="left")
        ttk.Button(btns, text="Close", command=win.destroy).pack(side="right")

    def _stats_filter(self, treeview: ttk.Treeview, kind: str, win: tk.Toplevel):
        """When double-clicked in stats window, apply the corresponding filter on main screen."""
        sel = treeview.selection()
        if not sel:
            return
        value = treeview.item(sel[0], "values")[0]
        if kind == "IP":
            self.filter_ip.set(value)
        elif kind == "User":
            self.filter_user.set(value)
        self._apply_filters()
        win.lift()  # bring window forward so user can continue

    # ----------------------------------------------------------- CSV export

    def _export_csv(self):
        pairs = self._scope_pairs()
        if not pairs:
            messagebox.showinfo(
                "CSV", "No events to export (no records match the filter).")
            return
        p = filedialog.asksaveasfilename(
            title="Save filtered records",
            defaultextension=".csv",
            filetypes=[("CSV", "*.csv")])
        if not p:
            return
        cols = ["TimeDisplay", "Vendor", "EventID", "EventName", "Source",
                "Result", "Computer", "IP", "User", "Domain", "Share",
                "ObjectName", "ObjectType", "Action", "AccessMask",
                "IpAddress", "IpPort",
                "TargetUserName", "TargetDomainName", "TargetUserSid",
                "Status", "FailureReason", "FailureReasonString",
                "AuthenticationPackageName", "LogonType", "SourceFile"]
        try:
            with open(p, "w", newline="", encoding="utf-8-sig") as f:
                w = csv.writer(f, delimiter=";")
                w.writerow(cols)
                for t, ev in pairs:
                    w.writerow([ev.get(c, "") for c in cols[:-1]] + [t.title])
            messagebox.showinfo(
                "CSV", f"{len(pairs):,} rows saved:\n{p}")
        except OSError as e:
            messagebox.showerror("CSV error", str(e))

    # ----------------------------------------------------------- Kapanis

    def _on_close(self):
        for t in list(self.tabs.values()):
            self._stop_tail(t)
        self.destroy()


# ---------------------------------------------------------------------------

def _parse_cli_args(argv: list[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="xml_audit_viewer",
        description="CIFS Security Audit XML viewer for NetApp ONTAP and Huawei OceanStor (GUI, tail).")
    p.add_argument("paths", nargs="*", metavar="path",
                   help="XML file(s) to open on startup, one tab each (optional).")
    p.add_argument("--tail", "-t", action="store_true",
                   help="Open the file(s) and start tailing each of them.")
    p.add_argument("--filter-ip", default="",
                   help="Pre-fill the IP-contains filter on startup.")
    p.add_argument("--filter-user", default="",
                   help="Pre-fill the user-contains filter on startup.")
    p.add_argument("--filter-eventid", default="",
                   help="Pre-filter by a specific EventID on startup (e.g. 4625).")
    p.add_argument("--filter-event", default="",
                   help="Pre-fill the Event-name-contains filter on startup.")
    p.add_argument("--filter-action", default="",
                   help="Pre-fill the Action/Reason-contains filter on startup.")
    p.add_argument("--vendor", default="Auto",
                   type=lambda v: v.capitalize(),
                   choices=["Auto", "Netapp", "Huawei"],
                   help="Storage vendor label (default: auto-detect).")
    p.add_argument("--only-failures", action="store_true",
                   help="Show only Audit Failure events on startup.")
    return p.parse_args(argv)


def main(argv: list[str] | None = None):
    args = _parse_cli_args(argv if argv is not None else sys.argv[1:])
    app = AuditViewer()

    if args.filter_ip:
        app.filter_ip.set(args.filter_ip)
    if args.filter_user:
        app.filter_user.set(args.filter_user)
    if args.filter_event:
        app.filter_event.set(args.filter_event)
    if args.filter_action:
        app.filter_action.set(args.filter_action)
    if args.filter_eventid:
        app.filter_eventid.set(args.filter_eventid)
    if args.vendor != "Auto":
        app.vendor_mode.set("NetApp" if args.vendor == "Netapp" else args.vendor)
    if args.only_failures:
        app.filter_result.set("Audit Failure")
    if args.paths:
        # open after the Tk event loop has started
        def _open_startup_files():
            for pth in args.paths:
                if os.path.isdir(pth):
                    app._open_all_in_dir(pth, confirm=False)
                else:
                    app._open_path(pth, tail=args.tail)
        app.after(200, _open_startup_files)

    app.mainloop()


if __name__ == "__main__":
    main()
