# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.2.1] - 2026-12-01

### Added
- **Event contains** and **Action / Reason contains** filters (editable drop-downs filled from the data, also in the right-click menu and as `--filter-event` / `--filter-action`).

## [1.2.0] - 2026-11-05

### Added
- **Multiple files in tabs:** every opened file gets its own tab; *Browse...* accepts several files, the command line accepts several paths, and a file that is already open is reused. The filters apply to **all** tabs at once (tab titles show `filtered/total` and a dot while tailing).
- **Open All in Folder...** button (and a folder as a command-line path): every audit XML file of a folder opens in its own tab.
- Closing tabs one by one (*Close Tab*, `Ctrl+W`, middle-click on a tab, right-click -> *Close this tab*) or in bulk (*Close All*, `Ctrl+Shift+W`, tab right-click menu: *Close other tabs* / *Close all tabs*).
- *Statistics / CSV for all tabs* option for *Statistics...* and *Export CSV...*; CSV has a new `SourceFile` column.
- Tail is controlled per tab; *Folder (rotated)...* opens its own tab.
- GUI smoke tests (`test_gui.py`, skipped when there is no display).

### Fixed
- The *Statistics* window failed to open on some tkinter versions (`Invalid column index`).
- *Statistics* now reports "no events match" instead of silently showing everything when the filters match nothing.

## [1.1.1] - 2026-10-17

### Added
- GitHub Actions workflow: pushing a `v*` tag builds `XMLAuditViewer.exe` and publishes it to GitHub Releases.

### Changed
- Documentation-only release: full README (user guide, event reference, troubleshooting) now shown on PyPI.

## [1.1.0] - 2026-10-07

### Added
- Version number shown at the bottom right of the window (and in the title bar).
- Huawei OceanStor CIFS audit XML support (namespaced events, `<Events>` wrapper, vendor auto-detection).
- `Share` column, Vendor selector (Auto/NetApp/Huawei) with detected vendor in the status bar, `--vendor` CLI flag.
- `%%NNNN` AccessList decoding; Shares / Top objects / File access users / Access types statistics tabs.

### Changed
- README rewritten: supported systems, full GUI user guide, event/field reference, log examples, troubleshooting and development notes.
- Tail test scripts now run from the repository root.
- **Renamed** the project to *XML Audit Viewer*: module `xml_audit_viewer.py`, PyPI package `xml-audit-viewer` (CLI command `xml-audit-viewer`), exe `XMLAuditViewer.exe`, repo `XMLAuditViewer`. The old `netapp_audit_viewer` / `netapp-audit-viewer` names are removed.
- Split the single "Open & Tail" button into **Open File** (one-time load) and **Start Tail/Stop Tail** (follow; resumes after the loaded content). Reload keeps tail state.
- Statistics, context menu, detail pane and CSV now use unified User/IP fields, so file-operation events are included.

## [1.0.0] - 2026-04-22

Initial public release.

### Added
- GUI viewer for NetApp ONTAP CIFS audit XML files (Tkinter, single file).
- Live `tail -f`-style file watching with proper handling of partial events.
- Robust rotation detection covering three real-world scenarios:
  - Rename-based rotation (`mv audit.xml audit.xml-1` + new file created) —
    detected via inode/device change from `os.stat`.
  - In-place truncation (`open(path, "wb")` with same inode) — detected via
    a 4 KB head-content fingerprint, with prefix check to distinguish
    ordinary growth from real truncation.
  - Unlink + recreate — detected via tracking `os.stat` failures and
    resyncing state when the file reappears.
- Folder mode: load all rotated audit files (`audit.xml`, `audit.xml-1`,
  `audit.xml.0`, etc.) in chronological order, then tail the newest.
- Filters: Event ID, Result, User, IP, time range, free-text search.
- "Last 1 hour" / "Last 24 hours" time range shortcuts.
- Right-click context menu: filter by IP/user/event ID, drill-in
  combinations, copy to clipboard.
- Statistics window with top failure IPs, top failure users, hourly
  distribution as ASCII bar chart, and double-click filtering.
- CSV export (UTF-8 with BOM, `;` delimiter for Excel compatibility).
- CLI flags: `--tail`, `--filter-ip`, `--filter-user`, `--filter-eventid`,
  `--only-failures`.
- Unified `User` / `IP` / `Object` / `Action` columns covering both logon
  events (4624/4625/4634) and file-operation events (4656/4663/4670/4907).
- `build.bat` for one-command Windows `.exe` packaging via PyInstaller.

### Tested
- Python 3.10, 3.11, 3.12, 3.13, 3.14 compatibility.
- Real production audit XML, 54k events, 7 distinct event types,
  100% parse success.
- Tail reliability test suite with 10 scenarios covering: byte-by-byte
  writes, 5000-event bursts, rotation during partial events, malformed
  event skipping, unlink+recreate, rename-rotate, repeated in-place
  rotations, and random-chunk-size writes.
