"""
Window Monitor v2 — pywintrace (ETW) + pywin32 (WinEvent)
==========================================================
- pywintrace (ETW) : detects NEW processes launching at kernel level
- pywin32          : detects window focus, pop-ups, and visibility changes
Both layers feed into the same capture pipeline.

Requirements:
    pip install pywin32 pillow pywintrace

Run AS ADMINISTRATOR (ETW kernel tracing requires elevation).

Output:
    captures/log.csv            → unified event log
    captures/screenshots/       → full-screen PNG per event
"""

import os
import sys
import csv
import time
import ctypes
import threading
from datetime import datetime
from ctypes import wintypes

# ── Dependency checks ──────────────────────────────────────────────────────────

try:
    import win32api, win32con, win32gui, win32process, win32event
    import pythoncom
except ImportError:
    sys.exit("Missing: pywin32  →  pip install pywin32")

try:
    from PIL import ImageGrab
except ImportError:
    sys.exit("Missing: Pillow  →  pip install pillow")

try:
    from pywintrace import ETW, ProviderInfo, EventConsumer
    from pywintrace.etw_provider import KERNEL_LOGGER_NAME
    from pywintrace.etw_consumer import KernelProcessProvider
    ETW_AVAILABLE = True
except ImportError:
    print("[WARN] pywintrace not installed — process-launch detection disabled.")
    print("       Run: pip install pywintrace")
    ETW_AVAILABLE = False


# ── Configuration ──────────────────────────────────────────────────────────────

OUTPUT_DIR     = os.path.join(os.path.dirname(os.path.abspath(__file__)), "captures")
SCREENSHOT_DIR = os.path.join(OUTPUT_DIR, "screenshots")
LOG_FILE       = os.path.join(OUTPUT_DIR, "log.csv")

# Seconds before same window can trigger another capture
DEBOUNCE_SECONDS = 1.5

# None = capture every app.  List = only capture matching app names.
# e.g. FILTER_APPS = ["outlook", "teams", "slack", "chrome"]
FILTER_APPS = None

# After ETW sees a new process, how long (sec) to wait for its window to appear
PROCESS_WINDOW_WATCH_SECONDS = 8


# ── Init ───────────────────────────────────────────────────────────────────────

os.makedirs(SCREENSHOT_DIR, exist_ok=True)

if not os.path.exists(LOG_FILE):
    with open(LOG_FILE, "w", newline="", encoding="utf-8") as f:
        csv.writer(f).writerow(
            ["timestamp", "source", "event_type", "window_title",
             "app_name", "exe_path", "pid", "screenshot"]
        )

_last_capture: dict = {"hwnd": None, "time": 0.0}
_lock = threading.Lock()

# PIDs seen by ETW that we should watch for their first window
_etw_watched_pids: set = set()
_etw_pid_lock = threading.Lock()


# ── Shared helpers ─────────────────────────────────────────────────────────────

def get_process_info(hwnd):
    try:
        _, pid = win32process.GetWindowThreadProcessId(hwnd)
        h = win32api.OpenProcess(
            win32con.PROCESS_QUERY_INFORMATION | win32con.PROCESS_VM_READ, False, pid)
        exe = win32process.GetModuleFileNameEx(h, 0)
        win32api.CloseHandle(h)
        return os.path.basename(exe), exe, pid
    except Exception:
        return "unknown", "unknown", 0


def is_real_window(hwnd):
    if not win32gui.IsWindowVisible(hwnd):
        return False
    if not win32gui.GetWindowText(hwnd).strip():
        return False
    skip = {"Shell_TrayWnd", "Progman", "WorkerW", "DV2ControlHost"}
    return win32gui.GetClassName(hwnd) not in skip


def matches_filter(app_name, title):
    if FILTER_APPS is None:
        return True
    combined = (app_name + title).lower()
    return any(f.lower() in combined for f in FILTER_APPS)


def take_screenshot(tag):
    path = os.path.join(SCREENSHOT_DIR, f"{tag}.png")
    try:
        ImageGrab.grab().save(path)
        return f"{tag}.png"
    except Exception as e:
        print(f"  [!] Screenshot error: {e}")
        return ""


def log_event(source, event_type, hwnd, title, app_name, exe_path, pid, screenshot):
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    with open(LOG_FILE, "a", newline="", encoding="utf-8") as f:
        csv.writer(f).writerow(
            [ts, source, event_type, title, app_name, exe_path, pid, screenshot])
    label = f"[{source:6s}]"
    print(f"  {ts}  {label}  {event_type:22s}  {app_name:25s}  {title[:55]}")


def capture(source, event_type, hwnd):
    if not is_real_window(hwnd):
        return

    with _lock:
        now = time.time()
        if hwnd == _last_capture["hwnd"] and now - _last_capture["time"] < DEBOUNCE_SECONDS:
            return
        _last_capture["hwnd"] = hwnd
        _last_capture["time"] = now

    title = win32gui.GetWindowText(hwnd)
    app_name, exe_path, pid = get_process_info(hwnd)

    if not matches_filter(app_name, title):
        return

    ts_tag   = datetime.now().strftime("%Y%m%d_%H%M%S_%f")[:-3]
    safe_app = "".join(c for c in app_name if c.isalnum() or c in "-_.")[:30]
    shot     = take_screenshot(f"{ts_tag}_{safe_app}")

    log_event(source, event_type, hwnd, title, app_name, exe_path, pid, shot)


# ── Layer 1 — pywin32 WinEvent hook ───────────────────────────────────────────

WinEventProc = ctypes.WINFUNCTYPE(
    None, wintypes.HANDLE, wintypes.DWORD, wintypes.HWND,
    wintypes.LONG, wintypes.LONG, wintypes.DWORD, wintypes.DWORD,
)

_WINEVENT_MAP = {
    win32con.EVENT_SYSTEM_FOREGROUND:  "FOCUS_CHANGE",
    win32con.EVENT_OBJECT_SHOW:        "WINDOW_SHOWN",
    win32con.EVENT_OBJECT_CREATE:      "WINDOW_CREATED",
    win32con.EVENT_SYSTEM_MINIMIZEEND: "WINDOW_RESTORED",
}


def _winevent_callback(hHook, event, hwnd, idObj, idChild, thread, ts):
    if idObj != win32con.OBJID_WINDOW and event != win32con.EVENT_SYSTEM_FOREGROUND:
        return
    if hwnd:
        label = _WINEVENT_MAP.get(event, f"EVENT_{event:#010x}")
        threading.Thread(target=capture, args=("WIN32", label, hwnd), daemon=True).start()


def run_winevent_loop():
    """Install hooks and run the Windows message pump (blocking)."""
    pythoncom.CoInitialize()
    proc   = WinEventProc(_winevent_callback)
    user32 = ctypes.windll.user32
    hooks  = []

    for eid in _WINEVENT_MAP:
        h = user32.SetWinEventHook(
            eid, eid, 0, proc, 0, 0,
            win32con.WINEVENT_OUTOFCONTEXT | win32con.WINEVENT_SKIPOWNPROCESS,
        )
        if h:
            hooks.append(h)

    print(f"  [WIN32] {len(hooks)} WinEvent hook(s) active")

    msg = wintypes.MSG()
    try:
        while True:
            r = user32.GetMessageW(ctypes.byref(msg), 0, 0, 0)
            if r in (0, -1):
                break
            user32.TranslateMessage(ctypes.byref(msg))
            user32.DispatchMessageW(ctypes.byref(msg))
    except KeyboardInterrupt:
        pass
    finally:
        for h in hooks:
            user32.UnhookWinEvent(h)


# ── Layer 2 — pywintrace ETW process watcher ──────────────────────────────────

def _wait_for_window(pid, exe_name, timeout=PROCESS_WINDOW_WATCH_SECONDS):
    """
    After ETW sees a new process, poll for its first visible window
    and capture it once found (or give up after timeout seconds).
    """
    deadline = time.time() + timeout
    seen_hwnd = None

    def enum_cb(hwnd, _):
        nonlocal seen_hwnd
        if not is_real_window(hwnd):
            return True
        try:
            _, wpid = win32process.GetWindowThreadProcessId(hwnd)
            if wpid == pid:
                seen_hwnd = hwnd
                return False  # stop enumeration
        except Exception:
            pass
        return True

    while time.time() < deadline:
        win32gui.EnumWindows(enum_cb, None)
        if seen_hwnd:
            title = win32gui.GetWindowText(seen_hwnd)
            if not matches_filter(exe_name, title):
                return
            ts_tag   = datetime.now().strftime("%Y%m%d_%H%M%S_%f")[:-3]
            safe_app = "".join(c for c in exe_name if c.isalnum() or c in "-_.")[:30]
            shot     = take_screenshot(f"{ts_tag}_{safe_app}")
            try:
                _, _, exe_path = get_process_info(seen_hwnd)
            except Exception:
                exe_path = "unknown"
            log_event("ETW", "PROCESS_NEW_WINDOW", seen_hwnd,
                      title, exe_name, exe_path, pid, shot)
            return
        time.sleep(0.25)


def run_etw_watcher():
    """Start ETW kernel process provider (requires admin)."""
    if not ETW_AVAILABLE:
        return

    try:
        def on_process_start(event_tuple):
            # event_tuple fields vary by pywintrace version; extract what we can
            try:
                props = event_tuple[1] if isinstance(event_tuple, tuple) else {}
                pid      = int(props.get("ProcessId", 0))
                exe_name = os.path.basename(props.get("ImageFileName", "unknown"))
                if pid and exe_name:
                    print(f"  [ETW ] PROCESS_LAUNCH             {exe_name:25s}  pid={pid}")
                    threading.Thread(
                        target=_wait_for_window,
                        args=(pid, exe_name),
                        daemon=True
                    ).start()
            except Exception:
                pass

        consumer = EventConsumer(
            session_name="WindowMonitorSession",
            providers=[
                ProviderInfo(
                    "Microsoft-Windows-Kernel-Process",
                    KernelProcessProvider,
                    any_keywords=0x10,   # WINEVENT_FLAG_PROCESS
                )
            ],
            event_callback=on_process_start,
        )
        print("  [ETW ] Kernel process provider active")
        consumer.start()       # non-blocking; runs consumer thread internally
    except Exception as e:
        print(f"  [ETW ] Could not start ETW consumer (need admin?): {e}")
        print("         Continuing with WIN32 hooks only.")


# ── Entry point ────────────────────────────────────────────────────────────────

def main():
    # Warn if not elevated
    try:
        is_admin = ctypes.windll.shell32.IsUserAnAdmin()
    except Exception:
        is_admin = False
    if not is_admin:
        print("[WARN] Not running as Administrator.")
        print("       ETW process tracing requires elevation.")
        print("       WinEvent hooks will still work.\n")

    print("=" * 62)
    print("  Window Monitor v2  (ETW + WinEvent)")
    print(f"  Log        → {LOG_FILE}")
    print(f"  Screenshots→ {SCREENSHOT_DIR}")
    print(f"  Filter     → {FILTER_APPS or 'ALL apps'}")
    print("  Ctrl+C to stop.")
    print("=" * 62)

    # Start ETW in background thread
    etw_thread = threading.Thread(target=run_etw_watcher, daemon=True)
    etw_thread.start()

    # WinEvent pump runs on main thread (required by Windows)
    run_winevent_loop()

    print("  Done.")


if __name__ == "__main__":
    main()