#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Klyptron by underscoreFreezer - smart clipboard history with context (Windows).

Single file, Python standard library only (tkinter/ttk, ctypes, json, re,
datetime, os + threading/queue/ipaddress/uuid).

Run:                  python klyptron.py
Build .exe:           pyinstaller --onefile --windowed --icon="icon.ico" --add-data "icon.ico;." klyptron.py

History is saved to:  %APPDATA%\\Klyptron\\klyptron_history.json
"""

import ctypes
import ipaddress
import json
import os
import queue
import re
import sys
import threading
import time
import uuid
from ctypes import wintypes
from datetime import datetime

import tkinter as tk
import tkinter.font as tkfont
from tkinter import messagebox, ttk

# ----------------------------------------------------------------------------
# Constants
# ----------------------------------------------------------------------------
APP_NAME = "Klyptron by underscoreFreezer"
IS_WINDOWS = os.name == "nt"
MAX_UNPINNED = 500            # max number of unpinned entries in history
MAX_TEXT_LEN = 2_000_000      # max length of a single saved entry (characters)
PREVIEW_LIMIT = 300_000       # max number of characters shown in preview
POLL_SECONDS = 0.2            # how often the background thread polls the clipboard
CONTENT_PREVIEW_LEN = 200     # preview length in the "Content" column

CF_UNICODETEXT = 13
GMEM_MOVEABLE = 0x0002
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000

TYPE_KEYS = ["url", "email", "ip", "path", "color", "code", "text"]
FILTER_KEYS = ["all", "pinned", "url", "ip", "path", "code", "color", "email", "text"]


ICON_FILE = "icon.ico"


def resource_path(relative_path):
    """Path to a bundled resource - works both in script mode and when packaged with PyInstaller.

    With `--onefile`, PyInstaller extracts files into the temporary folder sys._MEIPASS;
    when running normally, it looks next to the script.
    """
    base = getattr(sys, "_MEIPASS", None)
    if not base:
        base = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(base, relative_path)


def get_data_path():
    base = os.environ.get("APPDATA") or os.path.expanduser("~")
    folder = os.path.join(base, "Klyptron")
    try:
        os.makedirs(folder, exist_ok=True)
    except OSError:
        folder = os.path.expanduser("~")
    path = os.path.join(folder, "klyptron_history.json")
    return path


# ----------------------------------------------------------------------------
# Windows API (ctypes)
# ----------------------------------------------------------------------------
if IS_WINDOWS:
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    user32.OpenClipboard.argtypes = [wintypes.HWND]
    user32.OpenClipboard.restype = wintypes.BOOL
    user32.CloseClipboard.argtypes = []
    user32.CloseClipboard.restype = wintypes.BOOL
    user32.EmptyClipboard.argtypes = []
    user32.EmptyClipboard.restype = wintypes.BOOL
    user32.GetClipboardData.argtypes = [wintypes.UINT]
    user32.GetClipboardData.restype = wintypes.HANDLE
    user32.SetClipboardData.argtypes = [wintypes.UINT, wintypes.HANDLE]
    user32.SetClipboardData.restype = wintypes.HANDLE
    user32.IsClipboardFormatAvailable.argtypes = [wintypes.UINT]
    user32.IsClipboardFormatAvailable.restype = wintypes.BOOL
    user32.GetClipboardSequenceNumber.argtypes = []
    user32.GetClipboardSequenceNumber.restype = wintypes.DWORD
    user32.RegisterClipboardFormatW.argtypes = [wintypes.LPCWSTR]
    user32.RegisterClipboardFormatW.restype = wintypes.UINT
    user32.GetForegroundWindow.argtypes = []
    user32.GetForegroundWindow.restype = wintypes.HWND
    user32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    user32.GetWindowTextW.restype = ctypes.c_int
    user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    user32.GetWindowThreadProcessId.restype = wintypes.DWORD

    kernel32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
    kernel32.GlobalAlloc.restype = wintypes.HANDLE
    kernel32.GlobalLock.argtypes = [wintypes.HANDLE]
    kernel32.GlobalLock.restype = ctypes.c_void_p
    kernel32.GlobalUnlock.argtypes = [wintypes.HANDLE]
    kernel32.GlobalUnlock.restype = wintypes.BOOL
    kernel32.GlobalFree.argtypes = [wintypes.HANDLE]
    kernel32.GlobalFree.restype = wintypes.HANDLE
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.QueryFullProcessImageNameW.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
    kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL

    # Format used by password managers to mark sensitive content (should not be recorded).
    _FMT_EXCLUDE = user32.RegisterClipboardFormatW("ExcludeClipboardContentFromMonitorProcessing")


def clipboard_sequence():
    """Number that increments whenever the clipboard content changes (cheap check)."""
    return int(user32.GetClipboardSequenceNumber())


def clipboard_is_excluded():
    try:
        return bool(_FMT_EXCLUDE and user32.IsClipboardFormatAvailable(_FMT_EXCLUDE))
    except Exception:
        return False


def read_clipboard_text():
    """Read Unicode text from the clipboard (or None)."""
    for _ in range(15):
        if user32.OpenClipboard(None):
            break
        time.sleep(0.02)
    else:
        return None
    try:
        if not user32.IsClipboardFormatAvailable(CF_UNICODETEXT):
            return None
        handle = user32.GetClipboardData(CF_UNICODETEXT)
        if not handle:
            return None
        ptr = kernel32.GlobalLock(handle)
        if not ptr:
            return None
        try:
            return ctypes.wstring_at(ptr)
        finally:
            kernel32.GlobalUnlock(handle)
    finally:
        user32.CloseClipboard()


def write_clipboard_text(text, hwnd):
    """Write Unicode text to the clipboard. Returns True on success."""
    data = text.replace("\r\n", "\n").replace("\n", "\r\n")
    buf = ctypes.create_unicode_buffer(data)
    size = ctypes.sizeof(buf)
    for _ in range(15):
        if user32.OpenClipboard(hwnd):
            break
        time.sleep(0.02)
    else:
        return False
    try:
        user32.EmptyClipboard()
        handle = kernel32.GlobalAlloc(GMEM_MOVEABLE, size)
        if not handle:
            return False
        ptr = kernel32.GlobalLock(handle)
        if not ptr:
            kernel32.GlobalFree(handle)
            return False
        ctypes.memmove(ptr, buf, size)
        kernel32.GlobalUnlock(handle)
        if not user32.SetClipboardData(CF_UNICODETEXT, handle):
            kernel32.GlobalFree(handle)
            return False
        return True
    finally:
        user32.CloseClipboard()


def foreground_info():
    """(executable name, window title) of the active foreground window."""
    hwnd = user32.GetForegroundWindow()
    if not hwnd:
        return "", ""
    buf = ctypes.create_unicode_buffer(512)
    user32.GetWindowTextW(hwnd, buf, 512)
    title = buf.value.strip()
    pid = wintypes.DWORD(0)
    user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
    exe = ""
    if pid.value:
        proc = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid.value)
        if proc:
            try:
                size = wintypes.DWORD(1024)
                pbuf = ctypes.create_unicode_buffer(1024)
                if kernel32.QueryFullProcessImageNameW(proc, 0, pbuf, ctypes.byref(size)):
                    exe = os.path.basename(pbuf.value)
            finally:
                kernel32.CloseHandle(proc)
    return exe, title


class ClipboardMonitor(threading.Thread):
    """Background thread: monitors the clipboard and pushes new text items to the queue (keeps GUI responsive)."""

    def __init__(self, out_queue):
        super().__init__(daemon=True)
        self.out = out_queue
        self.stop_event = threading.Event()
        self.active = threading.Event()
        self.active.set()

    def run(self):
        last = clipboard_sequence()
        while not self.stop_event.wait(POLL_SECONDS):
            try:
                seq = clipboard_sequence()
                if seq == last:
                    continue
                last = seq
                if not self.active.is_set() or clipboard_is_excluded():
                    continue
                app, window = foreground_info()
                text = read_clipboard_text()
                if text and text.strip():
                    self.out.put({"text": text, "app": app, "window": window})
            except Exception:
                pass


# ----------------------------------------------------------------------------
# Automatic content type detection
# ----------------------------------------------------------------------------
RE_URL = re.compile(r"^(?:(?:https?|ftp|file)://|www\.)\S+$", re.I)
RE_EMAIL = re.compile(r"^[\w.+-]+@[\w-]+(?:\.[\w-]+)+$")
RE_COLOR = re.compile(r"^#(?:[0-9a-fA-F]{3,4}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$")
RE_IPV4 = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3})(?::\d{1,5}|/\d{1,2})?$")
RE_WIN_PATH = re.compile(r'^(?:[A-Za-z]:[\\/]|\\\\[^\\/\s]+[\\/])[^<>"|?*\r\n\t]*$')
RE_UNIX_PATH = re.compile(r'^(?:~|\.{1,2})?/(?:[^\s/<>"|?*]+/?)+$')

RE_CODE_KW = re.compile(
    r"^\s*(?:def |class \w+|import \w+|from \S+ import |function\b|const |let |var |"
    r"public |private |protected |static |using |namespace |package |#include|#define|"
    r"return\b|if\s*\(|for\s*\(|while\s*\(|else\b|elif |try:|except\b|catch\b|switch\s*\(|"
    r"SELECT\b|INSERT INTO|UPDATE \w+ SET|DELETE FROM|CREATE TABLE|@\w+|\$\w+\s*=)",
    re.M)
RE_CODE_OPS = re.compile(r"(?:=>|->|==|!=|<=|>=|&&|\|\||::|\+\+|\+=|-=|\*=|/=|\$\(|\{\{|\}\})")
RE_TAG = re.compile(r"</?[A-Za-z][\w:-]*(?:\s+[^<>]*)?/?>")
RE_CALL = re.compile(r"\b[A-Za-z_][\w.]*\([^()\n]*\)")
RE_ASSIGN = re.compile(
    r"^\s*(?:(?:const|let|var|int|float|double|string|String|auto)\s+)?"
    r"[A-Za-z_][\w.\[\]\"']*\s*(?:[-+*/%|&^]|:)?=(?!=)\s*\S", re.M)

RE_PROMPT = re.compile(r"^(?:PS [^>\n]*>|[A-Za-z]:\\[^>\n]*>|\$|>|%)\s*")
RE_CMDLET = re.compile(r"^[A-Z][a-z]+-[A-Z][A-Za-z]+$")
RE_CMD_ARG = re.compile(r"(?:\s-{1,2}[A-Za-z]|[|><=]|\s\.{1,2}(?:\s|$)|[\\/]|\w\.\w)")

STRONG_CMDS = {
    "git", "pip", "pip3", "npm", "npx", "yarn", "pnpm", "docker", "kubectl", "sudo", "apt",
    "apt-get", "curl", "wget", "ssh", "scp", "systemctl", "chmod", "chown", "winget", "choco",
    "brew", "conda", "pytest", "powershell", "pwsh", "msiexec", "taskkill", "nslookup",
    "tracert", "ipconfig", "netstat", "tasklist", "ifconfig", "whoami",
}
STANDALONE_CMDS = {"ipconfig", "netstat", "tasklist", "ifconfig", "whoami"}
WEAK_CMDS = {
    "cd", "dir", "ls", "cat", "echo", "set", "mkdir", "rmdir", "rm", "cp", "mv", "copy", "move",
    "del", "type", "ping", "grep", "find", "touch", "export", "kill", "start", "python",
    "python3", "py", "node", "java", "javac", "go", "make", "cmake", "cargo", "dotnet", "gcc",
    "reg", "net", "sc", "cmd",
}


def _is_ip(s):
    m = RE_IPV4.match(s)
    if m:
        return all(0 <= int(part) <= 255 for part in m.group(1).split("."))
    if s.count(":") >= 2 and " " not in s:
        try:
            ipaddress.ip_interface(s)
            return True
        except ValueError:
            return False
    return False


def _is_path(s):
    t = s.strip().strip('"').strip("'")
    if "\n" in t or not t:
        return False
    if RE_WIN_PATH.match(t):
        return True
    if RE_UNIX_PATH.match(t) and (t.count("/") >= 2 or "." in t or t.startswith("~")):
        return True
    return False


def _is_command_line(line):
    line = RE_PROMPT.sub("", line.strip())
    toks = line.split()
    if not toks:
        return False
    first = toks[0].lower()
    if RE_CMDLET.match(toks[0]):
        return True
    if first.startswith("./") or first.startswith(".\\"):
        return True
    if first.endswith(".exe"):
        return len(toks) >= 2
    if first in STRONG_CMDS:
        return len(toks) >= 2 or first in STANDALONE_CMDS
    if first in WEAK_CMDS:
        return len(toks) >= 2 and bool(RE_CMD_ARG.search(line))
    return False


def _is_command(s):
    lines = [ln for ln in s.splitlines() if ln.strip()]
    if not lines or len(lines) > 5:
        return False
    return all(_is_command_line(ln) for ln in lines)


def _looks_like_code(s):
    lines = s.splitlines()
    score = 0
    if RE_CODE_KW.search(s):
        score += 2
    if RE_TAG.search(s):
        score += 2
    if RE_CODE_OPS.search(s):
        score += 1
    ends = sum(1 for ln in lines if ln.rstrip().endswith((";", "{", "}")))
    if ends >= 1 and (len(lines) > 1 or s.rstrip().endswith(";")):
        score += 2
    if len(lines) > 1 and any(ln.startswith(("    ", "\t")) for ln in lines):
        score += 1
    if s:
        sym = sum(s.count(c) for c in "{}[]();=<>|&$\\")
        if sym / len(s) > 0.06:
            score += 1
    if RE_CALL.search(s):
        score += 1
    if RE_ASSIGN.search(s):
        score += 1
    return score >= 3


def detect_type(text):
    s = text.strip()
    if not s:
        return "text"
    single = "\n" not in s
    if single:
        if RE_URL.match(s):
            return "url"
        if RE_EMAIL.match(s):
            return "email"
        if RE_COLOR.match(s):
            return "color"
        if _is_ip(s):
            return "ip"
        if _is_path(s):
            return "path"
    if _is_command(s) or _looks_like_code(s):
        return "code"
    return "text"


def normalize_color(value):
    """Convert #RGB / #RGBA / #RRGGBB / #RRGGBBAA into a color format understood by Tk."""
    v = value.strip()
    if len(v) == 5:
        return v[:4]
    if len(v) == 9:
        return v[:7]
    return v


# ----------------------------------------------------------------------------
# UI strings (EN / SK)
# ----------------------------------------------------------------------------
STRINGS = {
    "EN": {
        "app_subtitle": "Smart clipboard history",
        "btn_copy": "Copy to clipboard",
        "btn_pin": "Pin",
        "btn_unpin": "Unpin",
        "btn_delete": "Delete",
        "btn_clear": "Clear unpinned",
        "chk_monitor": "Monitoring",
        "lbl_lang": "Language:",
        "lbl_theme": "Theme:",
        "theme_light": "Light Mode",
        "theme_dark": "Dark Mode",
        "lbl_search": "Search:",
        "lbl_type": "Type:",
        "btn_reset": "Reset",
        "f_all": "All types",
        "f_pinned": "\u2605 Pinned",
        "t_url": "URL",
        "t_ip": "IP Address",
        "t_path": "File Path",
        "t_code": "Code / Command",
        "t_color": "Hex Color",
        "t_email": "Email",
        "t_text": "Text",
        "c_time": "Time",
        "c_type": "Type",
        "c_app": "Application",
        "c_window": "Window",
        "c_content": "Content",
        "g_preview": "Preview",
        "d_time": "Copied:",
        "d_app": "Application:",
        "d_window": "Window:",
        "d_type": "Type:",
        "d_size": "Size:",
        "size_fmt": "{n} chars, {l} lines",
        "trunc_note": "[... preview truncated, copying restores the full text ...]",
        "s_ready": "Ready.",
        "s_items": "Items: {total}  |  Shown: {shown}  |  Pinned: {pinned}",
        "s_mon_on": "Monitoring: ON",
        "s_mon_off": "Monitoring: PAUSED",
        "s_captured": "Captured {type} from {app}.",
        "s_copied": "Entry copied back to the clipboard.",
        "s_pinned": "Entry pinned.",
        "s_unpinned": "Entry unpinned.",
        "s_deleted": "Entry deleted.",
        "s_cleared": "Removed {n} unpinned entries.",
        "s_nothing": "There are no unpinned entries.",
        "s_loaded": "Loaded {n} entries from {path}",
        "s_save_err": "Could not save history: {err}",
        "s_load_err": "History file was damaged and was backed up as {name}.",
        "s_nowin": "Clipboard monitoring works on Windows only.",
        "msg_clear_title": "Clear history",
        "msg_clear_text": "Delete all {n} unpinned entries?\nPinned entries will be kept.",
    },
    "SK": {
        "app_subtitle": "Inteligentn\u00e1 hist\u00f3ria schr\u00e1nky",
        "btn_copy": "Kop\u00edrova\u0165 do schr\u00e1nky",
        "btn_pin": "Pripn\u00fa\u0165",
        "btn_unpin": "Odopn\u00fa\u0165",
        "btn_delete": "Vymaza\u0165",
        "btn_clear": "Vymaza\u0165 nepripnut\u00e9",
        "chk_monitor": "Sledovanie",
        "lbl_lang": "Jazyk:",
        "lbl_theme": "T\u00e9ma:",
        "theme_light": "Svetl\u00fd re\u017eim",
        "theme_dark": "Tmav\u00fd re\u017eim",
        "lbl_search": "H\u013eada\u0165:",
        "lbl_type": "Typ:",
        "btn_reset": "Obnovi\u0165",
        "f_all": "V\u0161etky typy",
        "f_pinned": "\u2605 Pripnut\u00e9",
        "t_url": "URL",
        "t_ip": "IP adresa",
        "t_path": "Cesta k s\u00fabooru",
        "t_code": "K\u00f3d / Pr\u00edkaz",
        "t_color": "Hex farba",
        "t_email": "E-mail",
        "t_text": "Text",
        "c_time": "\u010cas",
        "c_type": "Typ",
        "c_app": "Aplik\u00e1cia",
        "c_window": "Okno",
        "c_content": "Obsah",
        "g_preview": "N\u00e1h\u013ead",
        "d_time": "Skop\u00edrovan\u00e9:",
        "d_app": "Aplik\u00e1cia:",
        "d_window": "Okno:",
        "d_type": "Typ:",
        "d_size": "Ve\u013ekos\u0165:",
        "size_fmt": "{n} znakov, {l} riadkov",
        "trunc_note": "[... n\u00e1h\u013ead je skr\u00e1ten\u00fd, kop\u00edrovanie obnov\u00ed cel\u00fd text ...]",
        "s_ready": "Pripraven\u00e9.",
        "s_items": "Polo\u017eky: {total}  |  Zobrazen\u00e9: {shown}  |  Pripnut\u00e9: {pinned}",
        "s_mon_on": "Sledovanie: ZAP.",
        "s_mon_off": "Sledovanie: POZASTAVEN\u00c9",
        "s_captured": "Zachyten\u00e9: {type} z aplik\u00e1cie {app}.",
        "s_copied": "Z\u00e1znam bol skop\u00edrovan\u00fd sp\u00e4\u0165 do schr\u00e1nky.",
        "s_pinned": "Z\u00e1znam bol pripnut\u00fd.",
        "s_unpinned": "Z\u00e1znam bol odopnut\u00fd.",
        "s_deleted": "Z\u00e1znam bol vymazan\u00fd.",
        "s_cleared": "Odstr\u00e1nen\u00e9 nepripnut\u00e9 z\u00e1znamy: {n}.",
        "s_nothing": "Nie s\u00fa \u017eiadne nepripnut\u00e9 z\u00e1znamy.",
        "s_loaded": "Na\u010d\u00edtan\u00fdch z\u00e1znamov: {n} z {path}",
        "s_save_err": "Hist\u00f3riu sa nepodarilo ulo\u017ei\u0165: {err}",
        "s_load_err": "S\u00fabor hist\u00f3rie bol po\u0161koden\u00fd a bol z\u00e1lohovan\u00fd ako {name}.",
        "s_nowin": "Sledovanie schr\u00e1nky funguje iba vo Windows.",
        "msg_clear_title": "Vymaza\u0165 hist\u00f3riu",
        "msg_clear_text": "Vymaza\u0165 v\u0161etky nepripnut\u00e9 z\u00e1znamy ({n})?\nPripnut\u00e9 z\u00e1znamy sa zachovaj\u00fa.",
    },
}

# ----------------------------------------------------------------------------
# Color themes
# ----------------------------------------------------------------------------
THEMES = {
    "light": {
        "bg": "#F0F0F0", "fg": "#000000", "field": "#FFFFFF", "border": "#9A9A9A",
        "light": "#FFFFFF", "dark": "#B0B0B0", "btn": "#E8E8E8", "btn_hover": "#E5F3FF",
        "btn_press": "#C4E0F9", "btn_dis": "#F4F4F4", "sel": "#3399FF", "selfg": "#FFFFFF",
        "head": "#F2F2F2", "trough": "#E6E6E6", "dis": "#8D8D8D", "hint": "#5A5A5A",
    },
    "dark": {
        "bg": "#2B2B2B", "fg": "#E8E8E8", "field": "#1F1F1F", "border": "#666666",
        "light": "#505050", "dark": "#1A1A1A", "btn": "#3E3E3E", "btn_hover": "#4B5560",
        "btn_press": "#2F3A46", "btn_dis": "#333333", "sel": "#2F6EB5", "selfg": "#FFFFFF",
        "head": "#383838", "trough": "#242424", "dis": "#7E7E7E", "hint": "#A0A0A0",
    },
}


# ----------------------------------------------------------------------------
# Main application
# ----------------------------------------------------------------------------
class Klyptron(tk.Tk):
    def __init__(self):
        super().__init__()
        self.lang = "EN"                      # EN is the default on every startup
        self.theme = "light"
        self.data_path = get_data_path()
        self.entries = []
        self.by_id = {}
        self._i18n = []
        self._status = ("s_ready", {})
        self._suppress = None                 # (text, valid_until) - ignore self-copied content
        self._load_error = None
        self.filter_key = "all"
        self.queue = queue.Queue()
        self.monitor = None

        self.load_data()
        self._setup_fonts()
        self._build_ui()
        self.apply_theme()
        self.apply_language()

        self.title(APP_NAME)
        self.load_icon()
        self.minsize(860, 540)
        w, h = 1040, 700
        x = max(0, (self.winfo_screenwidth() - w) // 2)
        y = max(0, (self.winfo_screenheight() - h) // 3)
        self.geometry("%dx%d+%d+%d" % (w, h, x, y))

        if self._load_error:
            self.set_status("s_load_err", name=self._load_error)
        elif self.entries:
            self.set_status("s_loaded", n=len(self.entries), path=self.data_path)

        if IS_WINDOWS:
            self.monitor = ClipboardMonitor(self.queue)
            self.monitor.start()
        else:
            self.mon_var.set(False)
            self.chk_monitor.state(["disabled"])
            self.set_status("s_nowin")
        self.update_counts()

        self.after(150, self.poll_queue)
        self.protocol("WM_DELETE_WINDOW", self.on_close)

    # ----------------------------------------------------------------- icon
    def load_icon(self):
        """Set the window (and taskbar) icon. If icon.ico is missing, the app continues normally."""
        path = resource_path(ICON_FILE)
        if not os.path.isfile(path):
            return
        try:
            self.iconbitmap(default=path)       # default= applies to all child dialogs as well
        except tk.TclError:
            pass

    # ------------------------------------------------------------------ i18n
    def tr(self, key):
        return STRINGS[self.lang][key]

    def type_name(self, key):
        return self.tr("t_" + key)

    def _reg(self, widget, key):
        self._i18n.append((widget, key))
        return widget

    # ---------------------------------------------------------------- fonts
    def _setup_fonts(self):
        families = set(tkfont.families())
        family = next((f for f in ("Segoe UI", "Tahoma", "Arial") if f in families), None)
        mono = next((f for f in ("Consolas", "Lucida Console", "Courier New") if f in families), None)
        for name in ("TkDefaultFont", "TkTextFont", "TkMenuFont", "TkHeadingFont",
                     "TkCaptionFont", "TkSmallCaptionFont", "TkTooltipFont", "TkIconFont"):
            try:
                f = tkfont.nametofont(name)
                if family:
                    f.configure(family=family)
                f.configure(size=9)
            except tk.TclError:
                pass
        self.font_default = tkfont.nametofont("TkDefaultFont")
        self.font_bold = tkfont.Font(font=self.font_default)
        self.font_bold.configure(weight="bold")
        self.font_mono = tkfont.Font(family=mono or "TkFixedFont", size=10)

    # ------------------------------------------------------------------- GUI
    def _build_ui(self):
        self.style = ttk.Style(self)
        self.style.theme_use("clam")

        # --- toolbar
        tb = ttk.Frame(self, relief="groove", borderwidth=2, padding=(6, 4))
        tb.pack(side="top", fill="x", padx=4, pady=(4, 0))

        self.btn_copy = self._reg(ttk.Button(tb, command=self.copy_selected), "btn_copy")
        self.btn_copy.pack(side="left", padx=(0, 4))
        self.btn_pin = ttk.Button(tb, command=self.toggle_pin)
        self.btn_pin.pack(side="left", padx=4)
        self.btn_delete = self._reg(ttk.Button(tb, command=self.delete_selected), "btn_delete")
        self.btn_delete.pack(side="left", padx=4)
        self.btn_clear = self._reg(ttk.Button(tb, command=self.clear_unpinned), "btn_clear")
        self.btn_clear.pack(side="left", padx=4)
        ttk.Separator(tb, orient="vertical").pack(side="left", fill="y", padx=8)
        self.mon_var = tk.BooleanVar(value=True)
        self.chk_monitor = self._reg(
            ttk.Checkbutton(tb, style="Toolbutton", variable=self.mon_var,
                            command=self.on_monitor_toggle), "chk_monitor")
        self.chk_monitor.pack(side="left", padx=4)

        # right side (packed in reverse order)
        self.theme_var = tk.StringVar(value=self.theme)
        self._reg(ttk.Radiobutton(tb, style="Toolbutton", variable=self.theme_var, value="dark",
                                  command=self.on_theme), "theme_dark").pack(side="right", padx=(2, 0))
        self._reg(ttk.Radiobutton(tb, style="Toolbutton", variable=self.theme_var, value="light",
                                  command=self.on_theme), "theme_light").pack(side="right", padx=2)
        self._reg(ttk.Label(tb), "lbl_theme").pack(side="right", padx=(8, 4))
        ttk.Separator(tb, orient="vertical").pack(side="right", fill="y", padx=8)
        self.lang_var = tk.StringVar(value=self.lang)
        ttk.Radiobutton(tb, text="SK", style="Toolbutton", variable=self.lang_var, value="SK",
                        command=self.on_lang).pack(side="right", padx=(2, 0))
        ttk.Radiobutton(tb, text="EN", style="Toolbutton", variable=self.lang_var, value="EN",
                        command=self.on_lang).pack(side="right", padx=2)
        self._reg(ttk.Label(tb), "lbl_lang").pack(side="right", padx=(8, 4))

        # --- search and filter
        sf = ttk.Frame(self, padding=(8, 6))
        sf.pack(side="top", fill="x", padx=4)
        self._reg(ttk.Label(sf), "lbl_search").pack(side="left")
        self.search_var = tk.StringVar()
        self.search_var.trace_add("write", lambda *_: self.refresh_list())
        self.search_entry = ttk.Entry(sf, textvariable=self.search_var)
        self.search_entry.pack(side="left", fill="x", expand=True, padx=(6, 12))
        self._reg(ttk.Label(sf), "lbl_type").pack(side="left")
        self.filter_cb = ttk.Combobox(sf, state="readonly", width=22)
        self.filter_cb.pack(side="left", padx=(6, 8))
        self.filter_cb.bind("<<ComboboxSelected>>", self.on_filter)
        self.btn_reset = self._reg(ttk.Button(sf, command=self.reset_filter), "btn_reset")
        self.btn_reset.pack(side="left")
        self.search_entry.bind("<Escape>", lambda e: self.search_var.set(""))
        self.search_entry.bind("<Down>", lambda e: self.tree.focus_set())
        self.bind("<Control-f>", lambda e: (self.search_entry.focus_set(),
                                            self.search_entry.select_range(0, "end")))

        # --- status bar (packed first so it always stays visible)
        self.sb = tk.Frame(self)
        self.sb.pack(side="bottom", fill="x")
        ttk.Sizegrip(self.sb).pack(side="right", anchor="se")
        self.sb_mon = tk.Label(self.sb, anchor="w", relief="sunken", bd=1, padx=8, width=24)
        self.sb_mon.pack(side="right", fill="y", padx=(2, 0), pady=(2, 0))
        self.sb_count = tk.Label(self.sb, anchor="w", relief="sunken", bd=1, padx=8, width=44)
        self.sb_count.pack(side="right", fill="y", padx=(2, 0), pady=(2, 0))
        self.sb_msg = tk.Label(self.sb, anchor="w", relief="sunken", bd=1, padx=8)
        self.sb_msg.pack(side="left", fill="both", expand=True, pady=(2, 0))

        # --- main area: list + preview
        self.paned = tk.PanedWindow(self, orient="vertical", sashwidth=6, sashrelief="raised",
                                    bd=0, opaqueresize=True)
        self.paned.pack(side="top", fill="both", expand=True, padx=8, pady=(0, 6))

        top = ttk.Frame(self.paned)
        cols = ("pin", "time", "type", "app", "window", "content")
        self.tree = ttk.Treeview(top, columns=cols, show="headings", selectmode="browse")
        self.tree.column("pin", width=28, minwidth=28, stretch=False, anchor="center")
        self.tree.column("time", width=135, minwidth=100, stretch=False)
        self.tree.column("type", width=105, minwidth=70, stretch=False)
        self.tree.column("app", width=120, minwidth=70, stretch=False)
        self.tree.column("window", width=170, minwidth=80, stretch=False)
        self.tree.column("content", width=420, minwidth=120, stretch=True)
        self.tree.tag_configure("pinned", font=self.font_bold)
        vsb = ttk.Scrollbar(top, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")
        self.paned.add(top, minsize=130, stretch="always")

        self.preview_frame = ttk.LabelFrame(self.paned, padding=8)
        self._build_preview(self.preview_frame)
        self.paned.add(self.preview_frame, minsize=170, height=260, stretch="never")

        # --- events and context menu
        self.tree.bind("<<TreeviewSelect>>", lambda e: self.on_select())
        self.tree.bind("<Double-1>", self.on_double_click)
        self.tree.bind("<Return>", lambda e: self.copy_selected())
        self.tree.bind("<Delete>", lambda e: self.delete_selected())
        self.tree.bind("<Control-c>", lambda e: self.copy_selected())
        self.tree.bind("<Button-3>", self.on_right_click)
        self.ctx = tk.Menu(self, tearoff=0)
        self.ctx.add_command(command=self.copy_selected)
        self.ctx.add_command(command=self.toggle_pin)
        self.ctx.add_separator()
        self.ctx.add_command(command=self.delete_selected)

    def _build_preview(self, parent):
        info = ttk.Frame(parent)
        info.pack(side="top", fill="x", pady=(0, 6))
        info.columnconfigure(1, weight=1)
        info.columnconfigure(3, weight=1)
        info.columnconfigure(5, weight=1)

        self.v_time = tk.StringVar(value="\u2014")
        self.v_type = tk.StringVar(value="\u2014")
        self.v_size = tk.StringVar(value="\u2014")
        self.v_app = tk.StringVar(value="\u2014")
        self.v_window = tk.StringVar(value="\u2014")

        def label(key, row, col):
            lab = self._reg(ttk.Label(info, style="Dim.TLabel"), key)
            lab.grid(row=row, column=col, sticky="w", padx=(0, 4), pady=1)

        label("d_time", 0, 0)
        ttk.Label(info, textvariable=self.v_time).grid(row=0, column=1, sticky="w", padx=(0, 14))
        label("d_type", 0, 2)
        tf = ttk.Frame(info)
        tf.grid(row=0, column=3, sticky="w", padx=(0, 14))
        ttk.Label(tf, textvariable=self.v_type).pack(side="left")
        self.swatch = tk.Label(tf, width=4, relief="sunken", bd=1)
        label("d_size", 0, 4)
        ttk.Label(info, textvariable=self.v_size).grid(row=0, column=5, sticky="w")
        label("d_app", 1, 0)
        ttk.Label(info, textvariable=self.v_app).grid(row=1, column=1, sticky="w", padx=(0, 14))
        label("d_window", 1, 2)
        ttk.Label(info, textvariable=self.v_window).grid(row=1, column=3, columnspan=3, sticky="w")

        box = ttk.Frame(parent)
        box.pack(side="top", fill="both", expand=True)
        self.text = tk.Text(box, wrap="word", font=self.font_mono, relief="sunken", bd=1,
                            padx=6, pady=4, height=6, state="disabled", undo=False,
                            highlightthickness=1)
        tsb = ttk.Scrollbar(box, orient="vertical", command=self.text.yview)
        self.text.configure(yscrollcommand=tsb.set)
        self.text.pack(side="left", fill="both", expand=True)
        tsb.pack(side="right", fill="y")
        self.text.bind("<Button-1>", lambda e: self.text.focus_set())

    # --------------------------------------------------------------- themes
    def apply_theme(self):
        p = THEMES[self.theme]
        s = self.style
        self.configure(bg=p["bg"])

        s.configure(".", background=p["bg"], foreground=p["fg"], fieldbackground=p["field"],
                    bordercolor=p["border"], lightcolor=p["light"], darkcolor=p["dark"],
                    troughcolor=p["trough"], focuscolor=p["border"], insertcolor=p["fg"],
                    selectbackground=p["sel"], selectforeground=p["selfg"])
        s.map(".", foreground=[("disabled", p["dis"])])

        s.configure("TFrame", background=p["bg"])
        s.configure("TLabel", background=p["bg"], foreground=p["fg"])
        s.configure("Dim.TLabel", background=p["bg"], foreground=p["hint"])
        s.configure("TSeparator", background=p["border"])
        s.configure("TSizegrip", background=p["bg"])
        s.configure("TLabelframe", background=p["bg"], bordercolor=p["border"],
                    lightcolor=p["light"], darkcolor=p["dark"], relief="groove")
        s.configure("TLabelframe.Label", background=p["bg"], foreground=p["fg"],
                    font=self.font_bold)

        s.configure("TButton", background=p["btn"], foreground=p["fg"], bordercolor=p["border"],
                    lightcolor=p["light"], darkcolor=p["dark"], relief="raised",
                    padding=(10, 3), anchor="center")
        s.map("TButton",
              background=[("disabled", p["btn_dis"]), ("pressed", p["btn_press"]),
                          ("active", p["btn_hover"])],
              foreground=[("disabled", p["dis"])])
        s.configure("Toolbutton", background=p["btn"], foreground=p["fg"],
                    bordercolor=p["border"], lightcolor=p["light"], darkcolor=p["dark"],
                    relief="raised", padding=(10, 3), anchor="center")
        s.map("Toolbutton",
              background=[("disabled", p["btn_dis"]), ("selected", p["btn_press"]),
                          ("pressed", p["btn_press"]), ("active", p["btn_hover"])],
              relief=[("selected", "sunken"), ("pressed", "sunken")],
              foreground=[("disabled", p["dis"])])

        s.configure("TEntry", fieldbackground=p["field"], foreground=p["fg"],
                    bordercolor=p["border"], lightcolor=p["field"], darkcolor=p["field"],
                    insertcolor=p["fg"], padding=3,
                    selectbackground=p["sel"], selectforeground=p["selfg"])
        s.map("TEntry", bordercolor=[("focus", p["sel"])])
        s.configure("TCombobox", fieldbackground=p["field"], background=p["btn"],
                    foreground=p["fg"], arrowcolor=p["fg"], bordercolor=p["border"],
                    lightcolor=p["light"], darkcolor=p["dark"], padding=3,
                    selectbackground=p["field"], selectforeground=p["fg"])
        s.map("TCombobox",
              fieldbackground=[("readonly", p["field"])],
              foreground=[("readonly", p["fg"])],
              selectbackground=[("readonly", p["field"])],
              selectforeground=[("readonly", p["fg"])],
              background=[("active", p["btn_hover"])],
              bordercolor=[("focus", p["sel"])])

        s.configure("Treeview", background=p["field"], fieldbackground=p["field"],
                    foreground=p["fg"], bordercolor=p["border"], lightcolor=p["field"],
                    darkcolor=p["field"],
                    rowheight=max(20, self.font_default.metrics("linespace") + 6))
        s.map("Treeview", background=[("selected", p["sel"])],
              foreground=[("selected", p["selfg"])])
        s.configure("Treeview.Heading", background=p["head"], foreground=p["fg"],
                    bordercolor=p["border"], lightcolor=p["light"], darkcolor=p["dark"],
                    relief="raised", padding=(6, 3))
        s.map("Treeview.Heading", background=[("active", p["btn_hover"])])

        s.configure("TScrollbar", background=p["btn"], troughcolor=p["trough"],
                    bordercolor=p["border"], arrowcolor=p["fg"], lightcolor=p["light"],
                    darkcolor=p["dark"], relief="raised")
        s.map("TScrollbar", background=[("active", p["btn_hover"])])

        # classic tk widgets
        self.paned.configure(bg=p["bg"])
        self.sb.configure(bg=p["bg"])
        for lab in (self.sb_msg, self.sb_count, self.sb_mon):
            lab.configure(bg=p["bg"], fg=p["fg"])
        self.text.configure(bg=p["field"], fg=p["fg"], insertbackground=p["fg"],
                            selectbackground=p["sel"], selectforeground=p["selfg"],
                            inactiveselectbackground=p["sel"],
                            highlightbackground=p["border"], highlightcolor=p["sel"])
        self.swatch.configure(highlightbackground=p["border"])
        self.ctx.configure(bg=p["field"], fg=p["fg"], activebackground=p["sel"],
                           activeforeground=p["selfg"], disabledforeground=p["dis"], bd=1)
        self._style_popdown(p)

    def _style_popdown(self, p):
        """The ttk.Combobox dropdown list is a classic tk.Listbox - style it separately."""
        try:
            pop = str(self.tk.call("ttk::combobox::PopdownWindow", str(self.filter_cb)))
            self.tk.call(pop + ".f.l", "configure", "-background", p["field"],
                         "-foreground", p["fg"], "-selectbackground", p["sel"],
                         "-selectforeground", p["selfg"], "-highlightthickness", 0)
        except tk.TclError:
            pass

    # ------------------------------------------------------------- language
    def apply_language(self):
        self.title("%s \u2013 %s" % (APP_NAME, self.tr("app_subtitle")))
        for widget, key in self._i18n:
            widget.configure(text=self.tr(key))
        self.preview_frame.configure(text=self.tr("g_preview"))
        self.tree.heading("pin", text="\u2605")
        for col in ("time", "type", "app", "window", "content"):
            self.tree.heading(col, text=self.tr("c_" + col))
        self.filter_cb.configure(values=[
            self.tr("f_all") if k == "all" else self.tr("f_pinned") if k == "pinned"
            else self.type_name(k) for k in FILTER_KEYS])
        self.filter_cb.current(FILTER_KEYS.index(self.filter_key))
        self.refresh_list()
        self.update_buttons()
        self.update_counts()
        self.render_status()

    def on_lang(self):
        self.lang = self.lang_var.get()
        self.apply_language()

    def on_theme(self):
        self.theme = self.theme_var.get()
        self.apply_theme()
        self.save()

    # ----------------------------------------------------------- status bar
    def set_status(self, key, **kw):
        self._status = (key, kw)
        self.render_status()

    def render_status(self):
        key, kw = self._status
        kw = dict(kw)
        if "type_key" in kw:
            kw["type"] = self.type_name(kw.pop("type_key"))
        try:
            text = self.tr(key).format(**kw)
        except (KeyError, IndexError):
            text = self.tr(key)
        self.sb_msg.configure(text=text)

    def update_counts(self):
        total = len(self.entries)
        pinned = sum(1 for e in self.entries if e["pinned"])
        shown = len(self.tree.get_children())
        self.sb_count.configure(
            text=self.tr("s_items").format(total=total, shown=shown, pinned=pinned))
        on = self.mon_var.get() and IS_WINDOWS
        self.sb_mon.configure(text=self.tr("s_mon_on" if on else "s_mon_off"))

    # ----------------------------------------------------------------- data
    def load_data(self):
        if not os.path.exists(self.data_path):
            return
        try:
            with open(self.data_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            raw = data.get("entries", []) if isinstance(data, dict) else []
            settings = data.get("settings", {}) if isinstance(data, dict) else {}
            if settings.get("theme") in THEMES:
                self.theme = settings["theme"]
            entries = []
            for item in raw:
                if not isinstance(item, dict) or not isinstance(item.get("text"), str):
                    continue
                text = item["text"]
                etype = item.get("type")
                entries.append({
                    "id": str(item.get("id") or uuid.uuid4().hex),
                    "time": str(item.get("time") or ""),
                    "app": str(item.get("app") or ""),
                    "window": str(item.get("window") or ""),
                    "type": etype if etype in TYPE_KEYS else detect_type(text),
                    "text": text,
                    "pinned": bool(item.get("pinned", False)),
                })
            entries.sort(key=lambda e: e["time"], reverse=True)
            self.entries = entries
            self._reindex()
        except (OSError, ValueError, AttributeError):
            backup = self.data_path + ".corrupt"
            try:
                os.replace(self.data_path, backup)
                self._load_error = os.path.basename(backup)
            except OSError:
                self._load_error = "?"

    def save(self):
        data = {"version": 1, "settings": {"theme": self.theme}, "entries": self.entries}
        tmp = self.data_path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=1)
            os.replace(tmp, self.data_path)
        except OSError as ex:
            self.set_status("s_save_err", err=str(ex))

    def _reindex(self):
        self.by_id = {e["id"]: e for e in self.entries}

    def _trim(self):
        kept, unpinned = [], 0
        for e in self.entries:          # list is ordered newest first
            if e["pinned"]:
                kept.append(e)
            elif unpinned < MAX_UNPINNED:
                kept.append(e)
                unpinned += 1
        self.entries = kept

    # ---------------------------------------------------- clipboard capture
    def poll_queue(self):
        try:
            while True:
                self.add_entry(self.queue.get_nowait())
        except queue.Empty:
            pass
        self.after(150, self.poll_queue)

    def add_entry(self, item):
        text = item["text"].replace("\r\n", "\n").replace("\r", "\n")
        if not text.strip():
            return
        if len(text) > MAX_TEXT_LEN:
            text = text[:MAX_TEXT_LEN]
        if self._suppress and time.time() < self._suppress[1] and text == self._suppress[0]:
            self._suppress = None
            return
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        existing = next((e for e in self.entries if e["text"] == text), None)
        if existing:                    # duplicate: move to the top with updated context
            self.entries.remove(existing)
            entry = existing
            entry.update({"time": now, "app": item["app"], "window": item["window"]})
        else:
            entry = {"id": uuid.uuid4().hex, "time": now, "app": item["app"],
                     "window": item["window"], "type": detect_type(text), "text": text,
                     "pinned": False}
        self.entries.insert(0, entry)
        self._trim()
        self._reindex()
        self.save()
        self.refresh_list()
        self.set_status("s_captured", type_key=entry["type"], app=item["app"] or "?")

    def on_monitor_toggle(self):
        if self.monitor:
            if self.mon_var.get():
                self.monitor.active.set()
            else:
                self.monitor.active.clear()
        self.update_counts()

    # ----------------------------------------------------------------- list
    def current_entry(self):
        sel = self.tree.selection()
        return self.by_id.get(sel[0]) if sel else None

    @staticmethod
    def make_preview(text):
        t = text.strip().replace("\t", " ").replace("\n", " \u21b5 ")
        return t[:CONTENT_PREVIEW_LEN] + "\u2026" if len(t) > CONTENT_PREVIEW_LEN else t

    def refresh_list(self):
        sel = self.tree.selection()
        sel_id = sel[0] if sel else None
        q = self.search_var.get().strip().lower()
        fk = self.filter_key
        self.tree.delete(*self.tree.get_children())
        for e in self.entries:
            if fk == "pinned" and not e["pinned"]:
                continue
            if fk not in ("all", "pinned") and e["type"] != fk:
                continue
            tname = self.type_name(e["type"])
            if q and not (q in e["text"].lower() or q in e["app"].lower()
                          or q in e["window"].lower() or q in tname.lower()):
                continue
            self.tree.insert("", "end", iid=e["id"], tags=("pinned",) if e["pinned"] else (),
                             values=("\u2605" if e["pinned"] else "", e["time"], tname,
                                     e["app"] or "\u2014", e["window"] or "\u2014",
                                     self.make_preview(e["text"])))
        if sel_id and self.tree.exists(sel_id):
            self.tree.selection_set(sel_id)
            self.tree.see(sel_id)
        self.on_select()
        self.update_counts()

    def on_filter(self, _event=None):
        idx = self.filter_cb.current()
        if 0 <= idx < len(FILTER_KEYS):
            self.filter_key = FILTER_KEYS[idx]
        self.filter_cb.selection_clear()
        self.refresh_list()

    def reset_filter(self):
        self.search_var.set("")
        self.filter_key = "all"
        self.filter_cb.current(0)
        self.refresh_list()

    # -------------------------------------------------------------- preview
    def on_select(self):
        self.show_entry(self.current_entry())
        self.update_buttons()

    def show_entry(self, e):
        self.text.configure(state="normal")
        self.text.delete("1.0", "end")
        if e:
            body = e["text"]
            if len(body) > PREVIEW_LIMIT:
                body = body[:PREVIEW_LIMIT] + "\n\n" + self.tr("trunc_note")
            self.text.insert("1.0", body)
            self.v_time.set(e["time"] or "\u2014")
            self.v_type.set(self.type_name(e["type"]))
            self.v_app.set(e["app"] or "\u2014")
            win = e["window"] or "\u2014"
            self.v_window.set(win if len(win) <= 110 else win[:107] + "...")
            lines = e["text"].count("\n") + 1
            self.v_size.set(self.tr("size_fmt").format(n=len(e["text"]), l=lines))
            if e["type"] == "color":
                try:
                    self.swatch.configure(bg=normalize_color(e["text"]))
                    self.swatch.pack(side="left", padx=(8, 0))
                except tk.TclError:
                    self.swatch.pack_forget()
            else:
                self.swatch.pack_forget()
        else:
            for v in (self.v_time, self.v_type, self.v_size, self.v_app, self.v_window):
                v.set("\u2014")
            self.swatch.pack_forget()
        self.text.configure(state="disabled")

    def update_buttons(self):
        e = self.current_entry()
        state = ["!disabled"] if e else ["disabled"]
        for b in (self.btn_copy, self.btn_pin, self.btn_delete):
            b.state(state)
        pin_key = "btn_unpin" if (e and e["pinned"]) else "btn_pin"
        self.btn_pin.configure(text=self.tr(pin_key))
        self.ctx.entryconfigure(0, label=self.tr("btn_copy"))
        self.ctx.entryconfigure(1, label=self.tr(pin_key))
        self.ctx.entryconfigure(3, label=self.tr("btn_delete"))

    # -------------------------------------------------------------- actions
    def on_double_click(self, event):
        if self.tree.identify_region(event.x, event.y) == "cell":
            self.copy_selected()

    def on_right_click(self, event):
        row = self.tree.identify_row(event.y)
        if not row:
            return
        self.tree.selection_set(row)
        self.tree.focus(row)
        self.update_buttons()
        try:
            self.ctx.tk_popup(event.x_root, event.y_root)
        finally:
            self.ctx.grab_release()

    def copy_selected(self):
        e = self.current_entry()
        if not e:
            return
        text = e["text"]
        ok = False
        if IS_WINDOWS:
            ok = write_clipboard_text(text, int(self.winfo_id()))
        if not ok:
            self.clipboard_clear()
            self.clipboard_append(text)
            self.update_idletasks()
        self._suppress = (text, time.time() + 2.0)   # do not record self-copied text
        self.set_status("s_copied")

    def toggle_pin(self):
        e = self.current_entry()
        if not e:
            return
        e["pinned"] = not e["pinned"]
        self.save()
        self.refresh_list()
        self.set_status("s_pinned" if e["pinned"] else "s_unpinned")

    def delete_selected(self):
        e = self.current_entry()
        if not e:
            return
        children = list(self.tree.get_children())
        neighbor = None
        if e["id"] in children:
            i = children.index(e["id"])
            if i + 1 < len(children):
                neighbor = children[i + 1]
            elif i > 0:
                neighbor = children[i - 1]
        self.entries = [x for x in self.entries if x["id"] != e["id"]]
        self._reindex()
        self.save()
        self.refresh_list()
        if neighbor and self.tree.exists(neighbor):
            self.tree.selection_set(neighbor)
            self.tree.focus(neighbor)
        self.set_status("s_deleted")

    def clear_unpinned(self):
        n = sum(1 for e in self.entries if not e["pinned"])
        if n == 0:
            self.set_status("s_nothing")
            return
        if not messagebox.askyesno(self.tr("msg_clear_title"),
                                   self.tr("msg_clear_text").format(n=n), parent=self):
            return
        self.entries = [e for e in self.entries if e["pinned"]]
        self._reindex()
        self.save()
        self.refresh_list()
        self.set_status("s_cleared", n=n)

    def on_close(self):
        if self.monitor:
            self.monitor.stop_event.set()
        self.save()
        self.destroy()


def main():
    if IS_WINDOWS:
        try:                                    # sharp rendering on HiDPI displays
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            try:
                ctypes.windll.user32.SetProcessDPIAware()
            except Exception:
                pass
    if IS_WINDOWS:
        try:                                    # custom taskbar icon (instead of the default Python icon)
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("underscoreFreezer.Klyptron")
        except Exception:
            pass
    app = Klyptron()
    app.mainloop()


if __name__ == "__main__":
    main()
