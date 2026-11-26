"""
ThreatGuard AI - Windows installed-software inventory (READ-ONLY).

Reads the standard "Programs and Features" uninstall keys from the Windows registry:

    HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall
    HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall
    HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall
    (extra, optional) HKCU\\SOFTWARE\\WOW6432Node\\...\\Uninstall

Safety guarantees
-----------------
* Keys are opened with KEY_READ only. This module never calls CreateKey/SetValue/DeleteKey and never
  runs an uninstaller. UninstallString values are NOT read or returned.
* No administrator rights are needed: HKLM uninstall keys are world-readable.
* Only application metadata is collected (name, version, publisher, install date, install location).
  No personal files, browser history, environment variables or API keys are touched.

This module only works where Python's `winreg` exists (Windows). On any other OS (for example inside a
Linux Docker container) the scan reports status "failed" - it never guesses.
"""
from __future__ import annotations

import logging
import os
import re
import sys
import threading
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

log = logging.getLogger("cti.software")

try:  # winreg only exists on Windows
    import winreg as _winreg  # type: ignore
except ImportError:  # pragma: no cover - exercised on non-Windows hosts
    _winreg = None

UNINSTALL = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
UNINSTALL_WOW = r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"

# (label, hive attribute name, sub-path, scope, optional)
# "optional" locations may legitimately not exist; a missing one is not an error.
LOCATIONS: List[Tuple[str, str, str, str, bool]] = [
    ("HKLM\\" + UNINSTALL, "HKEY_LOCAL_MACHINE", UNINSTALL, "machine", False),
    ("HKLM\\" + UNINSTALL_WOW, "HKEY_LOCAL_MACHINE", UNINSTALL_WOW, "machine", True),
    ("HKCU\\" + UNINSTALL, "HKEY_CURRENT_USER", UNINSTALL, "user", True),
    ("HKCU\\" + UNINSTALL_WOW, "HKEY_CURRENT_USER", UNINSTALL_WOW, "user", True),
]

COVERAGE_NOTE = (
    "Based on Windows registry uninstall entries (read-only). Portable apps and some Microsoft Store "
    "apps do not register there and may not be listed."
)

STATUS_LABELS = {
    "installed": "Installed",
    "not_installed": "Not Installed",
    "unable_to_verify": "Unable to verify",
}


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def cache_ttl_seconds() -> float:
    try:
        return max(0.0, float(os.getenv("SOFTWARE_CACHE_TTL_SECONDS", "60")))
    except ValueError:
        return 60.0


# --------------------------------------------------------------------------------------------------
# Registry reading
# --------------------------------------------------------------------------------------------------
def _as_text(value: Any) -> Optional[str]:
    if value is None:
        return None
    text = str(value).strip().strip('"').strip()
    return text or None


def _parse_install_date(value: Any) -> Optional[str]:
    """Registry InstallDate is usually 'YYYYMMDD'. Return ISO date or None (never invent a date)."""
    text = _as_text(value)
    if not text or not re.fullmatch(r"\d{8}", text):
        return None
    try:
        return datetime.strptime(text, "%Y%m%d").date().isoformat()
    except ValueError:
        return None


def _read_value(winreg_mod: Any, key: Any, name: str) -> Any:
    try:
        return winreg_mod.QueryValueEx(key, name)[0]
    except OSError:  # FileNotFoundError (value absent) is a subclass of OSError
        return None


def _scan_location(winreg_mod: Any, label: str, hive_name: str, path: str, scope: str) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Read one Uninstall key. Returns (items, location_report). Never raises."""
    report: Dict[str, Any] = {"location": label, "status": "ok", "entries": 0, "skipped": 0, "error": None}
    items: List[Dict[str, Any]] = []
    access = winreg_mod.KEY_READ | getattr(winreg_mod, "KEY_WOW64_64KEY", 0)  # explicit path => 64-bit view
    try:
        root = winreg_mod.OpenKey(getattr(winreg_mod, hive_name), path, 0, access)
    except FileNotFoundError:
        report["status"] = "missing"
        return items, report
    except OSError as exc:
        report["status"] = "error"
        report["error"] = f"{type(exc).__name__}: {getattr(exc, 'strerror', None) or exc}"
        return items, report

    try:
        with root:
            subkey_count = winreg_mod.QueryInfoKey(root)[0]
            for index in range(subkey_count):
                try:
                    sub_name = winreg_mod.EnumKey(root, index)
                    with winreg_mod.OpenKey(root, sub_name, 0, access) as sub:
                        name = _as_text(_read_value(winreg_mod, sub, "DisplayName"))
                        if not name:
                            report["skipped"] += 1
                            continue
                        system_component = _read_value(winreg_mod, sub, "SystemComponent") == 1
                        is_update = bool(_as_text(_read_value(winreg_mod, sub, "ParentKeyName")))
                        items.append({
                            "name": name,
                            "version": _as_text(_read_value(winreg_mod, sub, "DisplayVersion")),
                            "publisher": _as_text(_read_value(winreg_mod, sub, "Publisher")),
                            "install_date": _parse_install_date(_read_value(winreg_mod, sub, "InstallDate")),
                            "install_location": _as_text(_read_value(winreg_mod, sub, "InstallLocation")),
                            "scope": scope,
                            "registry_location": label,
                            "hidden": bool(system_component or is_update),
                        })
                except OSError:
                    report["skipped"] += 1
    except OSError as exc:
        report["status"] = "error"
        report["error"] = f"{type(exc).__name__}: {getattr(exc, 'strerror', None) or exc}"
    report["entries"] = len(items)
    return items, report


def _dedupe(items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    for it in items:
        key = (it["name"].lower(), (it["version"] or "").lower(), (it["publisher"] or "").lower())
        if key not in seen:
            seen[key] = it
        else:  # keep the richer record
            for field in ("install_date", "install_location"):
                if not seen[key].get(field) and it.get(field):
                    seen[key][field] = it[field]
    return sorted(seen.values(), key=lambda i: i["name"].lower())


def scan_registry(winreg_mod: Any = None) -> Dict[str, Any]:
    """Run one live, read-only scan. Returns {"items": [...], "scan": {...}} and never raises."""
    started = time.perf_counter()
    mod = winreg_mod if winreg_mod is not None else _winreg
    if mod is None:
        return {
            "items": [],
            "scan": {
                "status": "failed",
                "scanned_at": _now_iso(),
                "duration_ms": 0,
                "locations": [],
                "error": (
                    f"The Windows registry is not available on this platform ({sys.platform}). "
                    "The scanner must run on the Windows host (see windows_agent.py)."
                ),
            },
        }

    all_items: List[Dict[str, Any]] = []
    reports: List[Dict[str, Any]] = []
    try:
        for label, hive_name, path, scope, _optional in LOCATIONS:
            items, report = _scan_location(mod, label, hive_name, path, scope)
            all_items.extend(items)
            reports.append(report)
    except Exception as exc:  # defensive: scanning must never crash the API
        log.exception("unexpected scanner failure")
        return {
            "items": [],
            "scan": {"status": "failed", "scanned_at": _now_iso(), "locations": reports,
                     "duration_ms": round((time.perf_counter() - started) * 1000),
                     "error": f"Unexpected scanner error ({type(exc).__name__})."},
        }

    errors = [r for r in reports if r["status"] == "error"]
    opened = [r for r in reports if r["status"] == "ok"]
    if not opened:
        status = "failed"
    elif errors:
        status = "partial"
    else:
        status = "success"
    scan: Dict[str, Any] = {
        "status": status,
        "scanned_at": _now_iso(),
        "duration_ms": round((time.perf_counter() - started) * 1000),
        "locations": reports,
        "error": None,
    }
    if status != "success":
        scan["error"] = "; ".join(f"{r['location']}: {r['error']}" for r in errors) or "No registry uninstall location could be read."
    return {"items": _dedupe(all_items), "scan": scan}


# --------------------------------------------------------------------------------------------------
# Cache
# --------------------------------------------------------------------------------------------------
class InventoryScanner:
    """Thread-safe scanner with a short TTL cache. Failed scans are never cached."""

    def __init__(self, winreg_mod: Any = None, clock=time.monotonic):
        self._winreg = winreg_mod
        self._clock = clock
        self._lock = threading.Lock()
        self._cached: Optional[Dict[str, Any]] = None
        self._cached_at = 0.0

    def get(self, refresh: bool = False) -> Dict[str, Any]:
        with self._lock:
            ttl = cache_ttl_seconds()
            age = self._clock() - self._cached_at
            if not refresh and self._cached is not None and age <= ttl:
                return self._view(self._cached, cached=True, age=age)
            result = scan_registry(self._winreg)
            if result["scan"]["status"] in ("success", "partial"):
                self._cached, self._cached_at = result, self._clock()
            else:
                self._cached = None
            return self._view(result, cached=False, age=0.0)

    def cache_info(self) -> Dict[str, Any]:
        with self._lock:
            if self._cached is None:
                return {"cached": False, "age_seconds": None, "ttl_seconds": cache_ttl_seconds()}
            return {"cached": True, "age_seconds": round(self._clock() - self._cached_at, 1),
                    "ttl_seconds": cache_ttl_seconds()}

    @staticmethod
    def _view(result: Dict[str, Any], cached: bool, age: float) -> Dict[str, Any]:
        scan = dict(result["scan"])
        scan["cached"] = cached
        scan["cache_age_seconds"] = round(age, 1) if cached else 0.0
        scan["source"] = "local-registry"
        scan["note"] = COVERAGE_NOTE
        return {"items": [dict(i) for i in result["items"]], "scan": scan}


scanner = InventoryScanner()


# --------------------------------------------------------------------------------------------------
# Matching (partial + case-insensitive)
# --------------------------------------------------------------------------------------------------
_COMPONENT_RE = re.compile(
    r"\b(launcher|documentation|test suite|tcl/tk|standard library|development libraries|executables|"
    r"core interpreter|utility scripts|add to path|bootstrapper|redistributable|language pack|"
    r"updater|update helper)\b", re.I)


def _tokens(text: str) -> List[str]:
    return re.findall(r"[a-z0-9]+", text.lower())


def _tok_match(query_token: str, name_token: str) -> bool:
    return name_token == query_token if len(query_token) <= 3 else name_token.startswith(query_token)


def match_rank(name: str, query: str) -> Optional[int]:
    """Lower is better; None = no match. Case-insensitive; supports partial names."""
    q_tokens, n_tokens = _tokens(query), _tokens(name)
    if not q_tokens or not n_tokens:
        return None
    q_norm, n_norm = " ".join(q_tokens), " ".join(n_tokens)
    if q_norm == n_norm:
        return 0
    if n_norm.startswith(q_norm + " "):
        return 1
    if all(any(_tok_match(qt, nt) for nt in n_tokens) for qt in q_tokens):
        return 2
    q_compact = "".join(q_tokens)
    if len(q_compact) >= 5 and q_compact in "".join(n_tokens):  # e.g. "nodejs" -> "Node.js"
        return 3
    return None


def search_items(items: List[Dict[str, Any]], query: str) -> List[Dict[str, Any]]:
    query_has_component_word = bool(_COMPONENT_RE.search(query))
    ranked = []
    for item in items:
        rank = match_rank(item["name"], query)
        if rank is None:
            continue
        penalty = 0 if query_has_component_word or not _COMPONENT_RE.search(item["name"]) else 1
        ranked.append(((rank, penalty, len(item["name"]), item["name"].lower()), item))
    ranked.sort(key=lambda pair: pair[0])
    return [dict(item) for _, item in ranked]


# --------------------------------------------------------------------------------------------------
# Response builders (shared by the FastAPI backend and the Windows host agent)
# --------------------------------------------------------------------------------------------------
def public_item(item: Dict[str, Any]) -> Dict[str, Any]:
    return {k: item.get(k) for k in ("name", "version", "publisher", "install_date", "install_location", "scope", "hidden")}


def build_search_response(name: str, refresh: bool = False, inventory_scanner: Optional[InventoryScanner] = None) -> Dict[str, Any]:
    sc = inventory_scanner or scanner
    try:
        inv = sc.get(refresh=refresh)
    except Exception:  # pragma: no cover - get() already shields scan errors
        log.exception("inventory lookup failed")
        inv = {"items": [], "scan": {"status": "failed", "error": "Unexpected scanner error.", "cached": False,
                                      "source": "local-registry", "scanned_at": _now_iso()}}
    matches = [public_item(m) for m in search_items(inv["items"], name)]
    scan_status = inv["scan"]["status"]
    if matches:
        status = "installed"           # a detected app is Installed even if another location failed
    elif scan_status == "success":
        status = "not_installed"       # ONLY when the whole scan succeeded
    else:
        status = "unable_to_verify"
    return {
        "query": name,
        "status": status,
        "status_label": STATUS_LABELS[status],
        "match_count": len(matches),
        "matches": matches,
        "scan": inv["scan"],
    }


def build_list_response(refresh: bool = False, include_hidden: bool = False,
                        inventory_scanner: Optional[InventoryScanner] = None) -> Dict[str, Any]:
    sc = inventory_scanner or scanner
    inv = sc.get(refresh=refresh)
    scan_status = inv["scan"]["status"]
    items = [public_item(i) for i in inv["items"] if include_hidden or not i.get("hidden")]
    return {
        "status": "ok" if scan_status in ("success", "partial") else "unable_to_verify",
        "status_label": "Scan complete" if scan_status == "success" else
                        ("Scan partially complete" if scan_status == "partial" else "Unable to verify"),
        "total": len(items),
        "include_hidden": include_hidden,
        "software": items,
        "scan": inv["scan"],
    }


def build_health_response(inventory_scanner: Optional[InventoryScanner] = None, winreg_mod: Any = None) -> Dict[str, Any]:
    """Cheap health probe: confirms the registry is readable without doing a full scan."""
    sc = inventory_scanner or scanner
    mod = winreg_mod if winreg_mod is not None else _winreg
    readable, detail = False, None
    if mod is None:
        detail = f"winreg unavailable on {sys.platform}"
    else:
        try:
            with mod.OpenKey(mod.HKEY_LOCAL_MACHINE, UNINSTALL, 0, mod.KEY_READ | getattr(mod, "KEY_WOW64_64KEY", 0)):
                readable = True
        except OSError as exc:
            detail = f"{type(exc).__name__}: {getattr(exc, 'strerror', None) or exc}"
    return {
        "status": "ok" if readable else "unavailable",
        "scanner": "windows-registry",
        "platform": sys.platform,
        "winreg_available": mod is not None,
        "registry_readable": readable,
        "detail": detail,
        "read_only": True,
        "requires_admin": False,
        "cache": sc.cache_info(),
        "timestamp": _now_iso(),
    }
