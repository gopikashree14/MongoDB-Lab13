"""
Backend-side software inventory service.

Where does the scan run?
  * SOFTWARE_SCANNER_MODE=local  -> read the registry in THIS process (backend runs natively on Windows).
  * SOFTWARE_SCANNER_MODE=agent  -> call the ThreatGuard Windows agent running on the HOST
                                    (backend runs in Docker/Linux and cannot see the host registry).
  * SOFTWARE_SCANNER_MODE=auto   -> (default) local on Windows, agent everywhere else.

If the agent is unreachable the answer is "Unable to verify" - never a guess.
"""
from __future__ import annotations

import logging
import os
import sys
from typing import Any, Dict, List, Optional, Tuple

import requests

import software_inventory as inv
from software_intent import CATEGORIES, SoftwareIntent

log = logging.getLogger("cti.software.service")

MAX_LIST_ROWS_IN_CHAT = 60


# ------------------------------------------------------------------------------------------------
# Configuration (read at call time so tests / env changes take effect)
# ------------------------------------------------------------------------------------------------
def scanner_mode() -> str:
    mode = os.getenv("SOFTWARE_SCANNER_MODE", "auto").strip().lower()
    if mode == "auto":
        return "local" if sys.platform == "win32" else "agent"
    return mode if mode in ("local", "agent") else "agent"


def agent_url() -> str:
    return os.getenv("SOFTWARE_AGENT_URL", "http://host.docker.internal:8765").strip().rstrip("/")


def _agent_headers() -> Dict[str, str]:
    token = os.getenv("SOFTWARE_AGENT_TOKEN", "").strip()
    return {"X-Agent-Token": token} if token else {}


def _agent_timeout() -> float:
    try:
        return float(os.getenv("SOFTWARE_AGENT_TIMEOUT_SECONDS", "20"))
    except ValueError:
        return 20.0


class AgentError(Exception):
    """The Windows host agent could not be reached or returned something unusable."""


def _agent_get(path: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    url = agent_url() + path
    try:
        resp = requests.get(url, params=params, headers=_agent_headers(), timeout=_agent_timeout())
    except requests.Timeout:
        raise AgentError(f"The Windows scanner agent at {agent_url()} timed out.")
    except requests.RequestException:
        raise AgentError(f"The Windows scanner agent at {agent_url()} is not reachable. Start it on the Windows host (see README_SOFTWARE_DETECTION.md).")
    if resp.status_code in (401, 403):
        raise AgentError("The Windows scanner agent rejected the request (check SOFTWARE_AGENT_TOKEN).")
    try:
        data = resp.json()
    except ValueError:
        raise AgentError(f"The Windows scanner agent returned an invalid response (HTTP {resp.status_code}).")
    if not isinstance(data, dict):
        raise AgentError("The Windows scanner agent returned an unexpected payload.")
    return data


def _failed_scan(reason: str, source: str) -> Dict[str, Any]:
    return {"status": "failed", "scanned_at": inv._now_iso(), "cached": False, "cache_age_seconds": 0.0,
            "source": source, "locations": [], "error": reason, "note": inv.COVERAGE_NOTE}


# ------------------------------------------------------------------------------------------------
# Service API (same JSON shapes whichever mode is active)
# ------------------------------------------------------------------------------------------------
def search(name: str, refresh: bool = False) -> Dict[str, Any]:
    if scanner_mode() == "local":
        return inv.build_search_response(name, refresh=refresh)
    try:
        data = _agent_get("/installed-software/search", {"name": name, "refresh": str(bool(refresh)).lower()})
        if data.get("status") not in inv.STATUS_LABELS or not isinstance(data.get("scan"), dict):
            raise AgentError("The Windows scanner agent returned an unexpected payload.")
        data["scan"]["source"] = "windows-agent"
        return data
    except AgentError as exc:
        return {"query": name, "status": "unable_to_verify", "status_label": "Unable to verify",
                "match_count": 0, "matches": [], "scan": _failed_scan(str(exc), "windows-agent")}


def inventory(refresh: bool = False, include_hidden: bool = False) -> Dict[str, Any]:
    if scanner_mode() == "local":
        return inv.build_list_response(refresh=refresh, include_hidden=include_hidden)
    try:
        data = _agent_get("/installed-software", {"refresh": str(bool(refresh)).lower(),
                                                  "include_hidden": str(bool(include_hidden)).lower()})
        if not isinstance(data.get("software"), list) or not isinstance(data.get("scan"), dict):
            raise AgentError("The Windows scanner agent returned an unexpected payload.")
        data["scan"]["source"] = "windows-agent"
        return data
    except AgentError as exc:
        return {"status": "unable_to_verify", "status_label": "Unable to verify", "total": 0, "software": [],
                "include_hidden": include_hidden, "scan": _failed_scan(str(exc), "windows-agent")}


def health() -> Dict[str, Any]:
    mode = scanner_mode()
    if mode == "local":
        return {**inv.build_health_response(), "mode": "local"}
    base = {"mode": "agent", "agent_url": agent_url(), "token_configured": bool(os.getenv("SOFTWARE_AGENT_TOKEN", "").strip()),
            "read_only": True, "requires_admin": False, "timestamp": inv._now_iso()}
    try:
        agent = _agent_get("/installed-software/health")
        return {**base, "status": agent.get("status", "unavailable"), "agent_reachable": True, "agent": agent}
    except AgentError as exc:
        return {**base, "status": "unavailable", "agent_reachable": False, "detail": str(exc)}


# ------------------------------------------------------------------------------------------------
# Chat answers (deterministic - the LLM is never asked about installation status)
# ------------------------------------------------------------------------------------------------
def _ver(m: Dict[str, Any]) -> str:
    return m.get("version") or "version not reported"


def _pub(m: Dict[str, Any]) -> str:
    return m.get("publisher") or "publisher not reported"


def _scan_summary(scan: Dict[str, Any]) -> Dict[str, Any]:
    return {k: scan.get(k) for k in ("status", "scanned_at", "cached", "cache_age_seconds", "source", "error", "note", "duration_ms")}


def _scan_line(scan: Dict[str, Any]) -> str:
    status = scan.get("status", "failed")
    label = {"success": "completed successfully", "partial": "completed partially", "failed": "failed"}.get(status, status)
    cache = " (cached result - ask to rescan for a fresh one)" if scan.get("cached") else " (fresh scan)"
    return f"_Scan {label}{cache if status != 'failed' else ''}._"


def _result_card(display: str, resp: Dict[str, Any]) -> Dict[str, Any]:
    matches = resp.get("matches") or []
    first = matches[0] if matches else {}
    return {
        "query": display,
        "status": resp["status"],
        "status_label": resp["status_label"],
        "name": first.get("name") or display,
        "version": first.get("version"),
        "publisher": first.get("publisher"),
        "install_date": first.get("install_date"),
        "install_location": first.get("install_location"),
        "match_count": len(matches),
        "also_matched": [{"name": m.get("name"), "version": m.get("version"), "publisher": m.get("publisher")} for m in matches[1:7]],
    }


def _search_line(display: str, resp: Dict[str, Any]) -> List[str]:
    matches = resp.get("matches") or []
    if resp["status"] == "installed":
        first = matches[0]
        lines = [f"**{display}: Installed** — {first['name']}, version {_ver(first)}, publisher {_pub(first)}."]
        for extra in matches[1:5]:
            lines.append(f"  - Also matched: {extra['name']} (version {_ver(extra)}, {_pub(extra)})")
        if len(matches) > 5:
            lines.append(f"  - …and {len(matches) - 5} more matching entries.")
        return lines
    if resp["status"] == "not_installed":
        return [f"**{display}: Not Installed** — the scan completed successfully and no matching application was found."]
    reason = (resp.get("scan") or {}).get("error") or "the software scan could not be completed"
    return [f"**{display}: Unable to verify** — {reason}"]


def answer_software_question(intent: SoftwareIntent) -> Tuple[str, Dict[str, Any]]:
    """Run the scanner for a detected intent. Returns (markdown answer, structured payload for UI cards)."""
    if intent.kind == "list":
        data = inventory(refresh=intent.refresh)
        scan = data["scan"]
        rows = [{"name": s["name"], "version": s.get("version"), "publisher": s.get("publisher")}
                for s in data["software"][:MAX_LIST_ROWS_IN_CHAT]]
        if data["status"] != "ok":
            text = f"**Installed software: Unable to verify** — {scan.get('error') or 'the scan could not be completed'}"
        else:
            shown = f" Showing the first {len(rows)}." if data["total"] > len(rows) else ""
            text = (f"**Installed software: {data['total']} applications detected.**{shown} "
                    f"Full list: `GET /installed-software`.\n{_scan_line(scan)}")
        return text, {"kind": "list", "scan": _scan_summary(scan), "total": data["total"], "items": rows,
                      "status": "ok" if data["status"] == "ok" else "unable_to_verify"}

    if intent.kind == "category":
        label, tools = CATEGORIES[intent.category or "dev"]
        found: List[Dict[str, Any]] = []
        missing: List[str] = []
        scan: Dict[str, Any] = {}
        failed_reason = None
        data = inventory(refresh=intent.refresh, include_hidden=True)
        scan = data["scan"]
        if data["status"] != "ok":
            failed_reason = scan.get("error") or "the software scan could not be completed"
        else:
            all_items = data["software"]
            for display, terms, excludes in tools:
                hits: List[Dict[str, Any]] = []
                for term in terms:
                    hits.extend(inv.search_items(all_items, term))
                hits = [h for h in hits if not any(ex in h["name"].lower() for ex in excludes)]
                uniq = {(h["name"], h.get("version")): h for h in hits}
                hits = list(uniq.values())
                if hits:
                    found.append(_result_card(display, {"status": "installed", "status_label": "Installed", "matches": hits}))
                else:
                    missing.append(display)
        if failed_reason:
            text = f"**{label}: Unable to verify** — {failed_reason}"
            payload_status = "unable_to_verify"
        else:
            lines = [f"**{label} detected: {len(found)}**"]
            lines += [f"- {c['query']}: Installed — {c['name']}, version {_ver(c)}, publisher {_pub(c)}" for c in found]
            if missing and scan.get("status") == "success":
                lines.append(f"\nNot Installed (checked, scan succeeded): {', '.join(missing)}.")
            elif missing:
                lines.append(f"\nCould not confirm (scan was only partial): {', '.join(missing)}.")
            lines.append(_scan_line(scan))
            text = "\n".join(lines)
            payload_status = "ok"
        return text, {"kind": "category", "category": intent.category or "dev", "label": label, "scan": _scan_summary(scan), "results": found,
                      "not_detected": missing if scan.get("status") == "success" else [],
                      "unverified": missing if scan.get("status") == "partial" else [], "status": payload_status}

    # kind == "search"
    results: List[Dict[str, Any]] = []
    lines: List[str] = []
    last_scan: Dict[str, Any] = {}
    for idx, (display, term) in enumerate(intent.names):
        resp = search(term, refresh=intent.refresh and idx == 0)
        last_scan = resp["scan"]
        results.append(_result_card(display, resp))
        lines.extend(_search_line(display, resp))
    for word in intent.unsupported:
        reason = (f"'{word}' is a product category, not an application name, so I can't verify it from the "
                  "software list. Ask for a specific product, e.g. \"Is Microsoft Defender installed?\"")
        results.append({"query": word, "status": "unable_to_verify", "status_label": "Unable to verify", "name": word,
                        "version": None, "publisher": None, "install_date": None, "install_location": None,
                        "match_count": 0, "also_matched": []})
        lines.append(f"**{word}: Unable to verify** — {reason}")
    if any(r["status"] == "not_installed" for r in results):
        lines.append(f"_{inv.COVERAGE_NOTE}_")
    if last_scan:
        lines.append(_scan_line(last_scan))
    return "\n".join(lines), {"kind": "search", "scan": _scan_summary(last_scan), "results": results}
