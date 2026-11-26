"""
ThreatGuard Windows Scanner Agent  (runs on the Windows HOST, not in Docker)

A tiny read-only FastAPI service that reads the Windows registry uninstall keys and serves the result to the
ThreatGuard backend. A Linux Docker container cannot see the host registry, so this process bridges the gap.

    python windows_agent.py                       # listens on 127.0.0.1:8765

Environment (optional, read from .env next to this file):
    SOFTWARE_AGENT_HOST    default 127.0.0.1   (loopback only)
    SOFTWARE_AGENT_PORT    default 8765
    SOFTWARE_AGENT_TOKEN   shared secret; sent by the backend as X-Agent-Token. REQUIRED if the host is not loopback.
    SOFTWARE_CACHE_TTL_SECONDS  default 60

Safety: read-only registry access, no admin rights, no uninstall, no file/browser access, no CORS, and it
exposes ONLY the three /installed-software endpoints (no env vars, no keys).
"""
from __future__ import annotations

import hmac
import os
import sys

from dotenv import load_dotenv

load_dotenv(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"))

from fastapi import Depends, FastAPI, Header, HTTPException, Query  # noqa: E402

import software_inventory as inv  # noqa: E402

LOOPBACK = {"127.0.0.1", "localhost", "::1"}


def _expected_token() -> str:
    return os.getenv("SOFTWARE_AGENT_TOKEN", "").strip()


def require_token(x_agent_token: str = Header(default="")) -> None:
    expected = _expected_token()
    if expected and not hmac.compare_digest(x_agent_token.encode(), expected.encode()):
        raise HTTPException(status_code=401, detail="Invalid or missing agent token.")


app = FastAPI(title="ThreatGuard Windows Scanner Agent", version="1.0.0", docs_url=None, redoc_url=None)


@app.get("/installed-software", dependencies=[Depends(require_token)])
def list_software(refresh: bool = False, include_hidden: bool = False):
    return inv.build_list_response(refresh=refresh, include_hidden=include_hidden)


@app.get("/installed-software/search", dependencies=[Depends(require_token)])
def search_software(name: str = Query(..., min_length=1, max_length=100), refresh: bool = False):
    return inv.build_search_response(name.strip(), refresh=refresh)


@app.get("/installed-software/health", dependencies=[Depends(require_token)])
def health():
    return inv.build_health_response()


def main() -> None:
    import uvicorn

    if sys.platform != "win32":
        print("WARNING: this agent is meant to run on Windows; the registry is unavailable here, so scans will report 'failed'.")
    host = os.getenv("SOFTWARE_AGENT_HOST", "127.0.0.1").strip() or "127.0.0.1"
    port = int(os.getenv("SOFTWARE_AGENT_PORT", "8765"))
    if host not in LOOPBACK and not _expected_token():
        sys.exit("Refusing to listen on a non-loopback address without SOFTWARE_AGENT_TOKEN. Set a token in .env.")
    print(f"ThreatGuard Windows agent: http://{host}:{port}  (read-only, token {'ON' if _expected_token() else 'OFF'})")
    uvicorn.run(app, host=host, port=port, log_level="info")


if __name__ == "__main__":
    main()
