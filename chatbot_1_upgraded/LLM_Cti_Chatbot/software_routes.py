"""FastAPI routes for installed-software detection (mounted by main.py)."""
from __future__ import annotations

import asyncio
from typing import Any, Dict

from fastapi import APIRouter, Query
from fastapi.responses import JSONResponse

import software_service as svc

router = APIRouter(tags=["installed-software"])


@router.get("/installed-software")
async def installed_software(
    refresh: bool = Query(False, description="Bypass the short result cache and rescan now."),
    include_hidden: bool = Query(False, description="Include system components and update entries."),
):
    """Full read-only software inventory from the Windows registry (via the host agent when in Docker)."""
    data = await asyncio.to_thread(svc.inventory, refresh, include_hidden)
    if data["status"] != "ok":
        return JSONResponse(status_code=503, content=data)   # scan failed: status = "unable_to_verify"
    return data


@router.get("/installed-software/search")
async def installed_software_search(
    name: str = Query(..., min_length=1, max_length=100, description="Application name (partial, case-insensitive)."),
    refresh: bool = Query(False),
) -> Dict[str, Any]:
    """Always HTTP 200; the `status` field is installed | not_installed | unable_to_verify."""
    return await asyncio.to_thread(svc.search, name.strip(), refresh)


@router.get("/installed-software/health")
async def installed_software_health() -> Dict[str, Any]:
    return await asyncio.to_thread(svc.health)
