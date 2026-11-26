"""
Final Assessment (A.3 - A.7): FastAPI Backend for Threat Intelligence RAG Chatbot
- Hosted LLM API via Google Gemini REST/SDK (NOT Ollama)
- MongoDB Operational Store (`threats`, `vulnerabilities`, `remediation_audit`)
- MongoDB Vector Search / Cosine RAG Store (`knowledge`)
- MongoDB Conversation Memory Store (`sessions`)
- Background Vulnerability Scanner & Conversational Confirmation Mitigation
- Production Hardening: Rate Limiting, /health check, Telemetry & Graceful Shutdown
"""

from __future__ import annotations

import asyncio
import json
import logging
import math
import os
import re
import time
import uuid
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any, Deque, Dict, List, Optional

import requests
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from pymongo import MongoClient, DESCENDING

from background_scanner import (
    apply_mitigation,
    background_scan_loop,
    detect_host_platform,
    run_platform_scan,
)
from ingest_threats import deterministic_embedding, get_embeddings, ingest_corpus
from llm_client import LLMError, generate as gemini_generate
import software_service
from software_intent import detect_software_intent
from software_routes import router as software_router

load_dotenv()

MONGO_URI = os.getenv("MONGO_URI", "mongodb://localhost:27017")
MONGO_DB = os.getenv("MONGO_DB", "threat_intel_chatbot")
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "").strip()
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-3.1-flash-lite").strip()
# Comma-separated models tried (in order) after GEMINI_MODEL if it keeps failing with 5xx/429/404.
GEMINI_FALLBACK_MODELS = [m.strip() for m in os.getenv("GEMINI_FALLBACK_MODELS", "gemini-2.5-flash-lite,gemini-2.5-flash").split(",") if m.strip()]
LLM_MAX_RETRIES = int(os.getenv("LLM_MAX_RETRIES", "2"))
LLM_TIMEOUT_SECONDS = float(os.getenv("LLM_TIMEOUT_SECONDS", "30"))
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
log = logging.getLogger("cti.main")
SCAN_INTERVAL_SECONDS = int(os.getenv("SCAN_INTERVAL_SECONDS", "300"))
RATE_LIMIT_PER_MINUTE = int(os.getenv("RATE_LIMIT_PER_MINUTE", "30"))

mongo_client = MongoClient(MONGO_URI, serverSelectionTimeoutMS=5000)
db = mongo_client[MONGO_DB]
knowledge_col = db["knowledge"]
threats_col = db["threats"]
sessions_col = db["sessions"]
vulns_col = db["vulnerabilities"]
audit_col = db["remediation_audit"]

# Production metrics & in-memory sliding-window rate limiter (A.7)
METRICS: Dict[str, Any] = {
    "requests_total": 0,
    "chat_requests": 0,
    "errors_total": 0,
    "total_latency_ms": 0.0,
    "estimated_tokens": 0,
}
RATE_BUCKETS: Dict[str, Deque[float]] = defaultdict(deque)


@asynccontextmanager
async def lifespan(app: FastAPI):
    if not GEMINI_API_KEY or GEMINI_API_KEY == "YOUR_API_KEY_HERE":
        log.error("GEMINI_API_KEY is not set (or still the placeholder) - /chat will return a configuration error.")
    log.info("LLM config: model=%s fallbacks=%s retries=%d", GEMINI_MODEL, GEMINI_FALLBACK_MODELS, LLM_MAX_RETRIES)
    try:
        # Ensure knowledge base is seeded on startup
        if knowledge_col.count_documents({}) == 0:
            ingest_corpus()
        # Run initial platform scan & launch background daemon
        run_platform_scan(detect_host_platform(), scope="startup-daemon")
    except Exception as exc:
        log.error("MongoDB startup tasks failed (%s: %s). Chat still works without memory/RAG.", type(exc).__name__, exc)
    scanner_task = asyncio.create_task(background_scan_loop(SCAN_INTERVAL_SECONDS))
    yield
    scanner_task.cancel()
    mongo_client.close()


app = FastAPI(
    title="MongoDB CTI LLM Threat Intelligence & Autonomous Remediation Chatbot",
    version="1.0.0",
    lifespan=lifespan,
)

app.include_router(software_router)   # GET /installed-software, /installed-software/search, /installed-software/health

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def enforce_rate_limit(client_ip: str) -> None:
    now = time.time()
    bucket = RATE_BUCKETS[client_ip]
    while bucket and (now - bucket[0]) > 60.0:
        bucket.popleft()
    if len(bucket) >= RATE_LIMIT_PER_MINUTE:
        raise HTTPException(status_code=429, detail="Rate limit exceeded. Try again in 60 seconds.")
    bucket.append(now)


def cosine_similarity(a: List[float], b: List[float]) -> float:
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a)) or 1.0
    nb = math.sqrt(sum(y * y for y in b)) or 1.0
    return dot / (na * nb)


def retrieve_context(
    query: str,
    platform_filter: Optional[str] = None,
    lifecycle_filter: Optional[str] = None,
    n_results: int = 4,
) -> List[Dict[str, Any]]:
    """
    Retrieves top-k relevant threat advisories using Atlas $vectorSearch when available,
    falling back seamlessly to local cosine similarity over MongoDB embeddings.
    """
    query_emb = get_embeddings([query])[0]

    # Try Atlas $vectorSearch pipeline first
    try:
        vs_stage: Dict[str, Any] = {
            "index": "vector_index",
            "path": "embedding",
            "queryVector": query_emb,
            "numCandidates": 20,
            "limit": n_results,
        }
        if platform_filter and platform_filter.lower() != "all":
            vs_stage["filter"] = {"platform": platform_filter}
        results = list(knowledge_col.aggregate([{"$vectorSearch": vs_stage}]))
        if results:
            return results
    except Exception:
        pass

    # Local MongoDB Community / Docker fallback using stored embeddings
    mongo_filter: Dict[str, Any] = {}
    if platform_filter and platform_filter.lower() != "all":
        mongo_filter["platform"] = {"$regex": f"^{re.escape(platform_filter)}$", "$options": "i"}
    if lifecycle_filter and lifecycle_filter.lower() != "all":
        mongo_filter["lifecycle"] = {"$regex": f"^{re.escape(lifecycle_filter)}$", "$options": "i"}

    candidates = list(knowledge_col.find(mongo_filter, {"_id": 0}))
    if not candidates:
        candidates = list(knowledge_col.find({}, {"_id": 0}))

    scored = []
    for doc in candidates:
        emb = doc.get("embedding") or deterministic_embedding(doc.get("text", ""))
        score = cosine_similarity(query_emb, emb)
        scored.append((score, doc))
    scored.sort(key=lambda pair: pair[0], reverse=True)
    return [doc for _, doc in scored[:n_results]]


def get_history(session_id: str, n: int = 5) -> List[Dict[str, str]]:
    msgs = list(
        sessions_col.find({"session_id": session_id}, {"_id": 0})
        .sort("timestamp", DESCENDING)
        .limit(n * 2)
    )[::-1]
    return [{"role": m["role"], "content": m["content"]} for m in msgs]


THREAT_KEYWORDS = re.compile(
    r"\b(threat|vuln\w*|cve|ioc|iocs|malware|ransomware|exploit\w*|mitigat\w*|remediat\w*|patch\w*|harden\w*|"
    r"scan\w*|apt|attack\w*|phish\w*|zero[- ]?day|cvss|advisor\w*|confirm fix|"
    r"linux|windows|macos|android|ios|anticipated|evolving|resolved|lifecycle)\b",
    re.I,
)


def is_threat_query(user_msg: str, history: List[Dict[str, str]]) -> bool:
    """True when the message (or, for short follow-ups, the previous user turn) is about threat scanning/remediation."""
    if THREAT_KEYWORDS.search(user_msg):
        return True
    if len(user_msg.split()) <= 8:
        prev_users = [h["content"] for h in history if h.get("role") == "user"]
        # history already contains the current message as its last user turn
        if len(prev_users) >= 2 and THREAT_KEYWORDS.search(prev_users[-2]):
            return True
    return False


GENERAL_ASSISTANT_SYSTEM_PROMPT = (
    "You are a friendly, knowledgeable, general-purpose AI assistant with a natural, conversational tone. "
    "Answer questions on ANY topic, explain concepts clearly, solve problems step by step, write and debug code "
    "(use fenced code blocks), and help with studying, writing and analysis. Use the conversation history to "
    "understand follow-up questions, pronouns and references to earlier messages. Be accurate; if you are unsure, "
    "say so instead of guessing. Match the user's depth and language, and keep answers concise unless asked for detail.\n\n"
    "You ALSO have specialist knowledge of this MongoDB Labs 7-18 platform and Cyber Threat Intelligence (CTI) "
    "(Anticipated, Active, Evolving, Resolved threats across Linux, Windows, macOS, Android, iOS). The CTI context "
    "supplied with a message is optional reference material: use it only when the question is about those topics, "
    "and ignore it otherwise. When a pending scanner vulnerability is relevant, give its VULN-ID and invite the "
    "user to reply `CONFIRM FIX <VULN-ID>` before any remediation. Never refuse a question just because it is "
    "unrelated to this website.\n\n"
    "HONESTY RULES: You cannot see or scan the user's computer. Never say a PC is infected or safe. For questions like "
    "'is there any threat in my PC?', say that you have not scanned it, explain real signs of compromise, and give safe "
    "steps (e.g. Windows Security full/offline scan, Autoruns, checking unknown processes/startup items, updates). Findings "
    "labelled 'pending scanner findings' come from a built-in DEMO catalog, not a real inspection of this machine: say so. "
    "State whether information comes from the AI model's general knowledge or from the CTI knowledge base."
)


def _build_gemini_contents(history: List[Dict[str, str]], user_msg: str, grounded_prompt: str) -> List[Dict[str, Any]]:
    """Convert stored history into alternating Gemini turns; the latest user turn carries the optional CTI context."""
    turns: List[Dict[str, Any]] = []
    for h in history[-20:]:
        role = "user" if h.get("role") == "user" else "model"
        text = (h.get("content") or "").strip()
        if not text:
            continue
        if turns and turns[-1]["role"] == role:
            turns[-1]["parts"][0]["text"] += "\n\n" + text
        else:
            turns.append({"role": role, "parts": [{"text": text}]})
    while turns and turns[0]["role"] != "user":
        turns.pop(0)
    if turns and turns[-1]["role"] == "user":
        turns[-1] = {"role": "user", "parts": [{"text": grounded_prompt}]}
    else:
        turns.append({"role": "user", "parts": [{"text": grounded_prompt}]})
    return turns


def call_hosted_gemini_llm(
    user_msg: str,
    context_docs: List[Dict[str, Any]],
    history: List[Dict[str, str]],
    pending_vulns: List[Dict[str, Any]],
    platform: str,
    lifecycle: str,
    use_cti: bool = False,
    request_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Calls the hosted Google Gemini API (NOT Ollama). Raises LLMError on any failure - never returns canned text."""
    context_block = "\n".join(
        f"- [{d.get('doc_id')}] ({d.get('lifecycle')} | {d.get('platform')} | {d.get('severity')} CVSS {d.get('cvss')}) "
        f"{d.get('title')}: {d.get('text')} | Command: `{d.get('mitigation_cmd')}`"
        for d in context_docs
    ) or "None."
    vuln_block = "\n".join(
        f"- {v.get('vuln_id')} ({v.get('platform')}, {v.get('severity')}, status={v.get('status')}): "
        f"{v.get('title')} -> Fix: `{v.get('remediation_cmd')}`"
        for v in pending_vulns
    ) or "None currently pending."

    if use_cti:
        grounded_prompt = (
            f"[Threat-intelligence reference - the user is asking about threats/scanning/remediation]\n"
            f"Selected platform filter: {platform} | lifecycle filter: {lifecycle}\n"
            f"CTI knowledge (MongoDB RAG):\n{context_block}\n"
            f"Pending scanner findings:\n{vuln_block}\n\n"
            f"[User message]\n{user_msg}"
        )
    else:
        grounded_prompt = user_msg

    payload = {
        "system_instruction": {"parts": [{"text": GENERAL_ASSISTANT_SYSTEM_PROMPT}]},
        "contents": _build_gemini_contents(history, user_msg, grounded_prompt),
        "generationConfig": {"temperature": 0.7, "maxOutputTokens": 2048},
    }
    key = "" if GEMINI_API_KEY == "YOUR_API_KEY_HERE" else GEMINI_API_KEY
    models = [GEMINI_MODEL] + [m for m in GEMINI_FALLBACK_MODELS if m != GEMINI_MODEL]
    return gemini_generate(
        key, models, payload,
        max_retries=LLM_MAX_RETRIES, timeout=LLM_TIMEOUT_SECONDS, request_id=request_id,
    )


class ChatRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=4000)
    session_id: str = Field(default="default-session")
    platform: str = Field(default="All")
    lifecycle: str = Field(default="All")
    refresh_software: bool = Field(default=False, description="Force a fresh software scan instead of the short cache.")


class ScanRequest(BaseModel):
    platform: str = Field(default="Linux")
    scope: str = Field(default="system-wide")
    project_path: Optional[str] = Field(default="/")


@app.get("/health")
async def health_check() -> Dict[str, Any]:
    try:
        mongo_client.admin.command("ping")
        mongo_status = "connected"
    except Exception as exc:
        mongo_status = f"error: {exc}"
    return {
        "status": "healthy" if mongo_status == "connected" else "degraded",
        "mongodb": mongo_status,
        "llm_backend": "hosted_google_gemini_api",
        "model": GEMINI_MODEL,
        "fallback_models": GEMINI_FALLBACK_MODELS,
        "api_key_configured": bool(GEMINI_API_KEY and GEMINI_API_KEY != "YOUR_API_KEY_HERE"),
        "knowledge_chunks": _safe_db(lambda: knowledge_col.count_documents({}), -1, "count knowledge"),
        "pending_vulnerabilities": _safe_db(lambda: vulns_col.count_documents({"status": "pending_confirmation"}), -1, "count vulns"),
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@app.get("/metrics")
async def get_metrics() -> Dict[str, Any]:
    avg_ms = (
        round(METRICS["total_latency_ms"] / METRICS["requests_total"], 2)
        if METRICS["requests_total"]
        else 0.0
    )
    return {
        **METRICS,
        "avg_latency_ms": avg_ms,
        "stored_sessions": len(sessions_col.distinct("session_id")),
        "stored_messages": sessions_col.count_documents({}),
    }


@app.get("/threats")
async def list_threats(
    platform: Optional[str] = None,
    lifecycle: Optional[str] = None,
) -> Dict[str, Any]:
    query: Dict[str, Any] = {}
    if platform and platform.lower() != "all":
        query["platform"] = {"$regex": f"^{re.escape(platform)}$", "$options": "i"}
    if lifecycle and lifecycle.lower() != "all":
        query["lifecycle"] = {"$regex": f"^{re.escape(lifecycle)}$", "$options": "i"}
    items = list(threats_col.find(query, {"_id": 0}))
    return {"count": len(items), "threats": items}


@app.get("/vulnerabilities")
async def list_vulnerabilities(platform: Optional[str] = None) -> Dict[str, Any]:
    query: Dict[str, Any] = {}
    if platform and platform.lower() != "all":
        query["platform"] = {"$regex": f"^{re.escape(platform)}$", "$options": "i"}
    items = list(vulns_col.find(query, {"_id": 0}))
    audits = list(audit_col.find({}, {"_id": 0}).sort("timestamp", DESCENDING).limit(10))
    return {"vulnerabilities": items, "recent_audits": audits}


@app.post("/scan")
async def trigger_scan(req: ScanRequest) -> Dict[str, Any]:
    result = run_platform_scan(
        target_platform=req.platform,
        scope=req.scope,
        project_path=req.project_path,
    )
    return result


@app.post("/mitigate/{vuln_id}")
async def confirm_mitigation_endpoint(vuln_id: str) -> Dict[str, Any]:
    res = apply_mitigation(vuln_id, confirmed_by="api_confirmation")
    if not res.get("ok"):
        raise HTTPException(status_code=404, detail=res.get("error", "Not found"))
    return res


@app.get("/history/{session_id}")
async def fetch_history(session_id: str) -> Dict[str, Any]:
    return {"session_id": session_id, "messages": get_history(session_id, n=20)}


def _safe_db(fn, default=None, what="database operation"):
    """MongoDB is optional for answering: log failures instead of turning them into HTTP 500."""
    try:
        return fn()
    except Exception as exc:
        log.warning("MongoDB %s failed: %s: %s", what, type(exc).__name__, exc)
        return default


def _error_response(exc: LLMError, request_id: str, t0: float) -> JSONResponse:
    METRICS["errors_total"] += 1
    ms = round((time.perf_counter() - t0) * 1000)
    log.error("[%s] chat failed category=%s status=%s model=%s %dms: %s",
              request_id, exc.category, exc.status_code, GEMINI_MODEL, ms, exc)
    return JSONResponse(
        status_code=exc.status_code,
        content={
            "detail": str(exc),            # kept for existing frontends (they read `detail`)
            "error_type": exc.category,     # config | auth | rate_limit | unavailable | timeout | network | model | blocked
            "retryable": exc.category in {"rate_limit", "unavailable", "timeout", "network"},
            "request_id": request_id,
        },
    )


@app.post("/chat")
async def chat_endpoint(req: ChatRequest, request: Request):
    t0 = time.perf_counter()
    request_id = uuid.uuid4().hex[:8]
    METRICS["requests_total"] += 1
    METRICS["chat_requests"] += 1
    client_ip = request.client.host if request.client else "127.0.0.1"
    enforce_rate_limit(client_ip)

    now_iso = datetime.now(timezone.utc).isoformat()
    user_msg = req.message.strip()

    # Persist user message in MongoDB sessions collection (A.4)
    _safe_db(lambda: sessions_col.insert_one(
        {
            "session_id": req.session_id,
            "role": "user",
            "content": user_msg,
            "platform": req.platform,
            "lifecycle": req.lifecycle,
            "timestamp": now_iso,
        }
    ), what="save user message")

    model_used = GEMINI_MODEL
    attempts = 0
    software_payload: Optional[Dict[str, Any]] = None
    llm_provider = "hosted_google_gemini_api"
    # Check if user issued conversational confirmation: e.g., "CONFIRM FIX VULN-LNX-101"
    confirm_match = re.search(r"confirm\s+(?:fix|mitigate|remediate)\s+(vuln-[a-z]+-\d+)", user_msg, re.I)
    if confirm_match:
        target_vuln_id = confirm_match.group(1).upper()
        mit_res = apply_mitigation(target_vuln_id, confirmed_by=f"chat:{req.session_id}")
        if mit_res.get("ok"):
            v = mit_res["vulnerability"]
            answer = (
                f"**Confirmation received - finding marked as mitigated in the demo database (`{mit_res['audit_id']}`)**\n\n"
                f"- **Vulnerability:** `{v['vuln_id']}` ({v['cve']}) — {v['title']}\n"
                f"- **Platform:** {v['platform']} | **State:** `{v['status']}`\n"
                f"- **Recommended command (run it yourself, as administrator, after reviewing it):** `{v['remediation_cmd']}`\n"
                f"- **Note:** this scanner uses a built-in demo catalog. It did not inspect or change your machine; "
                f"the action was only recorded in MongoDB `remediation_audit`."
            )
        else:
            answer = f"Could not execute mitigation: {mit_res.get('error')}"
    elif (sw_intent := detect_software_intent(user_msg)) is not None:
        # Installed-software questions are answered from the real Windows software scan - never by the LLM.
        if req.refresh_software:
            sw_intent.refresh = True
        try:
            answer, software_payload = await asyncio.to_thread(software_service.answer_software_question, sw_intent)
        except Exception:
            log.exception("[%s] software scan failed unexpectedly", request_id)
            answer = "**Unable to verify** — the software scan failed unexpectedly. Check `GET /installed-software/health`."
            software_payload = {"kind": "search", "status": "unable_to_verify", "scan": {"status": "failed"}, "results": []}
        llm_provider, model_used = "windows_software_scanner", None
    else:
        # Check if user asked to scan a platform in natural language
        scan_match = re.search(r"\bscan\b.*?\b(linux|windows|macos|android|ios)\b", user_msg, re.I)
        if scan_match:
            scan_plat = scan_match.group(1)
            _safe_db(lambda: run_platform_scan(scan_plat, scope="chat-triggered-scan"), what="chat-triggered scan")

        history = _safe_db(lambda: get_history(req.session_id, n=10), default=[], what="load history")
        if not history or history[-1].get("content") != user_msg:
            history = history + [{"role": "user", "content": user_msg}]
        # Platform/lifecycle filters and CTI retrieval apply only to threat-related questions.
        use_cti = is_threat_query(user_msg, history)
        context_docs: List[Dict[str, Any]] = []
        pending_vulns: List[Dict[str, Any]] = []
        if use_cti:
            context_docs = _safe_db(
                lambda: retrieve_context(user_msg, platform_filter=req.platform,
                                         lifecycle_filter=req.lifecycle, n_results=4),
                default=[], what="RAG retrieval")
            pending_vulns = _safe_db(
                lambda: list(vulns_col.find({"status": "pending_confirmation"}, {"_id": 0}).limit(5)),
                default=[], what="load pending vulns")
        try:
            # Blocking HTTP + backoff sleeps: run off the event loop so /health etc. stay responsive.
            result = await asyncio.to_thread(
                call_hosted_gemini_llm,
                user_msg=user_msg,
                context_docs=context_docs,
                history=history,
                pending_vulns=pending_vulns,
                platform=req.platform,
                lifecycle=req.lifecycle,
                use_cti=use_cti,
                request_id=request_id,
            )
            answer, model_used, attempts = result["text"], result["model"], result["attempts"]
        except LLMError as exc:
            # Do not persist an assistant turn: errors must never pollute the conversation memory.
            return _error_response(exc, request_id, t0)
        except Exception as exc:  # unexpected bug: log details server-side, give the user a request id only
            log.exception("[%s] unexpected error in /chat", request_id)
            return _error_response(
                LLMError(f"Internal error. Quote request ID {request_id} when reporting this.", 500, "internal", request_id),
                request_id, t0)

    _safe_db(lambda: sessions_col.insert_one(
        {
            "session_id": req.session_id,
            "role": "assistant",
            "content": answer,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
    ), what="save assistant message")

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    METRICS["total_latency_ms"] += elapsed_ms
    METRICS["estimated_tokens"] += (len(user_msg) + len(answer)) // 4

    response: Dict[str, Any] = {
        "session_id": req.session_id,
        "answer": answer,
        "latency_ms": elapsed_ms,
        "llm_provider": llm_provider,
        "model": model_used,
        "attempts": attempts,
        "request_id": request_id,
    }
    if software_payload is not None:
        response["software"] = software_payload   # structured data for the UI cards
    return response
