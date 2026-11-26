"""
Resilient Gemini REST client (no MongoDB dependency, so it is easy to unit-test).

Failure categories, and what the client does with each:
  config        no API key                       -> fail immediately (503)
  auth          HTTP 400 "api key" / 401 / 403   -> fail immediately, never retried
  model         HTTP 404                         -> try next fallback model
  rate_limit    HTTP 429                         -> retry with backoff, then next model
  unavailable   HTTP 500/502/503/504             -> retry with backoff, then next model
  timeout       requests.Timeout                 -> retry with backoff, then next model
  network       requests.ConnectionError etc.    -> retry with backoff, then next model
  blocked       safety filter                    -> fail immediately (422)
  bad_request   other HTTP 4xx                   -> fail immediately

Secrets are never logged: the API key is only sent in the x-goog-api-key header.
"""

from __future__ import annotations

import logging
import random
import time
import uuid
from typing import Any, Callable, Dict, List, Optional

import requests

log = logging.getLogger("cti.llm")

GEMINI_ENDPOINT = "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
TRANSIENT_STATUS = {429, 500, 502, 503, 504}


class LLMError(Exception):
    """Raised when the LLM cannot produce an answer. str(exc) is safe to show to end users."""

    def __init__(self, message: str, status_code: int = 502, category: str = "unavailable",
                 request_id: Optional[str] = None):
        super().__init__(message)
        self.status_code = status_code
        self.category = category
        self.request_id = request_id


def _provider_detail(resp: requests.Response) -> str:
    try:
        return str(resp.json().get("error", {}).get("message", ""))[:300]
    except Exception:
        return ""


def _extract_text(data: Dict[str, Any]) -> Optional[str]:
    cands = data.get("candidates") or []
    if cands:
        parts = cands[0].get("content", {}).get("parts", [])
        text = "".join(p.get("text", "") for p in parts).strip()
        if text:
            return text
    if data.get("promptFeedback", {}).get("blockReason") or (cands and cands[0].get("finishReason") == "SAFETY"):
        raise LLMError("The request was blocked by the AI safety filters. Try rephrasing it.", 422, "blocked")
    return None


def generate(
    api_key: str,
    models: List[str],
    payload: Dict[str, Any],
    *,
    max_retries: int = 2,
    base_delay: float = 1.0,
    timeout: float = 30.0,
    sleep: Callable[[float], None] = time.sleep,
    request_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Try each model in order; per model retry transient failures with exponential backoff + jitter.
    Returns {"text", "model", "attempts", "request_id", "fallback_used"}.
    """
    request_id = request_id or uuid.uuid4().hex[:8]
    if not api_key:
        raise LLMError(
            "No Gemini API key is configured on the server. Set GEMINI_API_KEY in the .env file "
            "(see .env.example) and restart the backend.", 503, "config", request_id)
    if not models:
        raise LLMError("No Gemini model is configured. Set GEMINI_MODEL in the .env file.", 503, "config", request_id)

    attempts = 0
    last: Optional[LLMError] = None
    for model in models:
        for attempt in range(max_retries + 1):
            attempts += 1
            t0 = time.perf_counter()
            err: Optional[LLMError] = None
            try:
                resp = requests.post(
                    GEMINI_ENDPOINT.format(model=model), json=payload,
                    headers={"x-goog-api-key": api_key}, timeout=timeout)
            except requests.Timeout:
                err = LLMError("The AI service timed out.", 504, "timeout", request_id)
            except requests.RequestException as exc:
                log.warning("[%s] network error model=%s: %s", request_id, model, type(exc).__name__)
                err = LLMError("The AI service could not be reached (network error).", 502, "network", request_id)
            else:
                ms = round((time.perf_counter() - t0) * 1000)
                if resp.status_code == 200:
                    text = _extract_text(resp.json())
                    if text:
                        log.info("[%s] ok model=%s attempts=%d %dms", request_id, model, attempts, ms)
                        return {"text": text, "model": model, "attempts": attempts,
                                "request_id": request_id, "fallback_used": model != models[0]}
                    err = LLMError("The AI returned an empty response.", 502, "unavailable", request_id)
                else:
                    detail = _provider_detail(resp)
                    log.warning("[%s] HTTP %s model=%s %dms detail=%s", request_id, resp.status_code, model, ms, detail)
                    s = resp.status_code
                    if s in (401, 403) or (s == 400 and "api key" in detail.lower()):
                        raise LLMError("The Gemini API key is invalid or lacks access. Check GEMINI_API_KEY.",
                                       401, "auth", request_id)
                    if s == 404:
                        err = LLMError(f"Gemini model '{model}' is not available for this key.", 502, "model", request_id)
                    elif s == 429:
                        err = LLMError("The Gemini API rate limit/quota was reached.", 429, "rate_limit", request_id)
                    elif s in TRANSIENT_STATUS:
                        err = LLMError(f"The Gemini service is temporarily unavailable (HTTP {s}"
                                       f"{': ' + detail if detail else ''}).", 503, "unavailable", request_id)
                    else:
                        raise LLMError(f"The Gemini API rejected the request (HTTP {s}). {detail}".strip(),
                                       502, "bad_request", request_id)
            last = err
            if err.category == "model":
                break  # no point retrying a missing model; go to next fallback
            if attempt < max_retries:
                delay = base_delay * (2 ** attempt) + random.uniform(0, 0.3)
                log.info("[%s] retry in %.1fs (model=%s, %s)", request_id, delay, model, err.category)
                sleep(delay)
    assert last is not None
    tried = ", ".join(models)
    raise LLMError(f"{last} Tried model(s): {tried}. Please retry in a minute.", last.status_code,
                   last.category, request_id)
