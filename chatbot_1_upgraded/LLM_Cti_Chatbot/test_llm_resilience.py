"""
Offline tests for the Gemini client (all HTTP is mocked - no API key, no network, no cost).
Run:  python -m pytest test_llm_resilience.py -q      (or: python test_llm_resilience.py)
"""
from unittest import mock

import pytest
import requests

import llm_client
from llm_client import LLMError, generate

PAYLOAD = {"contents": [{"role": "user", "parts": [{"text": "hi"}]}]}
OK_BODY = {"candidates": [{"content": {"parts": [{"text": "hello"}]}, "finishReason": "STOP"}]}


def resp(status, body=None):
    r = mock.Mock(spec=requests.Response)
    r.status_code = status
    r.json.return_value = body if body is not None else {}
    return r


def run(side_effect, models=("m1", "m2"), **kw):
    sleeps = []
    with mock.patch.object(llm_client.requests, "post", side_effect=side_effect) as post:
        try:
            out = generate("KEY", list(models), PAYLOAD, sleep=sleeps.append, **kw)
            return out, None, post, sleeps
        except LLMError as e:
            return None, e, post, sleeps


def test_success_first_try():
    out, err, post, _ = run([resp(200, OK_BODY)])
    assert out["text"] == "hello" and out["model"] == "m1" and post.call_count == 1 and not out["fallback_used"]


def test_missing_key_is_config_error_without_http():
    with mock.patch.object(llm_client.requests, "post") as post:
        with pytest.raises(LLMError) as e:
            generate("", ["m1"], PAYLOAD)
    assert e.value.category == "config" and e.value.status_code == 503 and post.call_count == 0


def test_503_retried_then_succeeds_with_backoff():
    out, err, post, sleeps = run([resp(503, {"error": {"message": "overloaded"}}), resp(503), resp(200, OK_BODY)])
    assert out["text"] == "hello" and post.call_count == 3
    assert len(sleeps) == 2 and sleeps[1] > sleeps[0]  # exponential


def test_persistent_503_falls_back_to_next_model():
    seq = [resp(503)] * 3 + [resp(200, OK_BODY)]
    out, err, post, _ = run(seq)
    assert out["model"] == "m2" and out["fallback_used"] and post.call_count == 4


def test_all_models_down_gives_actionable_error():
    out, err, post, _ = run([resp(503)] * 6)
    assert err.category == "unavailable" and "m1, m2" in str(err) and post.call_count == 6


@pytest.mark.parametrize("status,body", [(401, {}), (403, {}), (400, {"error": {"message": "API key not valid"}})])
def test_invalid_key_not_retried(status, body):
    out, err, post, sleeps = run([resp(status, body)])
    assert err.category == "auth" and err.status_code == 401 and post.call_count == 1 and not sleeps


def test_404_model_skips_to_fallback_without_retry():
    out, err, post, _ = run([resp(404), resp(200, OK_BODY)])
    assert out["model"] == "m2" and post.call_count == 2


def test_rate_limit_reported_after_retries():
    out, err, post, _ = run([resp(429)] * 6)
    assert err.category == "rate_limit" and err.status_code == 429


def test_timeout_and_network_errors_are_categorised():
    _, err, _, _ = run([requests.Timeout()] * 6)
    assert err.category == "timeout" and err.status_code == 504
    _, err, _, _ = run([requests.ConnectionError("dns")] * 6)
    assert err.category == "network"


def test_safety_block_not_retried():
    body = {"promptFeedback": {"blockReason": "SAFETY"}}
    _, err, post, _ = run([resp(200, body)])
    assert err.category == "blocked" and post.call_count == 1


def test_other_4xx_not_retried():
    _, err, post, _ = run([resp(400, {"error": {"message": "bad payload"}})])
    assert err.category == "bad_request" and post.call_count == 1


def test_api_key_never_in_error_text():
    _, err, _, _ = run([resp(503)] * 6)
    assert "KEY" not in str(err)


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
