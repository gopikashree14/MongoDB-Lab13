"""
Integration tests for POST /chat using FastAPI's TestClient, mongomock (in-memory MongoDB) and a mocked Gemini.
No network, no API key, no real MongoDB needed.   Run: python -m pytest test_chat_api.py -q
"""
from unittest import mock

import mongomock
import pytest
import requests
from fastapi.testclient import TestClient

import main
import llm_client

mdb = mongomock.MongoClient()["t"]
for name in ("knowledge_col", "threats_col", "sessions_col", "vulns_col", "audit_col"):
    setattr(main, name, mdb[name.replace("_col", "")])
main.mongo_client = mock.Mock()
main.ingest_corpus = lambda: None
main.run_platform_scan = lambda *a, **k: {}
main.background_scan_loop = mock.AsyncMock(return_value=None)

OK = {"candidates": [{"content": {"parts": [{"text": "Not scanned. Run Windows Security full scan."}]}}]}


def r(status, body=None):
    m = mock.Mock(spec=requests.Response)
    m.status_code, m.json.return_value = status, body or {}
    return m


@pytest.fixture()
def client():
    main.RATE_BUCKETS.clear()
    main.GEMINI_API_KEY = "TEST-KEY"
    main.LLM_MAX_RETRIES = 1
    with mock.patch.object(llm_client.time, "sleep"), TestClient(main.app) as c:
        yield c


def post(c, msg="Is there any threat in my PC?"):
    return c.post("/chat", json={"message": msg, "session_id": "s1", "platform": "Windows", "lifecycle": "All"})


def test_health(client):
    with mock.patch.object(main, "mongo_client"):
        j = client.get("/health").json()
    assert j["api_key_configured"] is True and j["model"] == main.GEMINI_MODEL


def test_valid_chat_and_system_prompt_forbids_claiming_scan(client):
    with mock.patch.object(llm_client.requests, "post", return_value=r(200, OK)) as p:
        res = post(client)
    assert res.status_code == 200 and "request_id" in res.json() and res.json()["answer"].startswith("Not scanned")
    sent = p.call_args.kwargs["json"]
    assert "cannot see or scan the user's computer" in sent["system_instruction"]["parts"][0]["text"]
    assert p.call_args.kwargs["headers"]["x-goog-api-key"] == "TEST-KEY"


def test_follow_up_keeps_context(client):
    with mock.patch.object(llm_client.requests, "post", return_value=r(200, OK)) as p:
        post(client, "What is ransomware?")
        post(client, "How do I prevent it?")
    contents = p.call_args.kwargs["json"]["contents"]
    assert any("What is ransomware?" in t["parts"][0]["text"] for t in contents)


def test_transient_503_recovers(client):
    with mock.patch.object(llm_client.requests, "post", side_effect=[r(503), r(200, OK)]):
        assert post(client).status_code == 200


def test_total_outage_returns_structured_error_then_recovers(client):
    with mock.patch.object(llm_client.requests, "post", return_value=r(503, {"error": {"message": "high demand"}})):
        res = post(client)
    j = res.json()
    assert res.status_code == 503 and j["error_type"] == "unavailable" and j["retryable"] and j["request_id"]
    assert "high demand" in j["detail"] and "TEST-KEY" not in res.text
    with mock.patch.object(llm_client.requests, "post", return_value=r(200, OK)):
        assert post(client).status_code == 200  # recovery after failure
    # failed turn must not be stored as an assistant message
    assert not any("temporarily unavailable" in m.get("content", "") for m in main.sessions_col.find({}))


def test_missing_key(client):
    main.GEMINI_API_KEY = ""
    res = post(client)
    assert res.status_code == 503 and res.json()["error_type"] == "config"


def test_invalid_key(client):
    with mock.patch.object(llm_client.requests, "post", return_value=r(403)) as p:
        res = post(client)
    assert res.status_code == 401 and res.json()["error_type"] == "auth" and p.call_count == 1


def test_rate_limit_and_timeout(client):
    with mock.patch.object(llm_client.requests, "post", return_value=r(429)):
        assert post(client).json()["error_type"] == "rate_limit"
    with mock.patch.object(llm_client.requests, "post", side_effect=requests.Timeout()):
        assert post(client).json()["error_type"] == "timeout"


def test_scan_regex_now_matches(client):
    with mock.patch.object(main, "run_platform_scan") as scan, \
         mock.patch.object(llm_client.requests, "post", return_value=r(200, OK)):
        post(client, "please scan windows")
    scan.assert_called_once()


def test_chat_survives_mongo_failure(client):
    with mock.patch.object(main.sessions_col, "insert_one", side_effect=RuntimeError("mongo down")), \
         mock.patch.object(main.sessions_col, "find", side_effect=RuntimeError("mongo down")), \
         mock.patch.object(llm_client.requests, "post", return_value=r(200, OK)):
        assert post(client).status_code == 200
