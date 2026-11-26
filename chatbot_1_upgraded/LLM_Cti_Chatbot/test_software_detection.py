"""
Offline tests for Windows software detection. A fake `winreg` stands in for the registry, so these run on any OS.
(To verify against the REAL registry on your PC, run:  python verify_windows_apps.py)

Run:  python -m pytest test_software_detection.py -q
"""
from unittest import mock

import mongomock
import pytest
import requests
from fastapi.testclient import TestClient

import llm_client
import main
import software_inventory as inv
import software_service as svc
from software_intent import detect_software_intent

U = inv.UNINSTALL
UW = inv.UNINSTALL_WOW


class FakeKey:
    def __init__(self, reg, hive, path):
        self.reg, self.hive, self.path = reg, hive, path

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class FakeWinreg:
    """Minimal read-only winreg double. tree = {(hive, path): {subkey: {value: data}}}; errors = {(hive, path): exc}."""
    HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER = "HKLM", "HKCU"
    KEY_READ, KEY_WOW64_64KEY = 0x20019, 0x100

    def __init__(self, tree, errors=None):
        self.tree, self.errors, self.writes = tree, errors or {}, []

    def OpenKey(self, parent, sub, reserved=0, access=0):
        assert access & self.KEY_READ == self.KEY_READ and not access & 0x2, "must be read-only"
        if isinstance(parent, FakeKey):
            if sub not in self.tree[(parent.hive, parent.path)]:
                raise FileNotFoundError(sub)
            return FakeKey(self, parent.hive, parent.path + "\\" + sub)
        if (parent, sub) in self.errors:
            raise self.errors[(parent, sub)]
        if (parent, sub) not in self.tree:
            raise FileNotFoundError(sub)
        return FakeKey(self, parent, sub)

    def QueryInfoKey(self, key):
        return (len(self.tree[(key.hive, key.path)]), 0, 0)

    def EnumKey(self, key, i):
        return list(self.tree[(key.hive, key.path)])[i]

    def QueryValueEx(self, key, name):
        base, _, leaf = key.path.rpartition("\\")
        vals = self.tree[(key.hive, base)][leaf]
        if name not in vals:
            raise FileNotFoundError(name)
        return vals[name], 1

    # any write attempt would be a bug in the scanner
    def CreateKey(self, *a, **k): self.writes.append("CreateKey")
    def SetValueEx(self, *a, **k): self.writes.append("SetValueEx")
    def DeleteKey(self, *a, **k): self.writes.append("DeleteKey")


def sample_tree():
    return {
        ("HKLM", U): {
            "{VSCODE}": {"DisplayName": "Microsoft Visual Studio Code", "DisplayVersion": "1.95.1",
                         "Publisher": "Microsoft Corporation", "InstallDate": "20241105",
                         "InstallLocation": "C:\\Program Files\\Microsoft VS Code\\"},
            "Docker Desktop": {"DisplayName": "Docker Desktop", "DisplayVersion": "4.35.0", "Publisher": "Docker Inc."},
            "{PYLAUNCH}": {"DisplayName": "Python Launcher", "DisplayVersion": "3.12.1150.0", "Publisher": "Python Software Foundation"},
            "{PY}": {"DisplayName": "Python 3.12.1 (64-bit)", "DisplayVersion": "3.12.1150.0", "Publisher": "Python Software Foundation"},
            "{KB1}": {"DisplayName": "Security Update for X (KB123)", "ParentKeyName": "Microsoft X", "DisplayVersion": "1"},
            "{SYS}": {"DisplayName": "Hidden Runtime", "SystemComponent": 1},
            "{NONAME}": {"DisplayVersion": "9.9"},
            "Mongo": {"DisplayName": "MongoDB 7.0.5 2008R2Plus SSL (64 bit)", "DisplayVersion": "7.0.5", "Publisher": "MongoDB"},
            "Compass": {"DisplayName": "MongoDB Compass", "DisplayVersion": "1.42.2", "Publisher": "MongoDB Inc."},
            "BadDate": {"DisplayName": "Odd App", "InstallDate": "not-a-date"},
        },
        ("HKLM", UW): {
            "Chrome": {"DisplayName": "Google Chrome", "DisplayVersion": "130.0.6723.92", "Publisher": "Google LLC"},
            "Node": {"DisplayName": "Node.js", "DisplayVersion": "20.18.0", "Publisher": "Node.js Foundation"},
            "DupDocker": {"DisplayName": "Docker Desktop", "DisplayVersion": "4.35.0", "Publisher": "Docker Inc.", "InstallLocation": "C:\\Program Files\\Docker"},
        },
        ("HKCU", U): {
            "Git": {"DisplayName": "Git", "DisplayVersion": "2.47.0", "Publisher": "The Git Development Community"},
        },
    }


@pytest.fixture()
def scanner():
    return inv.InventoryScanner(winreg_mod=FakeWinreg(sample_tree()))


# --------------------------------------------------------------------------- scanner
def test_scan_parses_fields_and_is_read_only():
    fake = FakeWinreg(sample_tree())
    res = inv.scan_registry(fake)
    assert fake.writes == []
    assert res["scan"]["status"] == "success"
    vs = next(i for i in res["items"] if i["name"] == "Microsoft Visual Studio Code")
    assert vs["version"] == "1.95.1" and vs["publisher"] == "Microsoft Corporation"
    assert vs["install_date"] == "2024-11-05" and vs["install_location"] == "C:\\Program Files\\Microsoft VS Code\\"   # as stored
    odd = next(i for i in res["items"] if i["name"] == "Odd App")
    assert odd["install_date"] is None and odd["version"] is None   # never invented
    assert not any(i["name"] == "" for i in res["items"])
    assert sum(1 for i in res["items"] if i["name"] == "Docker Desktop") == 1   # deduped across locations
    # missing optional key (HKCU WOW6432Node) is not an error
    statuses = {l["location"]: l["status"] for l in res["scan"]["locations"]}
    assert statuses["HKCU\\" + UW] == "missing" and res["scan"]["error"] is None
    assert "uninstall_string" not in vs and "UninstallString" not in vs


def test_scan_fails_without_winreg():
    res = inv.scan_registry(None) if inv._winreg is None else None
    if res is None:
        pytest.skip("running on Windows")
    assert res["scan"]["status"] == "failed" and "not available" in res["scan"]["error"]


def test_partial_and_failed_status():
    errs = {("HKLM", UW): PermissionError(5, "Access is denied")}
    res = inv.scan_registry(FakeWinreg(sample_tree(), errs))
    assert res["scan"]["status"] == "partial" and "Access is denied" in res["scan"]["error"]
    all_err = {k: PermissionError(5, "denied") for k in [("HKLM", U), ("HKLM", UW), ("HKCU", U), ("HKCU", UW)]}
    assert inv.scan_registry(FakeWinreg(sample_tree(), all_err))["scan"]["status"] == "failed"


# --------------------------------------------------------------------------- matching & status rules
@pytest.mark.parametrize("query,expected", [
    ("visual studio code", "Microsoft Visual Studio Code"), ("VISUAL STUDIO CODE", "Microsoft Visual Studio Code"),
    ("docker", "Docker Desktop"), ("chrome", "Google Chrome"), ("node.js", "Node.js"), ("nodejs", "Node.js"),
    ("git", "Git"), ("compass", "MongoDB Compass"),
])
def test_partial_case_insensitive_match(scanner, query, expected):
    r = inv.build_search_response(query, inventory_scanner=scanner)
    assert r["status"] == "installed" and r["matches"][0]["name"] == expected


def test_python_prefers_real_interpreter_over_launcher(scanner):
    r = inv.build_search_response("python", inventory_scanner=scanner)
    assert r["matches"][0]["name"].startswith("Python 3.12.1") and r["match_count"] == 2


def test_mongodb_returns_all_matches_not_a_guess(scanner):
    r = inv.build_search_response("mongodb", inventory_scanner=scanner)
    assert {m["name"] for m in r["matches"]} == {"MongoDB 7.0.5 2008R2Plus SSL (64 bit)", "MongoDB Compass"}


def test_short_query_not_substring_noise(scanner):
    assert inv.build_search_response("go", inventory_scanner=scanner)["status"] == "not_installed"   # not "Google"


def test_not_installed_only_after_successful_scan(scanner):
    assert inv.build_search_response("Nonexistent App", inventory_scanner=scanner)["status"] == "not_installed"
    partial = inv.InventoryScanner(FakeWinreg(sample_tree(), {("HKLM", UW): PermissionError(5, "denied")}))
    assert inv.build_search_response("Nonexistent App", inventory_scanner=partial)["status"] == "unable_to_verify"
    assert inv.build_search_response("Git", inventory_scanner=partial)["status"] == "installed"   # found anyway
    dead = inv.InventoryScanner(winreg_mod=None)
    if inv._winreg is None:
        assert inv.build_search_response("Git", inventory_scanner=dead)["status"] == "unable_to_verify"


def test_hidden_entries_excluded_from_list_but_searchable(scanner):
    names = [s["name"] for s in inv.build_list_response(inventory_scanner=scanner)["software"]]
    assert "Hidden Runtime" not in names and "Security Update for X (KB123)" not in names
    assert "Hidden Runtime" in [s["name"] for s in inv.build_list_response(include_hidden=True, inventory_scanner=scanner)["software"]]
    assert inv.build_search_response("hidden runtime", inventory_scanner=scanner)["status"] == "installed"


# --------------------------------------------------------------------------- cache
def test_cache_ttl_and_refresh(monkeypatch):
    monkeypatch.setenv("SOFTWARE_CACHE_TTL_SECONDS", "60")
    t = [1000.0]
    sc = inv.InventoryScanner(FakeWinreg(sample_tree()), clock=lambda: t[0])
    calls = {"n": 0}
    real = inv.scan_registry

    def counting(mod=None):
        calls["n"] += 1
        return real(mod)

    monkeypatch.setattr(inv, "scan_registry", counting)
    assert sc.get()["scan"]["cached"] is False and calls["n"] == 1
    t[0] += 10
    r = sc.get()
    assert r["scan"]["cached"] is True and r["scan"]["cache_age_seconds"] == 10 and calls["n"] == 1
    assert sc.get(refresh=True)["scan"]["cached"] is False and calls["n"] == 2
    t[0] += 61
    assert sc.get()["scan"]["cached"] is False and calls["n"] == 3


def test_failed_scan_is_not_cached():
    dead = inv.InventoryScanner(FakeWinreg(sample_tree(), {k: OSError("x") for k in [("HKLM", U), ("HKLM", UW), ("HKCU", U), ("HKCU", UW)]}))
    assert dead.get()["scan"]["status"] == "failed" and dead.cache_info()["cached"] is False


# --------------------------------------------------------------------------- health
def test_health_probe():
    ok = inv.build_health_response(winreg_mod=FakeWinreg(sample_tree()))
    assert ok["status"] == "ok" and ok["registry_readable"] and ok["read_only"] and not ok["requires_admin"]
    bad = inv.build_health_response(winreg_mod=FakeWinreg({}))
    assert bad["status"] == "unavailable" and bad["registry_readable"] is False


# --------------------------------------------------------------------------- intent
@pytest.mark.parametrize("msg,kind,names", [
    ("Is VS Code installed on my laptop?", "search", ["Visual Studio Code"]),
    ("Is Python installed?", "search", ["Python"]),
    ("Which version of MongoDB is installed?", "search", ["MongoDB"]),
    ("Do I have Docker Desktop?", "search", ["Docker Desktop"]),
    ("Is Google Chrome installed?", "search", ["Google Chrome"]),
    ("Is Node.js and Git installed?", "search", ["Node.js", "Git"]),
    ("check if mongodb compass is installed", "search", ["MongoDB Compass"]),
    ("List all installed applications.", "list", []),
    ("What development tools are installed on my laptop?", "category", []),
])
def test_intent_positive(msg, kind, names):
    i = detect_software_intent(msg)
    assert i and i.kind == kind and [n[0] for n in i.names] == names


@pytest.mark.parametrize("msg", [
    "Is there any threat in my PC?", "Do I have a virus?", "How do I install Python?", "What is ransomware?",
    "Do I have a fever?", "Is it installed?", "what is MongoDB?", "Explain docker", "scan windows for vulnerabilities",
    "CONFIRM FIX VULN-LNX-101", "list all threats", "Which Linux apps are affected by this CVE?",
])
def test_intent_negative(msg):
    assert detect_software_intent(msg) is None


def test_intent_refresh_flag():
    assert detect_software_intent("rescan and tell me if chrome is installed").refresh is True


# --------------------------------------------------------------------------- service: agent mode
def _agent_resp(payload, status=200):
    m = mock.Mock(spec=requests.Response)
    m.status_code, m.json.return_value = status, payload
    return m


def test_agent_unreachable_is_unable_to_verify(monkeypatch):
    monkeypatch.setenv("SOFTWARE_SCANNER_MODE", "agent")
    with mock.patch.object(svc.requests, "get", side_effect=requests.ConnectionError("refused")):
        r = svc.search("Python")
        assert r["status"] == "unable_to_verify" and "not reachable" in r["scan"]["error"]
        assert svc.inventory()["status"] == "unable_to_verify"
        assert svc.health()["agent_reachable"] is False


def test_agent_token_forwarded_and_rejected(monkeypatch):
    monkeypatch.setenv("SOFTWARE_SCANNER_MODE", "agent")
    monkeypatch.setenv("SOFTWARE_AGENT_TOKEN", "s3cret")
    good = inv.build_search_response("git", inventory_scanner=inv.InventoryScanner(FakeWinreg(sample_tree())))
    with mock.patch.object(svc.requests, "get", return_value=_agent_resp(good)) as g:
        r = svc.search("git")
    assert g.call_args.kwargs["headers"] == {"X-Agent-Token": "s3cret"}
    assert r["status"] == "installed" and r["scan"]["source"] == "windows-agent"
    with mock.patch.object(svc.requests, "get", return_value=_agent_resp({}, 401)):
        assert "token" in svc.search("git")["scan"]["error"].lower()
    with mock.patch.object(svc.requests, "get", return_value=_agent_resp({"junk": 1})):
        assert svc.search("git")["status"] == "unable_to_verify"


# --------------------------------------------------------------------------- FastAPI endpoints + chat
mdb = mongomock.MongoClient()["t_sw"]
for _n in ("knowledge_col", "threats_col", "sessions_col", "vulns_col", "audit_col"):
    setattr(main, _n, mdb[_n.replace("_col", "")])
main.mongo_client = mock.Mock()
main.ingest_corpus = lambda: None
main.run_platform_scan = lambda *a, **k: {}
main.background_scan_loop = mock.AsyncMock(return_value=None)


@pytest.fixture()
def client(monkeypatch):
    """Backend in LOCAL mode with the fake registry (what happens when the backend runs on Windows)."""
    monkeypatch.setenv("SOFTWARE_SCANNER_MODE", "local")
    fake_scanner = inv.InventoryScanner(FakeWinreg(sample_tree()))
    monkeypatch.setattr(inv, "scanner", fake_scanner)
    monkeypatch.setattr(inv, "_winreg", FakeWinreg(sample_tree()))
    main.RATE_BUCKETS.clear()
    main.GEMINI_API_KEY = "TEST-KEY"
    with TestClient(main.app) as c:
        yield c


def chat(c, msg, **extra):
    return c.post("/chat", json={"message": msg, "session_id": "sw", "platform": "Windows", "lifecycle": "All", **extra})


def test_endpoint_list(client):
    j = client.get("/installed-software").json()
    assert j["status"] == "ok" and j["total"] >= 8 and j["scan"]["status"] == "success"
    assert {"name", "version", "publisher", "install_date", "install_location"} <= set(j["software"][0])


def test_endpoint_search(client):
    j = client.get("/installed-software/search", params={"name": "Visual Studio Code"}).json()
    assert j["status"] == "installed" and j["matches"][0]["version"] == "1.95.1"
    assert client.get("/installed-software/search", params={"name": "Zzz Unknown"}).json()["status"] == "not_installed"
    assert client.get("/installed-software/search").status_code == 422


def test_endpoint_health_and_refresh(client):
    h = client.get("/installed-software/health").json()
    assert h["mode"] == "local" and h["registry_readable"] is True
    assert client.get("/installed-software", params={"refresh": "true"}).json()["scan"]["cached"] is False
    assert client.get("/installed-software").json()["scan"]["cached"] is True


def test_list_endpoint_503_when_scan_fails(client, monkeypatch):
    dead = {k: OSError("x") for k in [("HKLM", U), ("HKLM", UW), ("HKCU", U), ("HKCU", UW)]}
    monkeypatch.setattr(inv, "scanner", inv.InventoryScanner(FakeWinreg(sample_tree(), dead)))
    res = client.get("/installed-software")
    assert res.status_code == 503 and res.json()["status"] == "unable_to_verify"


def test_chat_installed_uses_scanner_not_gemini(client):
    with mock.patch.object(llm_client.requests, "post", side_effect=AssertionError("Gemini must not be called")):
        j = chat(client, "Is VS Code installed on my laptop?").json()
    assert j["llm_provider"] == "windows_software_scanner" and j["model"] is None
    assert "Installed" in j["answer"] and "1.95.1" in j["answer"] and "Microsoft Corporation" in j["answer"]
    card = j["software"]["results"][0]
    assert card["status"] == "installed" and card["version"] == "1.95.1" and j["software"]["scan"]["status"] == "success"


def test_chat_not_installed_and_never_invents(client):
    with mock.patch.object(llm_client.requests, "post", side_effect=AssertionError):
        j = chat(client, "Is Zoom installed?").json()
    assert "Not Installed" in j["answer"] and j["software"]["results"][0]["version"] is None


def test_chat_unable_to_verify_when_scan_fails(client, monkeypatch):
    dead = {k: OSError("x") for k in [("HKLM", U), ("HKLM", UW), ("HKCU", U), ("HKCU", UW)]}
    monkeypatch.setattr(inv, "scanner", inv.InventoryScanner(FakeWinreg(sample_tree(), dead)))
    j = chat(client, "Is Python installed?").json()
    assert "Unable to verify" in j["answer"] and "Not Installed" not in j["answer"]
    assert j["software"]["results"][0]["status"] == "unable_to_verify"


def test_chat_list_category_and_multi(client):
    j = chat(client, "List all installed applications.").json()
    assert j["software"]["kind"] == "list" and j["software"]["total"] >= 8
    j = chat(client, "What development tools are installed on my laptop?").json()
    found = {r["query"] for r in j["software"]["results"]}
    assert {"Visual Studio Code", "Python", "Node.js", "Git", "Docker Desktop", "MongoDB", "MongoDB Compass"} <= found
    assert "Not Installed (checked" in j["answer"]
    j = chat(client, "Is Node.js and Docker Desktop installed?").json()
    assert [r["status"] for r in j["software"]["results"]] == ["installed", "installed"]


def test_chat_refresh_flag(client):
    chat(client, "Is Git installed?")
    assert chat(client, "Is Git installed?").json()["software"]["scan"]["cached"] is True
    assert chat(client, "Is Git installed?", refresh_software=True).json()["software"]["scan"]["cached"] is False


def test_threat_and_general_questions_still_reach_llm(client):
    ok = {"candidates": [{"content": {"parts": [{"text": "Not scanned."}]}}]}
    m = mock.Mock(spec=requests.Response)
    m.status_code, m.json.return_value = 200, ok
    with mock.patch.object(llm_client.requests, "post", return_value=m) as p:
        j = chat(client, "Is there any threat in my PC?").json()
    assert p.called and j["answer"] == "Not scanned." and "software" not in j


def test_no_secrets_in_software_responses(client, monkeypatch):
    monkeypatch.setenv("SOFTWARE_AGENT_TOKEN", "TOP-SECRET-TOKEN")
    main.GEMINI_API_KEY = "TEST-KEY"
    blob = client.get("/installed-software").text + client.get("/installed-software/health").text + chat(client, "Is Git installed?").text
    assert "TOP-SECRET-TOKEN" not in blob and "TEST-KEY" not in blob


# --------------------------------------------------------------------------- agent app
def test_agent_token_enforced(monkeypatch):
    import windows_agent
    monkeypatch.setenv("SOFTWARE_AGENT_TOKEN", "abc")
    monkeypatch.setattr(inv, "scanner", inv.InventoryScanner(FakeWinreg(sample_tree())))
    c = TestClient(windows_agent.app)
    assert c.get("/installed-software/search", params={"name": "git"}).status_code == 401
    assert c.get("/installed-software/search", params={"name": "git"}, headers={"X-Agent-Token": "bad"}).status_code == 401
    r = c.get("/installed-software/search", params={"name": "git"}, headers={"X-Agent-Token": "abc"})
    assert r.status_code == 200 and r.json()["status"] == "installed"
    assert c.get("/docs").status_code == 404 and c.get("/openapi.json").status_code in (200, 404)
