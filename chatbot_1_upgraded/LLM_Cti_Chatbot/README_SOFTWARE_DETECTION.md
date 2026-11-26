# ThreatGuard AI — Real-time Windows Installed-Software Detection

Ask the chatbot things like *"Is VS Code installed on my laptop?"*, *"Which version of MongoDB is installed?"*,
*"List all installed applications."* or *"What development tools are installed on my laptop?"*.
These questions are answered from a **live, read-only scan of the Windows registry** — never by Gemini.
Threat/CTI questions and general questions behave exactly as before.

## How it works

```
 Browser / Streamlit ──► FastAPI backend :8000 ──(Docker)──► Windows host agent :8765 ──► Windows registry (read-only)
                              │                                    (windows_agent.py)
                              └──(backend runs natively on Windows)──► registry directly
```

A Linux Docker container **cannot see the Windows host registry**, so when the backend runs in Docker it calls a tiny
agent (`windows_agent.py`) that runs on the Windows host. If the backend runs natively on Windows
(`SOFTWARE_SCANNER_MODE=auto`) it reads the registry itself and no agent is needed.

| Status shown | When |
|---|---|
| **Installed** | a matching entry was found (shows the real version + publisher) |
| **Not Installed** | the scan completed **successfully** and nothing matched |
| **Unable to verify** | scan failed or was only partial and nothing matched, or the agent/backend is unreachable |

Registry keys read (read-only, `KEY_READ`): `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`,
`HKLM\SOFTWARE\WOW6432Node\...\Uninstall`, `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`
(plus the optional `HKCU\...\WOW6432Node` key). Collected: name, version, publisher, install date, install location.
Never read/returned: uninstall commands, files, browser data, environment variables, API keys. No admin rights needed.

Matching is partial and case-insensitive (`vscode`, `VS Code`, `visual studio code`, `nodejs`, `chrome` all work).
Results are cached for 60 s (`SOFTWARE_CACHE_TTL_SECONDS`); the **🔄 Rescan** button on the cards, the word
"rescan" in a question, or `?refresh=true` forces a fresh scan.

**Known limit:** only apps that register an uninstall entry are visible. Portable apps and some Microsoft Store apps
(e.g. Python from the Store) are not in these keys, so they can show *Not Installed*. Every such answer carries this note.

## Run it — Option A: backend in Docker (your existing docker-compose setup)

PowerShell, from the `LLM_Cti_Chatbot` folder:

```powershell
copy .env.example .env                 # then edit .env: set GEMINI_API_KEY (and optionally SOFTWARE_AGENT_TOKEN=any-long-random-string)

# 1) Start the Windows host agent (leave this window open). No admin needed.
.\start_windows_agent.bat
#    (manual equivalent)  py -3 -m venv .venv-agent ; .\.venv-agent\Scripts\activate ; pip install -r requirements-agent.txt ; python windows_agent.py

# 2) In a second PowerShell window: start the stack
docker compose up --build -d
```

## Run it — Option B: backend directly on Windows (no Docker, no agent)

```powershell
py -3 -m venv .venv ; .\.venv\Scripts\activate
pip install -r requirements.txt
uvicorn main:app --host 127.0.0.1 --port 8000     # SOFTWARE_SCANNER_MODE=auto -> reads the registry locally
streamlit run streamlit_app.py                     # optional Streamlit UI
```
Open the website's **CTI AI Assistant** (`index.html`) — the web UI talks to `http://localhost:8000`.

## Test it

```powershell
# 0) Check your 7 apps against the REAL registry (nothing assumed). Run on Windows:
python verify_windows_apps.py
python verify_windows_apps.py "Slack" "Zoom"          # or your own list

# 1) Agent (Docker setup only). If you set a token, add:  -H "X-Agent-Token: <token>"
curl.exe http://localhost:8765/installed-software/health

# 2) Backend endpoints
curl.exe http://localhost:8000/installed-software/health
curl.exe "http://localhost:8000/installed-software/search?name=Visual%20Studio%20Code"
curl.exe "http://localhost:8000/installed-software/search?name=docker&refresh=true"
curl.exe http://localhost:8000/installed-software

# 3) Chat API
curl.exe -X POST http://localhost:8000/chat -H "Content-Type: application/json" -d "{\"message\":\"Is Python installed?\",\"session_id\":\"t1\"}"

# 4) Automated tests (offline; a fake registry is used, 55 new tests + the 28 existing ones)
pip install -r requirements-dev.txt
python -m pytest -q
```

Healthy `health` output shows `"registry_readable": true` (and, in Docker mode, `"agent_reachable": true`).

## Endpoints

| Endpoint | Purpose |
|---|---|
| `GET /installed-software?refresh=false&include_hidden=false` | full inventory; HTTP 503 + `unable_to_verify` if the scan fails |
| `GET /installed-software/search?name=...&refresh=false` | `installed` / `not_installed` / `unable_to_verify` (always HTTP 200) |
| `GET /installed-software/health` | scanner mode, registry readability, agent reachability, cache age |
| `POST /chat` | unchanged; software questions now also return a `software` object used for the UI cards (`refresh_software: true` forces a rescan) |

## Configuration (`.env`)

| Variable | Default | Meaning |
|---|---|---|
| `SOFTWARE_SCANNER_MODE` | `auto` | `local` (registry in-process), `agent` (call host agent), `auto` (local on Windows, else agent) |
| `SOFTWARE_AGENT_URL` | `http://host.docker.internal:8765` | where the backend finds the agent |
| `SOFTWARE_AGENT_TOKEN` | *(empty)* | shared secret sent as `X-Agent-Token`; compared in constant time; never returned by any endpoint |
| `SOFTWARE_AGENT_HOST` / `PORT` | `127.0.0.1` / `8765` | agent bind address (loopback only by default) |
| `SOFTWARE_CACHE_TTL_SECONDS` | `60` | result cache lifetime |

## Troubleshooting

* **"Unable to verify — scanner agent … not reachable"** → the agent is not running on the host, or the URL/token differs.
* **Container cannot reach an agent bound to 127.0.0.1** (setup-dependent): in `.env` set `SOFTWARE_AGENT_HOST=0.0.0.0` **and** a
  `SOFTWARE_AGENT_TOKEN` (the agent refuses to bind a non-loopback address without a token), restart the agent, and allow
  port 8765 only for local/Docker traffic in Windows Firewall.
* **"registry is not available on this platform (linux)"** → the scan ran in a container/WSL/Linux; use the agent or Option B.
* An app you know is installed shows *Not Installed* → check `python verify_windows_apps.py` output; it may be portable/Store-installed.

## Files added / changed

Added: `software_inventory.py` (scanner, cache, matching), `software_intent.py`, `software_service.py`, `software_routes.py`,
`windows_agent.py`, `start_windows_agent.bat`, `verify_windows_apps.py`, `requirements-agent.txt`,
`test_software_detection.py`, this README.
Changed (additive only): `main.py` (router + software branch in `/chat`), `streamlit_app.py` (cards + scanner section),
`docker-compose.yml` (agent URL + `host.docker.internal`), `.env.example`, and `../index.html` (cards, routing, 3 chips, scoped CSS).
