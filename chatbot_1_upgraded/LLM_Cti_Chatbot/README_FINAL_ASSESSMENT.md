# Final Assessment: LLM-Backed Threat Intelligence & Autonomous Remediation Chatbot on MongoDB

Synthesizes **Exercises 1 through 18** into a deployable AI Threat Intelligence assistant powered by **Hosted Google Gemini API** (`GEMINI_API_KEY` — **not Ollama**) and **MongoDB** (operational threat store, vector RAG index, and persistent conversation memory).

## Key Capabilities
1. **Multi-Platform & Lifecycle Threat Intelligence**: Covers **Anticipated**, **Active**, **Evolving**, and **Resolved** threats across **Linux**, **Windows**, **macOS**, **Android**, and **iOS** with exact CVEs, Indicators of Compromise (IoCs), and remediation procedures.
2. **Hosted LLM API Backend (`main.py`)**: FastAPI `/chat` endpoint using hosted Google Gemini REST API (`gemini-3.1-flash-lite`, with automatic retry + fallback models) with `.env` secret management (Exercise 12), sliding-window rate limiting (Exercise 15), `/health` & `/metrics` telemetry (Exercise 14), and MongoDB `sessions` memory.
3. **Background Vulnerability Scanner & Conversational Confirmation (`background_scanner.py`)**: Scans target platforms (`system-wide` or `project-directory`), records findings in MongoDB `vulnerabilities`, and executes remediation only after explicit user confirmation (`CONFIRM FIX <VULN-ID>`), logging every action to `remediation_audit`.
4. **Full-Stack Containerization (`Dockerfile` & `docker-compose.yml`)**: Runs MongoDB 7, FastAPI backend (`:8000`), and Streamlit UI (`:8501`) seamlessly (Exercise 13).

5. **Windows Installed-Software Detection**: questions like "Is Python installed?" are answered from a live read-only Windows registry scan (via a host agent when the backend runs in Docker) and shown as cards. See `README_SOFTWARE_DETECTION.md`.

## Quick Start
```bash
cd final_assessment_llm_cti_chatbot
cp .env.example .env
# Verify GEMINI_API_KEY is set in .env
docker compose up --build -d
```

## Troubleshooting "The AI service is temporarily unavailable"
That message means Google's API returned HTTP 5xx. The app now retries (1s, 2s backoff), then falls back through
`GEMINI_FALLBACK_MODELS`. If it still fails, the message shows Google's own reason and the models tried.
Check `GET /health` (shows `api_key_configured`), then run `python -m pytest -q` for the offline tests.
Note: the built-in vulnerability scanner is a DEMO catalog; it does not inspect or modify your computer.
