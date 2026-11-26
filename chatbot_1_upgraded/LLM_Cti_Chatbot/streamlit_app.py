"""
Final Assessment (A.5): Streamlit Chat Frontend for CTI RAG Chatbot & Autonomous Scanner
"""

import os
import requests
import streamlit as st

BACKEND_URL = os.getenv("BACKEND_URL", "http://localhost:8000")

st.set_page_config(page_title="MongoDB CTI LLM Chatbot", page_icon="🛡️", layout="wide")


st.markdown("""
<style>
:root { color-scheme: light; }
.stApp {
  background:
    radial-gradient(circle at 8% 3%, rgba(190,177,235,.28), transparent 30%),
    radial-gradient(circle at 92% 10%, rgba(255,202,190,.20), transparent 28%),
    #f4f2fb;
  color: #29243e;
}
[data-testid="stHeader"] { background: rgba(244,242,251,.82); }
[data-testid="stSidebar"] {
  background: linear-gradient(180deg, #eeebf8 0%, #f8f6fc 100%);
  border-right: 1px solid #ded7ee;
}
h1, h2, h3 { color: #51429d !important; letter-spacing: -.025em; }
p, label, [data-testid="stMarkdownContainer"] { color: #39334f; }
div[data-testid="stChatMessage"] {
  background: rgba(255,255,255,.88);
  border: 1px solid #e3ddef;
  border-radius: 18px;
  padding: 14px 16px;
  box-shadow: 0 8px 24px rgba(55,43,91,.06);
}
div[data-testid="stChatInput"] {
  background: white;
  border: 1px solid #dcd5ea;
  border-radius: 16px;
}
.stButton > button {
  background: linear-gradient(135deg, #6554c0, #8b69c9);
  color: white;
  border: 0;
  border-radius: 12px;
  font-weight: 650;
  padding: .55rem 1rem;
}
.stButton > button:hover { color: white; border: 0; filter: brightness(1.05); }
div[data-baseweb="select"] > div, div[data-baseweb="input"] > div {
  background: white;
  border-color: #dcd5ea;
  border-radius: 11px;
}
hr { border-color: #e3ddef; }
/* Readability: comfortable chat font size and a plain, solid background behind messages */
div[data-testid="stChatMessage"] p, div[data-testid="stChatMessage"] li { font-size: 1.05rem; line-height: 1.6; }
div[data-testid="stChatMessage"] code { font-size: .95rem; }
textarea[data-testid="stChatInputTextArea"] { font-size: 1.05rem; }
[data-testid="stSidebar"] label, [data-testid="stSidebar"] p { font-size: 1rem; }
</style>
""", unsafe_allow_html=True)

import html as _html

_SW_COLORS = {"installed": ("#0f7a5a", "Installed"), "not_installed": ("#b3261e", "Not Installed"),
              "unable_to_verify": ("#9a5a00", "Unable to verify")}


def _esc(v):
    return _html.escape(str(v)) if v not in (None, "") else "—"


def _scan_label(scan):
    scan = scan or {}
    status = scan.get("status")
    if not status:
        return "Not run"
    text = {"success": "Success", "partial": "Partial", "failed": "Failed"}.get(status, status)
    if status != "failed":
        text += " (cached)" if scan.get("cached") else " (fresh)"
    return text


def render_software_cards(sw):
    """Clean cards for installed-software answers: name, status, version, publisher, scan status."""
    if not sw:
        return
    scan_txt = _scan_label(sw.get("scan"))
    base = ("background:#fff;border:1px solid #e3ddef;border-radius:14px;padding:12px 14px;margin:8px 0;"
            "box-shadow:0 4px 14px rgba(55,43,91,.06);")
    if sw.get("kind") == "list":
        rows = "".join(f"<tr><td>{_esc(i['name'])}</td><td>{_esc(i.get('version'))}</td><td>{_esc(i.get('publisher'))}</td></tr>"
                       for i in sw.get("items", []))
        st.markdown(f"<div style='{base}'><b>Installed applications</b> — {sw.get('total', 0)} detected · Scan: {scan_txt}"
                    f"<div style='max-height:280px;overflow:auto;margin-top:8px'><table style='width:100%;font-size:.9rem'>"
                    f"<tr><th align=left>Application</th><th align=left>Version</th><th align=left>Publisher</th></tr>{rows}</table></div></div>",
                    unsafe_allow_html=True)
        return
    for r in sw.get("results", []):
        color, label = _SW_COLORS.get(r.get("status"), ("#9a5a00", "Unable to verify"))
        extra = ""
        if r.get("also_matched"):
            extra = "<div style='font-size:.85rem;margin-top:6px'>Also matched: " + "; ".join(
                f"{_esc(m['name'])} ({_esc(m.get('version'))})" for m in r["also_matched"]) + "</div>"
        st.markdown(
            f"<div style='{base}border-left:6px solid {color}'>"
            f"<div style='display:flex;justify-content:space-between;gap:10px'><b>{_esc(r.get('query'))}</b>"
            f"<span style='color:{color};font-weight:700'>{label}</span></div>"
            f"<div style='font-size:.92rem;margin-top:6px'>Detected as: {_esc(r.get('name')) if r.get('status') == 'installed' else '—'}<br>"
            f"Version: {_esc(r.get('version'))}<br>Publisher: {_esc(r.get('publisher'))}<br>Scan status: {scan_txt}</div>{extra}</div>",
            unsafe_allow_html=True)
    if sw.get("kind") == "category" and sw.get("not_detected"):
        st.caption("Not Installed (scan succeeded): " + ", ".join(sw["not_detected"]))

st.title("🛡️ MongoDB Threat Intelligence & Autonomous Remediation Chatbot")
st.caption("Synthesizing Exercises 1–18 • Hosted Google Gemini LLM API • MongoDB Vector Search & Session Memory")

with st.sidebar:
    st.header("Target Scope & Filters")
    platform = st.selectbox("Platform", ["All", "Linux", "Windows", "macOS", "Android", "iOS"])
    lifecycle = st.selectbox("Threat Lifecycle", ["All", "Anticipated", "Active", "Evolving", "Resolved"])
    session_id = st.text_input("Session ID", value="cti-analyst-session-01")

    st.divider()
    st.subheader("Background Scanner Service")
    scan_plat = st.selectbox("Scan Platform", ["Linux", "Windows", "macOS", "Android", "iOS"], key="scan_p")
    scan_scope = st.selectbox("Scan Scope", ["system-wide", "project-directory"])
    if st.button("Run Vulnerability Scan", use_container_width=True):
        try:
            r = requests.post(
                f"{BACKEND_URL}/scan",
                json={"platform": scan_plat, "scope": scan_scope},
                timeout=15,
            )
            data = r.json()
            st.success(f"Scan {data['scan_id']} complete ({len(data['findings'])} findings).")
        except Exception as exc:
            st.error(f"Scan failed: {exc}")

    st.divider()
    st.subheader("Installed Software Scanner")
    if st.button("Check scanner health", use_container_width=True):
        try:
            h = requests.get(f"{BACKEND_URL}/installed-software/health", timeout=15).json()
            if h.get("status") == "ok":
                st.success(f"Scanner OK (mode: {h.get('mode')}).")
            else:
                st.warning(f"Scanner unavailable (mode: {h.get('mode')}): {h.get('detail') or 'see /installed-software/health'}")
        except Exception as exc:
            st.error(f"Backend unreachable: {exc}")
    st.caption("Ask e.g. “Is Python installed?”. To force a fresh scan, include the word “rescan”.")

if "messages" not in st.session_state:
    st.session_state.messages = [
        {
            "role": "assistant",
            "content": (
                "Welcome to the **MongoDB Threat Intelligence & Remediation Assistant** (Powered by Hosted Gemini API, "
                "NOT Ollama). Select a platform (`Linux`, `Windows`, `macOS`, `Android`, `iOS`) and ask about "
                "**Anticipated**, **Active**, **Evolving**, or **Resolved** threats, or reply `CONFIRM FIX <VULN-ID>` "
                "to remediate findings detected by the background scanner."
            ),
        }
    ]

for msg in st.session_state.messages:
    with st.chat_message(msg["role"]):
        st.markdown(msg["content"])
        render_software_cards(msg.get("software"))

if prompt := st.chat_input("Ask about platform threats, CVEs, IoCs, or type 'CONFIRM FIX VULN-LNX-101'..."):
    st.session_state.messages.append({"role": "user", "content": prompt})
    with st.chat_message("user"):
        st.markdown(prompt)

    software = None
    with st.chat_message("assistant"):
        try:
            resp = requests.post(
                f"{BACKEND_URL}/chat",
                json={
                    "message": prompt,
                    "session_id": session_id,
                    "platform": platform,
                    "lifecycle": lifecycle,
                },
                timeout=120,  # backend may retry/fall back across models
            )
            if resp.ok:
                body = resp.json()
                answer = body.get("answer") or "⚠️ The backend returned an empty response."
                software = body.get("software")
            else:
                try:
                    detail = resp.json().get("detail", "")
                except Exception:
                    detail = ""
                rid = resp.json().get("request_id") if resp.headers.get("content-type", "").startswith("application/json") else None
                answer = f"⚠️ {detail or f'Backend error (HTTP {resp.status_code}).'}" + (f" (request ID: {rid})" if rid else "")
        except Exception as exc:
            answer = f"Backend unreachable ({exc}). Ensure FastAPI is running on `{BACKEND_URL}`."
        st.markdown(answer)
        render_software_cards(software)
        st.session_state.messages.append({"role": "assistant", "content": answer, "software": software})
