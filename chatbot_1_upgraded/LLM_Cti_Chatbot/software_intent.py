"""
Intent detection for installed-software questions.

Pure functions, no I/O. `detect_software_intent(message)` returns None for anything that is not clearly a
question about what is installed on the user's own machine, so threat/CTI questions and general questions
keep flowing to the existing pipeline (RAG + Gemini).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

# ------------------------------------------------------------------------------------------------
# Catalogs
# ------------------------------------------------------------------------------------------------
# alias (lower-case) -> canonical search name
ALIASES: Dict[str, str] = {
    "vs code": "Visual Studio Code", "vscode": "Visual Studio Code", "vs-code": "Visual Studio Code",
    "visual studio code": "Visual Studio Code", "code editor": "Visual Studio Code",
    "chrome": "Google Chrome", "google chrome": "Google Chrome",
    "node": "Node.js", "nodejs": "Node.js", "node.js": "Node.js", "node js": "Node.js",
    "mongo": "MongoDB", "mongodb": "MongoDB", "mongo db": "MongoDB",
    "mongodb compass": "MongoDB Compass", "mongo compass": "MongoDB Compass", "compass": "MongoDB Compass",
    "docker": "Docker Desktop", "docker desktop": "Docker Desktop",
    "edge": "Microsoft Edge", "ms edge": "Microsoft Edge", "firefox": "Mozilla Firefox",
    "py": "Python", "python3": "Python",
    "git": "Git", "github desktop": "GitHub Desktop", "postman": "Postman",
    "notepad++": "Notepad++", "npp": "Notepad++",
}

# category -> (label, [(display label, [search terms], [exclude regexes])])
CATEGORIES: Dict[str, Tuple[str, List[Tuple[str, List[str], List[str]]]]] = {
    "dev": ("Development tools", [
        ("Visual Studio Code", ["Visual Studio Code"], []),
        ("Visual Studio", ["Microsoft Visual Studio"], ["code"]),
        ("Python", ["Python"], []),
        ("Node.js", ["Node.js"], []),
        ("Git", ["Git"], []),
        ("Docker Desktop", ["Docker Desktop"], []),
        ("MongoDB", ["MongoDB"], ["compass"]),
        ("MongoDB Compass", ["MongoDB Compass"], []),
        ("Java JDK", ["Java Development Kit", "JDK"], []),
        (".NET SDK", [".NET SDK"], []),
        ("PyCharm", ["PyCharm"], []),
        ("IntelliJ IDEA", ["IntelliJ IDEA"], []),
        ("Android Studio", ["Android Studio"], []),
        ("Postman", ["Postman"], []),
        ("GitHub Desktop", ["GitHub Desktop"], []),
        ("Notepad++", ["Notepad++"], []),
        ("Go", ["Go Programming Language"], []),
        ("Rust", ["Rust"], []),
    ]),
    "browser": ("Web browsers", [
        ("Google Chrome", ["Google Chrome"], []),
        ("Microsoft Edge", ["Microsoft Edge"], ["webview"]),
        ("Mozilla Firefox", ["Mozilla Firefox"], []),
        ("Brave", ["Brave"], []),
        ("Opera", ["Opera"], []),
    ]),
    "database": ("Databases & DB tools", [
        ("MongoDB", ["MongoDB"], ["compass"]),
        ("MongoDB Compass", ["MongoDB Compass"], []),
        ("MySQL", ["MySQL"], []),
        ("PostgreSQL", ["PostgreSQL"], []),
        ("SQL Server", ["Microsoft SQL Server"], []),
        ("Redis", ["Redis"], []),
        ("DBeaver", ["DBeaver"], []),
    ]),
}

# Generic words that cannot be looked up by registry name.
UNSUPPORTED_GENERIC = {"antivirus", "anti virus", "anti-virus", "firewall", "security software", "av", "malware protection"}
GENERIC_CATEGORY_WORDS = {
    "browser": "browser", "browsers": "browser", "web browser": "browser", "web browsers": "browser",
    "database": "database", "databases": "database", "dev tools": "dev", "development tools": "dev",
}
PRONOUNS = {"it", "this", "that", "there", "anything", "something", "any", "one", "them", "those", "these", "what", "which"}

THREAT_WORDS = re.compile(
    r"\b(threats?|virus(?:es)?|malware|ransomware|infect\w*|vulnerab\w*|cves?|exploit\w*|hack\w*|breach\w*|"
    r"trojans?|spyware|compromis\w*|iocs?)\b", re.I)
HOWTO = re.compile(
    r"\b(how\s+(?:do|can|should|to|would)\b.*\b(?:install|uninstall|download|update|upgrade|remove|set\s?up)|"
    r"install(?:ation)?\s+(?:guide|steps|instructions|tutorial)|uninstall|remove\s+\w+\s+from)\b", re.I)
CONTEXT_WORDS = re.compile(r"\b(installed|laptop|pc|computer|machine|system|software|apps?|applications?|programs?|version)\b", re.I)
REFRESH_WORDS = re.compile(r"\b(refresh|rescan|re-scan|scan\s+again|fresh\s+scan|re-?check)\b", re.I)

_NOUN = r"(?:apps?|applications?|programs?|software|softwares)"
LIST_PATTERNS = [
    re.compile(rf"\b(?:list|show|display|give|get|tell|print|view|enumerate)\b.*?\b{_NOUN}\b", re.I),
    re.compile(rf"\bwhat\s+(?:{_NOUN})\b.*\b(?:do\s+i\s+have|have\s+i|are\s+installed|is\s+installed|installed)\b", re.I),
    re.compile(rf"\bwhich\s+(?:{_NOUN})\b.*\b(?:do\s+i\s+have|have\s+i|are\s+installed|installed)\b", re.I),
    re.compile(r"\bsoftware\s+inventory\b", re.I),
    re.compile(rf"\binstalled\s+{_NOUN}\b", re.I),
    re.compile(rf"\ball\s+(?:my\s+)?(?:installed\s+)?{_NOUN}\b", re.I),
]
LIST_SCOPE = re.compile(r"\b(installed|inventory|all|my|on\s+(?:my|this)|do\s+i\s+have|have\s+i)\b", re.I)

CATEGORY_PATTERNS = [
    (re.compile(r"\b(?:development|developer|dev|programming|coding)\s+(?:tools?|software|environments?|stack|apps?|utilities)\b", re.I), "dev"),
    (re.compile(r"\b(?:web\s+)?browsers?\b", re.I), "browser"),
    (re.compile(r"\bdatabases?(?:\s+(?:tools?|software|servers?))?\b", re.I), "database"),
]
CATEGORY_CONTEXT = re.compile(r"\b(installed|do\s+i\s+have|have\s+i|on\s+(?:my|this)|in\s+my|available|which|what)\b", re.I)

_TAIL = r"(?:\s+(?:on|in|at)\s+(?:my|this|the|our)\b.*|\s+(?:installed|currently|right\s+now|please|already|available|present).*)?"
SEARCH_PATTERNS = [
    re.compile(r"^(?:is|are|was)\s+(?:there\s+)?(?:any\s+)?(?:the\s+)?(?P<n>.+?)\s+(?:currently\s+|already\s+)?(?:installed|available|present|set\s+up)\b", re.I),
    re.compile(r"^(?:is|are)\s+(?P<n>.+?)\s+(?:on|in)\s+(?:my|this|the|our)\s+(?:laptop|pc|computer|machine|system|windows|device)\b", re.I),
    re.compile(r"\b(?:do|did|does)\s+(?:i|we|my\s+(?:laptop|pc|computer|machine|system))\s+have\s+(?:the\s+)?(?:an?\s+)?(?P<n>.+?)" + _TAIL + r"$", re.I),
    re.compile(r"\b(?:if|whether)\s+i\s+have\s+(?:the\s+)?(?:an?\s+)?(?P<n>.+?)" + _TAIL + r"$", re.I),
    re.compile(r"\bhave\s+i\s+(?:got|installed)\s+(?:the\s+)?(?:an?\s+)?(?P<n>.+?)" + _TAIL + r"$", re.I),
    re.compile(r"\b(?:which|what)\s+version\s+of\s+(?P<n>.+?)(?:\s+(?:is|am|are|do|have|did|was|does|has)\b.*|\s+(?:on|in)\s+(?:my|this)\b.*)?$", re.I),
    re.compile(r"\bwhat(?:'s|\s+is)\s+the\s+(?:installed\s+|current\s+)?version\s+of\s+(?P<n>.+?)(?:\s+(?:installed|on|in|that|i)\b.*)?$", re.I),
    re.compile(r"\b(?:check|verify|find|detect|confirm)\s+(?:if\s+|whether\s+)?(?:the\s+)?(?P<n>.+?)\s+(?:is\s+|are\s+)?(?:installed|present|exists?)\b", re.I),
    re.compile(r"\b(?:tell\s+me|let\s+me\s+know|see|know|find\s+out)\s+(?:if|whether)\s+(?:i\s+have\s+)?(?:the\s+)?(?P<n>.+?)\s+(?:is\s+|are\s+)?(?:installed|present|available|on\s+(?:my|this))\b", re.I),
    re.compile(r"\b(?:check|verify|find|detect|look\s+for|search\s+for)\s+(?:if\s+i\s+have\s+|whether\s+i\s+have\s+)?(?:the\s+)?(?P<n>[\w .+#-]+?)\s+(?:on|in)\s+(?:my|this)\s+(?:laptop|pc|computer|machine|system)\b", re.I),
    re.compile(r"\b(?P<n>[\w .+#-]+?)\s+version\s+(?:installed|on\s+my\s+(?:laptop|pc|computer|machine))\b", re.I),
]
_STRIP_WORDS = re.compile(r"^(?:the|a|an|my|latest|any|some)\s+|\s+(?:app|application|software|program|tool|editor|ide|client)$", re.I)
_SPLIT = re.compile(r"\s*(?:,|&|\band\b|\bor\b|\+(?=\s))\s*", re.I)


@dataclass
class SoftwareIntent:
    kind: str                                   # "search" | "list" | "category"
    names: List[Tuple[str, str]] = field(default_factory=list)   # (display name, search term)
    category: Optional[str] = None
    refresh: bool = False
    unsupported: List[str] = field(default_factory=list)         # generic words we cannot look up by name


_DISPLAY_LOOKUP: Dict[str, str] = {
    display.lower(): display for _c, (_l, tools) in CATEGORIES.items() for display, _t, _e in tools
}


def resolve_name(raw: str) -> Tuple[str, str]:
    """Return (display name, registry search term). Aliases map to canonical product names."""
    cleaned = raw.strip().strip("?.!,;:'\"` ")
    key = re.sub(r"\s+", " ", cleaned.lower())
    if key in ALIASES:
        canon = ALIASES[key]
        return canon, canon
    if key in _DISPLAY_LOOKUP:
        return _DISPLAY_LOOKUP[key], _DISPLAY_LOOKUP[key]
    return cleaned, cleaned


def _known_app(raw: str) -> bool:
    key = re.sub(r"\s+", " ", raw.lower().strip())
    if key in ALIASES:
        return True
    for _label, (_cat, tools) in CATEGORIES.items():
        for display, terms, _ex in tools:
            if key == display.lower() or key in (t.lower() for t in terms):
                return True
    return False


def _clean_names(raw: str) -> List[str]:
    out: List[str] = []
    for part in _SPLIT.split(raw):
        part = part.strip().strip("?.!,;:'\"` ")
        part = _STRIP_WORDS.sub("", part).strip()
        part = _STRIP_WORDS.sub("", part).strip()
        if not part or len(part) > 60 or part.lower() in PRONOUNS:
            continue
        if THREAT_WORDS.search(part):
            continue
        out.append(part)
    return out


def detect_software_intent(message: str) -> Optional[SoftwareIntent]:
    msg = re.sub(r"\s+", " ", (message or "").strip())
    if not msg or len(msg) > 300:
        return None
    if THREAT_WORDS.search(msg) or HOWTO.search(msg):
        return None
    refresh = bool(REFRESH_WORDS.search(msg))
    body = msg.rstrip("?!. ")

    # 1) "list all installed applications" / "software inventory"
    for pat in LIST_PATTERNS:
        if pat.search(body) and LIST_SCOPE.search(body):
            if re.search(r"\b(?:is|are|was)\b.+\binstalled\b", body, re.I) and not re.search(r"\b(list|show|display|inventory|what|which|all)\b", body, re.I):
                break
            return SoftwareIntent(kind="list", refresh=refresh)

    # 2) category questions: "what development tools are installed on my laptop?"
    for pat, cat in CATEGORY_PATTERNS:
        if pat.search(body) and CATEGORY_CONTEXT.search(body):
            if re.match(r"^(?:is|are|do i have|does)\b", body, re.I) and cat != "dev" and not re.search(r"\b(what|which|list|show)\b", body, re.I):
                continue
            return SoftwareIntent(kind="category", category=cat, refresh=refresh)

    # 3) specific application(s)
    for pat in SEARCH_PATTERNS:
        m = pat.search(body)
        if not m:
            continue
        raw_names = _clean_names(m.group("n"))
        if not raw_names:
            continue
        has_context = bool(CONTEXT_WORDS.search(body))
        if not has_context and not all(_known_app(n) for n in raw_names):
            continue   # e.g. "Do I have a fever?" -> not a software question
        names, unsupported, category = [], [], None
        for n in raw_names:
            low = re.sub(r"\s+", " ", n.lower())
            if low in UNSUPPORTED_GENERIC:
                unsupported.append(n)
            elif low in GENERIC_CATEGORY_WORDS:
                category = GENERIC_CATEGORY_WORDS[low]
            else:
                names.append(resolve_name(n))
        if category and not names and not unsupported:
            return SoftwareIntent(kind="category", category=category, refresh=refresh)
        if names or unsupported:
            return SoftwareIntent(kind="search", names=names[:6], refresh=refresh, unsupported=unsupported)
    return None
