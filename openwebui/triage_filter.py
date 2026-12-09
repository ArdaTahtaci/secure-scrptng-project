"""
title: Security Triage (agentic pre-check)
description: Agentic pre-check for code-review questions. Step 1 (tool): a small offline static scanner lists dangerous sinks in the code (Bandit/Semgrep-style rules). Step 2 (LLM): the local model decides which candidate is the real vulnerability, or none. Step 3: the result (class, CWE, line, search terms) is put in front of the question, so knowledge-base retrieval finds the right CWE entry and cheat sheet. Questions without code are not changed. Fully offline.
version: 1.3.0
license: MIT
"""

from __future__ import annotations

import logging
import os
import re

import httpx
from pydantic import BaseModel, Field

log = logging.getLogger("security_triage")

# Generic vulnerability classes (CWE Top 25 / OWASP Top 10 level).
# label -> (CWE, search terms for the knowledge base)
CLASSES: dict[str, tuple[str, str]] = {
    "SQL injection": ("CWE-89", "SQL injection parameterized query"),
    "OS command injection": ("CWE-78", "OS command injection shell"),
    "Code injection": ("CWE-94", "code injection eval"),
    "Cross-site scripting (XSS)": ("CWE-79", "cross-site scripting output encoding DOM"),
    "Path traversal": ("CWE-22", "path traversal file path"),
    "Unrestricted file upload": ("CWE-434", "file upload dangerous type"),
    "Deserialization of untrusted data": ("CWE-502", "insecure deserialization"),
    "Server-side request forgery (SSRF)": ("CWE-918", "server side request forgery URL fetch"),
    "XML external entity (XXE)": ("CWE-611", "XML external entity parser"),
    "Missing authorization / IDOR": ("CWE-639", "authorization bypass user-controlled key object owner"),
    "Missing authentication": ("CWE-306", "missing authentication critical function"),
    "Improper verification of cryptographic signature / JWT": ("CWE-347", "JSON web token signature algorithm verification"),
    "Insufficiently random values / predictable token": ("CWE-330", "insufficient randomness secure random token"),
    "Weak password hashing": ("CWE-916", "password storage hashing"),
    "Broken or weak cryptography": ("CWE-327", "broken cryptographic algorithm"),
    "Hard-coded credentials or secrets": ("CWE-798", "hard-coded credentials secrets management"),
    "Race condition": ("CWE-362", "race condition concurrent execution shared resource"),
    "Buffer overflow": ("CWE-120", "buffer copy without checking size of input out-of-bounds write"),
    "Out-of-bounds read": ("CWE-125", "out-of-bounds read"),
    "Integer overflow": ("CWE-190", "integer overflow wraparound allocation size"),
    "Use after free": ("CWE-416", "use after free"),
    "NULL pointer dereference": ("CWE-476", "NULL pointer dereference"),
    "Open redirect": ("CWE-601", "open redirect untrusted URL"),
    "Cross-site request forgery (CSRF)": ("CWE-352", "cross-site request forgery token"),
    "Sensitive information exposure": ("CWE-200", "exposure of sensitive information"),
    "No vulnerability": ("", ""),
}

# Step 1 tool: dangerous-sink rules in the style of Bandit / Semgrep community rules.
# (class, regex). A hit only makes the class a *candidate*; the LLM decides.
# SAFE_CHECKS below drop a hit when the sink is used in the safe form OWASP recommends
# (the equivalent of Semgrep's pattern-not), to reduce false alarms on secure code.
_I = re.I
SINKS: list[tuple[str, re.Pattern]] = [
    ("SQL injection", re.compile(r"\b(execute|executemany|query|raw|prepare|exec_query|executeQuery|executeUpdate|createQuery)\s*\(\s*(f[\"']|[^)]*(\+\s*\w|%\s*[(\w]|\.format\(|\$\{|\{\w+\}))", _I)),
    ("SQL injection", re.compile(r"[\"'](SELECT|INSERT|UPDATE|DELETE)\b[^\"']*[\"']\s*(\+|\.|%)", _I)),
    ("SQL injection", re.compile(r"\b(Sprintf|format)\s*\(\s*[\"'`](SELECT|INSERT|UPDATE|DELETE)\b", _I)),
    ("OS command injection", re.compile(r"\b(os\.system|os\.popen|subprocess\.\w+\([^)]*shell\s*=\s*True|execSync\s*\(\s*[^)]*(\$\{|\+)|exec\s*\(\s*[`\"'][^`\"']*(\$\{|\")|exec\s*\(\s*\w+\s*\+|spawn\s*\([^)]*shell\s*:\s*true|Runtime\.getRuntime\(\)\.exec|shell_exec|passthru|proc_open|popen\s*\(|\bsystem\s*\()", _I)),
    ("Code injection", re.compile(r"\b(eval|new\s+Function|exec)\s*\(\s*(?![`\"'][^`\"']*\$\{)[^)\"'`]*(request|req\.|input|param|data|body|args|user)", _I)),
    ("Cross-site scripting (XSS)", re.compile(r"\.(innerHTML|outerHTML)\s*[+]?=(?!\s*([\"'])[^\"'$`]*\2\s*;?\s*$)(?!\s*`[^`$]*`\s*;?\s*$)|document\.write\s*\(|insertAdjacentHTML|dangerouslySetInnerHTML|render_template_string|\|\s*safe\b|Markup\s*\(|v-html|echo\s+\$_(GET|POST|REQUEST)", _I | re.M)),
    ("Cross-site scripting (XSS)", re.compile(r"\b(res\.send|res\.write|response\.write|HttpResponse|make_response|echo|print)\s*\(?\s*(f[\"']|`)?[^;\n]*<\w+[^;\n]*(\$\{|\{\w+\}|\+\s*\w|\.\s*\$\w)", _I)),
    ("Path traversal", re.compile(r"\b(send_file|sendFile|send_from_directory|os\.path\.join|open|fopen|file_get_contents|readFile|readFileSync|createReadStream|unlink|include|require_once|Paths\.get|new\s+File)\s*\(", _I)),
    ("Unrestricted file upload", re.compile(r"\.(save|mv|move_uploaded_file)\s*\(|move_uploaded_file\s*\(|originalname|\.filename\b", _I)),
    ("Deserialization of untrusted data", re.compile(r"\b(pickle\.loads?|cPickle|yaml\.load\s*\((?![^)]*SafeLoader)|yaml\.unsafe_load|marshal\.loads|jsonpickle\.decode|ObjectInputStream|readObject\s*\(|unserialize\s*\(|BinaryFormatter|XMLDecoder|node-serialize)", _I)),
    ("Server-side request forgery (SSRF)", re.compile(r"\b(requests\.(get|post|put|head|request)|urllib\.request\.urlopen|urlopen|httpx\.(get|post)|axios\.(get|post)|got\s*\(|node-fetch|curl_exec|curl_init|HttpClient|RestTemplate|WebClient|new\s+URL\s*\()", _I)),
    ("XML external entity (XXE)", re.compile(r"\b(DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|SAXReader|SAXBuilder|TransformerFactory|XmlDocument|XmlReader|etree\.(parse|fromstring|XMLParser)|simplexml_load_(string|file)|DOMDocument|libxml_disable_entity_loader|xml\.dom\.minidom)", _I)),
    ("Missing authorization / IDOR", re.compile(r"req\.params\.\w*id\b|request\.(view_args|match_info)|@PathVariable|<int:\w*id>|/:\w*id\b|\{\w*id\}|\$_GET\[[\"']\w*id[\"']\]|args\.get\([\"']\w*id[\"']", _I)),
    ("Improper verification of cryptographic signature / JWT", re.compile(r"\bjwt\.|get_unverified_header|verify_signature|verify\s*=\s*False|JWT\.decode|jsonwebtoken|alg[\"']?\s*[:=]|algorithms\s*=", _I)),
    ("Insufficiently random values / predictable token", re.compile(r"\b(random\.(random|randint|choice|getrandbits)|Math\.random|mt_rand|rand\s*\(|uniqid|new\s+Random\s*\(|srand)\b|\b(md5|sha1)\s*\([^)]*time\s*\(", _I)),
    ("Weak password hashing", re.compile(r"\b(md5|sha1|sha256|hashlib\.\w+)\s*\([^)]*pass", _I)),
    ("Broken or weak cryptography", re.compile(r"\b(DES|RC4|ECB|MD5|SHA1)\b|AES\.MODE_ECB|Cipher\.getInstance\([\"'](DES|AES)[\"']", re.M)),
    ("Hard-coded credentials or secrets", re.compile(r"\b(password|passwd|secret|api_?key|token|private_key)\s*[:=]\s*[\"'][^\"']{6,}[\"']", _I)),
    ("Buffer overflow", re.compile(r"\b(memcpy|memmove|strcpy|strncpy|strcat|sprintf|vsprintf|gets|scanf)\s*\(", 0)),
    # lengths kept in *signed* narrow types can go negative and pass "len > MAX" checks
    ("Integer overflow", re.compile(r"\b(malloc|alloca|realloc)\s*\([^;]*\*|new\s+\w+\s*\[[^\]]*\*|\b(int(8|16)_t|short|signed\s+char)\s+\w*(len|size|count)\w*\s*=", 0)),
    # size computed with a multiplication in a 32-bit/int variable and then passed to an allocator (CWE-680)
    ("Integer overflow", re.compile(r"\b(?:u?int(?:16|32)_t|int|unsigned(?:\s+int)?|short)\s+(\w+)\s*=[^;]*\w\s*\*\s*[\w(][^;]*;[\s\S]*?\b(?:malloc|alloca|realloc)\s*\(\s*\1\s*\)", 0)),
    ("Out-of-bounds read", re.compile(r"\b(int(8|16|32)_t|short|int)\s+\w*(len|size|count|idx|index)\w*\s*=\s*\(?\s*(int\w*\)\s*)?\(?\s*\w+\s*\[", 0)),
    ("Open redirect", re.compile(r"\bredirect\s*\(\s*(request|req)\.|res\.redirect\s*\(\s*req\.|header\s*\(\s*[\"']Location:\s*[\"']?\s*\.\s*\$_|sendRedirect\s*\(\s*request", _I)),
    ("Race condition", re.compile(r"\b(balance|stock|quantity|inventory|credits?|points|seats)\b\s*(\+|-)=", _I)),
]

CODE_HINT = re.compile(
    r"```|^\s*(def |class |import |from \S+ import|#include|public |private |function |const |let |var |"
    r"func |package |using |<\?php|\$\w+\s*=)|[;{}]\s*$",
    re.M,
)


def looks_like_code(text: str) -> bool:
    return "```" in text or len(CODE_HINT.findall(text)) >= 3


# ---- safe-pattern checks (pattern-not) -------------------------------------------------------

_SERVER_SIDE = re.compile(r"^(current_user|g|req\.user|request\.user|self|session|req\.session|this)\b")
_KEYWORDS = {"and", "or", "not", "in", "is", "if", "else", "None", "True", "False", "null", "true", "false",
             "self", "this", "return", "const", "let", "var", "new"}


def _name_is_safe(name: str, code: str, depth: int = 0) -> bool:
    """True if `name` cannot carry attacker-controlled text: a constant, a server-side attribute,
    an allowlist lookup, a choice between literals, a number, a random value, or a value that is
    checked against an allowlist / sanitised before use."""
    name = name.strip()
    if not name or re.fullmatch(r"[\d.]+", name) or re.fullmatch(r"[A-Z][A-Z0-9_]*", name):
        return True
    if _SERVER_SIDE.match(name) or re.match(r"(secrets|uuid|os\.urandom|crypto\.random)", name):
        return True
    base = re.escape(name.split("(")[0].split("[")[0])
    if re.search(rf"\b{base}\s+not\s+in\s+[A-Z_][A-Z0-9_]*|in_array\(\s*\${base}\s*,", code):  # allowlist check
        return True
    m = re.search(rf"(?m)^\s*(?:const\s+|let\s+|var\s+|\w+\s+)?{base}\s*:?=\s*(.+)$", code)
    if not m:
        return False
    rhs = m.group(1).strip().rstrip(";")
    if re.match(r"[A-Z][A-Z0-9_]*\s*(\.get\s*\(|\[)", rhs):                      # allowlist lookup
        return True
    if re.fullmatch(r"([\"'][^\"']*[\"'])\s+if\s+.+\s+else\s+([\"'][^\"']*[\"'])", rhs):  # literal choice
        return True
    if re.fullmatch(r".+\?\s*[\"'][^\"']*[\"']\s*:\s*[\"'][^\"']*[\"']", rhs):     # JS ternary of literals
        return True
    if re.match(r"(int|float|Number|parseInt)\s*\(|.*type\s*=\s*int\b", rhs):
        return True
    if re.match(r"(secrets\.|uuid\.|os\.urandom|crypto\.random|secure_filename\s*\(|os\.path\.basename\s*\()", rhs):
        return True
    if depth < 2 and re.match(r"f[\"']", rhs):  # f-string built only from safe parts
        parts = re.findall(r"\{([^{}]+)\}", rhs)
        return bool(parts) and all(_name_is_safe(p, code, depth + 1) for p in parts)
    if depth < 2 and re.fullmatch(r"[\"'][^\"']*[\"']", rhs):
        return True
    return False


def _interpolated_names(snippet: str) -> list[str]:
    names = re.findall(r"\{([A-Za-z_][\w.]*)\}", snippet)              # f-string / .format fields
    names += re.findall(r"\$\{\s*([A-Za-z_][\w.]*)\s*\}", snippet)     # JS template literals
    names += re.findall(r"[\"'`]\s*\+\s*([A-Za-z_][\w.]*)", snippet)   # "..." + name
    names += re.findall(r"([A-Za-z_][\w.]*)\s*\+\s*[\"'`]", snippet)   # name + "..."
    names += re.findall(r"%\s*\(?\s*([A-Za-z_][\w.]*)", snippet)       # "..." % name
    names += re.findall(r"\.format\(\s*(?:\w+\s*=\s*)?([A-Za-z_][\w.]*)", snippet)
    names += re.findall(r"Sprintf\([^,]+,\s*([A-Za-z_][\w.]*)", snippet)
    return [n for n in dict.fromkeys(names) if n.split(".")[0] not in _KEYWORDS]


def _safe_sql(snippet: str, code: str) -> str | None:
    names = _interpolated_names(snippet)
    if names and all(_name_is_safe(n, code) for n in names):
        return "values are bound as parameters; the interpolated parts come from constants or an allowlist"
    return None


def _safe_path(snippet: str, code: str) -> str | None:
    if re.search(r"send_from_directory|safe_join", snippet):
        return "send_from_directory/safe_join keeps the path inside the base directory"
    if re.search(r"\b(open|fopen|readFile\w*|file_get_contents)\s*\(\s*[\"'][^\"']*[\"']\s*[,)]", snippet):
        return "the file path is a constant"
    m = re.search(r"\(([^()]*(?:\([^()]*\)[^()]*)*)\)", snippet)
    args = [a.strip() for a in m.group(1).split(",")] if m else []
    if args and all(_name_is_safe(a, code) or re.fullmatch(r"[\"'][^\"']*[\"']", a) for a in args):
        return "all path parts are constants or server-generated names"
    return None


def _safe_upload(snippet: str, code: str) -> str | None:
    allow = re.search(r"\bnot\s+in\s+[A-Z_][A-Z0-9_]*|in_array\(|ALLOWED|allowed_extensions", code)
    named = re.search(r"secrets\.token|uuid|secure_filename|randomUUID|crypto\.random", code)
    if allow and named:
        return "file type is checked against an allowlist and the stored name is server-generated"
    return None


def _safe_copy(snippet: str, code: str) -> str | None:
    m = re.search(r"\b(memcpy|memmove|strncpy)\s*\(([^;]*)\)\s*;", snippet)
    if not m:
        return None  # strcpy, strcat, sprintf, gets ... are never treated as safe
    size = m.group(2).split(",")[-1].strip()
    if re.fullmatch(r"sizeof\s*\(?[^()]*\)?|\d+", size):
        return "the copy size is a compile-time constant"
    var = re.match(r"\(?\s*(\w+)", size)
    if var:
        v = re.escape(var.group(1))
        unsigned = re.search(rf"\b(size_t|uint\d+_t|unsigned\s+\w*)\s+{v}\b", code)
        cond = r"((?:[^()]|\([^()]*\))*)"  # condition with one level of nested parentheses, e.g. sizeof(float)
        checks = [c for c in re.findall(rf"if\s*\({cond}\)\s*return", code)
                  if re.search(rf"\b{v}\b", c) and re.search(r"[<>]", c)]
        if unsigned and len(checks) >= 2:
            return "the length is unsigned and checked against both the destination and the input size"
    return None


def _safe_url(snippet: str, code: str) -> str | None:
    m = re.search(r"\(\s*([^,)]+)", snippet)
    arg = m.group(1).strip() if m else ""
    if re.fullmatch(r"[\"'][^\"'{}$]*[\"']", arg) or (arg and _name_is_safe(arg, code)):
        return "the URL is a constant"
    return None


def _safe_template(snippet: str, code: str) -> str | None:
    if re.search(r"render_template_string\s*\(\s*([A-Z_][A-Z0-9_]*|[\"'][^\"']*[\"'])\s*[,)]", snippet):
        return "the template source is constant; user values are passed as context variables"
    return None


SAFE_CHECKS = {
    "SQL injection": _safe_sql,
    "Path traversal": _safe_path,
    "Unrestricted file upload": _safe_upload,
    "Buffer overflow": _safe_copy,
    "Server-side request forgery (SSRF)": _safe_url,
    "Cross-site scripting (XSS)": _safe_template,
}


# Recognised safe APIs (the defences OWASP recommends). They never create a candidate; they only tell
# the model which protection is in place when no unsafe sink of that class was found.
SAFE_APIS: list[tuple[str, re.Pattern, str]] = [
    ("SQL injection", re.compile(r"prepareStatement\s*\(|PreparedStatement|setString\s*\(|\.execute\s*\(\s*[\"'][^\"']*(\?|%s|:\w+)[^\"']*[\"']\s*,|\$\d\b[^\n]*,\s*\[", _I),
     "queries use bound parameters"),
    ("OS command injection", re.compile(r"subprocess\.\w+\s*\(\s*\[|execFile\s*\(|spawn\s*\(\s*[\"'][^\"']+[\"']\s*,\s*\[|ProcessBuilder\s*\(\s*(List|Arrays|new\s+String\s*\[)", _I),
     "commands run without a shell, with arguments passed as a list"),
    ("Cross-site scripting (XSS)", re.compile(r"\.(textContent|innerText)\s*=|createTextNode\s*\(|htmlspecialchars\s*\(|html\.escape\s*\(|escapeHtml\s*\(", _I),
     "user text is written as text, not HTML"),
    ("Path traversal", re.compile(r"send_from_directory|secure_filename|safe_join|os\.path\.basename|realpath\s*\(", _I),
     "file names are reduced to a safe base name or served from a fixed directory"),
]


def scan(code: str, limit: int = 4) -> tuple[list[tuple[str, str]], dict[str, str]]:
    """Static scan. Returns (candidates, safe):
    candidates: up to `limit` (class, line) with at least one unsafe hit, in order of appearance;
    safe: class -> reason, for classes whose every hit matched a safe pattern."""
    lines = code.splitlines()
    first_unsafe: dict[str, tuple[int, str]] = {}
    safe: dict[str, str] = {}
    for cls, rx in SINKS:
        for m in rx.finditer(code):
            i = code[: m.start()].count("\n")
            snippet = code[m.start(): m.start() + 400]
            check = SAFE_CHECKS.get(cls)
            reason = check(snippet, code) if check else None
            if reason:
                safe.setdefault(cls, reason)
                continue
            if cls not in first_unsafe or i < first_unsafe[cls][0]:
                first_unsafe[cls] = (i, lines[i].strip()[:160] if i < len(lines) else "")
            break
    for cls, rx, reason in SAFE_APIS:
        if cls not in first_unsafe and rx.search(code):
            safe.setdefault(cls, reason)
    for cls in first_unsafe:
        safe.pop(cls, None)
    ordered = sorted(first_unsafe.items(), key=lambda kv: kv[1][0])
    return [(cls, line) for cls, (_, line) in ordered][:limit], safe


def _norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", s.lower()).strip()


def match_class(answer: str, allowed: list[str]) -> str | None:
    """Map the model's CLASS line to one of the allowed class names (exact, then keyword overlap)."""
    m = re.search(r"CLASS\s*:\s*(.+)", answer, re.I)
    raw = _norm(m.group(1) if m else (answer.splitlines()[0] if answer.strip() else ""))
    if not raw:
        return None
    for name in allowed:
        if _norm(name) == raw or _norm(name) in raw:
            return name
    m = re.match(r"(\d+)\b", raw)
    if m and 1 <= int(m.group(1)) <= len(allowed):
        return allowed[int(m.group(1)) - 1]
    stop = {"of", "or", "data", "values", "the", "a", "untrusted", "missing", "vulnerability"}
    best, best_score = None, 0
    words = set(raw.split()) - stop
    for name in allowed:
        score = len(words & (set(_norm(name).split()) - stop))
        if score > best_score:
            best, best_score = name, score
    if best:
        return best
    whole = _norm(answer)  # the class may be named elsewhere in the answer
    hits = [(whole.find(_norm(n)), n) for n in allowed if n != "No vulnerability" and _norm(n) in whole]
    if not hits:  # also accept the short form in brackets, e.g. "XXE", "SSRF", "IDOR"
        for n in allowed:
            short = re.findall(r"\(([A-Za-z]+)\)|/ ([A-Z]{3,})", n)
            for a, b in short:
                tok = (a or b).lower()
                if re.search(rf"\b{tok}\b", whole):
                    hits.append((whole.find(tok), n))
    return min(hits)[1] if hits else None


def build_prompt(candidates: list[tuple[str, str]]) -> tuple[str, list[str]]:
    if candidates:
        allowed = [c for c, _ in candidates] + ["No vulnerability"]
        cand = "\n".join(f"{i}. {c} - line: {line}" for i, (c, line) in enumerate(candidates, 1))
        system = (
            "You are a security code auditor. A static scanner flagged these candidate issues in the user's code:\n"
            f"{cand}\n{len(candidates) + 1}. No vulnerability\n\n"
            "For each candidate, check whether an attacker-controlled value (request parameter, body, header, cookie, "
            "URL, uploaded file, network or file bytes, token) reaches that line without proper validation, bounds "
            "check or ownership check. Scanners flag safe code too: a candidate that is already handled safely is "
            "not a vulnerability.\n\n"
            "Answer in exactly two lines and nothing else:\n"
            "CLASS: <the one class name from the list that is a real vulnerability, or No vulnerability>\n"
            "LINE: <the vulnerable code line, or ->"
        )
    else:
        allowed = list(CLASSES)
        system = (
            "You are a security code auditor. Decide which vulnerability class best describes the most serious "
            "security problem in the user's code. Find every attacker-controlled value and follow it to where it "
            "is used.\n\nClasses:\n" + "\n".join(f"- {n}" for n in allowed) + "\n\n"
            "Answer in exactly two lines and nothing else:\n"
            "CLASS: <one class name copied from the list>\n"
            "LINE: <the vulnerable code line, or - if there is no vulnerability>"
        )
    return system, allowed


class Filter:
    class Valves(BaseModel):
        enabled: bool = Field(default=True, description="Run the pre-check for messages that contain code.")
        model: str = Field(default="llama3.2:3b", description="Ollama model used for the pre-check.")
        ollama_url: str = Field(default="", description="Ollama URL; empty = the first Ollama connection of Open WebUI.")
        cpu_only: bool = Field(default=True, description="Send num_gpu=0 to Ollama (CPU-only).")
        timeout_s: int = Field(default=300, description="Timeout of the LLM call in seconds.")

    def __init__(self):
        self.valves = self.Valves()

    async def _ollama_url(self, request) -> str:
        """Valve, else Open WebUI's first Ollama connection (works across 0.6-0.13), else $OLLAMA_BASE_URL."""
        if self.valves.ollama_url:
            return self.valves.ollama_url.rstrip("/")
        try:  # Open WebUI >= 0.13: settings live in the Config table
            from open_webui.models.config import Config
            urls = await Config.get("ollama.base_urls")
            if urls:
                return urls[0].rstrip("/")
        except Exception:
            pass
        try:  # older Open WebUI: app.state.config
            return request.app.state.config.OLLAMA_BASE_URLS[0].rstrip("/")
        except Exception:
            pass
        return os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434").rstrip("/")

    async def _triage(self, request, message: str) -> dict | None:
        candidates, safe = scan(message)
        if not candidates and safe:  # every dangerous call uses a safe pattern: no LLM call needed
            return {"class": "No vulnerability", "cwe": "", "terms": "", "line": "",
                    "candidates": [], "safe": safe, "raw": "(scanner: safe patterns only)"}
        system, allowed = build_prompt(candidates)
        options = {"temperature": 0, "seed": 42, "num_ctx": 4096, "num_predict": 120}
        if self.valves.cpu_only:
            options["num_gpu"] = 0
        payload = {"model": self.valves.model, "stream": False, "options": options,
                   "messages": [{"role": "system", "content": system}, {"role": "user", "content": message}]}
        async with httpx.AsyncClient(timeout=self.valves.timeout_s) as client:
            r = await client.post(f"{await self._ollama_url(request)}/api/chat", json=payload)
            r.raise_for_status()
        answer = r.json()["message"]["content"]
        name = match_class(answer, allowed)
        if name is None:
            return None
        m = re.search(r"LINE\s*:\s*(.+)", answer, re.I)
        line = m.group(1).strip().strip("`")[:160] if m else ""
        if line in ("-", "") and name != "No vulnerability":
            line = dict(candidates).get(name, "")
        cwe, terms = CLASSES[name]
        return {"class": name, "cwe": cwe, "terms": terms, "line": "" if line == "-" else line,
                "candidates": candidates, "safe": safe, "raw": answer}

    async def inlet(self, body: dict, __event_emitter__=None, __request__=None) -> dict:
        if not self.valves.enabled:
            return body
        messages = body.get("messages") or []
        if not messages or messages[-1].get("role") != "user" or not isinstance(messages[-1].get("content"), str):
            return body
        question = messages[-1]["content"]
        if not looks_like_code(question):
            log.info("security_triage: no code in message, skipped")
            return body

        async def status(text: str, done: bool) -> None:
            if __event_emitter__:
                await __event_emitter__({"type": "status", "data": {"description": text, "done": done}})

        await status("Pre-check: scanning the code and asking the model which finding is real...", False)
        try:
            t = await self._triage(__request__, question)
        except Exception as e:  # best-effort: never block the answer
            log.warning("security_triage: pre-check failed: %r", e)
            await status(f"Pre-check skipped ({type(e).__name__}).", True)
            return body
        log.info("security_triage: class=%s candidates=%s", t and t["class"], t and [c for c, _ in t["candidates"]])
        if t is None:
            await status("Pre-check gave no usable result.", True)
            return body

        # The first line steers retrieval (Open WebUI searches with the whole message and the reranker
        # reads its beginning), so it carries only the class, CWE and search terms; code lines come after.
        cand = dict(t["candidates"])
        if t["cwe"]:
            main, line, note = t["class"], t["line"], "confirmed by the model"
        elif t["candidates"]:  # model said "no vulnerability": keep the scanner's first finding for retrieval
            main, line, note = t["candidates"][0][0], t["candidates"][0][1], "flagged by the scanner, not confirmed"
        else:
            main = None
        if main:
            cwe, terms = CLASSES[main]
            pre = f"Suspected vulnerability: {main} ({cwe}). Search terms: {terms}.\n"
            pre += f"Status: {note}." + (f" Line: `{line}`" if line else "")
            others = [f"{c} ({CLASSES[c][0]}) at `{l}`" for c, l in cand.items() if c != main]
            if others:
                pre += "\nOther lines flagged by the static scanner (unconfirmed): " + "; ".join(others) + "."
            await status(f"Pre-check: suspected {main} ({cwe}); searching the knowledge base...", True)
        elif t["safe"]:
            first = next(iter(t["safe"]))
            reasons = "; ".join(f"{c}: {r}" for c, r in t["safe"].items())
            pre = (f"Suspected vulnerability: none. Search terms: {CLASSES[first][1]}.\n"
                   f"The static scanner found security-relevant calls, but they use the recommended safe patterns "
                   f"({reasons}). Unless you can quote a line that is actually unsafe, answer with "
                   f"\"- Vulnerability: None found\" and \"- Why it is safe: ...\".")
            await status("Pre-check: only safe patterns found; searching the knowledge base...", True)
        else:
            pre = "Suspected vulnerability: none found by the automatic pre-check."
            await status("Pre-check: no vulnerability found; searching the knowledge base...", True)

        messages[-1]["content"] = (
            "[Automatic pre-check, may be wrong; verify it against the code]\n" + pre
            + "\n[End of pre-check]\n\n" + question
        )
        return body
