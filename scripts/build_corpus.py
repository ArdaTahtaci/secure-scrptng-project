#!/usr/bin/env python3
"""Build the Secure Coding Assistant RAG corpus (docs/PROJECT_PLAN.md §5).

Downloads pinned upstream sources into corpus/raw/ (cached), then deterministically converts
them to Markdown in corpus/processed/ and writes corpus/MANIFEST.csv, NOTICE.md, stats.json.

    python scripts/build_corpus.py            # download missing raw files, then build
    python scripts/build_corpus.py --refresh  # re-download all raw files
    python scripts/build_corpus.py --offline  # build from corpus/raw/ only (no network)
"""
from __future__ import annotations

import argparse, csv, hashlib, io, json, re, shutil, sys, unicodedata, urllib.request, zipfile
from datetime import datetime, timezone
from pathlib import Path

from defusedxml import ElementTree as ET  # safe XML parsing (no XXE / entity expansion)

ROOT = Path(__file__).resolve().parent.parent
CORPUS = ROOT / "corpus"
RAW, OUT = CORPUS / "raw", CORPUS / "processed"
TIMEOUT, MAX_BYTES = 60, 200_000_000

# ---- Pinned versions ---------------------------------------------------------------------------
CS_REF = "f9bd7a92563e79f8e2e5c5da727ca0929fe4cd89"   # OWASP/CheatSheetSeries master @ 2026-11-29
CWE_VERSION = "5.0"                                    # cwec_v5.0.xml.zip, catalog date 2026-10-28
ASVS_TAG = "v5.0.0_release"                            # OWASP/ASVS release tag (commit 5cf9b032)
CVE_REF = "0d26c771e79364b506ecad7cd206944144783a49"  # CVEProject/cvelistV5 main @ 2026-11-29

CHEATSHEETS = [
    "SQL_Injection_Prevention", "Query_Parameterization", "Injection_Prevention",
    "OS_Command_Injection_Defense", "Cross_Site_Scripting_Prevention", "DOM_based_XSS_Prevention",
    "Input_Validation", "File_Upload", "Deserialization", "XML_External_Entity_Prevention",
    "Server_Side_Request_Forgery_Prevention", "Cross-Site_Request_Forgery_Prevention",
    "Authentication", "Password_Storage", "Session_Management", "Authorization",
    "Insecure_Direct_Object_Reference_Prevention", "Cryptographic_Storage", "Secrets_Management",
    "Logging", "Error_Handling", "REST_Security",
    "JSON_Web_Token",  # upstream renamed JSON_Web_Token_for_Java_Cheat_Sheet.md to this
    "Content_Security_Policy", "HTTP_Headers", "LLM_Prompt_Injection_Prevention",
]
# 2025 CWE Top 25 (published Dec 2025, latest list as of 2026-11), rank order, from
# https://cwe.mitre.org/top25/archive/2025/2025_cwe_top25.html
CWE_TOP25_2025 = [79, 89, 352, 862, 787, 22, 416, 125, 78, 94, 120, 434, 476, 121, 502,
                  122, 863, 20, 284, 200, 306, 918, 77, 639, 770]
CWE_EXTRA = [327, 328, 916, 611, 209, 532, 601, 614, 1004]
CWE_IDS = list(dict.fromkeys(CWE_TOP25_2025 + CWE_EXTRA))
CWE_TO_CS = {  # hand-made CWE -> cheat sheets in this corpus (adds a cross-reference line)
    79: ["Cross_Site_Scripting_Prevention", "DOM_based_XSS_Prevention", "Content_Security_Policy"],
    89: ["SQL_Injection_Prevention", "Query_Parameterization"], 77: ["OS_Command_Injection_Defense"],
    78: ["OS_Command_Injection_Defense"], 94: ["Injection_Prevention"], 20: ["Input_Validation"],
    352: ["Cross-Site_Request_Forgery_Prevention"], 862: ["Authorization"], 863: ["Authorization"],
    284: ["Authorization"], 639: ["Insecure_Direct_Object_Reference_Prevention", "Authorization"],
    434: ["File_Upload"], 502: ["Deserialization"], 918: ["Server_Side_Request_Forgery_Prevention"],
    611: ["XML_External_Entity_Prevention"], 306: ["Authentication"], 916: ["Password_Storage"],
    327: ["Cryptographic_Storage"], 328: ["Cryptographic_Storage", "Password_Storage"],
    209: ["Error_Handling"], 532: ["Logging"], 614: ["Session_Management"],
    1004: ["Session_Management"], 22: ["Input_Validation", "File_Upload"],
}
# Primary CWE of focused cheat sheets, shown in every breadcrumb so retrieved chunks carry the label.
# Broad sheets (Authentication, Input Validation, REST, ...) get none on purpose.
CS_CWE = {
    "SQL_Injection_Prevention": "CWE-89", "Query_Parameterization": "CWE-89",
    "OS_Command_Injection_Defense": "CWE-78", "Cross_Site_Scripting_Prevention": "CWE-79",
    "DOM_based_XSS_Prevention": "CWE-79", "Cross-Site_Request_Forgery_Prevention": "CWE-352",
    "Insecure_Direct_Object_Reference_Prevention": "CWE-639", "File_Upload": "CWE-434",
    "Deserialization": "CWE-502", "XML_External_Entity_Prevention": "CWE-611",
    "Server_Side_Request_Forgery_Prevention": "CWE-918", "Password_Storage": "CWE-916",  # nosec B105 - dict key, not a password
    "Cryptographic_Storage": "CWE-327", "Error_Handling": "CWE-209",
}
# Project-authored code patterns per CWE (not MITRE text); helps code-only queries retrieve the CWE.
PATTERNS_FILE = ROOT / "corpus" / "curated" / "code_patterns.json"
PATTERNS = json.loads(PATTERNS_FILE.read_text(encoding="utf-8")) if PATTERNS_FILE.exists() else {}
CWE_EXAMPLES = True  # False was tried (v3): worse CWE labels on the dev set
REANCHOR_EVERY = 900  # repeat the breadcrumb about every N chars, so split chunks keep their label
# Code-level chapters only. Skipped: V10 OAuth and OIDC, V12 Secure Communication,
# V13 Configuration, V17 WebRTC.
ASVS_CHAPTERS = [
    "Encoding and Sanitization", "Validation and Business Logic", "Web Frontend Security",
    "API and Web Service", "File Handling", "Authentication", "Session Management", "Authorization",
    "Self-contained Tokens", "Cryptography", "Data Protection", "Secure Coding and Architecture",
    "Security Logging and Error Handling",
]
CVES = ["CVE-2021-44228", "CVE-2014-6271", "CVE-2017-5638", "CVE-2014-0160", "CVE-2022-22965",
        "CVE-2021-41773", "CVE-2023-34362", "CVE-2021-26855", "CVE-2017-9805", "CVE-2023-4966",
        "CVE-2024-3094", "CVE-2021-3156", "CVE-2019-0708", "CVE-2020-1472", "CVE-2023-44487"]

LIC_OWASP = "CC BY-SA 4.0 (https://creativecommons.org/licenses/by-sa/4.0/)"
LIC_CWE = ("CWE © The MITRE Corporation, used under the CWE Terms of Use "
           "(https://cwe.mitre.org/about/termsofuse.html)")
LIC_CVE = "CVE® Program Terms of Use (https://www.cve.org/Legal/TermsOfUse)"


# ---- Fetching with a raw cache ---------------------------------------------------------------
class Fetcher:
    """Downloads into corpus/raw/<rel>; remembers url + retrieval time in fetch_meta.json."""

    def __init__(self, offline: bool, refresh: bool):
        self.offline, self.refresh = offline, refresh
        self.meta_path = RAW / "fetch_meta.json"
        self.meta = json.loads(self.meta_path.read_text()) if self.meta_path.exists() else {}

    def get(self, rel: str, url: str) -> bytes:
        path = RAW / rel
        if path.exists() and not self.refresh and self.meta.get(rel, {}).get("url") == url:
            return path.read_bytes()
        if self.offline:
            sys.exit(f"--offline: missing or stale cached file {path} (url {url})")
        if not url.startswith("https://"):
            raise ValueError(f"refusing non-https URL: {url}")
        req = urllib.request.Request(url, headers={"User-Agent": "secure-coding-corpus-builder/1.0"})
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:  # nosec B310 - https enforced above, with timeout
            data = resp.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            raise ValueError(f"download too large: {url}")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.meta[rel] = {"url": url, "retrieved_utc": now}
        self.meta_path.write_text(json.dumps(self.meta, indent=1, sort_keys=True) + "\n")
        print(f"  downloaded {rel} ({len(data)} bytes)")
        return data


# ---- Text helpers ------------------------------------------------------------------------------
def safe_name(s: str, maxlen: int = 60) -> str:
    s = unicodedata.normalize("NFKD", s).encode("ascii", "ignore").decode()
    return re.sub(r"[^A-Za-z0-9]+", "_", s).strip("_")[:maxlen].rstrip("_") or "untitled"


def norm_ws(s: str | None) -> str:
    return re.sub(r"\s+", " ", s or "")


def header(title, source, url, version, lic) -> str:
    return f"# {title}\nSource: {source}\nURL: {url}\nVersion: {version}\nLicense: {lic}\n\n"


def finalize(text: str) -> str:
    """NFC, strip trailing whitespace, drop near-empty sections, collapse blank lines."""
    lines = [ln.rstrip() for ln in unicodedata.normalize("NFC", text).replace("\r\n", "\n").split("\n")]
    sections, cur, fence = [], [], False
    for ln in lines:  # split at H2..H6 headings outside code fences
        if ln.lstrip().startswith(("```", "~~~")):
            fence = not fence
        if not fence and re.match(r"#{2,6} ", ln) and cur:
            sections.append(cur)
            cur = []
        cur.append(ln)
    sections.append(cur)
    level = lambda h: len(h) - len(h.lstrip("#"))
    kept = [sections[0]]
    for i, sec in enumerate(sections[1:], 1):
        body = "\n".join(l for l in sec[1:] if not l.startswith("[")).strip()  # ignore breadcrumb
        nxt = sections[i + 1][0] if i + 1 < len(sections) else ""
        if len(body) >= 40 or level(nxt) > level(sec[0]):  # keep parents of subsections
            kept.append(sec)
    return reanchor(re.sub(r"\n{3,}", "\n\n", "\n".join("\n".join(s) for s in kept)).strip()) + "\n"


def reanchor(text: str, every: int = REANCHOR_EVERY) -> str:
    """Repeat a section's breadcrumb at paragraph breaks about every `every` chars (outside code)."""
    out, crumb, since, fence, after_heading = [], None, 0, False, False
    lines = text.split("\n")
    for i, ln in enumerate(lines):
        nxt = lines[i + 1] if i + 1 < len(lines) else ""
        if ln.lstrip().startswith(("```", "~~~")):
            fence = not fence
        if not fence and re.match(r"#{1,6} ", ln):
            crumb, since, after_heading = None, 0, True
        elif after_heading and ln.startswith("[") and ln.endswith("]"):
            crumb, since, after_heading = ln, 0, False
        else:
            after_heading = False
            if (not fence and ln == "" and crumb and since >= every and nxt.strip()
                    and not re.match(r"#{1,6} ", nxt)):
                out += ["", crumb]
                since = 0
        out.append(ln)
        since += len(ln) + 1
    return "\n".join(out)


# ---- OWASP Cheat Sheets ------------------------------------------------------------------------
TAG_RE = re.compile(r"</?(?:a|abbr|b|br|center|code|details|div|em|font|h[1-6]|hr|i|img|kbd|li|ol|"
                    r"p|pre|small|span|strong|sub|summary|sup|table|tbody|td|th|thead|tr|u|ul)"
                    r"(?:\s[^<>]*)?/?>", re.I)


def clean_links(line: str) -> str:
    line = re.sub(r"!\[[^\]]*\]\([^)]*\)", "", line)                      # images
    return re.sub(r"\[([^\]]+)\]\((?!https?://)[^)\s]*\)", r"\1", line)  # relative/anchor links -> text


def clean_html(seg: str) -> str:  # only applied outside inline code spans
    return TAG_RE.sub("", re.sub(r"<br\s*/?>", " ", seg, flags=re.I))


def process_cheatsheet(md: str, url: str, ref: str, cwe: str | None = None) -> str:
    md = re.sub(r"\A---\n.*?\n---\n", "", md.replace("\r\n", "\n"), flags=re.S)  # front-matter
    out, fence, in_comment, in_toc, title, h2 = [], False, False, False, None, None
    for ln in md.split("\n"):
        if ln.lstrip().startswith(("```", "~~~")):
            fence = not fence
        if fence or ln.lstrip().startswith(("```", "~~~")):
            out.append(ln)  # never alter code fences
            continue
        if in_comment:
            if "-->" not in ln:
                continue
            in_comment, ln = False, ln.split("-->", 1)[1]
        ln = re.sub(r"<!--.*?-->", "", ln)
        if "<!--" in ln:
            ln, in_comment = ln.split("<!--", 1)[0], True
        m = re.match(r"(#{1,6})\s+(.*?)\s*#*\s*$", ln)
        if m:
            lvl, text = len(m.group(1)), clean_html(clean_links(m.group(2))).strip()
            in_toc = bool(re.fullmatch(r"(table of )?contents", text, re.I))
            if in_toc:
                continue
            if lvl == 1 and title is None:
                title = text
                continue
            name = re.sub(r"\s+Cheat Sheet$", "", title or "") + (f" ({cwe})" if cwe else "")
            if lvl == 2:
                h2 = text
            crumb = text if lvl == 2 or not h2 else f"{h2} › {text}"
            out += [f"{'#' * lvl} {text}", f"[OWASP Cheat Sheet: {name} › {crumb}]"]
            continue
        if in_toc or re.fullmatch(r"\s*\[\[?TOC\]?\]\s*", ln, re.I):
            continue
        parts = re.split(r"(`+[^`]*`+)", clean_links(ln))
        out.append("".join(p if p.startswith("`") else clean_html(p) for p in parts))
    return header(title or url.rsplit("/", 1)[-1], "OWASP Cheat Sheet Series", url,
                  f"CheatSheetSeries commit {ref}", LIC_OWASP) + "\n".join(out)


# ---- MITRE CWE ---------------------------------------------------------------------------------
NS = {"c": "http://cwe.mitre.org/cwe-8"}
LANG = {"C#": "csharp", "C++": "cpp", "Shell": "bash", "ASP.NET": "aspx", "Visual Basic": "vb",
        "Objective-C": "objectivec"}
local = lambda tag: tag.rsplit("}", 1)[-1]


def render_blocks(el) -> str:
    """Flatten CWE structured text (plain or XHTML) into Markdown paragraphs and lists."""
    blocks, buf = [], [norm_ws(el.text)]

    def flush():
        if "".join(buf).strip():
            blocks.append("".join(buf).strip())
        buf.clear()

    for ch in el:
        name = local(ch.tag)
        if name in ("p", "div"):
            flush()
            blocks.append(render_blocks(ch))
        elif name in ("ul", "ol"):
            flush()
            blocks.append("\n".join(f"{'-' if name == 'ul' else f'{i}.'} {render_blocks(li)}"
                                    for i, li in enumerate(ch, 1)))
        elif name == "table":
            flush()
            blocks.append("\n".join(" | ".join(norm_ws("".join(c.itertext())).strip() for c in tr)
                                    for tr in ch.iter() if local(tr.tag) == "tr"))
        elif name == "br":
            flush()
        else:
            buf.append(norm_ws("".join(ch.itertext())))
        buf.append(norm_ws(ch.tail))
    flush()
    return "\n\n".join(b for b in blocks if b.strip())


def render_code(el) -> str:
    """Example_Code XHTML -> plain code: <br/> = newline, div margin-left = one indent level."""
    lines, cur = [], [""]

    def newline():
        lines.append(cur[0])
        cur[0] = ""

    def write(text, ind):
        if not text or ("\n" in text and not text.strip()):
            return  # whitespace-only layout text from the XML source
        if not cur[0]:
            cur[0], text = "    " * ind, text.lstrip("\n")
        cur[0] += re.sub(r"[ \t]*\n\s*", "", text)

    def walk(e, ind):
        write(e.text, ind)
        for ch in e:
            n = local(ch.tag)
            if n == "br":
                newline()
            elif n in ("div", "p"):
                if cur[0].strip():
                    newline()
                walk(ch, ind + (1 if "margin-left" in (ch.get("style") or "") else 0))
                if cur[0].strip():
                    newline()
            else:
                walk(ch, ind)
            write(ch.tail, ind)

    walk(el, 0)
    newline()
    return re.sub(r"\n{3,}", "\n\n", "\n".join(l.rstrip().replace(" ", " ") for l in lines)).strip("\n")


def cwe_doc(w, names: dict, version: str) -> tuple[str, str]:
    cid, name = int(w.get("ID")), w.get("Name")
    # CWE 5.0 dropped "('SQL Injection')"-style suffixes from names; recover from Alternate_Terms
    terms = [(t.findtext("c:Term", "", NS), [r.text for r in t.findall("c:Role", NS)])
             for t in w.findall("c:Alternate_Terms/c:Alternate_Term", NS)]
    common = next((t for t, roles in terms if "Common-Name" in roles and len(name) > 45), None)
    m = re.search(r"\('([^']+)'\)", name)
    full = f"CWE-{cid}: {name}" + (f" ('{common}')" if common and not m else "")
    fname = f"CWE-{cid}_{safe_name((m.group(1) if m else common) or name, 80)}.md"
    meta = f"Abstraction: {w.get('Abstraction')}"
    if terms:
        meta += "\nAlso known as: " + ", ".join(t for t, _ in terms)
    parts = [header(full, "MITRE CWE", f"https://cwe.mitre.org/data/definitions/{cid}.html",
                    f"CWE {version}", LIC_CWE), meta]

    def section(title, body):
        if body.strip():
            parts.append(f"## {title}\n[{full} › {title}]\n\n{body.strip()}")

    def text(el, path):
        sub = el.find(path, NS)
        return render_blocks(sub) if sub is not None else ""

    section("Description", text(w, "c:Description"))
    pat = PATTERNS.get(f"CWE-{cid}")
    if pat:  # project-authored, labelled as such
        parts.append(f"## Vulnerable Code Patterns\n[{full} › Vulnerable Code Patterns]\n\n"
                     f"Typical vulnerable code for CWE-{cid} ({pat['name']}), curated by this project "
                     f"(not MITRE text):\n" + "\n".join(f"- {p}" for p in pat["patterns"]) +
                     f"\n\nFix for CWE-{cid}: {pat['fix']}" +
                     ("\nSee: " + ", ".join(s.replace("_", " ") for s in pat.get("cheatsheets", [])) + "."
                      if pat.get("cheatsheets") else ""))
    section("Extended Description", text(w, "c:Extended_Description"))
    cons = []
    for c in w.findall("c:Common_Consequences/c:Consequence", NS):
        scope = ", ".join(s.text for s in c.findall("c:Scope", NS))
        impact = ", ".join(s.text for s in c.findall("c:Impact", NS))
        note = text(c, "c:Note")
        cons.append(f"- Scope: {scope}; Impact: {impact}" + (f". {note}" if note else ""))
    section("Common Consequences", "\n".join(cons))
    mits = []
    for mt in w.findall("c:Potential_Mitigations/c:Mitigation", NS):
        phase = ", ".join(p.text for p in mt.findall("c:Phase", NS)) or "General"
        strat, eff = mt.findtext("c:Strategy", None, NS), mt.findtext("c:Effectiveness", None, NS)
        head = f"**Phase: {phase}**" + (f" (Strategy: {strat})" if strat else "")
        mits.append(f"{head}\n\n{text(mt, 'c:Description')}" + (f"\n\nEffectiveness: {eff}" if eff else ""))
    section("Potential Mitigations", "\n\n".join(mits))
    exs = []
    for n, dx in enumerate(w.findall("c:Demonstrative_Examples/c:Demonstrative_Example", NS), 1):
        chunk = [f"### Example {n}\n[{full} › Demonstrative Examples › Example {n}]"]
        for part in dx:
            if local(part.tag) in ("Intro_Text", "Body_Text"):
                chunk.append(render_blocks(part))
            elif local(part.tag) == "Example_Code":
                lang = part.get("Language") or ""
                label = f"*Example code ({part.get('Nature', 'Informative')}{', ' + lang if lang else ''}):*"
                fence = LANG.get(lang, lang.lower().replace(" ", ""))
                chunk.append(f"{label}\n\n```{fence}\n{render_code(part)}\n```")
        exs.append("\n\n".join(c for c in chunk if c))
    if CWE_EXAMPLES:
        section("Demonstrative Examples", "\n\n".join(exs))
    rel = []
    for r in w.findall("c:Related_Weaknesses/c:Related_Weakness", NS):
        line = f"- {r.get('Nature')} CWE-{r.get('CWE_ID')}: {names.get(r.get('CWE_ID'), '')}".rstrip(": ")
        if line not in rel:
            rel.append(line)
    section("Related Weaknesses", "\n".join(rel))
    if cid in CWE_TO_CS:
        parts.append("Related OWASP Cheat Sheets: " +
                     ", ".join(f"{s.replace('_', ' ')} Cheat Sheet" for s in CWE_TO_CS[cid]))
    return fname, "\n\n".join(parts)


def extract_cwe_xml(zip_bytes: bytes) -> bytes:
    """Read only the expected cwec_v*.xml member, in memory (nothing is extracted to disk)."""
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
        members = [i for i in zf.infolist() if re.fullmatch(r"cwec_v[\d.]+\.xml", i.filename)]
        if len(members) != 1 or members[0].file_size > 300_000_000:
            raise ValueError(f"unexpected CWE zip contents: {zf.namelist()}")
        return zf.read(members[0])


def build_cwe(xml_bytes: bytes):
    root = ET.fromstring(xml_bytes)
    version = f"{root.get('Version')} ({root.get('Date')})"
    weaknesses = {w.get("ID"): w for w in root.iterfind("c:Weaknesses/c:Weakness", NS)}
    names = {i: w.get("Name") for i, w in weaknesses.items()}
    names.update({c.get("ID"): c.get("Name") for c in root.iterfind("c:Categories/c:Category", NS)})
    missing = [c for c in CWE_IDS if str(c) not in weaknesses]
    if missing:
        print(f"  WARNING: CWE ids not in catalog: {missing}")
    return version, [cwe_doc(weaknesses[str(c)], names, version) for c in CWE_IDS if c not in missing]


# ---- OWASP ASVS --------------------------------------------------------------------------------
def build_asvs(data: dict):
    ver = data["Version"]
    short = ".".join(ver.split(".")[:2])
    docs = []
    for ch in data["Requirements"]:
        if ch["Name"] not in ASVS_CHAPTERS:
            continue
        n, chap = ch["Ordinal"], f"{ch['Shortcode']} {ch['Name']}"
        url = (f"https://github.com/OWASP/ASVS/blob/{ASVS_TAG}/5.0/en/"
               f"0x{9 + n}-V{n}-{ch['Name'].replace(' ', '-')}.md")
        parts = [header(f"OWASP ASVS {short} — {chap}", f"OWASP ASVS {short}", url,
                        f"ASVS {ver} (tag {ASVS_TAG})", LIC_OWASP).rstrip()]
        for sec in ch["Items"]:
            s = f"{sec['Shortcode']} {sec['Name']}"
            parts.append(f"## {s}\n[OWASP ASVS {short}: {chap} › {s}]")
            parts += [f"ASVS {short} · {r['Shortcode']} · Level {r['L']} — {norm_ws(r['Description']).strip()}"
                      for r in sec["Items"]]
        docs.append((f"ASVS-{short}_{ch['Shortcode']}_{safe_name(ch['Name'])}.md", "\n\n".join(parts)))
    return ver, docs


# ---- CVE ---------------------------------------------------------------------------------------
def cve_path(cve_id: str) -> str:
    if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_id):
        raise ValueError(f"bad CVE id: {cve_id}")
    _, year, num = cve_id.split("-")
    return f"cves/{year}/{num[:-3]}xxx/{cve_id}.json"


def build_cve(rec: dict, ref: str) -> str:
    meta, cna = rec["cveMetadata"], rec["containers"]["cna"]
    cid, adps = meta["cveId"], rec["containers"].get("adp", [])
    every = lambda key: [*cna.get(key, []), *(x for a in adps for x in a.get(key, []))]  # CNA first, then ADP
    desc = next((d["value"] for d in cna.get("descriptions", []) if d.get("lang", "").startswith("en")), "")
    # (container label, container) pairs; CWE/CVSS fall back to ADP (e.g. CISA-ADP vulnrichment)
    conts = [(f"CNA {cna.get('providerMetadata', {}).get('shortName', '')}".strip(), cna)]
    conts += [(f"ADP {a.get('providerMetadata', {}).get('shortName', '')}".strip(), a) for a in adps]
    cwes, affected, cvss = [], [], None
    for label, c in conts:
        for d in (d for pt in c.get("problemTypes", []) for d in pt.get("descriptions", [])):
            cwe_id, txt = d.get("cweId", ""), d.get("description", "")
            item = txt if txt.startswith(cwe_id) else f"{cwe_id} {txt}".strip()
            if item and item.lower() != "n/a" and not any(x.startswith(item + " [") for x in cwes):
                cwes.append(f"{item} [{label}]")
    for label, c in conts:
        for m in c.get("metrics", []):
            for key in ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"):
                if key in m and cvss is None:
                    v = m[key]
                    cvss = f"{v.get('baseScore')} {v.get('baseSeverity', '')} (CVSS {v.get('version')}) [{label}]"
    for a in every("affected"):
        vendor, product = a.get("vendor", "n/a"), a.get("product", "n/a")
        item = product if product.startswith(vendor) or vendor == "n/a" else f"{vendor} {product}"
        if item != "n/a" and item not in affected:
            affected.append(item)
    refs = [r["url"] for r in cna.get("references", []) if r.get("url", "").startswith("http")][:3]
    title = f"{cid}: {cna['title']}" if cna.get("title") else cid
    return "\n".join([
        header(title, "CVE Program", f"https://www.cve.org/CVERecord?id={cid}",
               f"CVE JSON 5 record (cvelistV5 commit {ref})", LIC_CVE) + "## Summary", f"[{cid} › Summary]", "",
        f"- CVE ID: {cid}", f"- Published: {meta.get('datePublished', 'n/a')[:10]}",
        f"- Weakness (CWE): {'; '.join(cwes) or 'not specified in record'}",
        f"- CVSS base score: {cvss or 'not provided in record'}",
        f"- Affected: {'; '.join(affected[:4]) or 'n/a'}", "", "## Description", f"[{cid} › Description]", "",
        norm_ws(desc).strip(), "", "## References", f"[{cid} › References]", "", *[f"- {u}" for u in refs]])


# ---- Main --------------------------------------------------------------------------------------
NOTICE = """# NOTICE — Corpus attribution and licenses

This corpus contains processed (reformatted, excerpted) copies of third-party content.
Each file's header records its source, canonical URL, version and license. Full provenance
(URLs, versions, retrieval time, sha256 of raw downloads) is in `MANIFEST.csv`.

## OWASP Cheat Sheet Series
© OWASP Foundation and contributors. Licensed under Creative Commons Attribution-ShareAlike 4.0
(CC BY-SA 4.0, https://creativecommons.org/licenses/by-sa/4.0/). Source: https://github.com/OWASP/CheatSheetSeries
(commit {cs}). Changes: front-matter, images, HTML, TOC and relative links removed; breadcrumb lines added (repeated in long sections; focused sheets show their primary CWE).
These derived files are shared under the same license.

## OWASP Application Security Verification Standard (ASVS)
© OWASP Foundation and contributors. Licensed under CC BY-SA 4.0. Source: https://github.com/OWASP/ASVS
(release tag {asvs}). Changes: selected chapters reformatted to one requirement per paragraph.
These derived files are shared under the same license.

## MITRE CWE™
CWE™ content © 2006–2026 The MITRE Corporation. Reproduced under the CWE Terms of Use
(https://cwe.mitre.org/about/termsofuse.html), which grant a non-exclusive, royalty-free license
to use, reproduce and distribute CWE provided this copyright notice is retained. CWE version: {cwe}.
Changes: selected entries converted from XML to Markdown. The "Vulnerable Code Patterns" section in each
CWE file is written by this project (corpus/curated/code_patterns.json), not by MITRE. CWE is a trademark of The MITRE Corporation.

## CVE®
CVE® records © The MITRE Corporation / CVE Program, used under the CVE Program Terms of Use
(https://www.cve.org/Legal/TermsOfUse). Source: https://github.com/CVEProject/cvelistV5 (commit {cve}).
CVE is a registered trademark of The MITRE Corporation. Changes: selected fields summarised to Markdown.
"""


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--offline", action="store_true", help="build from cached corpus/raw/ files only")
    ap.add_argument("--refresh", action="store_true", help="re-download all raw files")
    ap.add_argument("--cs-ref", default=CS_REF, help="CheatSheetSeries commit SHA (default: pinned)")
    ap.add_argument("--cve-ref", default=CVE_REF, help="cvelistV5 commit SHA (default: pinned)")
    args = ap.parse_args()
    if args.offline and args.refresh:
        ap.error("--offline and --refresh are mutually exclusive")
    for ref in (args.cs_ref, args.cve_ref):
        if not re.fullmatch(r"[0-9a-f]{7,40}", ref):
            ap.error(f"invalid git ref (expected a commit SHA): {ref}")
    fx = Fetcher(args.offline, args.refresh)
    manifest, outputs = [], {}

    def fetch(source, item, rel, url, version, lic) -> bytes:
        data = fx.get(rel, url)
        manifest.append([source, item, url, version, lic, fx.meta[rel]["retrieved_utc"],
                         hashlib.sha256(data).hexdigest()])
        return data

    print("OWASP Cheat Sheets ...")
    for name in CHEATSHEETS:
        fn = f"{name}_Cheat_Sheet.md"
        if not re.fullmatch(r"[A-Za-z0-9_-]+\.md", fn):
            raise ValueError(f"bad cheat sheet name: {fn}")
        url = f"https://raw.githubusercontent.com/OWASP/CheatSheetSeries/{args.cs_ref}/cheatsheets/{fn}"
        data = fetch("owasp_cs", fn, f"owasp_cs/{fn}", url, args.cs_ref, LIC_OWASP)
        human = f"https://cheatsheetseries.owasp.org/cheatsheets/{fn[:-3]}.html"
        outputs[f"owasp_cs/{fn}"] = process_cheatsheet(data.decode("utf-8"), human, args.cs_ref, CS_CWE.get(name))

    print("MITRE CWE ...")
    zname = f"cwec_v{CWE_VERSION}.xml.zip"
    data = fetch("cwe", zname, f"cwe/{zname}", f"https://cwe.mitre.org/data/xml/{zname}", "", LIC_CWE)
    cwe_version, docs = build_cwe(extract_cwe_xml(data))
    manifest[-1][3] = cwe_version  # version is read from the XML itself
    outputs.update({f"cwe/{fn}": text for fn, text in docs})

    print("OWASP ASVS ...")
    afn = "OWASP_Application_Security_Verification_Standard_5.0.0_en.json"
    url = f"https://github.com/OWASP/ASVS/releases/download/{ASVS_TAG}/{afn}"
    asvs_version, docs = build_asvs(json.loads(fetch("asvs", afn, f"asvs/{afn}", url, "", LIC_OWASP)))
    manifest[-1][3] = f"{asvs_version} ({ASVS_TAG})"
    outputs.update({f"asvs/{fn}": text for fn, text in docs})

    print("CVE ...")
    for cid in CVES:
        url = f"https://raw.githubusercontent.com/CVEProject/cvelistV5/{args.cve_ref}/{cve_path(cid)}"
        data = fetch("cve", cid, f"cve/{cid}.json", url, args.cve_ref, LIC_CVE)
        outputs[f"cve/{cid}.md"] = build_cve(json.loads(data), args.cve_ref)

    if OUT.exists():  # rebuild from scratch so removed items do not linger
        shutil.rmtree(OUT)
    stats = {}
    for rel in sorted(outputs):
        path = (OUT / rel).resolve()
        if OUT.resolve() not in path.parents:
            raise ValueError(f"unsafe output path: {rel}")
        text = finalize(outputs[rel])
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode("utf-8"))
        s = stats.setdefault(rel.split("/")[0], {"files": 0, "chars": 0})
        s["files"], s["chars"] = s["files"] + 1, s["chars"] + len(text)
    for s in stats.values():
        s["approx_tokens"] = s["chars"] // 4
    stats["total"] = {k: sum(v[k] for v in stats.values()) for k in ("files", "chars", "approx_tokens")}
    (CORPUS / "stats.json").write_text(json.dumps(stats, indent=2, sort_keys=True) + "\n")
    with open(CORPUS / "MANIFEST.csv", "w", newline="", encoding="utf-8") as f:
        wr = csv.writer(f, lineterminator="\n")
        wr.writerow(["source", "item", "url", "version_or_commit", "license", "retrieved_utc", "sha256_raw"])
        wr.writerows(manifest)
    (CORPUS / "NOTICE.md").write_text(NOTICE.format(cs=args.cs_ref, asvs=ASVS_TAG, cwe=cwe_version,
                                                    cve=args.cve_ref), encoding="utf-8")
    print(json.dumps(stats["total"]), f"| CWE {cwe_version} | ASVS {asvs_version}")


if __name__ == "__main__":
    main()
