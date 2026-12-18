"""Detection engine: normalization + regex matching + risk score."""
import re

from markupsafe import Markup, escape

from normalizer import normalize
from patterns import OBFUSCATION_BONUS, SQLI_PATTERNS, WEIGHTS, XSS_PATTERNS

_COMPILED = [(name, re.compile(rx, re.IGNORECASE)) for name, rx in SQLI_PATTERNS]
_XSS_COMPILED = [(name, re.compile(rx, re.IGNORECASE)) for name, rx in XSS_PATTERNS]


def level_for(score: int) -> str:
    if score == 0:
        return "Safe"
    if score < 25:
        return "Low"
    if score < 50:
        return "Medium"
    if score < 75:
        return "High"
    return "Critical"


def highlight(text: str, spans) -> Markup:
    """Wraps the matched parts in <mark> (HTML-safe)."""
    merged = []
    for s, e in sorted(spans):
        if merged and s <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], e)
        else:
            merged.append([s, e])
    out, pos = [], 0
    for s, e in merged:
        out.append(escape(text[pos:s]))
        out.append(Markup("<mark>") + escape(text[s:e]) + Markup("</mark>"))
        pos = e
    out.append(escape(text[pos:]))
    return Markup("").join(out)


def analyze(text: str, xss: bool = False) -> dict:
    """Full analysis of one field: matches, score, level, highlighted html.
    xss=True also checks the XSS patterns (used by the comment form)."""
    text = text or ""
    decoded = normalize(text)
    obfuscated = decoded != text
    matches, raw_spans, dec_spans = [], [], []
    for name, rx in (_COMPILED + _XSS_COMPILED if xss else _COMPILED):
        m = rx.search(text)
        where = "raw"
        if not m and obfuscated:
            m = rx.search(decoded)
            where = "decoded"
        if not m:
            continue
        (raw_spans if where == "raw" else dec_spans).append(m.span())
        matches.append({"name": name, "weight": WEIGHTS.get(name, 10),
                        "snippet": m.group(0), "found_in": where})
    score = sum(x["weight"] for x in matches)
    if matches and obfuscated:
        score += OBFUSCATION_BONUS
    score = min(100, score)
    return {
        "text": text, "decoded": decoded, "obfuscated": obfuscated,
        "matches": matches, "attack_types": [x["name"] for x in matches],
        "score": score, "level": level_for(score),
        "html": highlight(text, raw_spans),
        "decoded_html": highlight(decoded, dec_spans) if obfuscated else None,
    }


def scan(text: str) -> list:
    """Returns the list of matched attack types (empty = safe)."""
    if not text:
        return []
    return analyze(text)["attack_types"]


def is_attack(text: str) -> bool:
    return bool(scan(text))


def assess_fields(pairs, xss: bool = False) -> dict:
    """Analyzes a list of (field_name, value) pairs and builds one combined risk report."""
    fields, types = [], []
    for name, value in pairs:
        a = analyze(value, xss)
        a["field"] = name
        fields.append(a)
        types += [t for t in a["attack_types"] if t not in types]
    score = min(100, sum(f["score"] for f in fields))
    return {"score": score, "level": level_for(score),
            "attack_types": types, "fields": fields}


def assess(username: str, password: str) -> dict:
    """Analyzes both login fields and builds one combined risk report."""
    return assess_fields([("username", username), ("password", password)])
