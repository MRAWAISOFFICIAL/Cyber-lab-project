"""URL scanner: parses a pasted URL (it is NEVER opened) and tests its parameters
against a demo product page: GET /product?id=<number>."""
import sqlite3
from urllib.parse import parse_qsl, urlsplit

import config
from database import conn
from detector import assess_fields
from results import make_result
from validator import validate_url_params

BASE_QUERY = "SELECT id, name, price, note FROM products WHERE id = "
COLUMNS = ["id", "name", "price", "note"]
SAFE_QUERY = BASE_QUERY + "?"
BLOCKED_QUERY = "(request never reached the database)"
LABEL = "DATA LEAKED"
NOTE = "An attack pattern was found and the query still ran. The attacker controls what the database returns."


def parse_url(raw: str) -> dict:
    """Splits the URL into parts. Query values are decoded once, like a web server does."""
    raw = (raw or "").strip()[:2000]
    if not raw:
        return {"error": "Enter a URL first."}
    if "://" not in raw:
        raw = (f"http://{config.HOST}:{config.PORT}{raw}" if raw.startswith("/")
               else "http://" + raw)
    try:
        parts = urlsplit(raw)
    except ValueError as e:
        return {"error": f"Could not read this URL: {e}"}
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    if not pairs:
        return {"error": "This URL has no query parameters. Add one, for example ?id=1"}
    segs = [s for s in parts.query.split("&") if s]
    raw_values = [s.partition("=")[2] for s in segs]
    if len(raw_values) != len(pairs):
        raw_values = [v for _, v in pairs]
    return {"error": None, "scheme": parts.scheme, "host": parts.netloc,
            "path": parts.path or "/", "query": parts.query, "fragment": parts.fragment,
            "params": pairs, "raw_values": raw_values}


def _target(params):
    return next((v for n, v in params if n == "id"), params[0][1])


def _risk(params):
    return assess_fields(params)


def _table(rows):
    return {"columns": COLUMNS, "rows": [list(r) for r in rows[:50]]}


def _finish(mode, query, rows, risk, found, parts=None):
    if rows:
        return make_result(mode, query, "SUCCESS", f"Query returned {len(rows)} row(s)", found,
                           risk, parts, table=_table(rows), bypass_label=LABEL, bypass_note=NOTE)
    return make_result(mode, query, "FAILED", "No product found", found, risk, parts)


def vulnerable_url(params):
    """WRONG way: the parameter is pasted straight into the SQL."""
    value = _target(params)
    risk = _risk(params)
    query = BASE_QUERY + value
    flagged = bool(risk["attack_types"]) or not value.strip().isdigit()
    parts = [(BASE_QUERY, False), (value, flagged)]
    try:
        rows = conn.execute(query).fetchall()
    except sqlite3.Error as e:
        return make_result("Vulnerable", query, "FAILED", f"SQL Error: {e}",
                           risk["attack_types"], risk, parts)
    return _finish("Vulnerable", query, rows, risk, risk["attack_types"], parts)


def secure_url(params):
    """RIGHT way: detection on every parameter + parameterized query."""
    risk = _risk(params)
    if risk["attack_types"]:
        field = next(f["field"] for f in risk["fields"] if f["matches"])
        return make_result("Secure", BLOCKED_QUERY, "BLOCKED",
                           f"SQL Injection detected in parameter '{field}' - BLOCKED",
                           risk["attack_types"], risk)
    rows = conn.execute(SAFE_QUERY, (_target(params),)).fetchall()
    return _finish("Secure", SAFE_QUERY + "   [params: id]", rows, risk, [])


def validated_url(params):
    """Whitelist: only one numeric 'id' is accepted + parameterized query."""
    risk = _risk(params)
    errors = validate_url_params(params)
    if errors:
        return make_result("Validation", BLOCKED_QUERY, "BLOCKED", " | ".join(errors),
                           risk["attack_types"], risk)
    rows = conn.execute(SAFE_QUERY, (int(_target(params)),)).fetchall()
    return _finish("Validation", SAFE_QUERY + "   [params: id]", rows, risk, [])


URL_MODES = {
    "secure": [secure_url],
    "vulnerable": [vulnerable_url],
    "validation": [validated_url],
    "compare": [vulnerable_url, validated_url, secure_url],
}
