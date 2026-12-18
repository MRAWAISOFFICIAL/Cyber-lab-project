"""Login logic: Vulnerable (wrong) vs Secure (right) vs Validation."""
import sqlite3

from database import conn
from detector import assess
from results import make_result as _result
from validator import validate_input

BLOCKED_QUERY = "(request never reached the database)"


def _first_hit(risk):
    return next((f["field"] for f in risk["fields"] if f["matches"]), "input")


def vulnerable_login(username, password):
    """WRONG way: building the query by joining strings. For demo only."""
    query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
    risk = assess(username, password)          # detect only, do not block
    found = risk["attack_types"]
    parts = [("SELECT * FROM users WHERE username = '", False),
             (username, "'" in username or bool(risk["fields"][0]["matches"])),
             ("' AND password = '", False),
             (password, "'" in password or bool(risk["fields"][1]["matches"])),
             ("'", False)]
    try:
        row = conn.execute(query).fetchone()
    except sqlite3.Error as e:
        return _result("Vulnerable", query, "FAILED", f"SQL Error: {e}", found, risk, parts)
    if row:
        return _result("Vulnerable", query, "SUCCESS", f"Login SUCCESS as {row[0]}", found, risk, parts, row[0])
    return _result("Vulnerable", query, "FAILED", "Invalid credentials", found, risk, parts)


def secure_login(username, password):
    """RIGHT way: detection (with normalization) + parameterized query."""
    risk = assess(username, password)
    if risk["attack_types"]:
        field = _first_hit(risk)
        return _result("Secure", BLOCKED_QUERY, "BLOCKED",
                       f"SQL Injection detected in {field} - BLOCKED",
                       risk["attack_types"], risk)
    query = "SELECT * FROM users WHERE username = ? AND password = ?"
    row = conn.execute(query, (username, password)).fetchone()
    shown = query + "   [params: username, password]"
    if row:
        return _result("Secure", shown, "SUCCESS", f"Login SUCCESS as {row[0]}", [], risk, user=row[0])
    return _result("Secure", shown, "FAILED", "Invalid credentials", [], risk)


def validated_login(username, password):
    """Input validation (whitelist) + parameterized query. Regex detection does not decide here."""
    risk = assess(username, password)
    errors = validate_input(username, password)
    if errors:
        return _result("Validation", BLOCKED_QUERY, "BLOCKED",
                       " | ".join(errors), risk["attack_types"], risk)
    query = "SELECT * FROM users WHERE username = ? AND password = ?"
    row = conn.execute(query, (username, password)).fetchone()
    shown = query + "   [params: username, password]"
    if row:
        return _result("Validation", shown, "SUCCESS", f"Login SUCCESS as {row[0]}", [], risk, user=row[0])
    return _result("Validation", shown, "FAILED", "Invalid credentials", [], risk)
