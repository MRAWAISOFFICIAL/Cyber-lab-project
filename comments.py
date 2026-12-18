"""Comment form: three ways to store a comment, plus the admin inbox queries."""
import sqlite3
from datetime import datetime

from database import conn
from detector import assess_fields, level_for
from results import make_result
from validator import validate_comment

BLOCKED_QUERY = "(request never reached the database)"
SAFE_QUERY = "INSERT INTO comments (created, name, email, message) VALUES (?, ?, ?, ?)"
LABEL = "ATTACK STORED"
NOTE = "An attack pattern was stored without being blocked. Check the comment wall below."
CUT = 2000     # inbox rows keep at most this many characters per field


def _now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _risk(name, email, message):
    return assess_fields([("name", name), ("email", email), ("message", message)], xss=True)


def _first_hit(risk):
    return next((f["field"] for f in risk["fields"] if f["matches"]), "input")


def vulnerable_comment(name, email, message):
    """WRONG way: values are pasted into the INSERT string."""
    risk, created = _risk(name, email, message), _now()
    head = f"INSERT INTO comments (created, name, email, message) VALUES ('{created}', '"
    query = f"{head}{name}', '{email}', '{message}')"
    hit = {f["field"]: bool(f["matches"]) for f in risk["fields"]}
    parts = [(head, False), (name, "'" in name or hit["name"]), ("', '", False),
             (email, "'" in email or hit["email"]), ("', '", False),
             (message, "'" in message or hit["message"]), ("')", False)]
    try:
        conn.execute(query)
        conn.commit()
    except sqlite3.Error as e:
        return make_result("Vulnerable", query, "FAILED", f"SQL Error: {e}",
                           risk["attack_types"], risk, parts)
    return make_result("Vulnerable", query, "SUCCESS", "Comment posted",
                       risk["attack_types"], risk, parts,
                       bypass_label=LABEL, bypass_note=NOTE)


def secure_comment(name, email, message):
    """RIGHT way: SQL injection + XSS detection, then a parameterized INSERT."""
    risk = _risk(name, email, message)
    if risk["attack_types"]:
        return make_result("Secure", BLOCKED_QUERY, "BLOCKED",
                           f"Attack detected in {_first_hit(risk)} - BLOCKED",
                           risk["attack_types"], risk)
    conn.execute(SAFE_QUERY, (_now(), name, email, message))
    conn.commit()
    return make_result("Secure", SAFE_QUERY + "   [params: created, name, email, message]",
                       "SUCCESS", "Comment posted", [], risk)


def validated_comment(name, email, message):
    """Whitelist validation, then a parameterized INSERT."""
    risk = _risk(name, email, message)
    errors = validate_comment(name, email, message)
    if errors:
        return make_result("Validation", BLOCKED_QUERY, "BLOCKED", " | ".join(errors),
                           risk["attack_types"], risk)
    conn.execute(SAFE_QUERY, (_now(), name, email, message))
    conn.commit()
    return make_result("Validation", SAFE_QUERY + "   [params: created, name, email, message]",
                       "SUCCESS", "Comment posted", [], risk)


COMMENT_MODES = {"secure": secure_comment, "vulnerable": vulnerable_comment,
                 "validation": validated_comment}


def record_submission(r, name, email, message, ip):
    """Admin inbox entry (always a trusted, parameterized INSERT, never skipped)."""
    status = "STORED" if r["success"] else r["status"]
    conn.execute(
        "INSERT INTO submissions (created, ip, mode, name, email, message, status, result_msg,"
        " risk_score, risk_level, attack_types) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        (_now(), ip or "", r["mode"], name[:CUT], email[:CUT], message[:CUT], status,
         r["message"][:CUT], r["risk"]["score"], r["risk"]["level"], "; ".join(r["attack_types"])))
    conn.commit()


def _dicts(cur):
    cols = [c[0] for c in cur.description]
    return [dict(zip(cols, row)) for row in cur.fetchall()]


def recent_comments(limit=10):
    return _dicts(conn.execute(
        "SELECT name, message, created FROM comments ORDER BY id DESC LIMIT ?", (limit,)))


def list_submissions(q="", status="", only_flagged=False, limit=500):
    sql = ("SELECT id, created, ip, mode, name, email, message, status, risk_score, risk_level,"
           " attack_types FROM submissions WHERE 1=1")
    args = []
    if q.strip():
        like = f"%{q.strip()}%"
        sql += " AND (name LIKE ? OR email LIKE ? OR message LIKE ?)"
        args += [like, like, like]
    if status:
        sql += " AND status = ?"
        args.append(status)
    if only_flagged:
        sql += " AND attack_types != ''"
    sql += " ORDER BY id DESC LIMIT ?"
    return _dicts(conn.execute(sql, args + [limit]))


def senders(limit=15):
    """Who sent what: one row per email address."""
    rows = _dicts(conn.execute(
        "SELECT email, MAX(name) AS name, COUNT(*) AS total, SUM(attack_types != '') AS flagged,"
        " SUM(status = 'BLOCKED') AS blocked, MAX(risk_score) AS top_risk, MAX(created) AS last_seen"
        " FROM submissions GROUP BY email ORDER BY flagged DESC, total DESC LIMIT ?", (limit,)))
    for r in rows:
        r["top_level"] = level_for(r["top_risk"] or 0)
    return rows


def inbox_stats():
    row = conn.execute(
        "SELECT COUNT(*), SUM(status='STORED'), SUM(status='BLOCKED'), SUM(status='FAILED'),"
        " SUM(attack_types != ''), COUNT(DISTINCT email) FROM submissions").fetchone()
    keys = ["total", "stored", "blocked", "failed", "flagged", "senders"]
    return {k: (v or 0) for k, v in zip(keys, row)}


def clear_all():
    conn.execute("DELETE FROM comments")
    conn.execute("DELETE FROM submissions")
    conn.commit()
