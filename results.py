"""One shared result shape used by login, URL scanner and comment form."""

DEFAULT_LABEL = "LOGIN BYPASSED"
DEFAULT_NOTE = ("An attack pattern was found and the login still went through. "
                "This is the effect of SQL injection.")


def make_result(mode, query, status, message, attack_types, risk, query_parts=None,
                user=None, table=None, bypass_label=DEFAULT_LABEL, bypass_note=DEFAULT_NOTE):
    success = status == "SUCCESS"
    return {"mode": mode, "query": query, "query_parts": query_parts,
            "status": status, "message": message, "attack_types": attack_types,
            "risk": risk, "blocked": status == "BLOCKED", "success": success,
            "bypassed": success and bool(attack_types), "user": user, "table": table,
            "bypass_label": bypass_label, "bypass_note": bypass_note}
