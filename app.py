"""Flask app - routes. Run: python app.py

Pages:  /login (target app)  ->  /panel (test panel)  +  /scan (URL scanner)
        +  /comments (comment form)  +  /comments/inbox (admin inbox)  +  /logs  +  /about
"""
from functools import wraps

from flask import (Flask, Response, jsonify, redirect, render_template,
                   request, session, url_for)

import config
import comments as cm
from auth import secure_login, validated_login, vulnerable_login
from detector import assess
from logger import (clear_logs, get_analytics, get_stats, read_logs, to_csv,
                    write_log)
from payloads import COMMENT_PAYLOADS, PAYLOADS, URL_PAYLOADS
from urlscan import URL_MODES, parse_url
from validator import validate_input

app = Flask(__name__)
app.secret_key = config.SECRET_KEY

LOGIN_MODES = {
    "secure": secure_login,
    "vulnerable": vulnerable_login,
    "validation": validated_login,
}
MODES = {**{k: [v] for k, v in LOGIN_MODES.items()},
         "compare": [vulnerable_login, validated_login, secure_login]}


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if not session.get("user"):
            if request.path.startswith("/api/"):
                return jsonify(error="login required"), 401
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapper


@app.context_processor
def inject_globals():
    return {"app_title": config.APP_TITLE}


def run_attempts(fns, who, *args):
    """Runs the test functions, writes the security log, returns (results, alert_msg)."""
    results, alert_msg = [], None
    for fn in fns:
        r = fn(*args)
        results.append(r)
        status = r["status"]
        if r["bypassed"]:
            status += " (attack pattern - NOT blocked!)"
        risk = f"{r['risk']['level']} ({r['risk']['score']})"
        write_log(r["mode"], request.remote_addr, who[:80], status, r["attack_types"], risk)
        if r["blocked"]:
            alert_msg = (f"SECURITY ALERT! ({r['mode']} mode)\n{r['message']}\n"
                         "The request never reached the database.")
    return results, alert_msg


@app.route("/")
def root():
    return redirect(url_for("panel" if session.get("user") else "login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if session.get("user"):
        return redirect(url_for("panel"))
    mode = session.get("login_mode", "secure")
    result, alert_msg, username = None, None, ""
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        mode = request.form.get("mode", "secure")
        if mode not in LOGIN_MODES:
            mode = "secure"
        session["login_mode"] = mode
        results, alert_msg = run_attempts([LOGIN_MODES[mode]], username, username, password)
        result = results[0]
        if result["success"]:
            session["user"] = result["user"]
            session["via"] = result["mode"]
            session["bypassed"] = result["bypassed"]
            return redirect(url_for("panel"))
    return render_template("login.html", result=result, alert_msg=alert_msg,
                           username=username, mode=mode)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/panel", methods=["GET", "POST"])
@login_required
def panel():
    results, alert_msg, username, mode = [], None, "", "secure"
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        mode = request.form.get("mode", "secure")
        if mode not in MODES:
            mode = "secure"
        results, alert_msg = run_attempts(MODES[mode], username, username, password)
    return render_template("panel.html", results=results, alert_msg=alert_msg,
                           username=username, mode=mode, payloads=PAYLOADS)


@app.route("/scan", methods=["GET", "POST"])
@login_required
def url_scan():
    url, mode, results, alert_msg, info, error = "", "secure", [], None, None, None
    if request.method == "POST":
        url = request.form.get("url", "")
        mode = request.form.get("mode", "secure")
        if mode not in URL_MODES:
            mode = "secure"
        info = parse_url(url)
        if info["error"]:
            error, info = info["error"], None
        else:
            results, alert_msg = run_attempts(URL_MODES[mode], "[url] " + info["query"],
                                              info["params"])
            info["fields"] = results[0]["risk"]["fields"]
    return render_template("url_scan.html", url=url, mode=mode, results=results,
                           alert_msg=alert_msg, info=info, error=error, payloads=URL_PAYLOADS)


@app.route("/comments", methods=["GET", "POST"])
@login_required
def comment_form():
    result, alert_msg, mode = None, None, session.get("comment_mode", "secure")
    name = email = message = ""
    if request.method == "POST":
        name = request.form.get("name", "")
        email = request.form.get("email", "")
        message = request.form.get("message", "")
        mode = request.form.get("mode", "secure")
        if mode not in cm.COMMENT_MODES:
            mode = "secure"
        session["comment_mode"] = mode
        results, alert_msg = run_attempts([cm.COMMENT_MODES[mode]], "[comment] " + email,
                                          name, email, message)
        result = results[0]
        cm.record_submission(result, name, email, message, request.remote_addr)
    return render_template("comment_form.html", result=result, alert_msg=alert_msg, mode=mode,
                           name=name, email=email, message=message,
                           wall=cm.recent_comments(), payloads=COMMENT_PAYLOADS)


@app.route("/comments/inbox")
@login_required
def inbox():
    f = dict(q=request.args.get("q", ""), status=request.args.get("status", ""),
             only_flagged=request.args.get("flagged") == "1")
    return render_template("inbox.html", rows=cm.list_submissions(**f), stats=cm.inbox_stats(),
                           senders=cm.senders(), f=f)


@app.route("/comments/clear", methods=["POST"])
@login_required
def comments_clear():
    cm.clear_all()
    return redirect(url_for("inbox"))


@app.route("/api/analyze", methods=["POST"])
@login_required
def api_analyze():
    """Live risk meter: analyzes input as the user types (never touches the DB)."""
    data = request.get_json(silent=True) or {}
    username, password = str(data.get("username", ""))[:200], str(data.get("password", ""))[:200]
    risk = assess(username, password)
    return jsonify({
        "score": risk["score"], "level": risk["level"],
        "matches": [{"name": m["name"], "field": f["field"]}
                    for f in risk["fields"] for m in f["matches"]],
        "obfuscated": any(f["obfuscated"] for f in risk["fields"]),
        "validation_errors": validate_input(username, password) if (username or password) else [],
    })


@app.route("/api/stats")
@login_required
def api_stats():
    return jsonify(get_analytics())


def _filters():
    return dict(q=request.args.get("q", ""), mode=request.args.get("mode", ""),
                result=request.args.get("result", ""),
                only_attacks=request.args.get("attacks") == "1")


@app.route("/logs")
@login_required
def logs():
    f = _filters()
    return render_template("logs.html", rows=read_logs(**f), stats=get_stats(), f=f)


@app.route("/logs/export.csv")
@login_required
def logs_export():
    csv_text = to_csv(read_logs(**_filters()))
    return Response(csv_text, mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=security_log.csv"})


@app.route("/logs/clear", methods=["POST"])
@login_required
def logs_clear():
    clear_logs()
    return redirect(url_for("logs"))


@app.route("/about")
@login_required
def about():
    return render_template("about.html")


if __name__ == "__main__":
    app.run(host=config.HOST, port=config.PORT, debug=config.DEBUG)
