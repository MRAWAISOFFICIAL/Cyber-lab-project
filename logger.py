"""Log file handling: write, read, filter, clear, stats, analytics."""
import csv
import io
from collections import Counter
from datetime import datetime

import config

FIELDS = ["time", "ip", "mode", "username", "result", "attack_type", "risk"]


def _clean(value) -> str:
    # remove newlines/tabs to prevent log injection
    return str(value).replace("\t", " ").replace("\r", " ").replace("\n", " ")


def write_log(mode, ip, username, result, attack_types=None, risk=""):
    config.LOG_DIR.mkdir(exist_ok=True)
    row = [datetime.now().strftime("%Y-%m-%d %H:%M:%S"), ip, mode,
           username, result, "; ".join(attack_types or []), risk]
    with open(config.LOG_FILE, "a", encoding="utf-8") as f:
        f.write("\t".join(_clean(x) for x in row) + "\n")


def read_logs(q="", mode="", result="", only_attacks=False):
    """Latest first. Also reads old 6-column logs."""
    if not config.LOG_FILE.exists():
        return []
    rows = []
    for line in config.LOG_FILE.read_text(encoding="utf-8").splitlines():
        parts = line.split("\t")
        if len(parts) == len(FIELDS) - 1:
            parts.append("")
        if len(parts) == len(FIELDS):
            rows.append(dict(zip(FIELDS, parts)))
    q = q.strip().lower()
    if q:
        rows = [r for r in rows if q in " ".join(
            (r["ip"], r["username"], r["attack_type"], r["result"])).lower()]
    if mode:
        rows = [r for r in rows if r["mode"] == mode]
    if result:
        rows = [r for r in rows if r["result"].startswith(result)]
    if only_attacks:
        rows = [r for r in rows if r["attack_type"]]
    return rows[::-1]


def clear_logs():
    if config.LOG_FILE.exists():
        config.LOG_FILE.unlink()


def get_stats(rows=None):
    rows = read_logs() if rows is None else rows
    return {
        "total": len(rows),
        "blocked": sum(r["result"].startswith("BLOCKED") for r in rows),
        "success": sum(r["result"].startswith("SUCCESS") for r in rows),
        "failed": sum(r["result"].startswith("FAILED") for r in rows),
        "attacks": sum(bool(r["attack_type"]) for r in rows),
        "bypassed": sum(r["mode"] == "Vulnerable" and r["result"].startswith("SUCCESS")
                        and bool(r["attack_type"]) for r in rows),
    }


def get_analytics(max_buckets=12):
    """Chart data: timeline, attack types, top IPs, modes."""
    rows = read_logs()[::-1]                       # oldest first
    times = [datetime.strptime(r["time"], "%Y-%m-%d %H:%M:%S") for r in rows]
    span_ok = times and (times[-1] - times[0]).total_seconds() < 3 * 3600
    fmt, label_fmt = ("%Y-%m-%d %H:%M", "%H:%M") if span_ok else ("%Y-%m-%d %H", "%d %b %Hh")
    buckets = {}
    for r, t in zip(rows, times):
        b = buckets.setdefault(t.strftime(fmt), {"t": t, "attacks": 0, "other": 0})
        b["attacks" if r["attack_type"] else "other"] += 1
    keys = sorted(buckets)[-max_buckets:]
    types = Counter(a for r in rows for a in r["attack_type"].split("; ") if a)
    return {
        "stats": get_stats(rows),
        "timeline": {"labels": [buckets[k]["t"].strftime(label_fmt) for k in keys],
                     "attacks": [buckets[k]["attacks"] for k in keys],
                     "other": [buckets[k]["other"] for k in keys]},
        "types": types.most_common(6),
        "ips": Counter(r["ip"] for r in rows if r["attack_type"]).most_common(5),
        "modes": Counter(r["mode"] for r in rows).most_common(),
    }


def to_csv(rows) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(FIELDS)
    for r in rows:
        # prefix cells starting with = + - @ to prevent CSV injection
        w.writerow([("'" + v) if v[:1] in "=+-@" else v for v in (r[f] for f in FIELDS)])
    return buf.getvalue()
