# SQL Injection Detection Lab

A small Flask project that **detects and blocks SQL injection attacks** and
demonstrates the difference between a vulnerable and a secure login.

## Pages and flow
1. **/login** - the target app's sign-in page. Choose a protection mode (Secure / Vulnerable / Validation) and sign in.
2. **/panel** - the test panel. It opens only after a successful login. Shows a red banner if the login was an SQL injection bypass.
3. **/scan** - URL scanner. Paste a URL, it is parsed (never opened), every parameter is scored and tested against a demo product page.
4. **/comments** - comment form with SQL injection + XSS detection and a public comment wall.
5. **/comments/inbox** - admin inbox: who sent each comment (by email), the message, status and what was detected.
6. **/logs** - security logs, charts, filters and CSV export.
7. **/about** - how the project works.

Log out from the top bar. A blocked or failed login stays on the login page.

## Features
- Regex based SQL injection detection engine (10 attack categories)
- Popup alert when an attack is blocked
- Three modes: **Vulnerable**, **Secure** (detection + parameterized query), **Input Validation** (whitelist + parameterized query)
- Compare mode runs all three side by side
- Parameterized queries as the real defence
- File logging (`logs/security_log.txt`) with a log viewer and statistics dashboard
- **Input normalization** (URL / HTML-entity / unicode / `/**/` decoding) so encoded attacks are caught
- **Risk score** (0-100, Safe to Critical) with matched parts highlighted
- **Live risk meter** on the home page while typing (`/api/analyze`)
- **Attack playground** with an explanation for every payload
- **Query visualizer**: injected part of the SQL is highlighted in Vulnerable mode
- **Logs dashboard**: charts, search/filter, CSV export, auto-refresh
- Dark / light theme toggle
- Unit tests

## Project Structure
```
sqli_detector_project/
|-- app.py            Flask routes
|-- auth.py           vulnerable_login / secure_login
|-- detector.py       detection engine, risk score, highlight
|-- normalizer.py     input decoding
|-- payloads.py       attack playground payloads
|-- urlscan.py        URL parsing + tests on the demo product page
|-- comments.py       comment form modes + inbox queries
|-- results.py        shared result shape
|-- validator.py      input validation (whitelist)
|-- patterns.py       SQLi regex patterns
|-- database.py       in-memory SQLite demo DB
|-- logger.py         logging, reading, stats
|-- config.py         settings
|-- requirements.txt
|-- run.bat           one-click start (Windows)
|-- templates/        base, login, panel, url_scan, comment_form, inbox, logs, about, _cards
|-- static/           style.css, script.js
|-- tests/            test_detector.py, test_validator.py, test_auth.py, test_advanced.py, test_urlscan_comments.py
`-- logs/             security_log.txt (auto created)
```

## Run
```
pip install -r requirements.txt
python app.py
```
Open http://127.0.0.1:5000 (it redirects to the login page)  (Windows: double click `run.bat`)

## Run tests
```
python -m unittest discover tests -v
```

## Demo credentials
| username | password |
|----------|----------|
| admin    | admin123 |
| ali      | ali@123  |
| sara     | sara@456 |

## Try these attacks (URL scanner)
- `http://localhost:5000/product?id=1 OR 1=1`
- `http://localhost:5000/product?id=0 UNION SELECT 1,username,0,password FROM users`
- `http://localhost:5000/product?id=1%20OR%201%3D1`

## Try these attacks (login)
- `admin' OR '1'='1`
- `admin'--`
- `' UNION SELECT 1,2--`
- `x'; DROP TABLE users;--`

## Note
For educational use on localhost only. Never deploy the vulnerable mode on a real server.

## Input validation rules (config.py)
- Username: letters, numbers, `_` only, 3-20 characters
- Password: letters, numbers and `@ # $ % ^ & * ! _ . -`, 4-30 characters
- Quotes, spaces and semicolons are rejected before reaching the database

## Detection vs Validation
| | Detection (Secure mode) | Validation (Validation mode) |
|---|---|---|
| Approach | Blacklist - finds bad patterns | Whitelist - allows only good input |
| Strictness | Can miss new attack patterns | Very strict, rejects anything unexpected |
