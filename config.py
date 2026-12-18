"""Project settings (all configuration in one place)."""
import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
LOG_DIR = BASE_DIR / "logs"
LOG_FILE = LOG_DIR / "security_log.txt"

HOST = "127.0.0.1"   # localhost only
PORT = 5000
DEBUG = False
APP_TITLE = "SQL Injection Detection Lab"
SECRET_KEY = secrets.token_hex(16)   # session signing key (new on every restart)

# ---- Input validation rules (whitelist) ----
USERNAME_MIN, USERNAME_MAX = 3, 20
PASSWORD_MIN, PASSWORD_MAX = 4, 30
USERNAME_ALLOWED = r"A-Za-z0-9_"              # letters, numbers, underscore
PASSWORD_ALLOWED = r"A-Za-z0-9@#$%^&*!_.\-"   # quotes, spaces, semicolons NOT allowed

# ---- Comment form validation rules (whitelist) ----
COMMENT_NAME_MIN, COMMENT_NAME_MAX = 2, 40
COMMENT_NAME_ALLOWED = r"A-Za-z .\-"                     # letters, space, dot, hyphen
COMMENT_MESSAGE_MIN, COMMENT_MESSAGE_MAX = 2, 300
COMMENT_MESSAGE_ALLOWED = r"A-Za-z0-9 .,!?:\-\r\n"       # no quotes, brackets, < > or semicolons
