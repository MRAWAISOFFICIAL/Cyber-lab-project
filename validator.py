"""Input validation (WHITELIST): only allowed characters and lengths are accepted.

Detection (blacklist) looks for bad input; validation (whitelist) allows only
good input. That makes it the stricter and safer approach.
"""
import re

import config

_USER_RE = re.compile(rf"^[{config.USERNAME_ALLOWED}]{{{config.USERNAME_MIN},{config.USERNAME_MAX}}}$")
_PASS_RE = re.compile(rf"^[{config.PASSWORD_ALLOWED}]{{{config.PASSWORD_MIN},{config.PASSWORD_MAX}}}$")


def validate_username(username: str):
    if not username:
        return "Username is empty"
    if not _USER_RE.match(username):
        return (f"Invalid username: only letters, numbers and _ are allowed "
                f"({config.USERNAME_MIN}-{config.USERNAME_MAX} characters)")
    return None


def validate_password(password: str):
    if not password:
        return "Password is empty"
    if not _PASS_RE.match(password):
        return (f"Invalid password: {config.PASSWORD_MIN}-{config.PASSWORD_MAX} characters, "
                "quotes / spaces / semicolons are not allowed")
    return None


def validate_input(username: str, password: str) -> list:
    """Returns a list of errors (empty list = input is valid)."""
    errors = [validate_username(username), validate_password(password)]
    return [e for e in errors if e]


# ---- URL scanner (only one parameter is expected: a numeric id) ----
_ID_RE = re.compile(r"^\d{1,6}$")


def validate_url_params(params: list) -> list:
    """params = list of (name, value). Whitelist: exactly one 'id', digits only."""
    errors = [f"Unexpected parameter '{n}': only 'id' is allowed" for n, _ in params if n != "id"]
    ids = [v for n, v in params if n == "id"]
    if not ids:
        errors.append("Missing parameter 'id'")
    elif len(ids) > 1:
        errors.append("Parameter 'id' must appear only once")
    elif not _ID_RE.match(ids[0]):
        errors.append("Invalid id: digits only, 1-6 characters")
    return errors


# ---- Comment form ----
_NAME_RE = re.compile(rf"^[{config.COMMENT_NAME_ALLOWED}]{{{config.COMMENT_NAME_MIN},{config.COMMENT_NAME_MAX}}}$")
_MSG_RE = re.compile(rf"^[{config.COMMENT_MESSAGE_ALLOWED}]{{{config.COMMENT_MESSAGE_MIN},{config.COMMENT_MESSAGE_MAX}}}$")
_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]{1,40}@[A-Za-z0-9.\-]{1,40}\.[A-Za-z]{2,10}$")


def validate_comment(name: str, email: str, message: str) -> list:
    errors = []
    if not _NAME_RE.match(name or ""):
        errors.append(f"Invalid name: letters, spaces, dot and hyphen only "
                      f"({config.COMMENT_NAME_MIN}-{config.COMMENT_NAME_MAX} characters)")
    if not _EMAIL_RE.match(email or ""):
        errors.append("Invalid email: use a normal address like name@example.com")
    if not _MSG_RE.match(message or ""):
        errors.append(f"Invalid comment: letters, numbers and . , ! ? : - only "
                      f"({config.COMMENT_MESSAGE_MIN}-{config.COMMENT_MESSAGE_MAX} characters)")
    return errors
