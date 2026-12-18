"""Known SQL injection patterns (name, regex) and their risk weights."""

SQLI_PATTERNS = [
    ("Tautology (OR 1=1 / ' OR '1'='1)", r"(\'|\")\s*(or|and)\s+(\'|\"|\d)"),
    ("Numeric tautology",                r"\b(or|and)\b\s+\d+\s*=\s*\d+"),
    ("SQL comment injection",            r"(--|#|/\*)"),
    ("Stacked query",                    r";\s*(drop|delete|insert|update|alter|create)\b"),
    ("UNION based",                      r"\bunion\b\s+(all\s+)?\bselect\b"),
    ("DROP / TRUNCATE table",            r"\b(drop|truncate)\s+table\b"),
    ("SELECT ... FROM",                  r"\bselect\b.+\bfrom\b"),
    ("Time based (sleep/benchmark)",     r"\bsleep\s*\(|\bbenchmark\s*\("),
    ("Quote + semicolon",                r"(\'|\")\s*;"),
    ("Hex encoding",                     r"0x[0-9a-fA-F]+"),
]

# Risk weight of each pattern (adds up to the 0-100 score)
WEIGHTS = {
    "Tautology (OR 1=1 / ' OR '1'='1)": 35,
    "Numeric tautology": 30,
    "SQL comment injection": 20,
    "Stacked query": 45,
    "UNION based": 45,
    "DROP / TRUNCATE table": 50,
    "SELECT ... FROM": 30,
    "Time based (sleep/benchmark)": 40,
    "Quote + semicolon": 25,
    "Hex encoding": 15,
}

OBFUSCATION_BONUS = 10   # extra score when the input was encoded/hidden

# Used only for the comment form (stored XSS is the classic comment-box attack)
XSS_PATTERNS = [
    ("XSS: script tag",         r"<\s*/?\s*script\b"),
    ("XSS: event handler",      r"\bon(error|load|click|mouseover|mouseenter|focus|submit|change|input|toggle)\s*="),
    ("XSS: javascript: URI",    r"javascript\s*:"),
    ("XSS: dangerous HTML tag", r"<\s*(iframe|img|svg|object|embed|body|link|meta)\b"),
]
WEIGHTS.update({
    "XSS: script tag": 50,
    "XSS: event handler": 40,
    "XSS: javascript: URI": 40,
    "XSS: dangerous HTML tag": 35,
})
