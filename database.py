"""Demo database (in-memory SQLite) - no setup needed."""
import sqlite3

conn = sqlite3.connect(":memory:", check_same_thread=False)


def init_db():
    # login accounts
    conn.execute("CREATE TABLE IF NOT EXISTS users (username TEXT, password TEXT)")
    conn.execute("DELETE FROM users")
    conn.executemany(
        "INSERT INTO users VALUES (?, ?)",
        [("admin", "admin123"), ("ali", "ali@123"), ("sara", "sara@456")],
    )
    # demo shop for the URL scanner (/product?id=...)
    conn.execute("CREATE TABLE IF NOT EXISTS products (id INTEGER, name TEXT, price REAL, note TEXT)")
    conn.execute("DELETE FROM products")
    conn.executemany(
        "INSERT INTO products VALUES (?, ?, ?, ?)",
        [(1, "USB-C Cable", 9.99, "internal: supplier cost 2.10"),
         (2, "Wireless Mouse", 19.50, "internal: supplier cost 6.40"),
         (3, "Mechanical Keyboard", 59.00, "internal: supplier cost 21.00"),
         (4, "Laptop Stand", 24.00, "internal: supplier cost 8.75"),
         (5, "Webcam HD", 39.90, "internal: supplier cost 14.20")],
    )
    # public comment wall (written by the mode-specific INSERT)
    conn.execute("""CREATE TABLE IF NOT EXISTS comments (
        id INTEGER PRIMARY KEY AUTOINCREMENT, created TEXT, name TEXT, email TEXT, message TEXT)""")
    conn.execute("DELETE FROM comments")
    # admin inbox: every submission is recorded here with a trusted, parameterized INSERT
    conn.execute("""CREATE TABLE IF NOT EXISTS submissions (
        id INTEGER PRIMARY KEY AUTOINCREMENT, created TEXT, ip TEXT, mode TEXT,
        name TEXT, email TEXT, message TEXT, status TEXT, result_msg TEXT,
        risk_score INTEGER, risk_level TEXT, attack_types TEXT)""")
    conn.execute("DELETE FROM submissions")
    conn.commit()


init_db()
