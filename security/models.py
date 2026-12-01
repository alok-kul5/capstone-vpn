import sqlite3
from werkzeug.security import generate_password_hash, check_password_hash
from .secure_log import encrypt_text, decrypt_text

def _ensure_tables():
    conn = sqlite3.connect("security.db")
    conn.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password_hash TEXT)")
    conn.execute("CREATE TABLE IF NOT EXISTS security_log (id INTEGER PRIMARY KEY, timestamp TEXT, event_type TEXT, detail_enc TEXT)")
    conn.commit(); conn.close()

_ensure_tables() 

def init_db():
    conn = sqlite3.connect("security.db")
    conn.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password_hash TEXT)")
    conn.execute("CREATE TABLE IF NOT EXISTS security_log (id INTEGER PRIMARY KEY, timestamp TEXT, event_type TEXT, detail_enc TEXT)")
    conn.commit(); conn.close()

def create_user(username, password):
    conn = sqlite3.connect("security.db")
    conn.execute("INSERT OR IGNORE INTO users (username, password_hash) VALUES (?, ?)",
                 (username, generate_password_hash(password)))
    conn.commit(); conn.close()

def verify_user(username, password):
    conn = sqlite3.connect("security.db")
    row = conn.execute("SELECT password_hash FROM users WHERE username=?", (username,)).fetchone()
    conn.close()
    return row is not None and check_password_hash(row[0], password)

def log_event(event_type, detail):
    from datetime import datetime
    conn = sqlite3.connect("security.db")
    conn.execute("INSERT INTO security_log (timestamp, event_type, detail_enc) VALUES (?,?,?)",
                 (datetime.now().isoformat(), event_type, encrypt_text(detail)))
    conn.commit(); conn.close()

def check_brute_force(username, threshold=5, window_minutes=10):
    conn = sqlite3.connect("security.db")
    row = conn.execute("""SELECT COUNT(*) FROM security_log
        WHERE event_type='LOGIN_FAILED' AND timestamp > datetime('now', ?)""",
        (f'-{window_minutes} minutes',)).fetchone()
    conn.close()
    if row[0] >= threshold:
        log_event("ACCOUNT_LOCKED", username)
        return True
    return False

def read_security_log(limit=50):
    conn = sqlite3.connect("security.db"); conn.row_factory = sqlite3.Row
    rows = conn.execute("SELECT * FROM security_log ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    conn.close()
    return [{**dict(r), "detail": decrypt_text(r["detail_enc"])} for r in rows]