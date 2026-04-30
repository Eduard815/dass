# Aici cream toate tabelele si operatiile SQL

import sqlite3
import os
from datetime import datetime

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "database.db")


def now():
    return datetime.now().isoformat(timespec="seconds")


def get_db_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def column_exists(cur, table_name, column_name):
    cur.execute(f"PRAGMA table_info({table_name})")
    columns = cur.fetchall()

    for column in columns:
        if column["name"] == column_name:
            return True

    return False


def add_column_if_missing(cur, table_name, column_name, column_definition):
    if not column_exists(cur, table_name, column_name):
        cur.execute(f"ALTER TABLE {table_name} ADD COLUMN {column_name} {column_definition}")


def init_db():
    conn = get_db_connection()
    cur = conn.cursor()

    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'ANALYST',
            created_at TEXT NOT NULL,
            locked INTEGER NOT NULL DEFAULT 0
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS tickets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            description TEXT NOT NULL,
            severity TEXT NOT NULL DEFAULT 'LOW',
            status TEXT NOT NULL DEFAULT 'OPEN',
            owner_id INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            FOREIGN KEY (owner_id) REFERENCES users(id)
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            action TEXT NOT NULL,
            resource TEXT NOT NULL,
            resource_id TEXT,
            timestamp TEXT NOT NULL,
            ip_address TEXT,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS reset_tokens (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            token TEXT,
            used INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)

    # Modificare pe fixed: coloane pentru blocare temporara dupa incercari esuate
    add_column_if_missing(cur, "users", "failed_login_count", "INTEGER NOT NULL DEFAULT 0")
    add_column_if_missing(cur, "users", "locked_until", "TEXT")

    # Modificare pe fixed: reset tokenurile au hash, expirare si data folosirii
    add_column_if_missing(cur, "reset_tokens", "token_hash", "TEXT")
    add_column_if_missing(cur, "reset_tokens", "expires_at", "TEXT")
    add_column_if_missing(cur, "reset_tokens", "used_at", "TEXT")

    # Modificare pe fixed: tabel pentru JWT-uri invalidate la logout
    cur.execute("""
        CREATE TABLE IF NOT EXISTS revoked_tokens (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            jti TEXT UNIQUE NOT NULL,
            expires_at TEXT NOT NULL,
            revoked_at TEXT NOT NULL
        )
    """)

    conn.commit()
    conn.close()


############ USERS

def create_user(email, password_hash, role):
    conn = get_db_connection()
    cur = conn.cursor()

    cur.execute("""
        INSERT INTO users
        (email, password_hash, role, created_at, locked, failed_login_count, locked_until)
        VALUES (?, ?, ?, ?, 0, 0, NULL)
    """, (email.lower(), password_hash, role, now()))

    conn.commit()
    user_id = cur.lastrowid
    conn.close()

    return user_id


def get_user_by_email(email):
    conn = get_db_connection()
    cur = conn.cursor()

    cur.execute("""
        SELECT *
        FROM users
        WHERE email = ?
    """, (email.lower(),))

    user = cur.fetchone()
    conn.close()

    return user


def get_user_by_id(user_id):
    conn = get_db_connection()
    cur = conn.cursor()

    cur.execute("""
        SELECT *
        FROM users
        WHERE id = ?
    """, (user_id,))

    user = cur.fetchone()
    conn.close()

    return user


def get_all_users_safe():
    conn = get_db_connection()
    cur = conn.cursor()

    # Modificare pe fixed: nu returnam hash-ul parolei
    cur.execute("""
        SELECT id, email, role, created_at, locked, failed_login_count, locked_until
        FROM users
        ORDER BY id ASC
    """)

    users = cur.fetchall()
    conn.close()

    return users


def update_user_password(user_id, new_password_hash):
    conn = get_db_connection()
    cur = conn.cursor()

    cur.execute("""
        UPDATE users
        SET password_hash = ?, failed_login_count = 0, locked = 0, locked_until = NULL
        WHERE id = ?
    """, (new_password_hash, user_id))

    conn.commit()
    conn.close()


def reset_failed_logins(user_id):
    conn = get_db_connection()
    cur = conn.cursor()

    cur.execute("""
        UPDATE users
        SET failed_login_count = 0, locked = 0, locked_until = NULL
        WHERE id = ?
    """, (user_id,))

    conn.commit()
    conn.close()


def increment_failed_login(user_id, lock_until=None):
    conn = get_db_connection()
    cur = conn.cursor()

    if lock_until:
        cur.execute("""
            UPDATE users
            SET failed_login_count = failed_login_count + 1,
                locked = 1,
                locked_until = ?
            WHERE id = ?
        """, (lock_until, user_id))
    else:
        cur.execute("""
            UPDATE users
            SET failed_login_count = failed_login_count + 1
            WHERE id = ?
        """, (user_id,))

    conn.commit()
    conn.close()


############ RESET TOKENS

def create_reset_token(user_id, token_hash, expires_at):
    conn = get_db_connection()
    cur = conn.cursor()

    # Modificare pe fixed: invalidam tokenurile vechi nefolosite ale aceluiasi user
    cur.execute("""
        UPDATE reset_tokens
        SET used = 1, used_at = ?
        WHERE user_id = ? AND used = 0
    """, (now(), user_id))

    cur.execute("""
        INSERT INTO reset_tokens
        (user_id, token, token_hash, used, created_at, expires_at, used_at)
        VALUES (?, NULL, ?, 0, ?, ?, NULL)
    """, (user_id, token_hash, now(), expires_at))

    conn.commit()
    conn.close()


def get_valid_reset_token_by_hash(token_hash):
    conn = get_db_connection()
    cur = conn.cursor()

    # Modificare pe fixed: tokenul trebuie sa fie nefolosit si neexpirat
    cur.execute("""
        SELECT *
        FROM reset_tokens
        WHERE token_hash = ?
          AND used = 0
          AND expires_at > ?
        ORDER BY id DESC
        LIMIT 1
    """, (token_hash, now()))

    reset_token = cur.fetchone()
    conn.close()

    return reset_token


def mark_reset_token_used(reset_token_id):
    conn = get_db_connection()
    cur = conn.cursor()

    # Modificare pe fixed: tokenul devine one-time dupa folosire
    cur.execute("""
        UPDATE reset_tokens
        SET used = 1, used_at = ?
        WHERE id = ?
    """, (now(), reset_token_id))

    conn.commit()
    conn.close()


############ JWT REVOCATION

def revoke_jwt(jti, expires_at):
    conn = get_db_connection()
    cur = conn.cursor()

    # Modificare pe fixed: JWT-ul este salvat ca revocat dupa logout
    cur.execute("""
        INSERT OR IGNORE INTO revoked_tokens
        (jti, expires_at, revoked_at)
        VALUES (?, ?, ?)
    """, (jti, expires_at, now()))

    conn.commit()
    conn.close()


def is_jwt_revoked(jti):
    conn = get_db_connection()
    cur = conn.cursor()

    cur.execute("""
        SELECT id
        FROM revoked_tokens
        WHERE jti = ?
        LIMIT 1
    """, (jti,))

    revoked = cur.fetchone()
    conn.close()

    return revoked is not None


############ TICKETS CRUD

def create_ticket(title, description, severity, status, owner_id):
    conn = get_db_connection()
    cur = conn.cursor()

    created_at = now()

    cur.execute("""
        INSERT INTO tickets
        (title, description, severity, status, owner_id, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (
        title,
        description,
        severity,
        status,
        owner_id,
        created_at,
        created_at
    ))

    conn.commit()
    ticket_id = cur.lastrowid
    conn.close()

    return ticket_id


def get_tickets_for_user(user):
    conn = get_db_connection()
    cur = conn.cursor()

    # Modificare pe fixed: managerul vede toate ticketele, analistul vede doar propriile tickete
    if user["role"] == "MANAGER":
        cur.execute("""
            SELECT tickets.*, users.email AS owner_email
            FROM tickets
            JOIN users ON tickets.owner_id = users.id
            ORDER BY tickets.id DESC
        """)
    else:
        cur.execute("""
            SELECT tickets.*, users.email AS owner_email
            FROM tickets
            JOIN users ON tickets.owner_id = users.id
            WHERE tickets.owner_id = ?
            ORDER BY tickets.id DESC
        """, (user["id"],))

    tickets = cur.fetchall()
    conn.close()

    return tickets


def get_ticket_by_id(ticket_id):
    conn = get_db_connection()
    cur = conn.cursor()

    cur.execute("""
        SELECT tickets.*, users.email AS owner_email
        FROM tickets
        JOIN users ON tickets.owner_id = users.id
        WHERE tickets.id = ?
    """, (ticket_id,))

    ticket = cur.fetchone()
    conn.close()

    return ticket


def update_ticket(ticket_id, title, description, severity, status):
    conn = get_db_connection()
    cur = conn.cursor()

    cur.execute("""
        UPDATE tickets
        SET title = ?, description = ?, severity = ?, status = ?, updated_at = ?
        WHERE id = ?
    """, (
        title,
        description,
        severity,
        status,
        now(),
        ticket_id
    ))

    conn.commit()
    conn.close()


def delete_ticket(ticket_id):
    conn = get_db_connection()
    cur = conn.cursor()

    cur.execute("""
        DELETE FROM tickets
        WHERE id = ?
    """, (ticket_id,))

    conn.commit()
    conn.close()


def search_tickets_fixed(query, user):
    conn = get_db_connection()
    cur = conn.cursor()

    # Modificare pe fixed: cautarea foloseste query parametrizat, fara concatenare SQL
    search_value = f"%{query}%"

    base_sql = """
        SELECT tickets.*, users.email AS owner_email
        FROM tickets
        JOIN users ON tickets.owner_id = users.id
        WHERE (
            CAST(tickets.id AS TEXT) LIKE ?
            OR tickets.title LIKE ?
            OR tickets.description LIKE ?
            OR tickets.severity LIKE ?
            OR tickets.status LIKE ?
            OR users.email LIKE ?
        )
    """

    params = [
        search_value,
        search_value,
        search_value,
        search_value,
        search_value,
        search_value
    ]

    # Modificare pe fixed: aanalistul cauta doar in propriile tickete
    if user["role"] != "MANAGER":
        base_sql += " AND tickets.owner_id = ?"
        params.append(user["id"])

    base_sql += " ORDER BY tickets.id DESC"

    cur.execute(base_sql, params)

    tickets = cur.fetchall()
    conn.close()

    return tickets


############ AUDIT LOGS

def insert_audit_log(user_id, action, resource, resource_id, ip_address):
    conn = get_db_connection()
    cur = conn.cursor()

    cur.execute("""
        INSERT INTO audit_logs
        (user_id, action, resource, resource_id, timestamp, ip_address)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (
        user_id,
        action,
        resource,
        resource_id,
        now(),
        ip_address
    ))

    conn.commit()
    conn.close()


def get_audit_logs():
    conn = get_db_connection()
    cur = conn.cursor()

    cur.execute("""
        SELECT audit_logs.*, users.email
        FROM audit_logs
        LEFT JOIN users ON audit_logs.user_id = users.id
        ORDER BY audit_logs.id DESC
        LIMIT 100
    """)

    logs = cur.fetchall()
    conn.close()

    return logs
    
    
