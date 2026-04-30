# Aici cream toate tabelele si operatiile SQL

import sqlite3
import os
from datetime import datetime

BASE_DIR = os.path.dirname(os.path.abspath(__file__))   # folderul in care se afla models.py
DB_PATH = os.path.join(BASE_DIR, "database.db")


def now():
    return datetime.now().isoformat(timespec="seconds") # data si ora curenta


# deschide o conexiune la baza de date
def get_db_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


# initializam baza de date si cream structura ei
def init_db():
    conn = get_db_connection()
    cur = conn.cursor()         # cursorul == obiectul prin care executam comenzi SQL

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

    # tabel auxiliar pentru functionarea resetarii parolei
    cur.execute("""
        CREATE TABLE IF NOT EXISTS reset_tokens (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            token TEXT NOT NULL,
            used INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)

    # salvam modificarile facute in baza de date
    conn.commit()
    conn.close()



############ USERS

def create_user(email, password_hash, role):
    conn = get_db_connection()
    cur = conn.cursor()
    
    # VALUES foloseste parametri SQL, pentru fiecare '?' se va inlocui cu email, password_hash, role, now()
    cur.execute("""
        INSERT INTO users (email, password_hash, role, created_at, locked)
        VALUES (?, ?, ?, ?, 0)
    """, (email, password_hash, role, now()))

    conn.commit()
    user_id = cur.lastrowid     # luam id-ul userului abia creat
    conn.close()

    return user_id


# folosim la register, login si forgot password
def get_user_by_email(email):
    conn = get_db_connection()
    cur = conn.cursor()

    cur.execute("""
        SELECT * FROM users
        WHERE email = ?
    """, (email,))

    user = cur.fetchone()   # fetcham un user daca am gasit, altfel None
    conn.close()

    return user


# Asta va fi folosit dupa ce se decodeaza JWT-ul; JWT-ul contine id-ul userului;
# Backendul va lua id-ul si apoi cauta userul in baza de date
def get_user_by_id(user_id):
    conn = get_db_connection()
    cur = conn.cursor()

    cur.execute("""
        SELECT * FROM users
        WHERE id = ?
    """, (user_id,))

    user = cur.fetchone()
    conn.close()

    return user


# Returneaza toti utilizatorii
# In versiunea vulnerabila este folosit de endpointul de debug care expune inclusiv coloana password_hash
def get_all_users():
    conn = get_db_connection()
    cur = conn.cursor()

    cur.execute("""
        SELECT id, email, password_hash, role, created_at, locked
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
        SET password_hash = ?
        WHERE id = ?
    """, (new_password_hash, user_id))

    conn.commit()
    conn.close()




########### RESET TOKENS

# creeaza un token de resetare a parolei pentru un user
# va ramane valid dupa folosire in versiunea vulnerabila
def create_reset_token(user_id, token):
    conn = get_db_connection()
    cur = conn.cursor()

    cur.execute("""
        INSERT INTO reset_tokens (user_id, token, used, created_at)
        VALUES (?, ?, 0, ?)
    """, (user_id, token, now()))

    conn.commit()
    conn.close()


def get_reset_token(token):
    conn = get_db_connection()
    cur = conn.cursor()

    # ORDER BY id DESC pentru a returna cel mai recent daca exista mai multe randuri cu acelasi token
    cur.execute("""
        SELECT * FROM reset_tokens
        WHERE token = ?
        ORDER BY id DESC
        LIMIT 1
    """, (token,))

    reset_token = cur.fetchone()
    conn.close()

    return reset_token


# Nu exista functie de invalidare token folosita; tokenul ramane reutilizabil; perfect pentru versiunea vulnerabila



########## TICKETS CRUD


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


# returneaza toate ticketele tuturor utilizatorilor
def get_all_tickets():
    conn = get_db_connection()
    cur = conn.cursor()

    
    cur.execute("""
        SELECT tickets.*, users.email AS owner_email
        FROM tickets
        JOIN users ON tickets.owner_id = users.id
        ORDER BY tickets.id DESC
    """)

    tickets = cur.fetchall()
    conn.close()

    return tickets


def get_ticket_by_id(ticket_id):
    conn = get_db_connection()
    cur = conn.cursor()

    
    # in versiunea vulnerabila, nu se verifica owner_id
    # orice user conectat poate vedea orice ticket daca stie id-ul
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

    # in versiunea vulnerabila, orice utilizator conectat poate modifica orice ticket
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


# sterge ticketul dupa id, fara sa verifice ownerul
def delete_ticket(ticket_id):
    conn = get_db_connection()
    cur = conn.cursor()

    # orice utilizator logat poate sterge orice ticket
    cur.execute("""
        DELETE FROM tickets
        WHERE id = ?
    """, (ticket_id,))

    conn.commit()
    conn.close()



# In functia asta vom avea SQL injection
def search_tickets_vulnerable(query):
    conn = get_db_connection()
    cur = conn.cursor()

    # query-ul este construit prin f-string, introducand direct inputul userului in SQL
    # Nu am folosit '?' pentru a exista vulnerabilitate
    sql = f"""
        SELECT tickets.*, users.email AS owner_email
        FROM tickets
        JOIN users ON tickets.owner_id = users.id
        WHERE CAST(tickets.id AS TEXT) LIKE '%{query}%'
           OR tickets.title LIKE '%{query}%'
           OR tickets.description LIKE '%{query}%'
           OR tickets.severity LIKE '%{query}%'
           OR tickets.status LIKE '%{query}%'
           OR users.email LIKE '%{query}%'
        ORDER BY tickets.id DESC
    """

    cur.execute(sql)
    tickets = cur.fetchall()

    conn.close()
    return tickets



######### AUDIT LOGS


# insereaza un eveniment in tabelul audit_logs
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


# returneaza ultimele 100 de loguri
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
