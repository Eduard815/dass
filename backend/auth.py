# Aici definim rutele aplicatiei; aici vin requesturile de la frontend si de la scripturile de test

from flask import Blueprint, request, jsonify, send_from_directory
import os
import time
from datetime import datetime, timedelta

from models import (
    create_user,
    get_user_by_email,
    get_user_by_id,
    get_all_users_safe,
    update_user_password,
    create_reset_token,
    get_valid_reset_token_by_hash,
    mark_reset_token_used,
    revoke_jwt,
    is_jwt_revoked,
    create_ticket,
    get_tickets_for_user,
    get_ticket_by_id,
    update_ticket,
    delete_ticket,
    search_tickets_fixed,
    get_audit_logs,
    reset_failed_logins,
    increment_failed_login
)

from security import (
    validate_password_fixed,
    store_password_fixed,
    check_password_fixed,
    check_dummy_password,
    create_jwt_fixed,
    decode_jwt_fixed,
    generate_reset_token_fixed,
    hash_reset_token,
    reset_token_expiration
)

from audit import log_event

auth_bp = Blueprint("auth", __name__)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
FRONTEND_DIR = os.path.join(os.path.dirname(BASE_DIR), "frontend")

MAX_LOGIN_ATTEMPTS = 5
LOCKOUT_MINUTES = 5


########### HELPERS

def client_ip():
    return request.remote_addr or "unknown"


def client_error(message="Invalid request", status_code=400):
    return jsonify({
        "error": message
    }), status_code


def generic_auth_error():
    # Modificare pe fixed: mesaj unic pentru a preveni user enumeration
    return jsonify({
        "error": "Invalid credentials"
    }), 401


def get_token_from_header():
    auth_header = request.headers.get("Authorization", "")

    if not auth_header.startswith("Bearer "):
        return None

    return auth_header.replace("Bearer ", "").strip()


def parse_jwt_exp(payload):
    exp = payload.get("exp")

    if isinstance(exp, int):
        return datetime.utcfromtimestamp(exp).isoformat(timespec="seconds")

    return (datetime.utcnow() + timedelta(minutes=15)).isoformat(timespec="seconds")


def current_user():
    token = get_token_from_header()

    if not token:
        return None

    payload = decode_jwt_fixed(token)

    if not payload:
        return None

    # Modificare pe fixed: verificam daca JWT-ul a fost revocat la logout
    jti = payload.get("jti")

    if not jti or is_jwt_revoked(jti):
        return None

    user_id = payload.get("sub")

    if not user_id:
        return None

    return get_user_by_id(user_id)


def current_payload():
    token = get_token_from_header()

    if not token:
        return None

    payload = decode_jwt_fixed(token)

    if not payload:
        return None

    jti = payload.get("jti")

    if not jti or is_jwt_revoked(jti):
        return None

    return payload


def require_auth():
    user = current_user()

    if not user:
        return None, jsonify({
            "error": "Missing or invalid JWT token"
        }), 401

    return user, None, None


def is_locked(user):
    if user["locked"] != 1:
        return False

    locked_until = user["locked_until"]

    if not locked_until:
        return True

    try:
        locked_until_date = datetime.fromisoformat(locked_until)
    except ValueError:
        return True

    return datetime.now() < locked_until_date


def can_access_ticket(user, ticket):
    # Modificare pe fixed: control acces server-side pentru prevenirea IDOR
    if user["role"] == "MANAGER":
        return True

    return ticket["owner_id"] == user["id"]


def ticket_to_dict(ticket):
    return {
        "id": ticket["id"],
        "title": ticket["title"],
        "description": ticket["description"],
        "severity": ticket["severity"],
        "status": ticket["status"],
        "owner_id": ticket["owner_id"],
        "owner_email": ticket["owner_email"],
        "created_at": ticket["created_at"],
        "updated_at": ticket["updated_at"]
    }


######### FRONTEND ROUTES

@auth_bp.route("/register", methods=["GET"])
def register_page():
    return send_from_directory(FRONTEND_DIR, "register.html")


@auth_bp.route("/login", methods=["GET"])
def login_page():
    return send_from_directory(FRONTEND_DIR, "login.html")


@auth_bp.route("/dashboard", methods=["GET"])
def dashboard_page():
    return send_from_directory(FRONTEND_DIR, "dashboard.html")


@auth_bp.route("/reset-password", methods=["GET"])
def reset_password_page():
    return send_from_directory(FRONTEND_DIR, "reset-password.html")


########## AUTH API

@auth_bp.route("/api/register", methods=["POST"])
def api_register():
    data = request.get_json(silent=True) or {}

    email = data.get("email", "").strip().lower()
    password = data.get("password", "")

    # Modificare pe fixed: rolul nu mai este acceptat din request; orice cont nou este ANALYST
    role = "ANALYST"

    if not email or not password:
        return client_error("Email and password are required", 400)

    existing_user = get_user_by_email(email)

    if existing_user:
        log_event(
            user_id=None,
            action="REGISTER_FAILED",
            resource="auth",
            resource_id=None,
            ip_address=client_ip()
        )

        # Modificare pe fixed: mesaj generic ca sa nu confirmam daca emailul exista deja
        return client_error("Registration failed", 400)

    if not validate_password_fixed(password):
        log_event(
            user_id=None,
            action="REGISTER_FAILED_PASSWORD_POLICY",
            resource="auth",
            resource_id=None,
            ip_address=client_ip()
        )

        # Modificare pe fixed: mesaj clar pentru parola slaba
        return client_error("Password is too weak.", 400)

    password_hash = store_password_fixed(password)

    user_id = create_user(
        email=email,
        password_hash=password_hash,
        role=role
    )

    log_event(
        user_id=user_id,
        action="REGISTER_SUCCESS",
        resource="auth",
        resource_id=user_id,
        ip_address=client_ip()
    )

    return jsonify({
        "message": "User registered successfully",
        "user_id": user_id
    }), 201


@auth_bp.route("/api/login", methods=["POST"])
def api_login():
    data = request.get_json(silent=True) or {}

    email = data.get("email", "").strip().lower()
    password = data.get("password", "")

    user = get_user_by_email(email)

    if not user:
        # Modificare pe fixed: verificare dummy pentru raspuns mai uniform
        check_dummy_password(password)

        log_event(
            user_id=None,
            action="LOGIN_FAILED",
            resource="auth",
            resource_id=None,
            ip_address=client_ip()
        )

        time.sleep(0.2)
        return generic_auth_error()

    if is_locked(user):
        log_event(
            user_id=user["id"],
            action="LOGIN_FAILED_LOCKED",
            resource="auth",
            resource_id=user["id"],
            ip_address=client_ip()
        )

        # Modificare pe fixed: mesajul ramane generic
        time.sleep(0.2)
        return generic_auth_error()

    if not check_password_fixed(password, user["password_hash"]):
        failed_count = int(user["failed_login_count"]) + 1

        lock_until = None

        if failed_count >= MAX_LOGIN_ATTEMPTS:
            # Modificare pe fixed: blocare temporara dupa incercari esuate repetate
            lock_until = (datetime.now() + timedelta(minutes=LOCKOUT_MINUTES)).isoformat(timespec="seconds")

        increment_failed_login(user["id"], lock_until=lock_until)

        log_event(
            user_id=user["id"],
            action="LOGIN_FAILED",
            resource="auth",
            resource_id=user["id"],
            ip_address=client_ip()
        )

        time.sleep(0.2)
        return generic_auth_error()

    reset_failed_logins(user["id"])

    token = create_jwt_fixed(user)

    log_event(
        user_id=user["id"],
        action="LOGIN_SUCCESS",
        resource="auth",
        resource_id=user["id"],
        ip_address=client_ip()
    )

    return jsonify({
        "message": "Login successful",
        "token": token,
        "user": {
            "id": user["id"],
            "email": user["email"],
            "role": user["role"]
        }
    }), 200


@auth_bp.route("/api/logout", methods=["POST"])
def api_logout():
    token = get_token_from_header()
    payload = current_payload()

    if payload:
        # Modificare pe fixed: tokenul este invalidat server-side la logout
        revoke_jwt(
            jti=payload["jti"],
            expires_at=parse_jwt_exp(payload)
        )

        log_event(
            user_id=payload.get("sub"),
            action="LOGOUT",
            resource="auth",
            resource_id=payload.get("sub"),
            ip_address=client_ip()
        )

    return jsonify({
        "message": "Logout successful"
    }), 200


@auth_bp.route("/api/me", methods=["GET"])
def api_me():
    user, error_response, status_code = require_auth()

    if error_response:
        return error_response, status_code

    return jsonify({
        "id": user["id"],
        "email": user["email"],
        "role": user["role"],
        "created_at": user["created_at"],
        "locked": user["locked"]
    }), 200


######### PASSWORD RESET API

@auth_bp.route("/api/forgot-password", methods=["POST"])
def api_forgot_password():
    data = request.get_json(silent=True) or {}

    email = data.get("email", "").strip().lower()
    user = get_user_by_email(email)

    # Modificare pe fixed: raspuns generic, indiferent daca emailul exista sau nu
    generic_response = jsonify({
        "message": "If the account exists, a reset link was generated."
    })

    if not user:
        log_event(
            user_id=None,
            action="PASSWORD_RESET_REQUEST",
            resource="auth",
            resource_id=None,
            ip_address=client_ip()
        )

        return generic_response, 200

    token = generate_reset_token_fixed()
    token_hash = hash_reset_token(token)
    expires_at = reset_token_expiration().isoformat(timespec="seconds")

    create_reset_token(
        user_id=user["id"],
        token_hash=token_hash,
        expires_at=expires_at
    )

    log_event(
        user_id=user["id"],
        action="PASSWORD_RESET_TOKEN_CREATED",
        resource="auth",
        resource_id=user["id"],
        ip_address=client_ip()
    )

    # Modificare pe fixed: tokenul nu mai este returnat in raspunsul HTTP
    # Modificare pe fixed: pentru demo local, tokenul este salvat intr-un fisier local, nu in raspunsul HTTP
    reset_demo_path = os.path.join(BASE_DIR, "latest_reset_link.txt")

    with open(reset_demo_path, "w", encoding="utf-8") as reset_file:
        reset_file.write(f"Email: {email}\n")
        reset_file.write(f"Reset link: http://127.0.0.1:5000/reset-password?token={token}\n")
        reset_file.write(f"Reset token: {token}\n")
        reset_file.write(f"Expires at: {expires_at}\n")
        reset_file.flush()
        os.fsync(reset_file.fileno())

    return generic_response, 200


@auth_bp.route("/api/reset-password", methods=["POST"])
def api_reset_password():
    data = request.get_json(silent=True) or {}

    token = data.get("token", "").strip()
    new_password = data.get("new_password", "")

    if not token or not new_password:
        return client_error("Invalid reset request", 400)

    token_hash = hash_reset_token(token)
    reset_token = get_valid_reset_token_by_hash(token_hash)

    if not reset_token:
        log_event(
            user_id=None,
            action="PASSWORD_RESET_FAILED",
            resource="auth",
            resource_id=None,
            ip_address=client_ip()
        )

        # Modificare pe fixed: mesaj generic pentru token invalid, expirat sau folosit
        return client_error("Invalid reset request", 400)

    if not validate_password_fixed(new_password):
        return client_error("Invalid reset request", 400)

    new_password_hash = store_password_fixed(new_password)

    update_user_password(
        user_id=reset_token["user_id"],
        new_password_hash=new_password_hash
    )

    mark_reset_token_used(reset_token["id"])

    log_event(
        user_id=reset_token["user_id"],
        action="PASSWORD_RESET_SUCCESS",
        resource="auth",
        resource_id=reset_token["user_id"],
        ip_address=client_ip()
    )

    return jsonify({
        "message": "Password changed successfully"
    }), 200


########## TICKETS API

@auth_bp.route("/api/tickets", methods=["POST"])
def api_create_ticket():
    user, error_response, status_code = require_auth()

    if error_response:
        return error_response, status_code

    data = request.get_json(silent=True) or {}

    title = data.get("title", "").strip()
    description = data.get("description", "").strip()
    severity = data.get("severity", "LOW").strip().upper()
    ticket_status = data.get("status", "OPEN").strip().upper()

    if severity not in ["LOW", "MED", "HIGH"]:
        severity = "LOW"

    if ticket_status not in ["OPEN", "IN_PROGRESS", "RESOLVED"]:
        ticket_status = "OPEN"

    if not title or not description:
        return client_error("Title and description are required", 400)

    ticket_id = create_ticket(
        title=title,
        description=description,
        severity=severity,
        status=ticket_status,
        owner_id=user["id"]
    )

    log_event(
        user_id=user["id"],
        action="CREATE_TICKET",
        resource="ticket",
        resource_id=ticket_id,
        ip_address=client_ip()
    )

    return jsonify({
        "message": "Ticket created",
        "ticket_id": ticket_id
    }), 201


@auth_bp.route("/api/tickets", methods=["GET"])
def api_get_tickets():
    user, error_response, status_code = require_auth()

    if error_response:
        return error_response, status_code

    tickets = get_tickets_for_user(user)

    log_event(
        user_id=user["id"],
        action="VIEW_TICKETS",
        resource="ticket",
        resource_id=None,
        ip_address=client_ip()
    )

    return jsonify([
        ticket_to_dict(ticket) for ticket in tickets
    ]), 200


@auth_bp.route("/api/tickets/<int:ticket_id>", methods=["GET"])
def api_get_ticket(ticket_id):
    user, error_response, status_code = require_auth()

    if error_response:
        return error_response, status_code

    ticket = get_ticket_by_id(ticket_id)

    if not ticket:
        return client_error("Ticket not found", 404)

    if not can_access_ticket(user, ticket):
        # Modificare pe fixed: blocam accesul la ticketul altui user
        log_event(
            user_id=user["id"],
            action="VIEW_TICKET_DENIED",
            resource="ticket",
            resource_id=ticket_id,
            ip_address=client_ip()
        )

        return client_error("Forbidden", 403)

    log_event(
        user_id=user["id"],
        action="VIEW_TICKET",
        resource="ticket",
        resource_id=ticket_id,
        ip_address=client_ip()
    )

    return jsonify(ticket_to_dict(ticket)), 200


@auth_bp.route("/api/tickets/<int:ticket_id>", methods=["PUT"])
def api_update_ticket(ticket_id):
    user, error_response, status_code = require_auth()

    if error_response:
        return error_response, status_code

    ticket = get_ticket_by_id(ticket_id)

    if not ticket:
        return client_error("Ticket not found", 404)

    if not can_access_ticket(user, ticket):
        # Modificare pe fixed: blocam editarea ticketului altui user
        log_event(
            user_id=user["id"],
            action="UPDATE_TICKET_DENIED",
            resource="ticket",
            resource_id=ticket_id,
            ip_address=client_ip()
        )

        return client_error("Forbidden", 403)

    data = request.get_json(silent=True) or {}

    title = data.get("title", ticket["title"]).strip()
    description = data.get("description", ticket["description"]).strip()
    severity = data.get("severity", ticket["severity"]).strip().upper()
    ticket_status = data.get("status", ticket["status"]).strip().upper()

    if severity not in ["LOW", "MED", "HIGH"]:
        severity = ticket["severity"]

    if ticket_status not in ["OPEN", "IN_PROGRESS", "RESOLVED"]:
        ticket_status = ticket["status"]

    update_ticket(
        ticket_id=ticket_id,
        title=title,
        description=description,
        severity=severity,
        status=ticket_status
    )

    log_event(
        user_id=user["id"],
        action="UPDATE_TICKET",
        resource="ticket",
        resource_id=ticket_id,
        ip_address=client_ip()
    )

    return jsonify({
        "message": "Ticket updated"
    }), 200


@auth_bp.route("/api/tickets/<int:ticket_id>", methods=["DELETE"])
def api_delete_ticket(ticket_id):
    user, error_response, status_code = require_auth()

    if error_response:
        return error_response, status_code

    ticket = get_ticket_by_id(ticket_id)

    if not ticket:
        return client_error("Ticket not found", 404)

    if not can_access_ticket(user, ticket):
        # Modificare pe fixed: blocam stergerea ticketului altui user
        log_event(
            user_id=user["id"],
            action="DELETE_TICKET_DENIED",
            resource="ticket",
            resource_id=ticket_id,
            ip_address=client_ip()
        )

        return client_error("Forbidden", 403)

    delete_ticket(ticket_id)

    log_event(
        user_id=user["id"],
        action="DELETE_TICKET",
        resource="ticket",
        resource_id=ticket_id,
        ip_address=client_ip()
    )

    return jsonify({
        "message": "Ticket deleted"
    }), 200


@auth_bp.route("/api/tickets/search", methods=["GET"])
def api_search_tickets():
    user, error_response, status_code = require_auth()

    if error_response:
        return error_response, status_code

    query = request.args.get("q", "").strip()

    tickets = search_tickets_fixed(query, user)

    log_event(
        user_id=user["id"],
        action="SEARCH_TICKETS",
        resource="ticket",
        resource_id=None,
        ip_address=client_ip()
    )

    return jsonify([
        ticket_to_dict(ticket) for ticket in tickets
    ]), 200


########### ADMIN / AUDIT API

@auth_bp.route("/api/debug/users", methods=["GET"])
def api_debug_users():
    # Modificare pe fixed: endpointul care expunea parole/hash-uri nu mai este disponibil
    return jsonify({
        "error": "Not found"
    }), 404


@auth_bp.route("/api/debug/audit", methods=["GET"])
def api_debug_audit():
    user, error_response, status_code = require_auth()

    if error_response:
        return error_response, status_code

    if user["role"] != "MANAGER":
        # Modificare pe fixed: auditul poate fi citit doar de manager
        return client_error("Forbidden", 403)

    logs = get_audit_logs()

    result = []

    for log in logs:
        result.append({
            "id": log["id"],
            "user_id": log["user_id"],
            "email": log["email"],
            "action": log["action"],
            "resource": log["resource"],
            "resource_id": log["resource_id"],
            "timestamp": log["timestamp"],
            "ip_address": log["ip_address"]
        })

    return jsonify(result), 200
