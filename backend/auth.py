# Aici definim rutele aplicatiei; aici vin requesturile de la frontend si de la scripturile de atac

# Folosim Blueprint pentru a grupa rutele intr-un modul separat, in auth.py, iar apoi app.py le inregistreaza
from flask import Blueprint, request, jsonify, send_from_directory
import os


# toate functiile care lucreaza cu baza de date
from models import (
    create_user,
    get_user_by_email,
    get_user_by_id,
    get_all_users,
    update_user_password,
    create_reset_token,
    get_reset_token,
    create_ticket,
    get_all_tickets,
    get_ticket_by_id,
    update_ticket,
    delete_ticket,
    search_tickets_vulnerable,
    get_audit_logs
)


# funxtiile de securitate vulnerabile
from security import (
    validate_password_vulnerable,
    store_password_vulnerable,
    check_password_vulnerable,
    create_jwt_vulnerable,
    decode_jwt_vulnerable,
    generate_reset_token_vulnerable
)

# functia cu care salvam in tabelul audit_logs
from audit import log_event

auth_bp = Blueprint("auth", __name__)   # Blueprintul auth (containerul pentru rute)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
FRONTEND_DIR = os.path.join(os.path.dirname(BASE_DIR), "frontend")



########### HELPERS


# returneaza ip-ul clientului (la noi 127.0.0.1)
def client_ip():
    return request.remote_addr or "unknown"


# Extrage JWT-ul din headerul HTTP
def get_token_from_header():
    auth_header = request.headers.get("Authorization", "")

    if not auth_header.startswith("Bearer "):
        return None
    return auth_header.replace("Bearer ", "").strip()


# functia afla cine este userul curent
def current_user():
    token = get_token_from_header() # ia tokenul din authorization header

    if not token:
        return None

    payload = decode_jwt_vulnerable(token)  # decodeaza jwtul

    if not payload:
        return None

    user_id = payload.get("sub")    # ia userul din payload["sub"]

    if not user_id:
        return None

    return get_user_by_id(user_id) # returneazauserul gasit in baza de date



# functia asta o folosim in rutele care necesita autentificare
def require_auth():
    user = current_user()

    if not user:
        return None, jsonify({
            "error": "Missing or invalid JWT token"
        }), 401

    return user, None, None


# transforma un ticket din SQLite Row intr-un dictionar Python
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

# cand browserul cere GET/register -> serverul trimite fisierul frontend/register.html
@auth_bp.route("/register", methods=["GET"])
def register_page():
    return send_from_directory(FRONTEND_DIR, "register.html")

# obtine pagina de login
@auth_bp.route("/login", methods=["GET"])
def login_page():
    return send_from_directory(FRONTEND_DIR, "login.html")

# pagina de dashboard
@auth_bp.route("/dashboard", methods=["GET"])
def dashboard_page():
    return send_from_directory(FRONTEND_DIR, "dashboard.html")

# pagina de reset_password
@auth_bp.route("/reset-password", methods=["GET"])
def reset_password_page():
    return send_from_directory(FRONTEND_DIR, "reset-password.html")



########## AUTH API


@auth_bp.route("/api/register", methods=["POST"])
def api_register():
    data = request.get_json(silent=True) or {}

    email = data.get("email", "").strip()
    password = data.get("password", "")
    role = data.get("role", "ANALYST").strip().upper()

    if role not in ["ANALYST", "MANAGER"]:
        role = "ANALYST"

    if not email or not password:
        return jsonify({
            "error": "Email and password are required"
        }), 400

    existing_user = get_user_by_email(email)

    if existing_user:
        # Mesaj explicit. Ajuta la user enumeration.
        log_event(
            user_id=None,
            action="REGISTER_FAILED_EMAIL_EXISTS",
            resource="auth",
            resource_id=None,
            ip_address=client_ip()
        )

        return jsonify({
            "error": "Email already exists"
        }), 400

    if not validate_password_vulnerable(password):
        return jsonify({
            "error": "Invalid password"
        }), 400

    password_hash = store_password_vulnerable(password)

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

    email = data.get("email", "").strip()
    password = data.get("password", "")

    user = get_user_by_email(email)

    if not user:
        log_event(
            user_id=None,
            action="LOGIN_FAILED_USER_NOT_FOUND",
            resource="auth",
            resource_id=None,
            ip_address=client_ip()
        )

        return jsonify({
            "error": "User does not exist"
        }), 401

    if user["locked"] == 1:
        log_event(
            user_id=user["id"],
            action="LOGIN_FAILED_LOCKED",
            resource="auth",
            resource_id=user["id"],
            ip_address=client_ip()
        )

        return jsonify({
            "error": "Account is locked"
        }), 403

    if not check_password_vulnerable(password, user["password_hash"]):
        log_event(
            user_id=user["id"],
            action="LOGIN_FAILED_WRONG_PASSWORD",
            resource="auth",
            resource_id=user["id"],
            ip_address=client_ip()
        )

        return jsonify({
            "error": "Wrong password"
        }), 401

    token = create_jwt_vulnerable(user)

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
    user = current_user()

    if user:
        log_event(
            user_id=user["id"],
            action="LOGOUT",
            resource="auth",
            resource_id=user["id"],
            ip_address=client_ip()
        )

    return jsonify({
        "message": "Logout completed on client side only",
        "warning": "VULNERABLE: JWT remains valid until expiration"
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

    email = data.get("email", "").strip()
    user = get_user_by_email(email)

    if not user:
        log_event(
            user_id=None,
            action="PASSWORD_RESET_FAILED_USER_NOT_FOUND",
            resource="auth",
            resource_id=None,
            ip_address=client_ip()
        )

        return jsonify({
            "error": "User does not exist"
        }), 404

    token = generate_reset_token_vulnerable(user)

    
    create_reset_token(
        user_id=user["id"],
        token=token
    )

    log_event(
        user_id=user["id"],
        action="PASSWORD_RESET_TOKEN_CREATED",
        resource="auth",
        resource_id=user["id"],
        ip_address=client_ip()
    )

    return jsonify({
        "message": "Reset token generated",
        "vulnerable_reset_token": token,
        "reset_url": f"http://127.0.0.1:5000/reset-password?token={token}"
    }), 200


@auth_bp.route("/api/reset-password", methods=["POST"])
def api_reset_password():
    data = request.get_json(silent=True) or {}

    token = data.get("token", "").strip()
    new_password = data.get("new_password", "")

    if not token or not new_password:
        return jsonify({
            "error": "Token and new password are required"
        }), 400

    reset_token = get_reset_token(token)

    if not reset_token:
        return jsonify({
            "error": "Invalid reset token"
        }), 400

    
    new_password_hash = store_password_vulnerable(new_password)

    update_user_password(
        user_id=reset_token["user_id"],
        new_password_hash=new_password_hash
    )

    log_event(
        user_id=reset_token["user_id"],
        action="PASSWORD_RESET_SUCCESS",
        resource="auth",
        resource_id=reset_token["user_id"],
        ip_address=client_ip()
    )

    return jsonify({
        "message": "Password changed successfully",
        "warning": "VULNERABLE: token was not invalidated and can be reused"
    }), 200



########## TICKETS API — CRUD + SEARCH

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
        return jsonify({
            "error": "Title and description are required"
        }), 400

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

    tickets = get_all_tickets()

    log_event(
        user_id=user["id"],
        action="VIEW_ALL_TICKETS",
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
        return jsonify({
            "error": "Ticket not found"
        }), 404
        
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
        return jsonify({
            "error": "Ticket not found"
        }), 404

    data = request.get_json(silent=True) or {}

    title = data.get("title", ticket["title"]).strip()
    description = data.get("description", ticket["description"]).strip()
    severity = data.get("severity", ticket["severity"]).strip().upper()
    ticket_status = data.get("status", ticket["status"]).strip().upper()

    if severity not in ["LOW", "MED", "HIGH"]:
        severity = ticket["severity"]

    if ticket_status not in ["OPEN", "IN_PROGRESS", "RESOLVED"]:
        ticket_status = ticket["status"]

    # IDOR. Orice utilizator autentificat poate edita orice ticket.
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
        return jsonify({
            "error": "Ticket not found"
        }), 404

    # IDOR. Orice utilizator autentificat poate sterge orice ticket.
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

    query = request.args.get("q", "")

    # SQL Injection in models.py prin concatenare directa.
    tickets = search_tickets_vulnerable(query)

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



########### DEBUG / DEMO API


@auth_bp.route("/api/debug/users", methods=["GET"])
def api_debug_users():
    # Endpoint de debug care expune parola in clar din coloana password_hash.
    users = get_all_users()

    result = []

    for user in users:
        result.append({
            "id": user["id"],
            "email": user["email"],
            "password_hash_column_contains": user["password_hash"],
            "role": user["role"],
            "created_at": user["created_at"],
            "locked": user["locked"]
        })

    return jsonify(result), 200


@auth_bp.route("/api/debug/audit", methods=["GET"])
def api_debug_audit():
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
