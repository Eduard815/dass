import os
import re
import uuid
import secrets
import hashlib
from datetime import datetime, timedelta

import jwt
from werkzeug.security import generate_password_hash, check_password_hash


# Modificare pe fixed: secretul JWT nu mai este slab; poate fi suprascris prin variabila de mediu
JWT_SECRET = os.environ.get(
    "AUTHX_JWT_SECRET",
    "fixed-dev-secret-change-this-in-production-9f6e7c5d2a1b"
)

JWT_ALGORITHM = "HS256"

# Modificare pe fixed: durata tokenului este scurtata
JWT_EXPIRATION_MINUTES = 15

# Modificare pe fixed: reset tokenurile expira rapid
RESET_TOKEN_EXPIRATION_MINUTES = 15

# Modificare pe fixed: hash dummy pentru a pastra raspunsul login mai uniform cand userul nu exista
DUMMY_PASSWORD_HASH = generate_password_hash(
    "DummyPassword123!",
    method="scrypt"
)


def utc_now():
    return datetime.utcnow()


# Modificare pe fixed: politica de parola cu lungime si complexitate minima
def validate_password_fixed(password):
    if not password:
        return False

    if len(password) < 10:
        return False

    if not re.search(r"[a-z]", password):
        return False

    if not re.search(r"[A-Z]", password):
        return False

    if not re.search(r"[0-9]", password):
        return False

    if not re.search(r"[^A-Za-z0-9]", password):
        return False

    return True


# Modificare pe fixed: parolele sunt stocate cu hash modern scrypt si salt implicit
def store_password_fixed(password):
    return generate_password_hash(password, method="scrypt")


# Modificare pe fixed: parola introdusa este comparata cu hash-ul, nu cu text in clar
def check_password_fixed(input_password, stored_password_hash):
    try:
        return check_password_hash(stored_password_hash, input_password)
    except Exception:
        return False


# Modificare pe fixed: verificare dummy pentru a reduce diferenta de timp intre user existent si inexistent
def check_dummy_password(input_password):
    return check_password_hash(DUMMY_PASSWORD_HASH, input_password)


# Modificare pe fixed: JWT contine jti pentru revocare si expirare scurta
def create_jwt_fixed(user):
    now = utc_now()

    payload = {
        "sub": str(user["id"]),
        "email": user["email"],
        "role": user["role"],
        "iat": now,
        "exp": now + timedelta(minutes=JWT_EXPIRATION_MINUTES),
        "jti": str(uuid.uuid4())
    }

    token = jwt.encode(
        payload,
        JWT_SECRET,
        algorithm=JWT_ALGORITHM
    )

    return token


# Modificare pe fixed: JWT-ul este verificat strict si expira automat
def decode_jwt_fixed(token):
    try:
        payload = jwt.decode(
            token,
            JWT_SECRET,
            algorithms=[JWT_ALGORITHM]
        )
        return payload
    except Exception:
        return None


# Modificare pe fixed: tokenul de resetare este random si greu de ghicit
def generate_reset_token_fixed():
    return secrets.token_urlsafe(32)


# Modificare pe fixed: in baza de date salvam doar hash-ul tokenului de resetare
def hash_reset_token(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def reset_token_expiration():
    return utc_now() + timedelta(minutes=RESET_TOKEN_EXPIRATION_MINUTES)
