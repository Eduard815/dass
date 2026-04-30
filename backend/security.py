import jwt  # pentru crearea si verificarea tokenurilor JWT
from datetime import datetime, timedelta


JWT_SECRET = "secret123"    # cheia secreta cu care se semneaza tokenurile JWT
JWT_ALGORITHM = "HS256"     # algoritmul folosit pentru semnarea tokenului; HS256 == algoritm obisnuit pentru JWT-uri simetrice


def validate_password_vulnerable(password):
    # Accepta orice parola care nu este None
    if password is None:
        return False

    return True


def store_password_vulnerable(password):
    return password # returneaza parola exact cum a fost introdusa; nu transforma parola intr-un hash


def check_password_vulnerable(input_password, stored_password_hash):
    return input_password == stored_password_hash   # verifica parola introdusa cu cea din baza de date


# creeaza jwtul dupa login reusit
def create_jwt_vulnerable(user):

    # payloadul este continutul tokenului
    payload = {
        "sub": str(user["id"]),
        "email": user["email"],
        "role": user["role"],
        "iat": datetime.utcnow(),
        "exp": datetime.utcnow() + timedelta(days=30)
    }
    
    # PyJWT ia payloadul, il semneaza cu JWT_SECRET si returneaza tokenul final
    token = jwt.encode(
        payload,
        JWT_SECRET,
        algorithm=JWT_ALGORITHM
    )

    return token



# verifica si decodeaza un JWT primit de la client
def decode_jwt_vulnerable(token):
    try:
        payload = jwt.decode(
            token,
            JWT_SECRET,
            algorithms=[JWT_ALGORITHM]
        )
        return payload
    except Exception:
        return None


# genereaza tokenul pentru resetarea parolei
def generate_reset_token_vulnerable(user):
    email_prefix = user["email"].split("@")[0]
    return f"{email_prefix}_reset"
