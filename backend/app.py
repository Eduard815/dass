# app.py creeaza aplicatia Flask - porneste backendul
# leaga frontendul de backend, inregistreaza rutele din auth.py, initializeaza baza de date si porneste serverul


from flask import Flask, redirect   # redirect == functie care trimite userul de pe o ruta pe alta
import os

from models import init_db          # pentru initializat baza de date

# Un Blueprint din flask == grup de rute; auth.py are rutele: /login, /register, /dashboard, /reset-password, /api/login, /api/register, /api/tickets
from auth import auth_bp

# caile catre file
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
FRONTEND_DIR = os.path.join(os.path.dirname(BASE_DIR), "frontend")


def create_app():
    app = Flask(
        __name__,                       # folosit de flask pentru a sti de unde porneste aplicatia 
        static_folder=FRONTEND_DIR,     # fisierele statice (filele html)
        static_url_path=""              # fisierele statice pot fi folosite direct de la radacina siteului
    )

    app.register_blueprint(auth_bp)     # conectam toate rutele din auth.py la aplicatia principala

    # ruta principala http://127.0.0.1:5000/login
    @app.route("/")
    def index():
        return redirect("/login")

    return app


app = create_app()


if __name__ == "__main__":
    init_db()
    print("[INFO] AuthX vulnerable app started")
    print("[INFO] Database initialized: backend/database.db")
    print("[INFO] Open: http://127.0.0.1:5000")
    print("[INFO] Authentication model: JWT Bearer token")
    app.run(debug=True, host="127.0.0.1", port=5000)
