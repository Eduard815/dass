# app.py creeaza aplicatia Flask - porneste backendul
# leaga frontendul de backend, inregistreaza rutele din auth.py, initializeaza baza de date si porneste serverul

from flask import Flask, redirect, jsonify
import os

from models import init_db
from auth import auth_bp

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
FRONTEND_DIR = os.path.join(os.path.dirname(BASE_DIR), "frontend")


def create_app():
    app = Flask(
        __name__,
        static_folder=FRONTEND_DIR,
        static_url_path=""
    )

    # Modificare pe fixed: dezactivam propagarea erorilor catre client pentru a evita stack trace-uri expuse
    app.config["PROPAGATE_EXCEPTIONS"] = False

    app.register_blueprint(auth_bp)

    @app.route("/")
    def index():
        return redirect("/login")

    # Modificare pe fixed: raspuns generic pentru erori interne
    @app.errorhandler(500)
    def internal_error(error):
        return jsonify({
            "error": "Internal server error"
        }), 500

    # Modificare pe fixed: raspuns generic pentru rute inexistente
    @app.errorhandler(404)
    def not_found(error):
        return jsonify({
            "error": "Not found"
        }), 404

    return app


app = create_app()


if __name__ == "__main__":
    init_db()
    print("[INFO] AuthX fixed app started")
    print("[INFO] Database initialized: backend/database.db")
    print("[INFO] Open: http://127.0.0.1:5000")
    print("[INFO] Authentication model: JWT Bearer token with revocation")
    # Modificare pe fixed: debug este oprit pentru a nu expune stack trace-uri
    app.run(debug=False, host="127.0.0.1", port=5000)
