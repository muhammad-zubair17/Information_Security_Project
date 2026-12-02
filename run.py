from app import create_app

app = create_app()

if __name__ == "__main__":
    # SECURITY: Flask debug mode exposes an interactive console and stack traces.
    # Confidentiality | OWASP: Insecure Design. Debug is only on when SECURE_MODE is off.
    app.run(host="127.0.0.1", port=5000, debug=not app.config["SECURE_MODE"])