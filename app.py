"""
BlueSuite - Panel de Seguridad Defensiva (Blue Team)
Suite unificada: monitoreo de red, auditoría de puertos,
bóveda de contraseñas AES-256 y recolector forense (DFIR).
"""
from flask import Flask, render_template
from modules.devices import devices_bp
from modules.ports import ports_bp
from modules.vault import vault_bp
from modules.forensics import forensics_bp
import os

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "dev-key-change-me")

app.register_blueprint(devices_bp, url_prefix="/api/devices")
app.register_blueprint(ports_bp, url_prefix="/api/ports")
app.register_blueprint(vault_bp, url_prefix="/api/vault")
app.register_blueprint(forensics_bp, url_prefix="/api/forensics")


@app.route("/")
def overview():
    return render_template("overview.html", active="overview")


@app.route("/dispositivos")
def devices_page():
    return render_template("devices.html", active="devices")


@app.route("/puertos")
def ports_page():
    return render_template("ports.html", active="ports")


@app.route("/boveda")
def vault_page():
    return render_template("vault.html", active="vault")


@app.route("/forense")
def forensics_page():
    return render_template("forensics.html", active="forensics")


if __name__ == "__main__":
    os.makedirs("data", exist_ok=True)
    os.makedirs("reports", exist_ok=True)
    debug_mode = os.environ.get("FLASK_DEBUG", "1") == "1"
    app.run(host="0.0.0.0", port=5000, debug=debug_mode, use_reloader=debug_mode)
