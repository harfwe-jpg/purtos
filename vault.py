"""
Módulo: Gestor de Contraseñas Cifrado (AES-256-GCM)
Guarda credenciales en un archivo cifrado localmente. La clave de
cifrado se deriva de una contraseña maestra vía PBKDF2-HMAC-SHA256
(390k iteraciones) + un salt aleatorio guardado junto al vault.
Nunca se persiste la contraseña maestra ni la clave derivada.
"""
import base64
import json
import os
from datetime import datetime

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import Blueprint, jsonify, request, session

vault_bp = Blueprint("vault", __name__)

DATA_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data")
VAULT_FILE = os.path.join(DATA_DIR, "vault.enc")
SALT_FILE = os.path.join(DATA_DIR, "vault.salt")
KDF_ITERATIONS = 390_000

# Clave derivada en memoria de proceso solamente (no se persiste).
_session_keys = {}


def _ensure_dir():
    os.makedirs(DATA_DIR, exist_ok=True)


def _get_salt():
    _ensure_dir()
    if not os.path.exists(SALT_FILE):
        salt = os.urandom(16)
        with open(SALT_FILE, "wb") as f:
            f.write(salt)
        return salt
    with open(SALT_FILE, "rb") as f:
        return f.read()


def _derive_key(master_password: str) -> bytes:
    salt = _get_salt()
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=KDF_ITERATIONS)
    return kdf.derive(master_password.encode("utf-8"))


def _vault_exists():
    return os.path.exists(VAULT_FILE)


def _encrypt_vault(key: bytes, entries: list):
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)
    plaintext = json.dumps(entries).encode("utf-8")
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)
    blob = {
        "nonce": base64.b64encode(nonce).decode(),
        "ciphertext": base64.b64encode(ciphertext).decode(),
    }
    with open(VAULT_FILE, "w") as f:
        json.dump(blob, f)


def _decrypt_vault(key: bytes):
    with open(VAULT_FILE, "r") as f:
        blob = json.load(f)
    aesgcm = AESGCM(key)
    nonce = base64.b64decode(blob["nonce"])
    ciphertext = base64.b64decode(blob["ciphertext"])
    plaintext = aesgcm.decrypt(nonce, ciphertext, None)
    return json.loads(plaintext.decode("utf-8"))


def _get_token():
    return request.headers.get("X-Vault-Token", "")


@vault_bp.route("/exists", methods=["GET"])
def exists():
    return jsonify({"exists": _vault_exists()})


@vault_bp.route("/init", methods=["POST"])
def init_vault():
    """Crea la bóveda por primera vez con la contraseña maestra dada."""
    if _vault_exists():
        return jsonify({"error": "La bóveda ya existe. Usa /unlock."}), 400
    body = request.get_json(silent=True) or {}
    master = body.get("master_password", "")
    if len(master) < 8:
        return jsonify({"error": "La contraseña maestra debe tener al menos 8 caracteres"}), 400
    key = _derive_key(master)
    _encrypt_vault(key, [])
    token = base64.urlsafe_b64encode(os.urandom(24)).decode()
    _session_keys[token] = key
    return jsonify({"ok": True, "token": token})


@vault_bp.route("/unlock", methods=["POST"])
def unlock():
    if not _vault_exists():
        return jsonify({"error": "No existe una bóveda. Usa /init primero."}), 400
    body = request.get_json(silent=True) or {}
    master = body.get("master_password", "")
    key = _derive_key(master)
    try:
        _decrypt_vault(key)  # valida que la contraseña sea correcta
    except Exception:
        return jsonify({"error": "Contraseña maestra incorrecta"}), 401
    token = base64.urlsafe_b64encode(os.urandom(24)).decode()
    _session_keys[token] = key
    return jsonify({"ok": True, "token": token})


@vault_bp.route("/lock", methods=["POST"])
def lock():
    token = _get_token()
    _session_keys.pop(token, None)
    return jsonify({"ok": True})


def _require_key():
    token = _get_token()
    key = _session_keys.get(token)
    return key


@vault_bp.route("/entries", methods=["GET"])
def list_entries():
    key = _require_key()
    if not key:
        return jsonify({"error": "Bóveda bloqueada. Desbloquea primero."}), 401
    entries = _decrypt_vault(key)
    # No devolvemos la contraseña en el listado, solo metadata
    safe = [{"id": e["id"], "site": e["site"], "username": e["username"], "updated": e["updated"]} for e in entries]
    return jsonify(safe)


@vault_bp.route("/entries/<entry_id>/reveal", methods=["GET"])
def reveal_entry(entry_id):
    key = _require_key()
    if not key:
        return jsonify({"error": "Bóveda bloqueada"}), 401
    entries = _decrypt_vault(key)
    entry = next((e for e in entries if e["id"] == entry_id), None)
    if not entry:
        return jsonify({"error": "No encontrada"}), 404
    return jsonify(entry)


@vault_bp.route("/entries", methods=["POST"])
def add_entry():
    key = _require_key()
    if not key:
        return jsonify({"error": "Bóveda bloqueada"}), 401
    body = request.get_json(silent=True) or {}
    site = body.get("site", "").strip()
    username = body.get("username", "").strip()
    password = body.get("password", "")
    notes = body.get("notes", "").strip()
    if not site or not password:
        return jsonify({"error": "Sitio y contraseña son requeridos"}), 400

    entries = _decrypt_vault(key)
    entry_id = base64.urlsafe_b64encode(os.urandom(9)).decode()
    entries.append({
        "id": entry_id, "site": site, "username": username,
        "password": password, "notes": notes,
        "updated": datetime.now().isoformat(),
    })
    _encrypt_vault(key, entries)
    return jsonify({"ok": True, "id": entry_id})


@vault_bp.route("/entries/<entry_id>", methods=["DELETE"])
def delete_entry(entry_id):
    key = _require_key()
    if not key:
        return jsonify({"error": "Bóveda bloqueada"}), 401
    entries = _decrypt_vault(key)
    entries = [e for e in entries if e["id"] != entry_id]
    _encrypt_vault(key, entries)
    return jsonify({"ok": True})


@vault_bp.route("/strength-check", methods=["POST"])
def strength_check():
    """Evalúa entropía aproximada de una contraseña candidata (no se guarda)."""
    import math
    body = request.get_json(silent=True) or {}
    pw = body.get("password", "")
    pool = 0
    if any(c.islower() for c in pw):
        pool += 26
    if any(c.isupper() for c in pw):
        pool += 26
    if any(c.isdigit() for c in pw):
        pool += 10
    if any(not c.isalnum() for c in pw):
        pool += 32
    entropy = len(pw) * math.log2(pool) if pool and pw else 0
    if entropy < 28:
        level = "muy débil"
    elif entropy < 36:
        level = "débil"
    elif entropy < 60:
        level = "razonable"
    elif entropy < 80:
        level = "fuerte"
    else:
        level = "muy fuerte"
    return jsonify({"entropy_bits": round(entropy, 1), "level": level, "length": len(pw)})
