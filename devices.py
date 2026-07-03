"""
Módulo: Alertador de Dispositivos Desconocidos
Escanea la red local vía ARP, compara contra una whitelist de
direcciones MAC conocidas y dispara alertas (Telegram / log) ante
la presencia de dispositivos nuevos.

NOTA: El escaneo ARP requiere privilegios de administrador/root y
acceso directo a la interfaz de red local (no funciona en entornos
sandbox/contenedores sin acceso a la LAN). Ejecutar con:
    sudo python3 app.py
en la máquina/servidor conectado a la red que se quiere vigilar.
"""
import json
import os
import threading
import time
from datetime import datetime

from flask import Blueprint, jsonify, request

devices_bp = Blueprint("devices", __name__)

DATA_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data")
WHITELIST_FILE = os.path.join(DATA_DIR, "known_devices.json")
LOG_FILE = os.path.join(DATA_DIR, "device_events.json")
CONFIG_FILE = os.path.join(DATA_DIR, "telegram_config.json")

_scan_state = {
    "running": False,
    "last_scan": None,
    "seen_now": [],
    "interval": 30,
    "network_range": "192.168.1.0/24",
}
_lock = threading.Lock()


def _ensure_files():
    os.makedirs(DATA_DIR, exist_ok=True)
    if not os.path.exists(WHITELIST_FILE):
        with open(WHITELIST_FILE, "w") as f:
            json.dump([], f)
    if not os.path.exists(LOG_FILE):
        with open(LOG_FILE, "w") as f:
            json.dump([], f)
    if not os.path.exists(CONFIG_FILE):
        with open(CONFIG_FILE, "w") as f:
            json.dump({"bot_token": "", "chat_id": "", "enabled": False}, f)


def _load(path):
    _ensure_files()
    with open(path, "r") as f:
        return json.load(f)


def _save(path, data):
    with open(path, "w") as f:
        json.dump(data, f, indent=2)


def _log_event(event):
    events = _load(LOG_FILE)
    event["timestamp"] = datetime.now().isoformat()
    events.insert(0, event)
    _save(LOG_FILE, events[:500])


def send_telegram_alert(message):
    """Envía una alerta a Telegram si está configurado. Requiere `requests`."""
    cfg = _load(CONFIG_FILE)
    if not cfg.get("enabled") or not cfg.get("bot_token") or not cfg.get("chat_id"):
        return False
    try:
        import requests
        url = f"https://api.telegram.org/bot{cfg['bot_token']}/sendMessage"
        requests.post(url, data={"chat_id": cfg["chat_id"], "text": message}, timeout=5)
        return True
    except Exception as e:
        _log_event({"type": "telegram_error", "detail": str(e)})
        return False


def arp_scan(network_range):
    """Escaneo ARP real usando scapy. Requiere privilegios root/admin."""
    from scapy.all import ARP, Ether, srp

    arp = ARP(pdst=network_range)
    ether = Ether(dst="ff:ff:ff:ff:ff:ff")
    packet = ether / arp

    result = srp(packet, timeout=3, verbose=0)[0]
    devices = []
    for sent, received in result:
        devices.append({"ip": received.psrc, "mac": received.hwsrc.lower()})
    return devices


def _scan_loop():
    while _scan_state["running"]:
        try:
            found = arp_scan(_scan_state["network_range"])
            whitelist = {d["mac"].lower() for d in _load(WHITELIST_FILE)}
            unknown = [d for d in found if d["mac"] not in whitelist]

            with _lock:
                _scan_state["seen_now"] = found
                _scan_state["last_scan"] = datetime.now().isoformat()

            for d in unknown:
                msg = f"⚠️ Dispositivo desconocido detectado\nIP: {d['ip']}\nMAC: {d['mac']}"
                _log_event({"type": "unknown_device", "ip": d["ip"], "mac": d["mac"]})
                send_telegram_alert(msg)
        except PermissionError:
            _log_event({"type": "error", "detail": "Se requieren privilegios root/admin para ARP scan"})
            _scan_state["running"] = False
        except Exception as e:
            _log_event({"type": "error", "detail": str(e)})
        time.sleep(_scan_state["interval"])


@devices_bp.route("/status", methods=["GET"])
def status():
    _ensure_files()
    return jsonify({
        "running": _scan_state["running"],
        "last_scan": _scan_state["last_scan"],
        "seen_now": _scan_state["seen_now"],
        "interval": _scan_state["interval"],
        "network_range": _scan_state["network_range"],
        "whitelist_count": len(_load(WHITELIST_FILE)),
    })


@devices_bp.route("/start", methods=["POST"])
def start_scan():
    body = request.get_json(silent=True) or {}
    _scan_state["network_range"] = body.get("network_range", _scan_state["network_range"])
    _scan_state["interval"] = int(body.get("interval", _scan_state["interval"]))
    if not _scan_state["running"]:
        _scan_state["running"] = True
        threading.Thread(target=_scan_loop, daemon=True).start()
    return jsonify({"ok": True, "running": True})


@devices_bp.route("/stop", methods=["POST"])
def stop_scan():
    _scan_state["running"] = False
    return jsonify({"ok": True, "running": False})


@devices_bp.route("/whitelist", methods=["GET"])
def get_whitelist():
    return jsonify(_load(WHITELIST_FILE))


@devices_bp.route("/whitelist", methods=["POST"])
def add_whitelist():
    body = request.get_json(silent=True) or {}
    mac = (body.get("mac") or "").lower().strip()
    name = body.get("name", "").strip() or "Sin nombre"
    if not mac:
        return jsonify({"error": "MAC requerida"}), 400
    wl = _load(WHITELIST_FILE)
    if not any(d["mac"] == mac for d in wl):
        wl.append({"mac": mac, "name": name, "added": datetime.now().isoformat()})
        _save(WHITELIST_FILE, wl)
    return jsonify({"ok": True, "whitelist": wl})


@devices_bp.route("/whitelist/<mac>", methods=["DELETE"])
def remove_whitelist(mac):
    wl = _load(WHITELIST_FILE)
    wl = [d for d in wl if d["mac"] != mac.lower()]
    _save(WHITELIST_FILE, wl)
    return jsonify({"ok": True, "whitelist": wl})


@devices_bp.route("/events", methods=["GET"])
def get_events():
    return jsonify(_load(LOG_FILE)[:100])


@devices_bp.route("/telegram-config", methods=["GET"])
def get_telegram_config():
    cfg = _load(CONFIG_FILE)
    cfg["bot_token"] = "••••••" if cfg.get("bot_token") else ""
    return jsonify(cfg)


@devices_bp.route("/telegram-config", methods=["POST"])
def set_telegram_config():
    body = request.get_json(silent=True) or {}
    cfg = {
        "bot_token": body.get("bot_token", ""),
        "chat_id": body.get("chat_id", ""),
        "enabled": bool(body.get("enabled", False)),
    }
    _save(CONFIG_FILE, cfg)
    return jsonify({"ok": True})


@devices_bp.route("/scan-once", methods=["POST"])
def scan_once():
    """Escaneo manual único (para probar sin loop continuo)."""
    body = request.get_json(silent=True) or {}
    network_range = body.get("network_range", _scan_state["network_range"])
    try:
        found = arp_scan(network_range)
        whitelist = {d["mac"].lower() for d in _load(WHITELIST_FILE)}
        for d in found:
            d["known"] = d["mac"] in whitelist
        return jsonify({"ok": True, "devices": found})
    except PermissionError:
        return jsonify({"ok": False, "error": "Requiere privilegios root/admin (sudo)."}), 403
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 500
