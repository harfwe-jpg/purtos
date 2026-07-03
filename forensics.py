"""
Módulo: Colector de Evidencia Volátil (DFIR)
Recolecta un snapshot del estado en memoria de la máquina: procesos
en ejecución, conexiones de red activas y usuarios logueados.
Genera un reporte con hash de integridad (SHA-256) para cadena de
custodia básica.
"""
import hashlib
import json
import os
import platform
from datetime import datetime

import psutil
from flask import Blueprint, jsonify, send_file

forensics_bp = Blueprint("forensics", __name__)

REPORTS_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "reports")


def _collect_processes():
    procs = []
    for p in psutil.process_iter(["pid", "name", "username", "create_time", "cpu_percent", "memory_percent"]):
        try:
            info = p.info
            procs.append({
                "pid": info["pid"],
                "name": info["name"],
                "user": info.get("username") or "",
                "started": datetime.fromtimestamp(info["create_time"]).isoformat() if info.get("create_time") else "",
                "cpu_percent": info.get("cpu_percent") or 0,
                "memory_percent": round(info.get("memory_percent") or 0, 2),
            })
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return sorted(procs, key=lambda x: x["memory_percent"], reverse=True)


def _collect_connections():
    conns = []
    for c in psutil.net_connections(kind="inet"):
        conns.append({
            "fd": c.fd,
            "type": "TCP" if c.type == 1 else "UDP",
            "local": f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else "",
            "remote": f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else "",
            "status": c.status,
            "pid": c.pid,
        })
    return conns


def _collect_users():
    users = []
    for u in psutil.users():
        users.append({
            "name": u.name,
            "terminal": u.terminal or "",
            "host": u.host or "",
            "started": datetime.fromtimestamp(u.started).isoformat(),
        })
    return users


def _system_info():
    return {
        "hostname": platform.node(),
        "os": f"{platform.system()} {platform.release()}",
        "architecture": platform.machine(),
        "boot_time": datetime.fromtimestamp(psutil.boot_time()).isoformat(),
        "cpu_count": psutil.cpu_count(),
        "cpu_percent": psutil.cpu_percent(interval=0.3),
        "memory": dict(psutil.virtual_memory()._asdict()),
    }


@forensics_bp.route("/snapshot", methods=["GET"])
def snapshot():
    data = {
        "collected_at": datetime.now().isoformat(),
        "system": _system_info(),
        "processes": _collect_processes(),
        "connections": _collect_connections(),
        "logged_users": _collect_users(),
    }
    return jsonify(data)


@forensics_bp.route("/report", methods=["GET"])
def generate_report():
    os.makedirs(REPORTS_DIR, exist_ok=True)
    data = {
        "collected_at": datetime.now().isoformat(),
        "system": _system_info(),
        "processes": _collect_processes(),
        "connections": _collect_connections(),
        "logged_users": _collect_users(),
    }
    payload = json.dumps(data, indent=2, sort_keys=True)
    sha256 = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    data["integrity_sha256"] = sha256

    filename = f"dfir_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    filepath = os.path.join(REPORTS_DIR, filename)
    with open(filepath, "w") as f:
        json.dump(data, f, indent=2)

    return jsonify({"ok": True, "filename": filename, "sha256": sha256, "data": data})


@forensics_bp.route("/report/<filename>/download", methods=["GET"])
def download_report(filename):
    filepath = os.path.join(REPORTS_DIR, filename)
    if not os.path.exists(filepath) or not filename.startswith("dfir_report_"):
        return jsonify({"error": "No encontrado"}), 404
    return send_file(filepath, as_attachment=True)


@forensics_bp.route("/reports", methods=["GET"])
def list_reports():
    os.makedirs(REPORTS_DIR, exist_ok=True)
    files = sorted(os.listdir(REPORTS_DIR), reverse=True)
    return jsonify(files)
