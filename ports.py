"""
Módulo: Auditor de Puertos Locales
Revisa los puertos TCP/UDP abiertos en la máquina y los cruza con
el proceso (PID, nombre, ruta del ejecutable) que los tiene abiertos.
Marca como "sospechosos" los puertos fuera de una lista de puertos
comunes conocidos.
"""
from datetime import datetime

import psutil
from flask import Blueprint, jsonify

ports_bp = Blueprint("ports", __name__)

COMMON_PORTS = {
    20, 21, 22, 23, 25, 53, 67, 68, 80, 110, 123, 143, 161, 194,
    389, 443, 445, 465, 587, 631, 993, 995, 3306, 3389, 5432, 5900,
    6379, 8080, 8443, 27017,
}


def _process_info(pid):
    try:
        p = psutil.Process(pid)
        return {
            "pid": pid,
            "name": p.name(),
            "exe": _safe(p.exe),
            "cmdline": " ".join(_safe(p.cmdline, [])) if _safe(p.cmdline, []) else "",
            "user": _safe(p.username),
            "started": datetime.fromtimestamp(p.create_time()).isoformat(),
        }
    except (psutil.NoSuchProcess, psutil.AccessDenied, Exception):
        return {"pid": pid, "name": "desconocido", "exe": "", "cmdline": "", "user": "", "started": ""}


def _safe(fn, default=""):
    try:
        return fn()
    except Exception:
        return default


@ports_bp.route("/scan", methods=["GET"])
def scan_ports():
    connections = psutil.net_connections(kind="inet")
    listening = []
    for c in connections:
        if c.status == psutil.CONN_LISTEN or c.type == 2:  # LISTEN (TCP) or SOCK_DGRAM (UDP)
            if not c.laddr:
                continue
            port = c.laddr.port
            proto = "TCP" if c.type == 1 else "UDP"
            info = _process_info(c.pid) if c.pid else {
                "pid": None, "name": "sistema/desconocido", "exe": "", "cmdline": "", "user": "", "started": ""
            }
            listening.append({
                "port": port,
                "protocol": proto,
                "address": c.laddr.ip,
                "suspicious": port not in COMMON_PORTS and port > 1024,
                **info,
            })

    listening.sort(key=lambda x: x["port"])
    # deduplicate identical port+pid entries
    seen = set()
    unique = []
    for item in listening:
        key = (item["port"], item["protocol"], item.get("pid"))
        if key not in seen:
            seen.add(key)
            unique.append(item)

    return jsonify({
        "scanned_at": datetime.now().isoformat(),
        "total": len(unique),
        "suspicious_count": sum(1 for i in unique if i["suspicious"]),
        "ports": unique,
    })


@ports_bp.route("/summary", methods=["GET"])
def summary():
    conns = psutil.net_connections(kind="inet")
    by_status = {}
    for c in conns:
        s = c.status or "NONE"
        by_status[s] = by_status.get(s, 0) + 1
    return jsonify({"by_status": by_status, "total_connections": len(conns)})
