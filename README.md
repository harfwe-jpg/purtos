# BlueSuite — Panel de Seguridad Defensiva (Blue Team)

Suite unificada con 4 módulos de ciberseguridad defensiva, corriendo en un
dashboard Flask con estética SOC/command-center (navy, cian, dorado, glassmorphism).

## Módulos

1. **Dispositivos** — Escaneo ARP de la red local, whitelist de MACs conocidas,
   alertas por Telegram ante dispositivos desconocidos.
2. **Puertos** — Auditoría de puertos TCP/UDP abiertos localmente, cruzados con
   el proceso (PID, ejecutable, usuario) que los tiene abiertos.
3. **Bóveda** — Gestor de contraseñas cifrado con AES-256-GCM. La clave se
   deriva de tu contraseña maestra vía PBKDF2 (390k iteraciones); la maestra
   nunca se guarda en disco.
4. **Forense (DFIR)** — Snapshot de evidencia volátil: procesos en RAM,
   conexiones de red activas y usuarios logueados, con reporte firmado (SHA-256).

## Instalación

```bash
cd bluesuite
python3 -m venv venv
source venv/bin/activate   # en Windows: venv\Scripts\activate
pip install -r requirements.txt
```

## Ejecución

```bash
python3 app.py
```

Abre `http://localhost:5000` en tu navegador.

### Sobre el módulo de Dispositivos (escaneo ARP)

El escaneo ARP necesita acceso crudo a la interfaz de red y privilegios de
administrador:

```bash
sudo python3 app.py        # Linux/Mac
```

En Windows necesitas [Npcap](https://npcap.com/) instalado y ejecutar la
terminal como administrador.

Para las alertas de Telegram, crea un bot con [@BotFather](https://t.me/BotFather),
obtén el `bot_token` y tu `chat_id` (puedes obtenerlo hablándole a
[@userinfobot](https://t.me/userinfobot)), y cárgalos desde la pestaña
"Notificaciones" del módulo Dispositivos.

## Notas de seguridad

- La bóveda de contraseñas cifra con AES-256-GCM; el archivo `data/vault.enc`
  es ilegible sin la contraseña maestra correcta.
- El token de sesión de la bóveda vive solo en memoria del proceso Flask y en
  `sessionStorage` del navegador — se pierde al cerrar pestaña o reiniciar el servidor.
- Los reportes DFIR y logs de eventos quedan en `data/` y `reports/` — no los
  subas a un repositorio público si contienen datos reales de tu red.
- Este software es para auditar y proteger **tus propios** sistemas y redes.

## Estructura

```
bluesuite/
├── app.py                 # App principal, registra los 4 módulos
├── modules/
│   ├── devices.py         # Escaneo ARP + whitelist + Telegram
│   ├── ports.py           # Auditoría de puertos locales
│   ├── vault.py           # Bóveda AES-256-GCM
│   └── forensics.py       # Colector DFIR
├── templates/              # Vistas Jinja2 (dashboard SOC)
├── static/css/style.css    # Tokens de diseño y estilos
├── static/js/app.js        # Utilidades JS compartidas
├── data/                   # Whitelist, eventos, bóveda (se crea en runtime)
└── reports/                 # Reportes DFIR generados
```
