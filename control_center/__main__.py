"""CLI del Control Center.

  python -m control_center serve [--autostart]   Panel en 127.0.0.1 (instancia única)
  python -m control_center open                  Abre el panel en el navegador (lo inicia si no corre)
  python -m control_center status                Estado en JSON (sin secretos)
  python -m control_center credential list|set NOMBRE|delete NOMBRE
  python -m control_center probe chatgpt|claude  Servidor de prueba + health_check (sin red)
"""
from __future__ import annotations

import getpass
import json
import os
import socket
import subprocess
import sys
import time
import webbrowser
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from control_center import app, config, processes, vault as vaultmod  # noqa: E402

MUTEX_NAME = "Local\\MCP-LOCAL-AZUREBG-ControlCenter"


def _single_instance():
    if sys.platform != "win32":
        return object()
    import win32api
    import win32event
    import winerror
    handle = win32event.CreateMutex(None, False, MUTEX_NAME)
    if win32api.GetLastError() == winerror.ERROR_ALREADY_EXISTS:
        return None
    return handle


def _listening(port: int) -> bool:
    with socket.socket() as s:
        s.settimeout(0.5)
        return s.connect_ex(("127.0.0.1", port)) == 0


def cmd_serve(args) -> int:
    autostart = "--autostart" in args
    handle = _single_instance()
    if handle is None:
        _boot_log("Ya hay un Control Center en ejecución; esta instancia termina sin hacer nada.")
        return 0
    cfg = config.load()
    if _listening(cfg["port"]):
        _boot_log(f"El puerto {cfg['port']} ya está en uso; no se inicia el Control Center.")
        return 2
    try:
        cc = app.ControlCenter()
    except Exception as err:  # noqa: BLE001
        _boot_log(f"No se pudo iniciar el Control Center: {type(err).__name__}: {err}")
        return 1
    return app.serve(cc, autostart=autostart)


def _boot_log(message: str):
    folder = config.state_dir() / "logs"
    folder.mkdir(parents=True, exist_ok=True)
    line = json.dumps({"ts": processes._now(), "level": "warning", "component": "boot", "message": message},
                      ensure_ascii=False)
    with open(folder / "control-center.log", "a", encoding="utf-8") as fh:
        fh.write(line + "\n")
    if sys.stdout:
        print(message)


def cmd_open(args) -> int:
    cfg = config.load()
    token = app.ensure_token()
    if not _listening(cfg["port"]):
        exe = config.PYTHONW_EXE if config.PYTHONW_EXE.exists() else config.PYTHON_EXE
        subprocess.Popen([str(exe), "-m", "control_center", "serve"], cwd=str(config.PROJECT_ROOT),
                         creationflags=processes.NO_WINDOW | 0x00000008)  # DETACHED_PROCESS
        for _ in range(40):
            if _listening(cfg["port"]):
                break
            time.sleep(0.25)
    # El token va en el fragmento (#): el navegador no lo envía al servidor; la página lo canjea por una cookie.
    webbrowser.open(f"http://127.0.0.1:{cfg['port']}/#k={token}")
    print(f"Panel: http://127.0.0.1:{cfg['port']}/")
    return 0


def cmd_status(args) -> int:
    cc = app.ControlCenter()
    print(json.dumps(cc.status(), ensure_ascii=False, indent=2))
    return 0


def cmd_credential(args) -> int:
    vault = vaultmod.WindowsVault()
    if not args or args[0] == "list":
        for item in vaultmod.summary(vault):
            print(f"{item['name']:<26} {'guardada' if item['present'] else 'falta':<9} {item['updated'] or ''}  {item['label']}")
        return 0
    action, name = args[0], (args[1] if len(args) > 1 else "")
    if name not in vaultmod.CREDENTIALS:
        print("Nombres válidos: " + ", ".join(vaultmod.CREDENTIALS))
        return 64
    if action == "set":
        prompt = f"{name} ({vaultmod.CREDENTIALS[name]['label']})"
        value = (input(prompt + " [VISIBLE]: ") if "--show-input" in args else getpass.getpass(prompt + " (no se muestra): "))
        if "--show-input" in args:
            os.system("cls")
        vault.set(name, value)
        print(f"{name} guardada en el Administrador de credenciales de Windows.")
        return 0
    if action == "delete":
        print(f"{name}: {'eliminada' if vault.delete(name) else 'no existía'}.")
        return 0
    return 64


def cmd_probe(args) -> int:
    client = args[0] if args else "chatgpt"
    if client not in config.CLIENTS:
        return 64
    print(json.dumps(app.ControlCenter().probe(client), ensure_ascii=False, indent=2))
    return 0


def main(argv: list[str]) -> int:
    commands = {"serve": cmd_serve, "open": cmd_open, "status": cmd_status, "credential": cmd_credential,
                "probe": cmd_probe}
    if not argv or argv[0] not in commands:
        print(__doc__)
        return 64
    return commands[argv[0]](argv[1:])


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
