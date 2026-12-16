"""Lanzador del servidor MCP para Claude Code (stdio local, sin túnel).

Claude arranca este proceso sin consola. El PAT se toma, en orden, del entorno, del Administrador de
credenciales de Windows (guardado con el Control Center) o, si no hay, de una ventana local.
El PAT vive solo en la memoria de este proceso: no se guarda en disco, no va en argumentos
ni en .mcp.json, y no se escribe en stdout (canal del protocolo MCP) ni en logs.
Los indicadores de módulos (no secretos) llegan por el bloque "env" de .mcp.json.
"""
import os
import runpy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PAT_ENV = "AZURE_DEVOPS_PAT"
# Variables de versiones anteriores y secretos que este lanzador no usa: se eliminan del entorno heredado.
DROP_ENV = ("AZURE_DEVOPS_BOARDS_PAT", "AZURE_DEVOPS_BOARDS_WRITE_PAT", "AZURE_DEVOPS_PIPELINES_PAT",
            "AZURE_DEVOPS_PIPELINES_RUN_PAT", "AZURE_DEVOPS_PR_WRITE_PAT", "CONTROL_PLANE_API_KEY")


def ask_pat() -> str | None:
    import tkinter as tk

    result = {"value": None}
    root = tk.Tk()
    root.title("MCP-LOCAL-AZUREBG para Claude")
    root.attributes("-topmost", True)
    root.resizable(False, False)
    tk.Label(root, text="PAT de Azure DevOps (solo para esta sesión de Claude; no se guarda):",
             padx=12, pady=8).pack(anchor="w")
    entry = tk.Entry(root, show="•", width=60)
    entry.pack(padx=12)
    shown = tk.BooleanVar(value=False)
    tk.Checkbutton(root, text="Mostrar lo que escribo", variable=shown,
                   command=lambda: entry.config(show="" if shown.get() else "•")).pack(anchor="w", padx=8)

    def accept(_event=None):
        result["value"] = entry.get().strip() or None
        entry.delete(0, tk.END)
        root.destroy()

    buttons = tk.Frame(root, pady=8)
    buttons.pack()
    tk.Button(buttons, text="Conectar", width=12, command=accept).pack(side="left", padx=4)
    tk.Button(buttons, text="Cancelar", width=12, command=root.destroy).pack(side="left", padx=4)
    root.bind("<Return>", accept)
    root.bind("<Escape>", lambda _e: root.destroy())
    root.after(100, entry.focus_force)
    root.mainloop()
    return result["value"]


def stored_pat() -> str | None:
    """PAT guardado con el Control Center (Administrador de credenciales de Windows); None si no hay o falla."""
    try:
        sys.path.insert(0, str(ROOT))
        from control_center import vault
        store = vault.WindowsVault()
        return store.get("CLAUDE_AZURE_DEVOPS_PAT") or store.get("AZURE_DEVOPS_PAT")
    except Exception:  # noqa: BLE001 - sin almacén se mantiene el comportamiento anterior (ventana)
        return None


def main() -> None:
    for name in DROP_ENV:
        os.environ.pop(name, None)
    pat = os.environ.get(PAT_ENV) or stored_pat() or ask_pat()
    if not pat:
        print("[MCP-LOCAL-AZUREBG] No se ingresó PAT; el servidor no se inicia.", file=sys.stderr)
        sys.exit(1)
    os.environ[PAT_ENV] = pat
    del pat
    os.chdir(ROOT)
    sys.path.insert(0, str(ROOT))
    sys.argv = [str(ROOT / "server.py")]
    runpy.run_path(str(ROOT / "server.py"), run_name="__main__")


if __name__ == "__main__":
    main()
