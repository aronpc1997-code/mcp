"""Genera el Excel para que cada creador decida si se elimina cada rama (no toca Azure DevOps).

Entrada: %LOCALAPPDATA%\\MCP-LOCAL-AZUREBG\\inventory\\branches_<proyecto>.json (de inventory_branches.py).
Salida: reportes\\limpieza_ramas_<proyecto>.xlsx con hojas Instrucciones, Ramas (lista desplegable) y Resumen.
Las ramas por defecto no se incluyen. Las ramas base (main/master/develop/release/hotfix) se marcan "Mantener".
"""
import json
import sys
from pathlib import Path

from openpyxl import Workbook
from openpyxl.formatting.rule import FormulaRule
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.datavalidation import DataValidation

sys.path.insert(0, str(Path(__file__).resolve().parent))
from inventory_projects import output_dir  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
BASE_NAMES = {"main", "master", "develop", "dev", "development"}
BASE_PREFIXES = ("release/", "hotfix/", "releases/")
HEADER_FILL = PatternFill("solid", fgColor="1F4E78")
DECISION_FILL = PatternFill("solid", fgColor="FFF2CC")
OPTIONS = ("Eliminar", "Mantener", "Revisar")


def suggestion(b):
    name = b["branch"].lower()
    if name in BASE_NAMES or name.startswith(BASE_PREFIXES):
        return "Mantener (rama base)"
    if b["locked"]:
        return "Mantener (bloqueada)"
    if b["ahead"] == 0:
        return "Candidata (ya fusionada)"
    if b["days_inactive"] is not None and b["days_inactive"] > 90:
        return "Confirmar (commits sin fusionar, inactiva)"
    return "Mantener (activa)"


def build(report, out: Path) -> Path:
    rows = sorted((b for b in report["branches"] if not b["is_default"]),
                  key=lambda b: (b["creator"].lower(), b["repository"].lower(), b["branch"].lower()))
    wb = Workbook()

    ins = wb.active
    ins.title = "Instrucciones"
    text = [
        f"Limpieza de ramas — {report['project']}",
        "",
        f"Inventario de solo lectura generado el {report['generated_at'][:10]}. Nadie ha borrado nada todavía.",
        "",
        "Cómo llenarlo:",
        "1. Ve a la hoja «Ramas» y filtra la columna «Creador» por tu nombre.",
        "2. En la columna «¿Eliminar?» elige: Eliminar, Mantener o Revisar.",
        "3. Si eliges Mantener o Revisar, explica el motivo en «Comentario».",
        "4. Si una rama no es tuya, escribe en «Comentario» quién debería decidir.",
        "",
        "Cómo leer la sugerencia:",
        "• Candidata (ya fusionada): sus cambios ya están en la rama por defecto; borrarla no pierde código.",
        "• Confirmar: tiene commits que NO están en la rama por defecto y lleva más de 90 días sin actividad.",
        "  Si se borra, esos commits se pierden. Confirma que no se necesitan.",
        "• Mantener: rama base (main/master/develop/release/hotfix), bloqueada o con actividad reciente.",
        "",
        "«Con política» indica que la rama tiene políticas de rama; no impide borrarla, pero revisa antes.",
        "Las ramas por defecto de cada repositorio no aparecen: no se eliminan.",
        "La eliminación se hará después, solo de las filas marcadas «Eliminar» y con aprobación.",
    ]
    for i, line in enumerate(text, 1):
        ins.cell(i, 1, line)
    ins["A1"].font = Font(bold=True, size=14)
    ins.column_dimensions["A"].width = 110

    ws = wb.create_sheet("Ramas")
    headers = ["Creador", "Repositorio", "Rama", "Autor último commit", "Fecha último commit", "Días sin actividad",
               "Commits sin fusionar", "Commits atrás", "Con política", "Bloqueada", "Sugerencia", "¿Eliminar?",
               "Comentario"]
    widths = [32, 34, 42, 28, 14, 10, 11, 10, 10, 10, 36, 13, 40]
    ws.append(headers)
    for col, width in enumerate(widths, 1):
        cell = ws.cell(1, col)
        cell.font, cell.fill = Font(bold=True, color="FFFFFF"), HEADER_FILL
        cell.alignment = Alignment(wrap_text=True, vertical="center")
        ws.column_dimensions[get_column_letter(col)].width = width
    for b in rows:
        ws.append([b["creator"], b["repository"], b["branch"], b["last_commit_author"], b["last_commit_date"],
                   b["days_inactive"], b["ahead"], b["behind"], "Sí" if b["protected"] else "No",
                   "Sí" if b["locked"] else "No", suggestion(b), None, None])
    last = ws.max_row
    dv = DataValidation(type="list", formula1='"' + ",".join(OPTIONS) + '"', allow_blank=True,
                        showErrorMessage=True, errorTitle="Valor no válido", error="Elige Eliminar, Mantener o Revisar.")
    ws.add_data_validation(dv)
    dv.add(f"L2:L{last}")
    for r in range(2, last + 1):
        ws.cell(r, 12).fill = DECISION_FILL
    ws.conditional_formatting.add(f"K2:K{last}", FormulaRule(formula=['LEFT($K2,9)="Candidata"'],
                                                             font=Font(color="006100")))
    ws.conditional_formatting.add(f"K2:K{last}", FormulaRule(formula=['LEFT($K2,9)="Confirmar"'],
                                                             font=Font(color="9C5700")))
    ws.freeze_panes = "D2"
    ws.auto_filter.ref = f"A1:M{last}"

    rs = wb.create_sheet("Resumen")
    rs.append(["Creador", "Ramas", "Candidatas", "Confirmar", "Eliminar", "Mantener", "Revisar", "Sin decidir"])
    for col, width in enumerate([34, 8, 11, 11, 10, 10, 10, 12], 1):
        rs.cell(1, col).font, rs.cell(1, col).fill = Font(bold=True, color="FFFFFF"), HEADER_FILL
        rs.column_dimensions[get_column_letter(col)].width = width
    creators = sorted({b["creator"] for b in rows}, key=lambda c: -sum(1 for b in rows if b["creator"] == c))
    rng = f"Ramas!$A$2:$A${last}"
    for i, creator in enumerate(creators, 2):
        rs.cell(i, 1, creator)
        rs.cell(i, 2, f'=COUNTIF({rng},A{i})')
        rs.cell(i, 3, f'=COUNTIFS({rng},A{i},Ramas!$K$2:$K${last},"Candidata*")')
        rs.cell(i, 4, f'=COUNTIFS({rng},A{i},Ramas!$K$2:$K${last},"Confirmar*")')
        for col, option in zip((5, 6, 7), OPTIONS):
            rs.cell(i, col, f'=COUNTIFS({rng},A{i},Ramas!$L$2:$L${last},"{option}")')
        rs.cell(i, 8, f"=B{i}-E{i}-F{i}-G{i}")
    total = len(creators) + 2
    rs.cell(total, 1, "TOTAL").font = Font(bold=True)
    for col in range(2, 9):
        letter = get_column_letter(col)
        rs.cell(total, col, f"=SUM({letter}2:{letter}{total - 1})").font = Font(bold=True)
    rs.freeze_panes = "B2"

    wb.move_sheet("Resumen", offset=-1)
    out.mkdir(parents=True, exist_ok=True)
    path = out / f"limpieza_ramas_{report['project']}.xlsx"
    wb.save(path)
    return path


def main() -> int:
    project = sys.argv[1] if len(sys.argv) > 1 else "TribuFinanciamiento"
    report = json.loads((output_dir() / f"branches_{project}.json").read_text(encoding="utf-8"))
    path = build(report, ROOT / "reportes")
    print(path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
