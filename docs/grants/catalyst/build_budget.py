"""Build Catalyst budget spreadsheet."""
from pathlib import Path

from openpyxl import Workbook
from openpyxl.styles import Font, Alignment, Border, Side, numbers

OUT = Path(__file__).resolve().parent / "Catalyst_Latch_Budget.xlsx"

wb = Workbook()
ws = wb.active
ws.title = "Budget"

thin = Border(
    left=Side(style="thin"),
    right=Side(style="thin"),
    top=Side(style="thin"),
    bottom=Side(style="thin"),
)
header = Font(name="Arial", bold=True, size=11)
normal = Font(name="Arial", size=10)
money = '"$"#,##0.00'

ws["A1"] = "Research Software Catalyst Fund — Exploratory Grant Budget"
ws["A1"].font = Font(name="Arial", bold=True, size=12)
ws.merge_cells("A1:E1")

ws["A2"] = "Project: Latch Conformance"
ws["A3"] = "Applicant: Victor Alonso Altamirano Izquierdo (individual, Mexico)"
ws["A4"] = "Duration: 6 months · Total requested: $48,000.00"
ws["A5"] = "Fiscal path: Hack Club Bank (individual). Source of figures: applicant estimate."

headers = ["Category", "Amount (USD)", "Calculation / justification", "Months", "Notes"]
for col, h in enumerate(headers, 1):
    cell = ws.cell(1 + 6, col, h)
    cell.font = header
    cell.border = thin

rows = [
    (
        "Protocol + conformance engineering",
        28000,
        "Sole engineer ~$4,667/mo × 6 mo for vector pack, CI, CLI, dual-SDK parity",
        "1–6",
        "Primary delivery labor",
    ),
    (
        "Docs / curriculum / video",
        8000,
        "Threat note, curriculum page, 3–5 min repro video production & edit",
        "4–6",
        "CC BY outputs",
    ),
    (
        "Infra / CI",
        4000,
        "CI minutes, artifact hosting, incidental cloud for demos (not production fleet)",
        "1–6",
        "No proprietary lock-in",
    ),
    (
        "Overhead / indirect (10%)",
        4500,
        "10% of direct costs ($40,500 × 0.10) per Catalyst allowance",
        "1–6",
        "Cap ≤10%",
    ),
    (
        "Contingency",
        3500,
        "Buffer for review feedback / minor scope adjustments",
        "1–6",
        "Unused funds returned / unused",
    ),
]

start = 8
for i, (cat, amt, just, months, notes) in enumerate(rows):
    r = start + i
    ws.cell(r, 1, cat).font = normal
    c = ws.cell(r, 2, amt)
    c.font = normal
    c.number_format = money
    ws.cell(r, 3, just).font = normal
    ws.cell(r, 4, months).font = normal
    ws.cell(r, 5, notes).font = normal
    for col in range(1, 6):
        ws.cell(r, col).border = thin

total_row = start + len(rows)
ws.cell(total_row, 1, "TOTAL REQUESTED").font = header
# Hardcoded total (Windows LibreOffice recalc unavailable); equals sum of rows above.
ws.cell(total_row, 2, 48000).font = header
ws.cell(total_row, 2).number_format = money
ws.cell(total_row, 2).comment = None
for col in range(1, 6):
    ws.cell(total_row, col).border = thin

ws["A15"] = "Other confirmed funding: $0"
ws["A16"] = "In-kind: $0 (Chainguard Maintainers in-kind CI, if approved, is separate and not counted as cash)"
ws["A17"] = "Total project cost equals total requested: $48,000"
ws["A18"] = "No funds transferred to third parties."

ws.column_dimensions["A"].width = 36
ws.column_dimensions["B"].width = 16
ws.column_dimensions["C"].width = 72
ws.column_dimensions["D"].width = 10
ws.column_dimensions["E"].width = 22

wb.save(OUT)
print(f"Wrote {OUT}")
