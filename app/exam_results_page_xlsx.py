"""
Strona wyników egzaminu jako arkusz Excel (08.12.2026). Ten sam model co HTML
(`exam_results_page_rules.build_model`) - te same liczby, ta sama jawność i grupa.

Arkusze: Podsumowanie · Wyniki · Przepisy · Najtrudniejsze · Nie przystąpili · Rzetelność
(każdy tylko, gdy jego sekcja jest wybrana i poziom jawności na to pozwala). Excel nie umie
przełączać grup, więc plik niesie grupę `page.audience` i mówi to w nagłówku.
"""

from __future__ import annotations

import io
from typing import Any, List, Mapping, Optional, Sequence

from app.exam_results_page_html import date_range, palette
from app.exam_results_page_rules import AUDIENCE_LABELS, LEVEL_LABELS


def _hex(c: str) -> str:
    c = str(c)
    if c.startswith("#") and len(c) == 7:
        return c[1:].upper()
    return "333333"


def render(model: Mapping[str, Any]) -> bytes:
    from openpyxl import Workbook
    from openpyxl.formatting.rule import DataBarRule
    from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
    from openpyxl.utils import get_column_letter

    page = model["page"]
    ex = model["exam"]
    g = model["groups"][model["default"]]
    pal = palette(page["theme"], ex)["light"]
    accent = _hex(pal["accent"]) if page["theme"] != "premium" else "2B5C8A"
    on_accent = "FFFFFF"
    pass_c, fail_c = "1F8A55", "8C8580"

    title_font = Font(name="Calibri", size=18, bold=True, color="1A1A1A")
    sub_font = Font(name="Calibri", size=11, color="5E616A")
    head_font = Font(name="Calibri", size=11, bold=True, color=on_accent)
    head_fill = PatternFill("solid", fgColor=accent)
    thin = Side(style="thin", color="DDDDDD")
    line = Border(bottom=thin)
    wrap = Alignment(wrap_text=True, vertical="top")

    wb = Workbook()
    group_label = AUDIENCE_LABELS[g["key"]] if model["has_voluntary"] else "Wszyscy"

    def header(ws, title: str, cols: int) -> int:
        ws.sheet_view.showGridLines = False
        ws["A1"] = ex["name"]
        ws["A1"].font = title_font
        bits = [title, f"Grupa: {group_label}"]
        when = date_range(ex["window_start"], ex["window_end"])
        if when:
            bits.append(when)
        ws["A2"] = " · ".join(bits)
        ws["A2"].font = sub_font
        ws.row_dimensions[1].height = 26
        return 4

    def table(ws, row: int, heads: Sequence[str], data: Sequence[Sequence[Any]], widths: Sequence[int],
              formats: Optional[Sequence[Optional[str]]] = None) -> int:
        for i, h in enumerate(heads, 1):
            c = ws.cell(row=row, column=i, value=h)
            c.font, c.fill = head_font, head_fill
            c.alignment = Alignment(vertical="center", wrap_text=True)
        ws.row_dimensions[row].height = 22
        for i, w in enumerate(widths, 1):
            ws.column_dimensions[get_column_letter(i)].width = w
        first = row + 1
        for r, values in enumerate(data, first):
            for i, v in enumerate(values, 1):
                c = ws.cell(row=r, column=i, value=v)
                c.border = line
                c.alignment = wrap if isinstance(v, str) and len(v) > 40 else Alignment(vertical="top")
                if formats and formats[i - 1]:
                    c.number_format = formats[i - 1]
        if data:
            ws.auto_filter.ref = f"A{row}:{get_column_letter(len(heads))}{row + len(data)}"
        ws.freeze_panes = ws.cell(row=row + 1, column=1)
        return first

    # --- Podsumowanie ---------------------------------------------------------
    ws = wb.active
    ws.title = "Podsumowanie"
    r = header(ws, "Podsumowanie", 2)
    a = model["attendance"]
    rows: List[Sequence[Any]] = []
    if "attendance" in page["sections"]:
        rows += [("Zobowiązani", a["invited"], None), ("Przystąpili (zobowiązani)", a["attended"], None),
                 ("Bez podejścia (zobowiązani)", a["missing"], None),
                 ("Frekwencja zobowiązanych", a["rate"], "0%")]
        if model["has_voluntary"]:
            rows.append(("Dodatkowo, spoza obowiązku", a["voluntary_people"], None))
    rows += [(f"Ukończyli ({group_label.lower()})", g["finished"], None), ("Zaliczyli", g["passed"], None),
             ("Bez zaliczenia", g["failed"], None), ("Zdawalność", g["pass_rate"], "0%"),
             ("Średni wynik", None if g["avg_percent"] is None else g["avg_percent"] / 100, "0.0%"),
             ("Mediana", None if g["median_percent"] is None else g["median_percent"] / 100, "0.0%")]
    if g["best_percent"] is not None:
        rows.append(("Najlepszy wynik", g["best_percent"] / 100, "0.0%"))
    if g["avg_duration_s"] is not None:
        rows.append(("Średni czas pisania [min]", round(g["avg_duration_s"] / 60, 1), "0.0"))
    if ex.get("pass_percent") is not None:
        rows.append(("Próg zaliczenia", float(ex["pass_percent"]) / 100, "0%"))
    rows.append(("Jawność", LEVEL_LABELS[page["level"]], None))
    for i, (k, v, fmt) in enumerate(rows, r):
        ws.cell(row=i, column=1, value=k).font = Font(name="Calibri", size=11, color="5E616A")
        c = ws.cell(row=i, column=2, value=v)
        c.font = Font(name="Calibri", size=12, bold=True)
        c.border = line
        ws.cell(row=i, column=1).border = line
        if fmt:
            c.number_format = fmt
    ws.column_dimensions["A"].width = 34
    ws.column_dimensions["B"].width = 18
    if "histogram" in page["sections"]:
        h0 = r + len(rows) + 2
        ws.cell(row=h0 - 1, column=1, value="Rozkład wyników").font = Font(name="Calibri", size=13, bold=True)
        data = [(f"{i * 10}-{i * 10 + (10 if i == 9 else 9)}%", n) for i, n in enumerate(g["histogram"])]
        for i, h in enumerate(("Przedział", "Osoby"), 1):
            c = ws.cell(row=h0, column=i, value=h)
            c.font, c.fill = head_font, head_fill
        for j, (lab, n) in enumerate(data, h0 + 1):
            ws.cell(row=j, column=1, value=lab).border = line
            ws.cell(row=j, column=2, value=n).border = line
        ws.conditional_formatting.add(f"B{h0 + 1}:B{h0 + 10}", DataBarRule(start_type="num", start_value=0, end_type="max",
                                                                            color=accent))

    # --- Wyniki ---------------------------------------------------------------
    ranking = g.get("ranking")
    if ranking is not None:
        ws = wb.create_sheet("Wyniki")
        r = header(ws, "Lista wyników", 6)
        named = page["level"] in ("names", "names_nopct")
        heads = ["Miejsce", "Imię i nazwisko" if named else "Inicjały"]
        widths = [10, 34]
        fmts: List[Optional[str]] = [None, None]
        if model["show_province"] and named:
            heads.append("Okręg"); widths.append(22); fmts.append(None)
        if g["key"] == "all":
            heads.append("Grupa"); widths.append(16); fmts.append(None)
        pct = page["level"] == "names"
        if pct:
            heads += ["Wynik", "Punkty"]; widths += [12, 12]; fmts += ["0.0%", "0.##"]
        heads.append("Zaliczenie"); widths.append(16); fmts.append(None)
        data = []
        for row in ranking:
            v: List[Any] = [row.get("place"), row.get("name") or row.get("initials")]
            if model["show_province"] and named:
                v.append(row.get("province") or "")
            if g["key"] == "all":
                v.append("dodatkowo" if row.get("voluntary") else "zobowiązani")
            if pct:
                v += [None if row.get("percent") is None else row["percent"] / 100, row.get("points")]
            v.append("tak" if row["passed"] else "nie")
            data.append(v)
        first = table(ws, r, heads, data, widths, fmts)
        col = get_column_letter(len(heads))
        for i, row in enumerate(ranking, first):
            ws[f"{col}{i}"].font = Font(name="Calibri", bold=True, color=pass_c if row["passed"] else fail_c)
        if pct and data:
            pc = get_column_letter(heads.index("Wynik") + 1)
            ws.conditional_formatting.add(f"{pc}{first}:{pc}{first + len(data) - 1}",
                                          DataBarRule(start_type="num", start_value=0, end_type="num", end_value=1, color=accent))

    # --- Przepisy -------------------------------------------------------------
    if g.get("rules"):
        ws = wb.create_sheet("Przepisy")
        r = header(ws, "Skuteczność według przepisów", 5)
        data = [(row["rule"], row.get("title") or "", row["questions"], row["answers"], row["rate"],
                 f'nr {row["worst"]["number"]} ({round(row["worst"]["rate"] * 100)}%)' if row.get("worst") else "")
                for row in sorted(g["rules"], key=lambda x: (x["rate"] if x["rate"] is not None else 2.0))]
        first = table(ws, r, ["Przepis", "Tytuł", "Pytania", "Odpowiedzi", "Skuteczność", "Najtrudniejsze pytanie"], data,
                      [10, 46, 10, 12, 14, 24], [None, None, None, None, "0%", None])
        if data:
            ws.conditional_formatting.add(f"E{first}:E{first + len(data) - 1}",
                                          DataBarRule(start_type="num", start_value=0, end_type="num", end_value=1, color=accent))

    # --- Najtrudniejsze -------------------------------------------------------
    if g.get("hardest"):
        ws = wb.create_sheet("Najtrudniejsze")
        r = header(ws, "Najtrudniejsze pytania (bez klucza)", 4)
        data = [(q["number"], q["rule_label"], q.get("text") or "", q["rate"], q["total"]) for q in g["hardest"]]
        # Pytania są losowane z puli: ile osób grupy dostało to pytanie w arkuszu.
        table(ws, r, ["Pytanie", "Przepis", "Treść", "Poprawnych", "Osoby z tym pytaniem"], data, [10, 34, 80, 12, 20],
              [None, None, None, "0%", None])

    # --- Nie przystąpili -------------------------------------------------------
    if g.get("missing_count") is not None:
        ws = wb.create_sheet("Nie przystąpili")
        r = header(ws, f"Zobowiązani bez podejścia: {g['missing_count']}", 2)
        if g.get("missing") is not None:
            named = page["level"] in ("names", "names_nopct")
            heads = ["Imię i nazwisko" if named else "Inicjały"]
            widths = [34]
            if model["show_province"] and named:
                heads.append("Okręg"); widths.append(22)
            data = [[m.get("name") or m.get("initials")] + ([m.get("province") or ""] if model["show_province"] and named else [])
                    for m in g["missing"]]
            table(ws, r, heads, data, widths)
        else:
            ws.cell(row=r, column=1, value="Przy jawności „tylko statystyki” plik nie zawiera nazwisk.").font = sub_font

    # --- Rzetelność -----------------------------------------------------------
    if g.get("integrity"):
        ws = wb.create_sheet("Rzetelność")
        r = header(ws, "Rzetelność podejść", 3)
        lv = g["integrity"]["levels"]
        data = [("Bez uwag", lv["ok"], ""), ("Z ostrzeżeniem", lv["warning"], ""), ("Podejrzane", lv["suspicious"], "")]
        data += [(k["label"], k["people"], k["events"]) for k in g["integrity"]["kinds"]]
        table(ws, r, ["Poziom / sygnał", "Osoby", "Zdarzenia"], data, [44, 10, 12])

    for sheet in wb.worksheets:
        sheet.sheet_properties.tabColor = accent
        sheet.page_setup.orientation = "portrait"
        sheet.page_setup.fitToWidth = 1
        sheet.print_options.horizontalCentered = True
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()
